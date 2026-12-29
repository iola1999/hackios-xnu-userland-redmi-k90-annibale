/*
 * libannibale-hwinfo.dylib: per-device synthetic component answers and IORegistry
 * properties for the K90's iPhone identity, so i4Tools can build a verification report.
 *
 * i4Tools sends MobileGestaltKeys and IORegistry requests to mobile_diagnostics_relay and compares
 * the returned component serials with factory data.  The daemon only answers MobileGestaltKeys
 * when MGCopyAnswer("InternalBuild") is true, and the K90 has no Apple battery, camera, display,
 * wireless or Face ID serials in MobileGestalt or IORegistry.  This library is injected into
 * mobile_diagnostics_relay and lockdownd.  In mobile_diagnostics_relay it answers InternalBuild
 * true only from gather_mobile_gestalt_info (not from its other callers, such as obliterate),
 * supplies component strings for the clear-name MobileGestalt keys, and returns synthetic
 * IORegistry property dictionaries for the Apple hardware classes i4Tools probes. Component
 * defaults are derived per device from the hardware-derived device tree identity (serial, MLB,
 * unique chip id, Wi-Fi and Bluetooth MACs); serial-overrides.conf can override them. In
 * lockdownd only the component MobileGestalt strings are supplied. Every other key and every
 * real IORegistry service passes through unchanged.
 *
 * This does not create hardware, a factory record or a valid Apple identity; it only lets
 * i4Tools read enough fields to generate a report (which may still be full of anomalies).
 */
#include <CoreFoundation/CoreFoundation.h>
#include <mach-o/dyld.h>
#include <ptrauth.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <unistd.h>

extern CFTypeRef MGCopyAnswer(CFStringRef key);
extern CFDictionaryRef MGCopyMultipleAnswers(CFArrayRef keys, CFDictionaryRef options);

/* IOKit's matching functions; declared here to avoid the SDK's deprecation attributes. */
typedef unsigned int io_service_t;
typedef unsigned int io_object_t;
typedef unsigned int IOOptionBits;
typedef int kern_return_t;
#define KERN_SUCCESS 0
#define KIO_RETURN_BAD_ARGUMENT ((kern_return_t)0xe00002c2)
extern CFMutableDictionaryRef IOServiceMatching(const char *name);
extern CFMutableDictionaryRef IOServiceNameMatching(const char *name);
extern io_service_t IOServiceGetMatchingService(unsigned int mainPort, CFDictionaryRef matching);
extern kern_return_t IORegistryEntryCreateCFProperties(io_service_t entry,
    CFMutableDictionaryRef *properties, CFAllocatorRef allocator, IOOptionBits options);
extern kern_return_t IOObjectRelease(io_object_t object);
extern io_service_t IORegistryEntryFromPath(unsigned int mainPort, const char *path);
extern CFTypeRef IORegistryEntryCreateCFProperty(io_service_t entry, CFStringRef key,
    CFAllocatorRef allocator, IOOptionBits options);

struct fake_string {
	const char *key;
	const char *value;
};

/* Fallback literals only. Component defaults are derived at runtime from this
 * device's hardware-derived device-tree identity (serial, MLB, unique chip id,
 * Wi-Fi and Bluetooth MACs), so each device gets its own stable synthetic values;
 * K90 Control can override any of them through serial-overrides.conf. */
static const struct fake_string fake_strings[] = {
	{ "BatterySerialNumber", "CFRTM9245WSB7ADYHW" },
	{ "BackCameraSerialNumber", "SJJS90TKRNPN2K8GLK" },
	{ "FrontCameraSerialNumber", "NQK5734VYSMJSSARLY" },
	{ "FrontCameraModuleSerialNumString", "NQK5734VYSMJSSARLY" },
	{ "BackCameraModuleSerialNumString", "SJJS90TKRNPN2K8GLK" },
	{ "BackSuperWideCameraModuleSerialNumString", "SWBFR7EJBWSQENJECX" },
	{ "FrontIRCameraModuleSerialNumString", "JX6TD7K36VFYWCJ1Y6" },
	{ "FrontIRStructuredLightProjectorSerialNumString", "FWL0JP0V9TMPGEY335" },
	{ "ScreenSn", "KGEH90PLN6GDLQGRRW" },
	{ "ScreenSn2", "NY85YRPYM2D79QSYCC" },
	{ "raw-panel-serial-number", "56BFR7EJBWSQENJECX" },
	{ "raw-panel-serial-number-2", "0PN60EBKT0XTYGFJXB" },
	{ "coverglass-serial-number", "NCPJ9SG7EANYSVJ79R" },
	{ "coverglass-serial-number-2", "DQYNT203CP35MKDAJM" },
	{ "backglass-compass-serial-number", "CMP84142UXJILQ93" },
	{ "bg-magnetometer-serial-number", "MAG84142UXJILQ94" },
	{ "ambient-light-sensor-serial-num", "ALS84142UXJILQ96" },
	{ "als-md-mlb-serial-num", "AMB84142UXJILQ97" },
	{ "als-md-sensor-flex-serial-num", "AMF84142UXJILQ98" },
	{ "als-tb-sensor-flex-serial-num", "ATF84142UXJILQ99" },
	{ "nova-serial-num", "NOV84142UXJILQ9A" },
	{ "tritium-mando-uid", "8V6SMD4GJWXC6QQH5Y" },
	{ "wifi-module-sn", "WIF84142UXJILQ9C" },
	{ "WirelessBoardSerialNumber", "WBS84142UXJILQ9D" },
	{ "DeviceColor", "1" },
	{ "DeviceEnclosureColor", "1" },
	{ "EthernetAddress", "00:00:00:00:00:00" },
	{ "EthernetMacAddress", "00:00:00:00:00:00" },
};

#define SERIAL_OVERRIDES_PATH "/private/var/annibale-settings/serial-overrides.conf"
#define MAX_OVERRIDES 24
static char override_keys[MAX_OVERRIDES][24];
static char override_vals[MAX_OVERRIDES][64];
static int override_count = -1;

static void
load_serial_overrides(void)
{
	FILE *f;
	char line[160];

	override_count = 0;
	f = fopen(SERIAL_OVERRIDES_PATH, "r");
	if (f == NULL) return;
	while (override_count < MAX_OVERRIDES && fgets(line, sizeof(line), f) != NULL) {
		char *eq = strchr(line, '=');
		char *nl;
		size_t klen, vlen;

		if (eq == NULL) continue;
		*eq = '\0';
		nl = strchr(eq + 1, '\n');
		if (nl != NULL) *nl = '\0';
		klen = strlen(line);
		vlen = strlen(eq + 1);
		if (klen == 0 || klen >= sizeof(override_keys[0]) ||
		    vlen == 0 || vlen >= sizeof(override_vals[0])) continue;
		memcpy(override_keys[override_count], line, klen + 1);
		memcpy(override_vals[override_count], eq + 1, vlen + 1);
		override_count++;
	}
	fclose(f);
}

static const char *
override_lookup(const char *key)
{
	int i;

	load_serial_overrides();
	for (i = 0; i < override_count; i++) {
		if (strcmp(override_keys[i], key) == 0) return override_vals[i];
	}
	return NULL;
}

static const char *
override_key_for_name(const char *name)
{
	if (strcmp(name, "BatterySerialNumber") == 0) return "battery";
	if (strcmp(name, "FrontCameraSerialNumber") == 0 ||
	    strcmp(name, "FrontCameraModuleSerialNumString") == 0) return "front_camera";
	if (strcmp(name, "BackCameraSerialNumber") == 0 ||
	    strcmp(name, "BackCameraModuleSerialNumString") == 0) return "back_camera";
	if (strcmp(name, "FrontIRCameraModuleSerialNumString") == 0) return "ir_camera";
	if (strcmp(name, "FrontIRStructuredLightProjectorSerialNumString") == 0) return "dot_projector";
	if (strcmp(name, "tritium-mando-uid") == 0) return "tritium";
	if (strcmp(name, "DeviceColor") == 0) return "device_color";
	if (strcmp(name, "DeviceEnclosureColor") == 0) return "enclosure_color";
	if (strcmp(name, "EthernetAddress") == 0 ||
	    strcmp(name, "EthernetMacAddress") == 0) return "ethernet_mac";
	if (strcmp(name, "ScreenSn") == 0 || strcmp(name, "ScreenSn2") == 0 ||
	    strcmp(name, "raw-panel-serial-number") == 0 ||
	    strcmp(name, "raw-panel-serial-number-2") == 0 ||
	    strcmp(name, "coverglass-serial-number") == 0 ||
	    strcmp(name, "coverglass-serial-number-2") == 0) return "display";
	return NULL;
}

static char device_seed[768];
static int device_seed_ready;

static void
seed_append(const char *text, size_t len)
{
	size_t cur = strlen(device_seed);

	if (text == NULL || len == 0 || cur + len + 2 >= sizeof(device_seed)) return;
	memcpy(device_seed + cur, text, len);
	device_seed[cur + len] = '|';
	device_seed[cur + len + 1] = '\0';
}

static void
seed_append_cf(CFTypeRef value)
{
	CFTypeID tid;

	if (value == NULL) return;
	tid = CFGetTypeID(value);
	if (tid == CFStringGetTypeID()) {
		char text[256];
		if (CFStringGetCString((CFStringRef)value, text, sizeof(text), kCFStringEncodingUTF8)) {
			seed_append(text, strlen(text));
		}
	} else if (tid == CFDataGetTypeID()) {
		const UInt8 *bytes = CFDataGetBytePtr((CFDataRef)value);
		CFIndex len = CFDataGetLength((CFDataRef)value);
		char hex[512];
		size_t used = 0;
		for (CFIndex i = 0; i < len && used + 2 < sizeof(hex); i++) {
			used += (size_t)snprintf(hex + used, sizeof(hex) - used, "%02X", bytes[i]);
		}
		seed_append(hex, used);
	} else if (tid == CFNumberGetTypeID()) {
		long long number = 0;
		char text[32];
		if (CFNumberGetValue((CFNumberRef)value, kCFNumberLongLongType, &number)) {
			int n = snprintf(text, sizeof(text), "%lld", number);
			if (n > 0) seed_append(text, (size_t)n);
		}
	}
}

static void
seed_append_prop(const char *path, const char *prop)
{
	io_service_t entry;
	CFStringRef key;
	CFTypeRef value;

	entry = IORegistryEntryFromPath(0, path);
	if (entry == 0) return;
	key = CFStringCreateWithCString(kCFAllocatorDefault, prop, kCFStringEncodingUTF8);
	if (key != NULL) {
		value = IORegistryEntryCreateCFProperty(entry, key, kCFAllocatorDefault, 0);
		if (value != NULL) {
			seed_append_cf(value);
			CFRelease(value);
		}
		CFRelease(key);
	}
	IOObjectRelease(entry);
}

static void
ensure_device_seed(void)
{
	if (device_seed_ready) return;
	device_seed_ready = 1;
	device_seed[0] = '\0';
	seed_append_prop("IODeviceTree:/", "serial-number");
	seed_append_prop("IODeviceTree:/", "mlb-serial-number");
	seed_append_prop("IODeviceTree:/chosen", "unique-chip-id");
	seed_append_prop("IODeviceTree:/chosen", "mac-address-wifi0");
	seed_append_prop("IODeviceTree:/chosen", "mac-address-bluetooth0");
	if (device_seed[0] == '\0') {
		CFTypeRef value = MGCopyAnswer(CFSTR("UniqueChipID"));
		if (value != NULL) { seed_append_cf(value); CFRelease(value); }
		value = MGCopyAnswer(CFSTR("BluetoothAddress"));
		if (value != NULL) { seed_append_cf(value); CFRelease(value); }
		value = MGCopyAnswer(CFSTR("SerialNumber"));
		if (value != NULL) { seed_append_cf(value); CFRelease(value); }
	}
}

static uint64_t
seed_fnv1a(const char *text)
{
	uint64_t h = 1469598103934665603ULL;
	while (*text != '\0') {
		h ^= (unsigned char)*text++;
		h *= 1099511628211ULL;
	}
	return h;
}

static uint64_t
seed_splitmix64(uint64_t x)
{
	x += 0x9e3779b97f4a7c15ULL;
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
	x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
	return x ^ (x >> 31);
}

static const char *
component_serial_for_name(const char *name, char *out, size_t cap)
{
	static const char alphabet[] = "0123456789ABCDEFGHJKLMNPQRSTVWXY";
	const char *override_key = override_key_for_name(name);
	const char *override = override_key != NULL ? override_lookup(override_key) : NULL;
	const char *domain = override_key != NULL ? override_key : name;
	char material[1024];
	uint64_t h;
	size_t count, i;

	if (override != NULL && strlen(override) + 1 < cap) {
		snprintf(out, cap, "%s", override);
		return out;
	}
	ensure_device_seed();
	snprintf(material, sizeof(material), "%s|%s",
	    device_seed[0] != '\0' ? device_seed : "hackios-k90-seed", domain);
	h = seed_fnv1a(material);
	count = 18;
	if (count + 1 > cap) count = cap > 0 ? cap - 1 : 0;
	for (i = 0; i < count; i++) {
		h = seed_splitmix64(h + (uint64_t)(i + 1) * 0x9e3779b97f4a7c15ULL);
		out[i] = alphabet[h & 31u];
	}
	out[count] = '\0';
	return out;
}

struct fake_service {
	io_service_t handle;
	char name[128];
};

#define MAX_FAKE_SERVICES 16
static struct fake_service fake_services[MAX_FAKE_SERVICES];
static uintptr_t gather_internalbuild_return;
static int ioreg_logged;
static int mg_logged;
static int loaded;

static int
ours(void)
{
	if (loaded) return 1;
	const char *name = getprogname();
	return name != NULL && (strcmp(name, "mobile_diagnostics_relay") == 0 ||
	    strcmp(name, "lockdownd") == 0);
}

static int
diagnostics_relay(void)
{
	const char *name = getprogname();
	return name != NULL && strcmp(name, "mobile_diagnostics_relay") == 0;
}

static CFTypeRef
fake_value(CFStringRef key)
{
	char name[128];
	size_t i;

	if (key == NULL || CFGetTypeID(key) != CFStringGetTypeID() ||
	    !CFStringGetCString(key, name, sizeof(name), kCFStringEncodingUTF8)) {
		return NULL;
	}
	for (i = 0; i < sizeof(fake_strings) / sizeof(fake_strings[0]); i++) {
		if (strcmp(name, fake_strings[i].key) == 0) {
			char serial[64];
			const char *value = fake_strings[i].value;

			if (strcmp(name, "DeviceColor") != 0 &&
			    strcmp(name, "DeviceEnclosureColor") != 0 &&
			    strcmp(name, "EthernetAddress") != 0 &&
			    strcmp(name, "EthernetMacAddress") != 0) {
				value = component_serial_for_name(name, serial, sizeof(serial));
			} else {
				const char *override_key = override_key_for_name(name);
				const char *override = override_key != NULL ? override_lookup(override_key) : NULL;
				if (override != NULL) value = override;
			}
			return CFStringCreateWithCString(kCFAllocatorDefault, value, kCFStringEncodingUTF8);
		}
	}
	return NULL;
}

static int
internalbuild_from_gather(uintptr_t ret)
{
#if __has_feature(ptrauth_calls)
	ret = (uintptr_t)ptrauth_strip((void *)ret, ptrauth_key_return_address);
#endif
	return ret == gather_internalbuild_return;
}

static CFTypeRef
watched_MGCopyAnswer(CFStringRef key)
{
	char name[128];
	CFTypeRef value;

	if (!ours()) {
		return MGCopyAnswer(key);
	}
	if (key != NULL && CFGetTypeID(key) == CFStringGetTypeID() &&
	    CFStringGetCString(key, name, sizeof(name), kCFStringEncodingUTF8) &&
	    strcmp(name, "InternalBuild") == 0) {
		if (diagnostics_relay()) {
			uintptr_t ret = (uintptr_t)__builtin_return_address(0);
			static int debug_logged;

			if (__atomic_fetch_add(&debug_logged, 1, __ATOMIC_RELAXED) < 4) {
				fprintf(stderr, "annibale-hwinfo: InternalBuild caller=%lx expected=%lx\n",
				    (unsigned long)ret, (unsigned long)gather_internalbuild_return);
			}
			if (internalbuild_from_gather(ret)) {
				return CFRetain(kCFBooleanTrue);
			}
		}
		return MGCopyAnswer(key);
	}
	value = fake_value(key);
	return value != NULL ? value : MGCopyAnswer(key);
}

static CFDictionaryRef
watched_MGCopyMultipleAnswers(CFArrayRef keys, CFDictionaryRef options)
{
	CFMutableDictionaryRef result = NULL;
	CFDictionaryRef base;
	CFIndex i, count;
	char names[512];
	size_t used = 0;
	int faked = 0;

	if (!ours()) {
		return MGCopyMultipleAnswers(keys, options);
	}
	base = MGCopyMultipleAnswers(keys, options);
	if (base != NULL) {
		result = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, base);
		CFRelease(base);
	} else {
		result = CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
		    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	}
	if (result == NULL) {
		return NULL;
	}
	count = keys != NULL ? CFArrayGetCount(keys) : 0;
	names[0] = '\0';
	for (i = 0; i < count; i++) {
		CFStringRef key = (CFStringRef)CFArrayGetValueAtIndex(keys, i);
		CFTypeRef value = fake_value(key);
		char key_name[64];

		if (value != NULL) {
			CFDictionarySetValue(result, key, value);
			CFRelease(value);
			faked++;
		}
		if (key != NULL && CFGetTypeID(key) == CFStringGetTypeID() &&
		    CFStringGetCString(key, key_name, sizeof(key_name), kCFStringEncodingUTF8) &&
		    used + strlen(key_name) + 2 < sizeof(names)) {
			used += (size_t)snprintf(names + used, sizeof(names) - used, "%s%s",
			    used != 0 ? "," : "", key_name);
		}
	}
	if (diagnostics_relay() && __atomic_fetch_add(&mg_logged, 1, __ATOMIC_RELAXED) < 4) {
		fprintf(stderr, "annibale-hwinfo: keys=%ld faked=%d %s\n", (long)count, faked, names);
	}
	return result;
}

static void
dict_set_string(CFMutableDictionaryRef dict, const char *key, const char *value)
{
	CFStringRef k = CFStringCreateWithCString(kCFAllocatorDefault, key, kCFStringEncodingUTF8);
	CFStringRef v = CFStringCreateWithCString(kCFAllocatorDefault, value, kCFStringEncodingUTF8);

	if (dict != NULL && k != NULL && v != NULL) {
		CFDictionarySetValue(dict, k, v);
	}
	if (k != NULL) CFRelease(k);
	if (v != NULL) CFRelease(v);
}

static void
dict_set_data(CFMutableDictionaryRef dict, const char *key, const char *value)
{
	CFStringRef k = CFStringCreateWithCString(kCFAllocatorDefault, key, kCFStringEncodingUTF8);
	CFDataRef v = CFDataCreate(kCFAllocatorDefault, (const UInt8 *)value, (CFIndex)strlen(value));

	if (dict != NULL && k != NULL && v != NULL) {
		CFDictionarySetValue(dict, k, v);
	}
	if (k != NULL) CFRelease(k);
	if (v != NULL) CFRelease(v);
}

static void
dict_set_number(CFMutableDictionaryRef dict, const char *key, long long value)
{
	CFStringRef k = CFStringCreateWithCString(kCFAllocatorDefault, key, kCFStringEncodingUTF8);
	CFNumberRef v = CFNumberCreate(kCFAllocatorDefault, kCFNumberLongLongType, &value);

	if (dict != NULL && k != NULL && v != NULL) {
		CFDictionarySetValue(dict, k, v);
	}
	if (k != NULL) CFRelease(k);
	if (v != NULL) CFRelease(v);
}

static void
dict_set_bool(CFMutableDictionaryRef dict, const char *key, int value)
{
	CFStringRef k = CFStringCreateWithCString(kCFAllocatorDefault, key, kCFStringEncodingUTF8);

	if (dict != NULL && k != NULL) {
		CFDictionarySetValue(dict, k, value ? kCFBooleanTrue : kCFBooleanFalse);
	}
	if (k != NULL) CFRelease(k);
}

static void
dict_set_child(CFMutableDictionaryRef dict, const char *key, CFMutableDictionaryRef child)
{
	CFStringRef k = CFStringCreateWithCString(kCFAllocatorDefault, key, kCFStringEncodingUTF8);

	if (dict != NULL && k != NULL && child != NULL) {
		CFDictionarySetValue(dict, k, child);
	}
	if (k != NULL) CFRelease(k);
}

static CFMutableDictionaryRef
new_dict(void)
{
	return CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
}

static CFMutableDictionaryRef
camera_dict(void)
{
	CFMutableDictionaryRef dict = new_dict();
	char front[64], back[64], superwide[64], ir[64], dot[64];

	if (dict == NULL) return NULL;
	component_serial_for_name("FrontCameraModuleSerialNumString", front, sizeof(front));
	component_serial_for_name("BackCameraModuleSerialNumString", back, sizeof(back));
	component_serial_for_name("BackSuperWideCameraModuleSerialNumString", superwide, sizeof(superwide));
	component_serial_for_name("FrontIRCameraModuleSerialNumString", ir, sizeof(ir));
	component_serial_for_name("FrontIRStructuredLightProjectorSerialNumString", dot, sizeof(dot));
	dict_set_string(dict, "BackCameraModuleSerialNumString", back);
	dict_set_string(dict, "BackSuperWideCameraModuleSerialNumString", superwide);
	dict_set_string(dict, "BackSuperWideCameraSNUM", superwide);
	dict_set_string(dict, "FrontCameraModuleSerialNumString", front);
	dict_set_string(dict, "FrontIRStructuredLightProjectorSerialNumString", dot);
	dict_set_string(dict, "FrontIRCameraModuleSerialNumString", ir);
	dict_set_data(dict, "BackCameraSerialNumber", back);
	dict_set_data(dict, "FrontCameraSerialNumber", front);
	dict_set_bool(dict, "BackCameraActive", 1);
	dict_set_bool(dict, "FrontCameraActive", 1);
	return dict;
}

static CFMutableDictionaryRef
display_dict(void)
{
	CFMutableDictionaryRef dict = new_dict();
	static const char *const data_keys[] = {
		"raw-panel-serial-number", "raw-panel-serial-number-2",
		"coverglass-serial-number", "coverglass-serial-number-2",
		"backglass-compass-serial-number", "bg-magnetometer-serial-number",
		"ambient-light-sensor-serial-num", "als-md-mlb-serial-num",
		"als-md-sensor-flex-serial-num",
		"als-tb-sensor-flex-serial-num", "nova-serial-num", "tritium-mando-uid",
	};
	size_t i;
	char value[64];

	if (dict == NULL) return NULL;
	dict_set_string(dict, "MesaSelfTest", "OK");
	component_serial_for_name("ScreenSn", value, sizeof(value));
	dict_set_data(dict, "SerialNumber", value);
	for (i = 0; i < sizeof(data_keys) / sizeof(data_keys[0]); i++) {
		component_serial_for_name(data_keys[i], value, sizeof(value));
		dict_set_data(dict, data_keys[i], value);
	}
	dict_set_string(dict, "product", "V57AP");
	return dict;
}

static CFMutableDictionaryRef
wireless_dict(void)
{
	CFMutableDictionaryRef dict = new_dict();
	char wifi_sn[64], board_sn[64];

	if (dict == NULL) return NULL;
	component_serial_for_name("wifi-module-sn", wifi_sn, sizeof(wifi_sn));
	component_serial_for_name("WirelessBoardSerialNumber", board_sn, sizeof(board_sn));
	dict_set_data(dict, "wifi-module-sn", wifi_sn);
	dict_set_string(dict, "WirelessBoardSerialNumber", board_sn);
	dict_set_string(dict, "vendor-id", "0x14e4");
	return dict;
}

static CFMutableDictionaryRef
battery_dict(void)
{
	CFMutableDictionaryRef dict = new_dict();
	CFMutableDictionaryRef battery = new_dict();
	CFMutableDictionaryRef lifetime = new_dict();
	CFMutableDictionaryRef shutdown = new_dict();
	CFMutableDictionaryRef charger = new_dict();
	CFMutableDictionaryRef adapter = new_dict();
	long long qmax_value = 3323;
	CFNumberRef qmax_number;
	CFArrayRef qmax_array;
	char battery_serial[64];

	if (dict == NULL || battery == NULL || lifetime == NULL || shutdown == NULL ||
	    charger == NULL || adapter == NULL) {
		goto fail;
	}
	component_serial_for_name("BatterySerialNumber", battery_serial, sizeof(battery_serial));
	dict_set_string(dict, "Serial", battery_serial);
	dict_set_number(dict, "BootVoltage", 4300);
	dict_set_number(dict, "Voltage", 4300);
	dict_set_number(dict, "InstantAmperage", 0);
	dict_set_number(dict, "CycleCount", 443);
	dict_set_number(dict, "Temperature", 300);
	dict_set_number(dict, "DesignCapacity", 3692);
	dict_set_number(dict, "NominalChargeCapacity", 3323);
	dict_set_number(dict, "AppleRawMaxCapacity", 3323);
	dict_set_number(dict, "CurrentCapacity", 100);
	dict_set_number(dict, "AppleRawCurrentCapacity", 3323);
	dict_set_number(dict, "MaxCapacity", 100);
	dict_set_number(dict, "BatteryPackCount", 1);
	dict_set_bool(dict, "AtCriticalLevel", 0);
	dict_set_bool(dict, "AtWarnLevel", 0);

	dict_set_string(battery, "Serial", battery_serial);
	dict_set_string(battery, "BatterySerialNumber", battery_serial);
	dict_set_number(battery, "CycleCount", 443);
	dict_set_number(battery, "Temperature", 300);
	dict_set_number(battery, "DesignCapacity", 3692);
	dict_set_number(battery, "NominalChargeCapacity", 3323);
	dict_set_number(battery, "AppleRawMaxCapacity", 3323);
	dict_set_number(battery, "CurrentCapacity", 100);
	dict_set_number(battery, "AppleRawCurrentCapacity", 3323);
	dict_set_number(battery, "BatteryHealthMetric", 90);
	dict_set_number(battery, "DateOfFirstUse", 0);
	dict_set_number(battery, "FullChargeCapacity", 3323);
	dict_set_number(battery, "MaxCapacity", 100);
	dict_set_number(lifetime, "TotalOperatingTime", 0);
	dict_set_number(lifetime, "NCCMin", 3200);
	dict_set_child(battery, "LifetimeData", lifetime);
	dict_set_child(dict, "BatteryData", battery);

	dict_set_number(shutdown, "prevRemainingCapacity", 100);
	dict_set_number(shutdown, "CycleCount", 443);
	dict_set_child(dict, "BatteryShutdownReason", shutdown);
	dict_set_number(charger, "VacVoltageLimit", 4400);
	dict_set_child(dict, "ChargerData", charger);
	dict_set_number(adapter, "Watts", 20);
	dict_set_string(adapter, "Description", "USB-C");
	dict_set_child(dict, "AdapterDetails", adapter);

	/* Qmax is an array of integers in i4Tools's battery parser: one CFNumber is enough. */
	qmax_number = CFNumberCreate(kCFAllocatorDefault, kCFNumberLongLongType, &qmax_value);
	if (qmax_number != NULL) {
		const void *items[] = { qmax_number };
		qmax_array = CFArrayCreate(kCFAllocatorDefault, items, 1, &kCFTypeArrayCallBacks);
		if (qmax_array != NULL) {
			CFDictionarySetValue(battery, CFSTR("Qmax"), qmax_array);
			CFRelease(qmax_array);
		}
		CFRelease(qmax_number);
	}
	CFRelease(lifetime);
	CFRelease(shutdown);
	CFRelease(charger);
	CFRelease(adapter);
	CFRelease(battery);
	return dict;

fail:
	if (dict != NULL) CFRelease(dict);
	if (battery != NULL) CFRelease(battery);
	if (lifetime != NULL) CFRelease(lifetime);
	if (shutdown != NULL) CFRelease(shutdown);
	if (charger != NULL) CFRelease(charger);
	if (adapter != NULL) CFRelease(adapter);
	return NULL;
}

static CFMutableDictionaryRef
storage_dict(void)
{
	CFMutableDictionaryRef dict = new_dict();
	CFMutableDictionaryRef device = new_dict();
	CFMutableDictionaryRef controller = new_dict();
	struct statfs fs;
	uint64_t total_bytes = 0;
	char label[32], model[64], controller_id[64];
	const char *nand_label;
	unsigned long long model_capacity = 128;

	if (dict == NULL || device == NULL || controller == NULL) {
		if (dict != NULL) CFRelease(dict);
		if (device != NULL) CFRelease(device);
		if (controller != NULL) CFRelease(controller);
		return NULL;
	}
	if (statfs("/private/var", &fs) == 0 && fs.f_blocks > 0) {
		total_bytes = (uint64_t)fs.f_blocks * (uint64_t)fs.f_bsize;
	}
	if (total_bytes == 0) {
		/* Fallback only when no filesystem is visible yet; keeps IORegistry well-formed. */
		total_bytes = 128000000000ULL;
	}
	if (total_bytes >= 900000000000ULL) {
		nand_label = "1TB";
		model_capacity = 1024;
	} else if (total_bytes >= 450000000000ULL) {
		nand_label = "512GB";
		model_capacity = 512;
	} else if (total_bytes >= 220000000000ULL) {
		nand_label = "256GB";
		model_capacity = 256;
	} else if (total_bytes >= 100000000000ULL) {
		nand_label = "128GB";
		model_capacity = 128;
	} else if (total_bytes >= 50000000000ULL) {
		nand_label = "64GB";
		model_capacity = 64;
	} else {
		model_capacity = (total_bytes + 500000000ULL) / 1000000000ULL;
		snprintf(label, sizeof(label), "%lluGB", model_capacity);
		nand_label = label;
	}
	snprintf(model, sizeof(model), "APPLE SSD AP0%lluN", model_capacity);
	component_serial_for_name("storage-controller", controller_id, sizeof(controller_id));
	dict_set_string(device, "vendor-name", "Apple");
	dict_set_string(device, "chip-id", "0x8150");
	dict_set_string(device, "nand-marketing-name", nand_label);
	dict_set_string(device, "firmware-version", "1.0");
	dict_set_string(device, "controller-unique-id", controller_id);
	dict_set_string(device, "Model Number", model);
	dict_set_string(device, "msp-version", "1.0");
	dict_set_number(device, "default-bits-per-cell", 3);
	dict_set_number(device, "Preferred IO Size", 4096);
	dict_set_string(controller, "vendor-name", "Apple");
	dict_set_string(controller, "chip-id", "0x8150");
	dict_set_string(controller, "nand-marketing-name", nand_label);
	dict_set_string(controller, "firmware-version", "1.0");
	dict_set_string(controller, "controller-unique-id", controller_id);
	dict_set_string(controller, "msp-version", "1.0");
	dict_set_number(controller, "default-bits-per-cell", 3);
	dict_set_child(dict, "Device Characteristics", device);
	dict_set_child(dict, "Controller Characteristics", controller);
	dict_set_string(dict, "Model Number", model);
	dict_set_number(dict, "IOMaximumSegmentByteCountRead", 0x10000);
	dict_set_number(dict, "IOMaximumSegmentByteCountWrite", 0x10000);
	dict_set_number(dict, "IOMaximumSegmentCountRead", 16);
	dict_set_number(dict, "IOMaximumSegmentCountWrite", 16);
	dict_set_number(dict, "IOMaximumSwapWrite", 0x10000);
	dict_set_number(dict, "IOMinimumSegmentAlignmentByteCount", 4096);
	dict_set_number(dict, "IOMinimumSaturationByteCount", 4096);
	CFRelease(device);
	CFRelease(controller);
	return dict;
}

static int
fake_ioreg_class(const char *name)
{
	if (name == NULL || !diagnostics_relay()) return 0;
	if (strcmp(name, "AppleMesa") == 0 || strcmp(name, "AppleSandDollar") == 0 ||
	    strcmp(name, "AppleDisplay") == 0 || strcmp(name, "mesa") == 0 ||
	    strcmp(name, "product") == 0) return 1;
	if (strcmp(name, "AppleBCMWLANCore") == 0 || strcmp(name, "wlan") == 0) return 1;
	if (strcmp(name, "AppleSmartBatteryPack") == 0 || strcmp(name, "AppleSmartBattery") == 0 ||
	    strcmp(name, "IOPMPowerSource") == 0) return 1;
	if (strcmp(name, "ASPStorage") == 0 || strcmp(name, "AppleEmbeddedNVMeController") == 0) return 1;
	if (strcmp(name, "AppleCamera") == 0) return 1;
	if (strncmp(name, "AppleH", 6) == 0 && strstr(name, "CamIn") != NULL) return 1;
	return 0;
}

static CFMutableDictionaryRef
fake_ioreg_dict(const char *name)
{
	if (!fake_ioreg_class(name)) return NULL;
	if (strcmp(name, "AppleMesa") == 0 || strcmp(name, "AppleSandDollar") == 0 ||
	    strcmp(name, "AppleDisplay") == 0 || strcmp(name, "mesa") == 0 ||
	    strcmp(name, "product") == 0) return display_dict();
	if (strcmp(name, "AppleBCMWLANCore") == 0 || strcmp(name, "wlan") == 0) return wireless_dict();
	if (strcmp(name, "AppleSmartBatteryPack") == 0 || strcmp(name, "AppleSmartBattery") == 0 ||
	    strcmp(name, "IOPMPowerSource") == 0) return battery_dict();
	if (strcmp(name, "ASPStorage") == 0 || strcmp(name, "AppleEmbeddedNVMeController") == 0) return storage_dict();
	return camera_dict();
}

static struct fake_service *
find_fake_service(io_service_t handle)
{
	size_t i;

	for (i = 0; i < MAX_FAKE_SERVICES; i++) {
		if (fake_services[i].name[0] != '\0' && fake_services[i].handle == handle) {
			return &fake_services[i];
		}
	}
	return NULL;
}

static io_service_t
alloc_fake_service(const char *name)
{
	size_t i;

	for (i = 0; i < MAX_FAKE_SERVICES; i++) {
		if (fake_services[i].name[0] == '\0') {
			fake_services[i].handle = (io_service_t)(0xfeed0001u + i);
			strlcpy(fake_services[i].name, name, sizeof(fake_services[i].name));
			return fake_services[i].handle;
		}
	}
	return 0;
}

static void
release_fake_service(io_service_t handle)
{
	struct fake_service *slot = find_fake_service(handle);

	if (slot != NULL) slot->name[0] = '\0';
}

static void
matching_name(CFDictionaryRef matching, char *name, size_t capacity)
{
	CFStringRef value = NULL;

	name[0] = '\0';
	if (matching == NULL) return;
	value = (CFStringRef)CFDictionaryGetValue(matching, CFSTR("IOProviderClass"));
	if (value == NULL) value = (CFStringRef)CFDictionaryGetValue(matching, CFSTR("IONameMatch"));
	if (value != NULL && CFGetTypeID(value) == CFStringGetTypeID()) {
		CFStringGetCString(value, name, (CFIndex)capacity, kCFStringEncodingUTF8);
	}
}

static CFMutableDictionaryRef
watched_IOServiceMatching(const char *name)
{
	CFMutableDictionaryRef result = IOServiceMatching(name);

	if (diagnostics_relay() && name != NULL &&
	    __atomic_fetch_add(&ioreg_logged, 1, __ATOMIC_RELAXED) < 64) {
		fprintf(stderr, "annibale-hwinfo: ioreg class query %s\n", name);
	}
	return result;
}

static CFMutableDictionaryRef
watched_IOServiceNameMatching(const char *name)
{
	CFMutableDictionaryRef result = IOServiceNameMatching(name);

	if (diagnostics_relay() && name != NULL &&
	    __atomic_fetch_add(&ioreg_logged, 1, __ATOMIC_RELAXED) < 64) {
		fprintf(stderr, "annibale-hwinfo: ioreg name query %s\n", name);
	}
	return result;
}

static io_service_t
watched_IOServiceGetMatchingService(unsigned int mainPort, CFDictionaryRef matching)
{
	char name[128];
	io_service_t real, fake;

	matching_name(matching, name, sizeof(name));
	if (!diagnostics_relay() || !fake_ioreg_class(name)) {
		return IOServiceGetMatchingService(mainPort, matching);
	}
	real = IOServiceGetMatchingService(mainPort, matching);
	if (real != 0) {
		(void)IOObjectRelease(real);
	}
	fake = alloc_fake_service(name);
	if (fake != 0) {
		if (__atomic_fetch_add(&ioreg_logged, 1, __ATOMIC_RELAXED) < 64) {
			fprintf(stderr, "annibale-hwinfo: ioreg fake service %s\n", name);
		}
		return fake;
	}
	return 0;
}

static kern_return_t
watched_IORegistryEntryCreateCFProperties(io_service_t entry, CFMutableDictionaryRef *properties,
    CFAllocatorRef allocator, IOOptionBits options)
{
	struct fake_service *slot;
	CFMutableDictionaryRef dict;

	(void)allocator;
	slot = find_fake_service(entry);
	if (slot == NULL) {
		return IORegistryEntryCreateCFProperties(entry, properties, allocator, options);
	}
	if (properties == NULL) {
		return KIO_RETURN_BAD_ARGUMENT;
	}
	dict = fake_ioreg_dict(slot->name);
	if (dict == NULL) {
		return KIO_RETURN_BAD_ARGUMENT;
	}
	*properties = dict;
	return KERN_SUCCESS;
}

static kern_return_t
watched_IOObjectRelease(io_object_t object)
{
	struct fake_service *slot = find_fake_service(object);

	if (slot != NULL) {
		release_fake_service(object);
		return KERN_SUCCESS;
	}
	return IOObjectRelease(object);
}

__attribute__((used)) static struct {
	const void *ours;
	const void *theirs;
} interposed[] __attribute__((section("__DATA,__interpose"))) = {
	{ (const void *)watched_MGCopyAnswer, (const void *)MGCopyAnswer },
	{ (const void *)watched_MGCopyMultipleAnswers, (const void *)MGCopyMultipleAnswers },
	{ (const void *)watched_IOServiceMatching, (const void *)IOServiceMatching },
	{ (const void *)watched_IOServiceNameMatching, (const void *)IOServiceNameMatching },
	{ (const void *)watched_IOServiceGetMatchingService, (const void *)IOServiceGetMatchingService },
	{ (const void *)watched_IORegistryEntryCreateCFProperties,
	    (const void *)IORegistryEntryCreateCFProperties },
	{ (const void *)watched_IOObjectRelease, (const void *)IOObjectRelease },
};

__attribute__((constructor)) static void
hwinfo_start(void)
{
	const char *name = getprogname();
	uintptr_t slide = 0;
	uint32_t count, i;

	if (name != NULL && (strcmp(name, "mobile_diagnostics_relay") == 0 ||
	    strcmp(name, "lockdownd") == 0)) {
		loaded = 1;
	}
	count = _dyld_image_count();
	for (i = 0; i < count; i++) {
		const char *image_name = _dyld_get_image_name(i);

		if (image_name != NULL && strstr(image_name, "mobile_diagnostics_relay") != NULL) {
			slide = (uintptr_t)_dyld_get_image_header(i) - 0x100000000UL;
			break;
		}
	}
	if (slide == 0 && count > 0) {
		slide = (uintptr_t)_dyld_get_image_header(0) - 0x100000000UL;
	}
	if (diagnostics_relay()) {
		gather_internalbuild_return = 0x100011ae8UL + slide;
	}
	if (loaded) {
		fprintf(stderr, "annibale-hwinfo: loaded in %s expected=%lx\n",
		    name != NULL ? name : "?", (unsigned long)gather_internalbuild_return);
	}
}
