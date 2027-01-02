/*
 * Shared reader and SPU 6-axis / 9-axis motion dispatch for input26_service.c.
 * The kernel wakes it on a new report. Several motion samples can arrive during
 * the 50 ms between passes, so the reader takes the latest snapshot of each stream.
 */
#define SENSOR_PASS_US          50000
#define MAG_ROTATING_MIN_MRAD_S 80      /* ~4.6 deg/s threshold for online hard-iron sampling */
#define MAG_ROTATING_HOLD_US    250000ULL

__attribute__((weak)) void
input26_mag_set_rotating(bool rotating)
{
	(void)rotating;
}

__attribute__((weak)) bool
input26_mag_get_spu9_state(float raw_ut[3], float bias_ut[3], uint8_t *spu_accuracy)
{
	(void)raw_ut;
	(void)bias_ut;
	(void)spu_accuracy;
	return false;
}

/* CLSensorFusionService6AxisSPU (0xff0c / usage 5): 52-byte type-3 payload. */
static IOHIDEventRef
create_spu6_event(const uint8_t payload[52], uint64_t ts)
{
	IOHIDEventRef event = IOHIDEventCreateVendorDefinedEvent(NULL, ts,
	    HID_PAGE_SPU_MOTION, 5, 0, payload, 52, 0);
	if (event) {
		IOHIDEventSetIntegerValue(event, FIELD_IS_BUILT_IN, 1);
	}
	return event;
}

/* CLSensorFusionService9AxisSPU (0xff0c / usage 4): 100-byte type-2 payload. */
static IOHIDEventRef
create_spu9_event(const uint8_t payload[100], uint64_t ts)
{
	IOHIDEventRef event = IOHIDEventCreateVendorDefinedEvent(NULL, ts,
	    HID_PAGE_SPU_MOTION, 4, 0, payload, 100, 0);
	if (event) {
		IOHIDEventSetIntegerValue(event, FIELD_IS_BUILT_IN, 1);
	}
	return event;
}

static void
dispatch_spu6_motion(void)
{
	IOHIDServiceClientRef service = motion_aux_services[7];
	if (service == NULL) {
		return;
	}
	int64_t interval = atomic_load(&spu6_report_interval_us);
	if (interval == 0) {
		return;
	}
	uint64_t sequence = spu6_fusion.sequence;
	if (sequence == 0 || sequence == spu6_fusion_dispatched_sequence) {
		return;
	}
	if (interval > 0) {
		uint64_t now = motion_now_us();
		if (spu6_last_dispatch_us != 0 && now - spu6_last_dispatch_us < (uint64_t)interval) {
			return;
		}
		spu6_last_dispatch_us = now;
	}
	IOHIDEventRef event = create_spu6_event(spu6_fusion_report.bytes,
	    spu6_fusion_report_timestamp);
	if (event == NULL) {
		return;
	}
	CFIndex length = 0;
	int result = input26_spu_post_event(&spu6_post_fd, spu6_registry_id, event, &length);
	if (spu6_dispatch_count == 0 && length > 0) {
		say("input26: spu6 post length=%ld result=%d\n", (long)length, result);
	}
	bool sent = IOHIDVirtualServiceClientDispatchEvent(service, event);
	CFRelease(event);
	spu6_fusion_dispatched_sequence = sequence;
	if (spu6_dispatch_count++ == 0) {
		say("input26: spu6 dispatch seq=%llu ts=%llu sent=%d\n",
		    (unsigned long long)sequence, (unsigned long long)spu6_fusion_report_timestamp,
		    sent);
	}
}

static void
dispatch_spu9_motion(void)
{
	IOHIDServiceClientRef service = motion_aux_services[0];
	if (service == NULL) {
		return;
	}
	int64_t interval = atomic_load(&spu9_report_interval_us);
	if (interval == 0) {
		return;
	}
	uint64_t sequence = spu9_fusion.sequence;
	if (sequence == 0 || sequence == spu9_fusion_dispatched_sequence) {
		return;
	}
	if (interval > 0) {
		uint64_t now = motion_now_us();
		if (spu9_last_dispatch_us != 0 && now - spu9_last_dispatch_us < (uint64_t)interval) {
			return;
		}
		spu9_last_dispatch_us = now;
	}
	IOHIDEventRef event = create_spu9_event(spu9_fusion_report.bytes,
	    spu9_fusion_report_timestamp);
	if (event == NULL) {
		return;
	}
	CFIndex length = 0;
	int result = input26_spu_post_event(&spu9_post_fd, spu9_registry_id, event, &length);
	if (spu9_dispatch_count == 0 && length > 0) {
		say("input26: spu9 post length=%ld result=%d\n", (long)length, result);
	}
	bool sent = IOHIDVirtualServiceClientDispatchEvent(service, event);
	CFRelease(event);
	spu9_fusion_dispatched_sequence = sequence;
	if (spu9_dispatch_count++ == 0) {
		say("input26: spu9 dispatch seq=%llu ts=%llu acc=%u sent=%d\n",
		    (unsigned long long)sequence, (unsigned long long)spu9_fusion_report_timestamp,
		    (unsigned)spu9_fusion_report.bytes[1], sent);
	}
}

static void
update_mag_rotation_gate(const int32_t xyz_milli[3])
{
	static uint64_t last_rotating_us;
	int64_t gx = xyz_milli[0], gy = xyz_milli[1], gz = xyz_milli[2];
	int64_t norm2 = gx * gx + gy * gy + gz * gz;
	uint64_t now = motion_now_us();

	if (norm2 >= (int64_t)MAG_ROTATING_MIN_MRAD_S * MAG_ROTATING_MIN_MRAD_S) {
		last_rotating_us = now;
		input26_mag_set_rotating(true);
		return;
	}
	input26_mag_set_rotating(last_rotating_us != 0 && now >= last_rotating_us &&
	    now - last_rotating_us <= MAG_ROTATING_HOLD_US);
}

static void
poll_motion(void)
{
	static int fd = -1;
	static bool said_missing;
	if (fd < 0) {
		fd = open(ANNIBALE_SENSORS_DEVICE, O_RDONLY | O_NONBLOCK);
	}
	if (fd < 0) {
		return;
	}
	float raw_mag[3] = { 0 }, mag_bias[3] = { 0 };
	uint8_t mag_acc = 0;
	if (input26_mag_get_spu9_state(raw_mag, mag_bias, &mag_acc)) {
		input26_motion_fusion_feed_mag(&spu9_fusion, raw_mag, mag_bias, mag_acc);
	}
	struct annibale_motion_snapshot_v2 accel = { 0 }, gyro = { 0 };
	static bool said_accel, said_gyro;
	if (ioctl(fd, ANNIBALE_SENSORS_GET_ACCEL_V2, &accel) == 0 &&
	    accel.sample.received_at && accel.sample.sequence != last_accel_sequence) {
		last_accel_sequence = accel.sample.sequence;
		pthread_mutex_lock(&motion_lock);
		cached_accel = accel;
		cached_accel_valid = true;
		pthread_mutex_unlock(&motion_lock);
		(void)input26_motion_fusion_feed_accel(&spu6_fusion,
		    accel.sample.xyz_milli);
		(void)input26_motion_fusion_feed_accel(&spu9_fusion,
		    accel.sample.xyz_milli);
		int orientation = orientation_from_accel(&accel);
		pthread_mutex_lock(&orientation_lock);
		bool orientation_changed = !cached_orientation_valid || cached_orientation != orientation;
		cached_orientation = orientation;
		cached_orientation_time = accel.sample.received_at;
		cached_orientation_valid = true;
		pthread_mutex_unlock(&orientation_lock);
		if (orientation_changed || last_orientation_dispatch_us == 0) {
			(void)dispatch_orientation(orientation, accel.sample.received_at);
		}
		if (motion_accel_service) {
			bool sent = dispatch_motion_event(motion_accel_service, HID_EVENT_TYPE_ACCEL, &accel);
			if (!said_accel) {
				say("input26: motion accel seq=%u xyz=%d,%d,%d sent=%d\n", accel.sample.sequence,
				    accel.sample.xyz_milli[0], accel.sample.xyz_milli[1],
				    accel.sample.xyz_milli[2], sent);
				said_accel = true;
			}
		}
	} else if (errno == ENOTTY && !said_missing) {
		say("input26: motion diagnostics disabled\n");
		said_missing = true;
	}
	if (ioctl(fd, ANNIBALE_SENSORS_GET_GYRO_V2, &gyro) == 0 &&
	    gyro.sample.received_at && gyro.sample.sequence != last_gyro_sequence) {
		last_gyro_sequence = gyro.sample.sequence;
		pthread_mutex_lock(&motion_lock);
		cached_gyro = gyro;
		cached_gyro_valid = true;
		pthread_mutex_unlock(&motion_lock);
		update_mag_rotation_gate(gyro.sample.xyz_milli);
		uint64_t gyro_ns = motion_ticks_to_ns(gyro.sample.received_at);
		struct input26_spu_motion_report fusion6;
		if (input26_motion_fusion_feed_gyro(&spu6_fusion, gyro.sample.xyz_milli,
		    gyro_ns, &fusion6)) {
			spu6_fusion_report = fusion6;
			spu6_fusion_report_timestamp = gyro.sample.received_at;
		}
		struct input26_spu9_motion_report fusion9;
		if (input26_motion_fusion_feed_gyro_spu9(&spu9_fusion, gyro.sample.xyz_milli,
		    gyro_ns, &fusion9)) {
			spu9_fusion_report = fusion9;
			spu9_fusion_report_timestamp = gyro.sample.received_at;
		}
		if (motion_gyro_service) {
			bool sent = dispatch_motion_event(motion_gyro_service, HID_EVENT_TYPE_GYRO, &gyro);
			if (!said_gyro) {
				say("input26: motion gyro seq=%u xyz=%d,%d,%d sent=%d\n", gyro.sample.sequence,
				    gyro.sample.xyz_milli[0], gyro.sample.xyz_milli[1],
				    gyro.sample.xyz_milli[2], sent);
				said_gyro = true;
			}
		}
	}
	dispatch_spu6_motion();
	dispatch_spu9_motion();
	input26_pedometer_poll(motion_aux_services[4]);
}

static struct {
	IOHIDEventSystemClientRef client;
	IOHIDServiceClientRef prox_service;
	bool mag;
} sensor_reader;

static void *
sensor_reader_run(__unused void *unused)
{
	uint32_t reports = 0;
	int device = -1;

	pthread_setname_np("annibale sensors");
	for (;;) {
		if (device < 0) {
			device = open(ANNIBALE_SENSORS_DEVICE, O_RDONLY | O_NONBLOCK);
		}
		if ((device < 0 || ioctl(device, ANNIBALE_SENSORS_WAIT, &reports) != 0) && errno != EINTR) {
			usleep(5 * SENSOR_PASS_US);     /* no device, or a kernel that cannot wait: look now and then */
		}
		if (sensor_reader.mag) {
			input26_mag_poll();
		}
		poll_motion();
		poll_environment(sensor_reader.client, sensor_reader.prox_service);
		poll_thermal(sensor_reader.client);
		usleep(SENSOR_PASS_US);
	}
	return NULL;
}

#include "input26_ext_hid.h"

__attribute__((weak)) void
input26_ext_hid_start(IOHIDEventSystemClientRef client)
{
	(void)client;
}

static void
start_sensor_reader(IOHIDEventSystemClientRef client, IOHIDServiceClientRef prox_service, bool mag)
{
	pthread_t thread;
	int error;

	sensor_reader.client = client;
	sensor_reader.prox_service = prox_service;
	sensor_reader.mag = mag;
	input26_ext_hid_start(client);
	error = pthread_create(&thread, NULL, sensor_reader_run, NULL);
	if (error != 0) {
		say("input26: no sensor reader: %s\n", strerror(error));
		return;
	}
	pthread_detach(thread);
}
