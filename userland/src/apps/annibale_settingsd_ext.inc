/*
 * annibale_settingsd_ext.inc - Extended RPC handlers for annibale-settingsd
 * (Safe Mode, SpringBoard crash-loop tracking, opt-in rootless /var/jb +
 * tweaks_enabled, read-only device info, and sanitized .ips crash preview).
 *
 * Included by annibale_settingsd.c to keep every C source file <= 1200 lines.
 */

#include <poll.h>

#ifndef ANN_SETTINGSD_NO_DARWIN_IO
static int
darwin_manage_packages(void *opaque, const char *action)
{
	(void)opaque;
	char *argv[] = { "/annibale/bin/annibale-bootstrap", (char *)action, NULL };
	char *envp[] = { "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=/var/root", "TMPDIR=/private/var/tmp", NULL };
	posix_spawnattr_t attr;
	if (posix_spawnattr_init(&attr) != 0) return -1;
	int rc = posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT);
	pid_t pid;
	if (rc == 0) rc = posix_spawn(&pid, argv[0], NULL, &attr, argv, envp);
	posix_spawnattr_destroy(&attr);
	if (rc != 0) return -1;
	int status;
	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR) return -1;
	}
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static int
darwin_respring(void *opaque)
{
	(void)opaque;
	return ann_respring_springboard();
}

static int
darwin_read_serial(void *opaque, char *buf, size_t cap)
{
	(void)opaque;
	if (buf == NULL || cap < 2) {
		return EINVAL;
	}
	buf[0] = '\0';
	io_service_t pe = IOServiceGetMatchingService(kIOMainPortDefault,
	    IOServiceMatching("IOPlatformExpertDevice"));
	if (pe == IO_OBJECT_NULL) {
		return ENOENT;
	}
	CFTypeRef ref = IORegistryEntryCreateCFProperty(pe, CFSTR("IOPlatformSerialNumber"),
	    kCFAllocatorDefault, 0);
	IOObjectRelease(pe);
	if (ref == NULL) {
		return ENOENT;
	}
	int rc = EINVAL;
	if (CFGetTypeID(ref) == CFStringGetTypeID() &&
	    CFStringGetCString((CFStringRef)ref, buf, (CFIndex)cap, kCFStringEncodingUTF8)) {
		rc = 0;
	}
	CFRelease(ref);
	return rc;
}
#endif

/*
 * Wait for a client while servicing KeepAlive supervision. poll() returns on
 * socket activity or after one tick, so supervision never blocks RPC and RPC
 * never blocks supervision.
 */
#define ANN_SETTINGSD_JBD_TICK_MS 250

static int
ann_settingsd_poll_client(struct ann_daemon_ctx *ctx, int sfd)
{
	struct pollfd pfd = { .fd = sfd, .events = POLLIN };
	int pr = poll(&pfd, 1, ANN_SETTINGSD_JBD_TICK_MS);
	if (ctx != NULL) {
		bool crash_sm = ann_sm_read_active(ctx->sm_active_path, NULL);
		ann_jbd_supervise(&ctx->jbd, &ctx->jb_paths, ctx->boot_safemode, crash_sm,
		    ann_jbd_monotonic_ms());
	}
	if (pr < 0) {
		return -1;
	}
	if (pr == 0 || (pfd.revents & POLLIN) == 0) {
		errno = EAGAIN;
		return -1;
	}
	return accept(sfd, NULL, NULL);
}

static int
disable_packages(struct ann_daemon_ctx *ctx)
{
	struct ann_jb_state state;
	ann_jb_query_state(&ctx->jb_paths, ctx->boot_safemode, false, &state);
	int rc = ann_jb_set_enabled(&ctx->jb_paths, false, false);
	if (rc || state.layout < ANN_JB_ROOTLESS) return rc;
	if (!ctx->ops.manage_packages || ctx->ops.manage_packages(ctx->ops.opaque, "stop-irisin")) return EBUSY;
	return 0;
}

static int
set_next_safemode(struct ann_daemon_ctx *ctx, const char *value)
{
	if (ctx->ops.nvram_set_str == NULL) return ENOTSUP;
	return ctx->ops.nvram_set_str(ctx->ops.opaque, ANN_SAFEMODE_NVRAM_KEY, value);
}

static void
ann_settingsd_sync_exec_inject(struct ann_daemon_ctx *ctx)
{
	if (ctx == NULL || ctx->ops.sysctl_get_str == NULL || ctx->ops.sysctl_set_str == NULL) {
		return;
	}
	char cur[ANN_EXEC_INJECT_MAX_LEN + 2u];
	memset(cur, 0, sizeof(cur));
	if (ctx->ops.sysctl_get_str(ctx->ops.opaque, ANN_EXEC_INJECT_SYSCTL, cur, sizeof(cur)) != 0) {
		return;
	}
	bool crash_sm = ann_sm_read_active(ctx->sm_active_path, NULL);
	struct ann_jb_state jb;
	ann_jb_query_state(&ctx->jb_paths, ctx->boot_safemode, crash_sm, &jb);

	char next[ANN_EXEC_INJECT_MAX_LEN + 2u];
	memset(next, 0, sizeof(next));
	int rc;
	if (!ctx->boot_safemode && !crash_sm && jb.tweaks_effective) {
		char targets[ANN_EXEC_INJECT_MAX_TARGETS][ANN_EXEC_INJECT_TOKEN_MAX];
		const char *ptrs[ANN_EXEC_INJECT_MAX_TARGETS];
		size_t ntargets = 0;
		ann_exec_inject_collect_targets(&ctx->jb_paths, &ctx->exec_inject_opts,
		    targets, ANN_EXEC_INJECT_MAX_TARGETS, &ntargets);
		for (size_t i = 0; i < ntargets; i++) {
			ptrs[i] = targets[i];
		}
		rc = ann_exec_inject_build(cur, ANN_TWEAKS_DYLIB_PATH, ptrs, ntargets,
		    next, sizeof(next), NULL);
	} else {
		rc = ann_exec_inject_strip_clause(cur, ANN_TWEAKS_DYLIB_PATH, next, sizeof(next));
	}
	if (rc == 0 && strcmp(cur, next) != 0) {
		(void)ctx->ops.sysctl_set_str(ctx->ops.opaque, ANN_EXEC_INJECT_SYSCTL, next);
	}
}

static int
ann_settingsd_load_and_apply_boot(struct ann_daemon_ctx *ctx)
{
	int32_t schema_ver = 0;
	int load_rc = ann_settings_load_plist_version(ctx->plist_path, &ctx->state, &schema_ver);
	if (load_rc != 0 && load_rc != ENOENT) {
		fprintf(stderr, "annibale-settingsd: plist %s invalid (rc=%d), using defaults\n",
		    ctx->plist_path, load_rc);
	}
	char bootargs[2048] = "";
	int args_rc = ctx->ops.sysctl_get_str != NULL ?
	    ctx->ops.sysctl_get_str(ctx->ops.opaque, "kern.bootargs", bootargs, sizeof(bootargs)) : ENOTSUP;
	ann_sm_parse_bootargs(bootargs, &ctx->boot_safemode, &ctx->boot_safe_gfx);
	/* Keep the one-shot request until boot mode and prefix removal are confirmed. */
	if (args_rc != 0) {
		ctx->boot_safemode = true;
		ctx->boot_safe_gfx = false;
	}
	int rc = ann_jb_reconcile_boot(&ctx->jb_paths, ctx->boot_safemode);
	if (ctx->boot_safemode) {
		memset(&ctx->last_boot, 0, sizeof(ctx->last_boot));
		if (args_rc == 0 && rc == 0) rc = set_next_safemode(ctx, "");
	} else {
		if (load_rc == 0 && schema_ver == 1) {
			int mig_rc = ann_settings_save_plist(ctx->plist_path, &ctx->state);
			if (mig_rc != 0) {
				fprintf(stderr, "annibale-settingsd: schema v1->v2 migration save rc=%d\n", mig_rc);
			}
		}
		bool crash_sm = ann_sm_read_active(ctx->sm_active_path, NULL);
		/* Bring up user-enabled jb daemons before the settings apply pass so
		 * the local Apple Auth services listen before early auth daemons run. */
		(void)ann_jbd_boot_start(&ctx->jbd, &ctx->jb_paths, false, crash_sm, NULL);
		ann_settingsd_apply_all(ctx, true, ANN_GROUP_COUNT, &ctx->last_boot);
	}
	ann_settingsd_sync_exec_inject(ctx);
	if (args_rc != 0 || rc != 0) {
		fprintf(stderr, "annibale-settingsd: bootargs=%d safe=%d reconcile=%d\n", args_rc, ctx->boot_safemode, rc);
		ctx->last_boot.applied_err++;
		return args_rc != 0 ? args_rc : rc;
	}
	return load_rc;
}

static int64_t
daemon_now_sec(struct ann_daemon_ctx *ctx)
{
	if (ctx != NULL && ctx->ops.now_epoch_sec != NULL) {
		return ctx->ops.now_epoch_sec(ctx->ops.opaque);
	}
	return (int64_t)time(NULL);
}

static void
strip_newlines_in_place(char *s)
{
	if (s == NULL) {
		return;
	}
	for (char *p = s; *p != '\0'; p++) {
		if (*p == '\r' || *p == '\n') {
			*p = '\0';
			break;
		}
	}
}

#define MAX_SERIAL_OVERRIDES 16
struct serial_override_item {
	char key[ANN_SERIAL_OVERRIDE_KEY_LEN];
	char value[ANN_SERIAL_OVERRIDE_VAL_LEN];
};

static void
serial_overrides_path(struct ann_daemon_ctx *ctx, char *path, size_t cap)
{
	const char *slash;

	if (path == NULL || cap == 0) return;
	path[0] = '\0';
	if (ctx == NULL) return;
	slash = strrchr(ctx->plist_path, '/');
	if (slash == NULL) {
		snprintf(path, cap, "serial-overrides.conf");
		return;
	}
	snprintf(path, cap, "%.*s/serial-overrides.conf", (int)(slash - ctx->plist_path), ctx->plist_path);
}

static int
serial_overrides_read(struct ann_daemon_ctx *ctx, struct serial_override_item *items, int max)
{
	char path[512], line[160];
	FILE *f;
	int count = 0;

	serial_overrides_path(ctx, path, sizeof(path));
	if (path[0] == '\0' || items == NULL || max <= 0) return 0;
	f = fopen(path, "r");
	if (f == NULL) return 0;
	while (count < max && fgets(line, sizeof(line), f) != NULL) {
		char *eq = strchr(line, '=');
		char *nl;
		size_t klen, vlen;

		if (eq == NULL) continue;
		*eq = '\0';
		nl = strchr(eq + 1, '\n');
		if (nl != NULL) *nl = '\0';
		nl = strchr(line, '\r');
		if (nl != NULL) *nl = '\0';
		nl = strchr(eq + 1, '\r');
		if (nl != NULL) *nl = '\0';
		klen = strlen(line);
		vlen = strlen(eq + 1);
		if (klen == 0 || klen >= sizeof(items[0].key) ||
		    vlen == 0 || vlen >= sizeof(items[0].value)) continue;
		if (!ann_serial_override_key_valid(line) ||
		    !ann_serial_override_value_valid(line, eq + 1)) continue;
		memcpy(items[count].key, line, klen + 1);
		memcpy(items[count].value, eq + 1, vlen + 1);
		count++;
	}
	fclose(f);
	return count;
}

static int
serial_overrides_write(struct ann_daemon_ctx *ctx, const struct serial_override_item *items, int count)
{
	char path[512], tmp[560];
	FILE *f;
	int i, fd, err = 0;

	serial_overrides_path(ctx, path, sizeof(path));
	if (path[0] == '\0') return EINVAL;
	snprintf(tmp, sizeof(tmp), "%s.tmp", path);
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0) return errno != 0 ? errno : EIO;
	if (count == 0) {
		(void)unlink(tmp);
		if (unlink(path) != 0 && errno != ENOENT) return errno != 0 ? errno : EIO;
		return 0;
	}
	f = fdopen(fd, "w");
	if (f == NULL) {
		err = errno != 0 ? errno : EIO;
		close(fd);
		(void)unlink(tmp);
		return err;
	}
	for (i = 0; i < count; i++) {
		if (fprintf(f, "%s=%s\n", items[i].key, items[i].value) < 0) {
			err = errno != 0 ? errno : EIO;
			break;
		}
	}
	if (fflush(f) != 0 && err == 0) err = errno != 0 ? errno : EIO;
	if (fclose(f) != 0 && err == 0) err = errno != 0 ? errno : EIO;
	if (err != 0) {
		(void)unlink(tmp);
		return err;
	}
	if (rename(tmp, path) != 0) {
		err = errno != 0 ? errno : EIO;
		(void)unlink(tmp);
		return err;
	}
	return 0;
}

static const char *
serial_override_value(const struct serial_override_item *items, int count, const char *key)
{
	int i;
	for (i = 0; i < count; i++) {
		if (strcmp(items[i].key, key) == 0) return items[i].value;
	}
	return NULL;
}

static const char *
serial_override_nvram_key(const char *key)
{
	if (strcmp(key, "device_serial") == 0) return ANN_SERIAL_NVRAM_KEY;
	if (strcmp(key, "mlb_serial") == 0) return ANN_MLB_NVRAM_KEY;
	if (strcmp(key, "wifi_mac") == 0) return ANN_WIFI_MAC_NVRAM_KEY;
	if (strcmp(key, "bt_mac") == 0) return ANN_BT_MAC_NVRAM_KEY;
	return NULL;
}

static bool
serial_override_set_impl(struct ann_daemon_ctx *ctx, const char *key, const char *value,
    char *resp, size_t resp_cap)
{
	struct serial_override_item items[MAX_SERIAL_OVERRIDES], old_items[MAX_SERIAL_OVERRIDES];
	char old_value[ANN_SERIAL_OVERRIDE_VAL_LEN] = "";
	int count, old_count, i, old_found = 0, rc;
	const char *nvkey;

	if (!ann_serial_override_key_valid(key) || !ann_serial_override_value_valid(key, value)) {
		snprintf(resp, resp_cap, "ERR %d invalid_serial_override\n", EINVAL);
		return true;
	}
	nvkey = serial_override_nvram_key(key);
	if (nvkey != NULL && ctx->ops.nvram_set_str == NULL) {
		snprintf(resp, resp_cap, "ERR %d unsupported\n", ENOTSUP);
		return true;
	}
	count = serial_overrides_read(ctx, items, MAX_SERIAL_OVERRIDES);
	old_count = count;
	memcpy(old_items, items, sizeof(items));
	for (i = 0; i < count; i++) {
		if (strcmp(items[i].key, key) == 0) {
			snprintf(old_value, sizeof(old_value), "%s", items[i].value);
			old_found = 1;
			snprintf(items[i].value, sizeof(items[i].value), "%s", value);
			break;
		}
	}
	if (i == count && count < MAX_SERIAL_OVERRIDES) {
		snprintf(items[count].key, sizeof(items[count].key), "%s", key);
		snprintf(items[count].value, sizeof(items[count].value), "%s", value);
		count++;
	} else if (i == count) {
		snprintf(resp, resp_cap, "ERR %d too_many\n", EOVERFLOW);
		return true;
	}
	rc = serial_overrides_write(ctx, items, count);
	if (rc != 0) {
		snprintf(resp, resp_cap, "ERR %d save_failed\n", rc);
		return true;
	}
	if (nvkey != NULL) {
		rc = ctx->ops.nvram_set_str(ctx->ops.opaque, nvkey, value);
		if (rc != 0) {
			if (old_found) (void)serial_overrides_write(ctx, old_items, old_count);
			else {
				struct serial_override_item restored[MAX_SERIAL_OVERRIDES];
				int n = 0;
				for (i = 0; i < old_count; i++) {
					if (strcmp(old_items[i].key, key) != 0) restored[n++] = old_items[i];
				}
				(void)serial_overrides_write(ctx, restored, n);
			}
			snprintf(resp, resp_cap, "ERR %d nvram_failed\n", rc);
			return true;
		}
	}
	snprintf(resp, resp_cap, "OK override=%s value=%s reboot=%d\n", key, value, nvkey != NULL ? 1 : 0);
	return true;
}

static bool
serial_override_clear_impl(struct ann_daemon_ctx *ctx, const char *key, bool all,
    char *resp, size_t resp_cap)
{
	struct serial_override_item items[MAX_SERIAL_OVERRIDES];
	char old_value[ANN_SERIAL_OVERRIDE_VAL_LEN] = "";
	int count, i, n = 0, rc, old_found = 0;
	const char *nvkey = all ? NULL : serial_override_nvram_key(key);

	if (!all && !ann_serial_override_key_valid(key)) {
		snprintf(resp, resp_cap, "ERR %d invalid_serial_override\n", EINVAL);
		return true;
	}
	count = serial_overrides_read(ctx, items, MAX_SERIAL_OVERRIDES);
	if (!all) {
		for (i = 0; i < count; i++) {
			if (strcmp(items[i].key, key) == 0) {
				snprintf(old_value, sizeof(old_value), "%s", items[i].value);
				old_found = 1;
				break;
			}
		}
	}
	if (all) {
		const char *nvkeys[] = { ANN_SERIAL_NVRAM_KEY, ANN_MLB_NVRAM_KEY,
		    ANN_WIFI_MAC_NVRAM_KEY, ANN_BT_MAC_NVRAM_KEY };
		for (i = 0; i < 4; i++) {
			if (ctx->ops.nvram_set_str != NULL) {
				(void)ctx->ops.nvram_set_str(ctx->ops.opaque, nvkeys[i], "");
			}
		}
		snprintf(resp, resp_cap, "OK serial=default reboot=1\n");
		(void)serial_overrides_write(ctx, NULL, 0);
		return true;
	}
	if (nvkey != NULL) {
		if (ctx->ops.nvram_set_str == NULL) {
			snprintf(resp, resp_cap, "ERR %d unsupported\n", ENOTSUP);
			return true;
		}
		rc = ctx->ops.nvram_set_str(ctx->ops.opaque, nvkey, "");
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d nvram_failed\n", rc);
			return true;
		}
	}
	for (i = 0; i < count; i++) {
		if (strcmp(items[i].key, key) != 0) items[n++] = items[i];
	}
	rc = serial_overrides_write(ctx, items, n);
	if (rc != 0) {
		if (nvkey != NULL && old_found) {
			(void)ctx->ops.nvram_set_str(ctx->ops.opaque, nvkey, old_value);
		}
		snprintf(resp, resp_cap, "ERR %d save_failed\n", rc);
		return true;
	}
	if (strcmp(key, "device_serial") == 0) snprintf(resp, resp_cap, "OK serial=default reboot=1\n");
	else snprintf(resp, resp_cap, "OK override=%s default=1 reboot=%d\n", key, nvkey != NULL ? 1 : 0);
	return true;
}

#define ANN_APPLE_AUTH_VERSION_REL "var/db/annibale-appleauth/version"

/* Read the installed compatibility-package version from the managed Rootless store. */
static int
apple_auth_read_version(const struct ann_daemon_ctx *ctx, char *out, size_t cap)
{
	if (ctx == NULL || out == NULL || cap < 2) {
		return EINVAL;
	}
	out[0] = '\0';
	char path[768];
	int n = snprintf(path, sizeof(path), "%s/%s", ctx->jb_paths.store_dir,
	    ANN_APPLE_AUTH_VERSION_REL);
	if (n < 0 || (size_t)n >= sizeof(path)) {
		return ENAMETOOLONG;
	}
	int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) {
		return errno;
	}
	struct stat st;
	if (fstat(fd, &st) != 0) {
		int err = errno;
		close(fd);
		return err;
	}
	if (!S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size >= 128) {
		close(fd);
		return EINVAL;
	}
	char buf[128];
	size_t got = 0;
	while (got + 1 < sizeof(buf)) {
		ssize_t r = read(fd, buf + got, sizeof(buf) - 1 - got);
		if (r < 0) {
			if (errno == EINTR) continue;
			int err = errno;
			close(fd);
			return err;
		}
		if (r == 0) break;
		got += (size_t)r;
	}
	close(fd);
	buf[got] = '\0';
	while (got > 0 && (buf[got - 1] == '\n' || buf[got - 1] == '\r' ||
	    buf[got - 1] == ' ' || buf[got - 1] == '\t')) {
		buf[--got] = '\0';
	}
	if (got == 0 || got >= cap || got >= 64) {
		return EINVAL;
	}
	for (size_t i = 0; i < got; i++) {
		unsigned char c = (unsigned char)buf[i];
		bool ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
		    (c >= 'a' && c <= 'z') || c == '.' || c == '+' || c == '~' || c == '-';
		if (!ok) {
			return EINVAL;
		}
	}
	memcpy(out, buf, got + 1);
	return 0;
}

#define ANN_JB_PROGRESS_TAIL_BYTES 16384u

/*
 * Read at most the last 16 KiB of the iris install log. The file may grow
 * while OwnGoal is installing, so open the path afresh, seek to the tail, and
 * never read or stat into memory more than one bounded buffer. Missing or
 * unreadable logs report 0/0 with done=0.
 */
static void
jb_progress_read(const struct ann_daemon_ctx *ctx, long *out_step, long *out_total, int *out_done)
{
	*out_step = 0;
	*out_total = 0;
	*out_done = 0;
	if (ctx == NULL) {
		return;
	}
	char path[768];
	int pn = snprintf(path, sizeof(path), "%s/var/log/irisin-install.log",
	    ctx->jb_paths.store_dir);
	if (pn < 0 || (size_t)pn >= sizeof(path)) {
		return;
	}
	int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) {
		return;
	}
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
		close(fd);
		return;
	}
	off_t offset = st.st_size > (off_t)ANN_JB_PROGRESS_TAIL_BYTES ?
	    st.st_size - (off_t)ANN_JB_PROGRESS_TAIL_BYTES : 0;
	if (lseek(fd, offset, SEEK_SET) == (off_t)-1) {
		close(fd);
		return;
	}
	char buf[ANN_JB_PROGRESS_TAIL_BYTES + 1u];
	size_t got = 0;
	while (got < ANN_JB_PROGRESS_TAIL_BYTES) {
		ssize_t r = read(fd, buf + got, ANN_JB_PROGRESS_TAIL_BYTES - got);
		if (r < 0) {
			if (errno == EINTR) continue;
			close(fd);
			return; /* read failure: report 0/0 rather than partial data */
		}
		if (r == 0) break;
		got += (size_t)r;
	}
	close(fd);
	if (got == 0) {
		return;
	}
	buf[got] = '\0';
	const char *text = buf;
	if (offset > 0) {
		const char *nl = strchr(buf, '\n');
		text = (nl != NULL) ? nl + 1 : buf + got;
	}
	long step = 0, total = 0;
	for (const char *p = text; *p != '\0'; p++) {
		if (*p != '[') continue;
		const char *q = p + 1;
		long n = 0, m = 0;
		int nd = 0, md = 0;
		while (*q >= '0' && *q <= '9' && nd < 9) {
			n = n * 10 + (*q - '0');
			q++;
			nd++;
		}
		if (nd == 0 || *q != '/') continue;
		q++;
		while (*q >= '0' && *q <= '9' && md < 9) {
			m = m * 10 + (*q - '0');
			q++;
			md++;
		}
		if (md == 0 || *q != ']') continue;
		if (m > 0) {
			step = n;
			total = m;
		}
		p = q;
	}
	int done = (strstr(text, "==> completed") != NULL ||
	    strstr(text, "irisin-install exit 0") != NULL) ? 1 : 0;
	*out_step = step;
	*out_total = total;
	*out_done = done;
}

static bool
apple_auth_install_impl(struct ann_daemon_ctx *ctx, char *resp, size_t resp_cap)
{
	struct ann_jb_state jb;
	bool crash_sm = ann_sm_read_active(ctx->sm_active_path, NULL);
	ann_jb_query_state(&ctx->jb_paths, ctx->boot_safemode, crash_sm, &jb);
	if (ctx->boot_safemode || crash_sm) {
		snprintf(resp, resp_cap, "ERR %d safemode_active\n", EPERM);
		return true;
	}
	if (jb.layout != ANN_JB_ROOTLESS) {
		snprintf(resp, resp_cap, "ERR %d unsupported_layout\n", EPERM);
		return true;
	}
	if (!jb.jb_enabled || !jb.jb_linked || jb.jb_conflict) {
		snprintf(resp, resp_cap, "ERR %d jb_not_enabled\n", EPERM);
		return true;
	}
	if (ctx->ops.manage_packages == NULL) {
		snprintf(resp, resp_cap, "ERR %d unsupported\n", ENOTSUP);
		return true;
	}
	int rc = ctx->ops.manage_packages(ctx->ops.opaque, "install-apple-auth");
	if (rc != 0) {
		snprintf(resp, resp_cap, "ERR %d apple_auth_install_failed stage=%d\n", EIO, rc);
		return true;
	}
	char version[80] = "";
	int vrc = apple_auth_read_version(ctx, version, sizeof(version));
	if (vrc != 0) {
		snprintf(resp, resp_cap, "ERR %d version_missing\n", vrc);
		return true;
	}
	ann_settingsd_sync_exec_inject(ctx);
	snprintf(resp, resp_cap, "OK version=%s\n", version);
	return true;
}

static bool
apple_auth_remove_impl(struct ann_daemon_ctx *ctx, char *resp, size_t resp_cap)
{
	static const char *const labels[] = {
		"com.annibale.appleauth.anisetted",
		"com.annibale.appleauth.nacd",
		"com.annibale.appleauth.fairplayd",
	};
	for (size_t i = 0; i < sizeof(labels) / sizeof(labels[0]); i++) {
		ann_jbd_stop_label(&ctx->jbd, labels[i]);
	}
	if (ctx->ops.manage_packages == NULL) {
		snprintf(resp, resp_cap, "ERR %d unsupported\n", ENOTSUP);
		return true;
	}
	int rc = ctx->ops.manage_packages(ctx->ops.opaque, "remove-apple-auth");
	if (rc != 0) {
		snprintf(resp, resp_cap, "ERR %d apple_auth_remove_failed stage=%d\n", EIO, rc);
		return true;
	}
	ann_settingsd_sync_exec_inject(ctx);
	snprintf(resp, resp_cap, "OK\n");
	return true;
}

/*
 * Returns true if the request was handled by an extended Post-v0.3.6 command.
 */
static bool
ann_settingsd_handle_ext_request(struct ann_daemon_ctx *ctx, int argc, char **argv,
    char *resp, size_t resp_cap)
{
	if (strcmp(argv[0], "GET_STATE") == 0 && argc == 1) {
		struct ann_sm_active_info act;
		bool crash_sm = ann_sm_read_active(ctx->sm_active_path, &act);
		struct ann_jb_state jb;
		ann_jb_query_state(&ctx->jb_paths, ctx->boot_safemode, crash_sm, &jb);
		bool any_sm = ctx->boot_safemode || crash_sm;
		snprintf(resp, resp_cap,
		    "OK\n"
		    "safemode_active=%d\n"
		    "safemode_boot=%d\n"
		    "safemode_gfx=%d\n"
		    "safemode_crash=%d\n"
		    "safemode_crashes=%u\n"
		    "safemode_culprit=%s\n"
		    "safemode_candidates=%s\n"
		    "jb_enabled=%d\n"
		    "jb_present=%d\n"
		    "jb_linked=%d\n"
		    "jb_conflict=%d\n"
		    "jb_directory=%d\n"
		    "jb_installer=%d\n"
		    "jb_layout=%d\n"
		    "irisin_installer=1\n"
		    "injector_installed=%d\n"
		    "tweaks_enabled=%d\n"
		    "tweaks_effective=%d\n"
		    "tweak_count=%u\n"
		    "END\n",
		    any_sm ? 1 : 0,
		    ctx->boot_safemode ? 1 : 0,
		    ctx->boot_safe_gfx ? 1 : 0,
		    crash_sm ? 1 : 0,
		    act.crash_count,
		    act.culprit,
		    act.candidates,
		    jb.jb_enabled ? 1 : 0,
		    jb.jb_present ? 1 : 0,
		    jb.jb_linked ? 1 : 0,
		    jb.jb_conflict ? 1 : 0,
		    (int)jb.directory,
		    ctx->ops.manage_packages != NULL && access("/annibale/bin/annibale-bootstrap", X_OK) == 0,
		    (int)jb.layout,
		    jb.injector_installed ? 1 : 0,
		    jb.tweaks_enabled ? 1 : 0,
		    jb.tweaks_effective ? 1 : 0,
		    jb.tweak_count);
		return true;
	}

	if (strcmp(argv[0], "GET_APPLE_AUTH") == 0 && argc == 1) {
		char version[80] = "";
		int installed = apple_auth_read_version(ctx, version, sizeof(version)) == 0;
		snprintf(resp, resp_cap, "OK installed=%d version=%s\n",
		    installed ? 1 : 0, installed ? version : "");
		return true;
	}

	if (strcmp(argv[0], "GET_JB_PROGRESS") == 0 && argc == 1) {
		long step = 0, total = 0;
		int done = 0;
		jb_progress_read(ctx, &step, &total, &done);
		snprintf(resp, resp_cap, "OK step=%ld total=%ld done=%d\n", step, total, done);
		return true;
	}

	if (strcmp(argv[0], "INSTALL_APPLE_AUTH") == 0 && argc == 1) {
		return apple_auth_install_impl(ctx, resp, resp_cap);
	}

	if (strcmp(argv[0], "REMOVE_APPLE_AUTH") == 0 && argc == 1) {
		return apple_auth_remove_impl(ctx, resp, resp_cap);
	}

	if (strcmp(argv[0], "SET_SAFEMODE") == 0 && argc == 2) {
		int32_t level = -1;
		if (!ann_parse_int32(argv[1], &level) || level < 0 || level > 2) {
			snprintf(resp, resp_cap, "ERR %d invalid_safemode_level\n", EINVAL);
			return true;
		}
		const char *nv = (level == 0) ? "" : (level == 1 ? "1" : "2");
		int rc = set_next_safemode(ctx, nv);
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d nvram_failed\n", rc);
			return true;
		}
		snprintf(resp, resp_cap, "OK safemode_next=%d\n", level);
		return true;
	}

	if (strcmp(argv[0], "CLEAR_SAFEMODE") == 0 && argc == 1) {
		int rc = ann_sm_clear_active(ctx->sm_active_path, ctx->sm_state_path);
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d clear_failed\n", rc);
			return true;
		}
		ann_settingsd_sync_exec_inject(ctx);
		snprintf(resp, resp_cap, "OK cleared=1\n");
		return true;
	}

	if (strcmp(argv[0], "SM_SB_BOOT") == 0 && argc == 2) {
		int32_t pid = 0;
		if (!ann_parse_int32(argv[1], &pid) || pid <= 0) {
			snprintf(resp, resp_cap, "ERR %d invalid_pid\n", EINVAL);
			return true;
		}
		bool tripped = false;
		struct ann_sm_active_info act;
		int rc = ann_sm_on_sb_boot(ctx->sm_state_path, ctx->sm_active_path,
		    daemon_now_sec(ctx), pid, &tripped, &act);
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d sm_boot_failed\n", rc);
			return true;
		}
		if (tripped) {
			ann_settingsd_sync_exec_inject(ctx);
			if (ctx->ops.notify_publish_u64 != NULL) {
				(void)ctx->ops.notify_publish_u64(ctx->ops.opaque, ANN_SM_NOTIFY_TRIGGERED, 1ULL);
			}
		}
		snprintf(resp, resp_cap, "OK active=%d tripped=%d crashes=%u culprit=%s\n",
		    (act.active || ctx->boot_safemode) ? 1 : 0,
		    tripped ? 1 : 0, act.crash_count, act.culprit);
		return true;
	}

	if (strcmp(argv[0], "SM_SB_LOADING") == 0 && argc == 2) {
		int rc = ann_sm_on_sb_loading(ctx->sm_state_path, argv[1]);
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d sm_loading_failed\n", rc);
			return true;
		}
		snprintf(resp, resp_cap, "OK\n");
		return true;
	}

	if (strcmp(argv[0], "SM_SB_LOADED") == 0 && argc == 1) {
		int rc = ann_sm_on_sb_loaded_ok(ctx->sm_state_path);
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d sm_loaded_failed\n", rc);
			return true;
		}
		snprintf(resp, resp_cap, "OK\n");
		return true;
	}

	if (strcmp(argv[0], "SM_SB_STABLE") == 0 && argc == 2) {
		int32_t pid = 0;
		if (!ann_parse_int32(argv[1], &pid) || pid <= 0) {
			snprintf(resp, resp_cap, "ERR %d invalid_pid\n", EINVAL);
			return true;
		}
		int rc = ann_sm_on_sb_stable(ctx->sm_state_path, daemon_now_sec(ctx), pid);
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d not_yet_stable\n", rc);
			return true;
		}
		snprintf(resp, resp_cap, "OK stable=1\n");
		return true;
	}

	if (argc == 1 && (!strcmp(argv[0], "ARCHIVE_JB") || !strcmp(argv[0], "RESTORE_JB"))) {
		if (ctx->boot_safemode || ann_sm_read_active(ctx->sm_active_path, NULL)) {
			snprintf(resp, resp_cap, "ERR %d safemode_active\n", EPERM);
			return true;
		}
		bool restore = !strcmp(argv[0], "RESTORE_JB");
		int rc = ann_jb_archive_directory(&ctx->jb_paths, restore);
		if (rc) snprintf(resp, resp_cap, "ERR %d %s\n", rc,
		    rc == EBUSY || rc == EEXIST ? "directory_busy" : "directory_failed");
		else snprintf(resp, resp_cap, "OK directory_saved=%d\n", !restore);
		return true;
	}

	const char *install = NULL;
	if (argc == 1) {
		if (!strcmp(argv[0], "INSTALL_JB")) install = "install";
		if (!strcmp(argv[0], "INSTALL_IRISIN_ROOTLESS")) install = "irisin-rootless";
		if (!strcmp(argv[0], "INSTALL_IRISIN_ROOTHIDE")) install = "irisin-roothide";
		if (!strcmp(argv[0], "INSTALL_OWNGOAL")) {
			int rc = ctx->ops.manage_packages ? ctx->ops.manage_packages(ctx->ops.opaque, "owngoal") : -1;
			snprintf(resp, resp_cap, "%s", rc == 0 ? "OK installed=1\n" : "ERR 5 owngoal_failed\n");
			return true;
		}
	}
	bool empty_directory = false;
	if (install || (argc == 1 && !strcmp(argv[0], "WIPE_JB"))) {
		struct ann_jb_state jb;
		ann_jb_query_state(&ctx->jb_paths, ctx->boot_safemode, false, &jb);
		empty_directory = jb.directory == ANN_JB_DIR_EMPTY;
		if (jb.jb_conflict || (empty_directory && !strcmp(argv[0], "WIPE_JB"))) {
			snprintf(resp, resp_cap, "ERR %d jb_conflict\n", EEXIST);
			return true;
		}
	}

	if (install) {
		if (ctx->boot_safemode || ann_sm_read_active(ctx->sm_active_path, NULL)) {
			snprintf(resp, resp_cap, "ERR %d safemode_active\n", EPERM);
			return true;
		}
		if (ctx->ops.manage_packages && empty_directory &&
		    ann_jb_remove_empty_directory(&ctx->jb_paths) != 0) {
			snprintf(resp, resp_cap, "ERR %d jb_conflict\n", EEXIST);
			return true;
		}
		int result = ctx->ops.manage_packages ? ctx->ops.manage_packages(ctx->ops.opaque, install) : -1;
		if (result != 0) {
			snprintf(resp, resp_cap, "ERR %d package_install_failed stage=%d\n", EIO, result);
			return true;
		}
		int rc = ann_jb_set_enabled(&ctx->jb_paths, true, false);
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d package_activation_failed\n", rc);
			return true;
		}
		snprintf(resp, resp_cap, "OK installed=1 jb_enabled=1\n");
		return true;
	}

	if (strcmp(argv[0], "SET_JB") == 0 && argc == 2) {
		int32_t v = -1;
		if (!ann_parse_int32(argv[1], &v) || (v != 0 && v != 1)) {
			snprintf(resp, resp_cap, "ERR %d invalid_value\n", EINVAL);
			return true;
		}
		int rc = v ? ann_jb_set_enabled(&ctx->jb_paths, true, ctx->boot_safemode) : disable_packages(ctx);
		if (rc != 0) {
			const char *reason = "jb_toggle_failed";
			if (v && rc == ENOENT) reason = "jb_missing";
			if (v && rc == EEXIST) reason = "jb_conflict";
			if (v && ctx->boot_safemode) reason = "safemode_active";
			snprintf(resp, resp_cap, "ERR %d %s\n", rc, reason);
			return true;
		}
		bool crash_sm = ann_sm_read_active(ctx->sm_active_path, NULL);
		if (!v) {
			ann_jbd_stop_all(&ctx->jbd);
		} else {
			(void)ann_jbd_boot_start(&ctx->jbd, &ctx->jb_paths, ctx->boot_safemode, crash_sm, NULL);
		}
		ann_settingsd_sync_exec_inject(ctx);
		struct ann_jb_state jb;
		ann_jb_query_state(&ctx->jb_paths, ctx->boot_safemode, crash_sm, &jb);
		snprintf(resp, resp_cap, "OK jb_enabled=%d jb_present=%d jb_linked=%d tweaks_enabled=%d\n",
		    jb.jb_enabled ? 1 : 0, jb.jb_present ? 1 : 0,
		    jb.jb_linked ? 1 : 0, jb.tweaks_enabled ? 1 : 0);
		return true;
	}

	if (strcmp(argv[0], "SET_TWEAKS") == 0 && argc == 2) {
		int32_t v = -1;
		if (!ann_parse_int32(argv[1], &v) || (v != 0 && v != 1)) {
			snprintf(resp, resp_cap, "ERR %d invalid_value\n", EINVAL);
			return true;
		}
		if (v && (ctx->boot_safemode || ann_sm_read_active(ctx->sm_active_path, NULL))) {
			snprintf(resp, resp_cap, "ERR %d safemode_active\n", EPERM);
			return true;
		}
		int rc = ann_jb_set_tweaks_enabled(&ctx->jb_paths, v != 0);
		if (rc == EPERM) {
			snprintf(resp, resp_cap, "ERR %d jb_not_enabled\n", EPERM);
			return true;
		}
		if (rc == ENOENT) {
			snprintf(resp, resp_cap, "ERR %d injector_missing\n", ENOENT);
			return true;
		}
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d tweaks_toggle_failed\n", rc);
			return true;
		}
		ann_settingsd_sync_exec_inject(ctx);
		struct ann_jb_state jb;
		bool crash_sm = ann_sm_read_active(ctx->sm_active_path, NULL);
		ann_jb_query_state(&ctx->jb_paths, ctx->boot_safemode, crash_sm, &jb);
		snprintf(resp, resp_cap, "OK tweaks_enabled=%d tweaks_effective=%d\n",
		    jb.tweaks_enabled ? 1 : 0, jb.tweaks_effective ? 1 : 0);
		return true;
	}

	if (strcmp(argv[0], "WIPE_JB") == 0 && argc == 1) {
		ann_jbd_stop_all(&ctx->jbd);
		(void)unlink(ctx->jbd.allow_file);
		int rc = disable_packages(ctx);
		if (rc == 0 && (!ctx->ops.manage_packages || ctx->ops.manage_packages(ctx->ops.opaque, "remove") != 0)) {
			snprintf(resp, resp_cap, "ERR %d package_remove_failed\n", EIO);
			return true;
		}
		if (rc == 0) rc = ann_jb_wipe(&ctx->jb_paths);
		if (rc == 0) rc = ann_sm_clear_active(ctx->sm_active_path, ctx->sm_state_path);
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d wipe_failed\n", rc);
			return true;
		}
		ann_settingsd_sync_exec_inject(ctx);
		snprintf(resp, resp_cap, "OK wiped=1\n");
		return true;
	}

	if (strcmp(argv[0], "LIST_JB_DAEMONS") == 0 && argc == 1) {
		struct ann_jbd_entry entries[ANN_JBD_MAX_DAEMONS];
		size_t count = 0;
		(void)ann_jbd_list(&ctx->jbd, &ctx->jb_paths, entries, ANN_JBD_MAX_DAEMONS, &count);
		size_t pos = 0;
		int n = snprintf(resp, resp_cap, "OK\n");
		if (n < 0 || (size_t)n >= resp_cap) {
			return true;
		}
		pos = (size_t)n;
		for (size_t i = 0; i < count; i++) {
			n = snprintf(resp + pos, resp_cap - pos, "DAEMON %s %d %d %d %s\n",
			    entries[i].label, entries[i].enabled ? 1 : 0,
			    entries[i].running ? 1 : 0, entries[i].pid, entries[i].program);
			if (n < 0 || pos + (size_t)n >= resp_cap) {
				break;
			}
			pos += (size_t)n;
		}
		(void)snprintf(resp + pos, resp_cap - pos, "END\n");
		return true;
	}

	if (strcmp(argv[0], "SET_JB_DAEMON") == 0 && argc == 3) {
		int32_t v = -1;
		if (!ann_jbd_label_valid(argv[1]) || !ann_parse_int32(argv[2], &v) || (v != 0 && v != 1)) {
			snprintf(resp, resp_cap, "ERR %d invalid_daemon_args\n", EINVAL);
			return true;
		}
		bool crash_sm = ann_sm_read_active(ctx->sm_active_path, NULL);
		if (v && (ctx->boot_safemode || crash_sm)) {
			snprintf(resp, resp_cap, "ERR %d safemode_active\n", EPERM);
			return true;
		}
		struct ann_jb_state jb;
		ann_jb_query_state(&ctx->jb_paths, ctx->boot_safemode, crash_sm, &jb);
		if (v && (!jb.jb_enabled || !jb.jb_linked || jb.jb_conflict)) {
			snprintf(resp, resp_cap, "ERR %d jb_not_enabled\n", EPERM);
			return true;
		}
		int32_t pid = 0;
		int rc = ann_jbd_set_enabled(&ctx->jbd, &ctx->jb_paths, argv[1], v != 0,
		    v != 0 && jb.jb_linked && !ctx->boot_safemode && !crash_sm, &pid);
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d daemon_toggle_failed\n", rc);
			return true;
		}
		snprintf(resp, resp_cap, "OK label=%s enabled=%d pid=%d\n", argv[1], v, pid);
		return true;
	}

	if (strcmp(argv[0], "RESPRING") == 0 && argc == 1) {
		if (ctx->ops.respring == NULL) {
			snprintf(resp, resp_cap, "ERR %d unsupported\n", ENOTSUP);
			return true;
		}
		ann_settingsd_sync_exec_inject(ctx);
		int rc = ctx->ops.respring(ctx->ops.opaque);
		if (rc != 0) {
			snprintf(resp, resp_cap, "ERR %d respring_failed\n", rc);
			return true;
		}
		snprintf(resp, resp_cap, "OK respring=1\n");
		return true;
	}

	if (strcmp(argv[0], "SET_SERIAL") == 0 && argc == 2) {
		return serial_override_set_impl(ctx, "device_serial", argv[1], resp, resp_cap);
	}

	if (strcmp(argv[0], "CLEAR_SERIAL") == 0 && argc == 1) {
		return serial_override_clear_impl(ctx, "device_serial", false, resp, resp_cap);
	}

	if (strcmp(argv[0], "GET_SERIAL_OVERRIDES") == 0 && argc == 1) {
		struct serial_override_item items[MAX_SERIAL_OVERRIDES];
		int count = serial_overrides_read(ctx, items, MAX_SERIAL_OVERRIDES);
		size_t pos = 0;
		int n = snprintf(resp, resp_cap, "OK\n");
		for (int i = 0; i < count && n > 0 && pos + (size_t)n < resp_cap; i++) {
			pos += (size_t)n;
			n = snprintf(resp + pos, resp_cap - pos, "OVERRIDE %s=%s\n", items[i].key, items[i].value);
		}
		if (n > 0 && pos + (size_t)n < resp_cap) {
			(void)snprintf(resp + pos + (size_t)n, resp_cap - pos - (size_t)n, "END\n");
		} else {
			snprintf(resp, resp_cap, "ERR %d response_overflow\n", EOVERFLOW);
		}
		return true;
	}

	if (strcmp(argv[0], "SET_SERIAL_OVERRIDE") == 0 && argc == 3) {
		return serial_override_set_impl(ctx, argv[1], argv[2], resp, resp_cap);
	}

	if (strcmp(argv[0], "CLEAR_SERIAL_OVERRIDE") == 0 && argc == 2) {
		return serial_override_clear_impl(ctx, argv[1], false, resp, resp_cap);
	}

	if (strcmp(argv[0], "CLEAR_ALL_SERIAL_OVERRIDES") == 0 && argc == 1) {
		return serial_override_clear_impl(ctx, "", true, resp, resp_cap);
	}

	if (strcmp(argv[0], "GET_DEVICE_INFO") == 0 && argc == 1) {
		char model[128] = "";
		char osversion[128] = "";
		char kversion[256] = "";
		char raw_serial[128] = "";
		char masked_serial[64] = "";
		char custom_serial[128] = "";
		char custom_mlb[128] = "";
		struct serial_override_item items[MAX_SERIAL_OVERRIDES];
		const char *v;
		int item_count;
		if (ctx->ops.sysctl_get_str != NULL) {
			(void)ctx->ops.sysctl_get_str(ctx->ops.opaque, "hw.model", model, sizeof(model));
			(void)ctx->ops.sysctl_get_str(ctx->ops.opaque, "kern.osversion", osversion, sizeof(osversion));
			(void)ctx->ops.sysctl_get_str(ctx->ops.opaque, "kern.version", kversion, sizeof(kversion));
		}
		if (ctx->ops.read_serial != NULL) {
			(void)ctx->ops.read_serial(ctx->ops.opaque, raw_serial, sizeof(raw_serial));
		}
		item_count = serial_overrides_read(ctx, items, MAX_SERIAL_OVERRIDES);
		v = serial_override_value(items, item_count, "device_serial");
		snprintf(custom_serial, sizeof(custom_serial), "%s", v != NULL ? v : "");
		v = serial_override_value(items, item_count, "mlb_serial");
		snprintf(custom_mlb, sizeof(custom_mlb), "%s", v != NULL ? v : "");
		strip_newlines_in_place(model);
		strip_newlines_in_place(osversion);
		strip_newlines_in_place(kversion);
		strip_newlines_in_place(raw_serial);
		strip_newlines_in_place(custom_serial);
		if (!ann_serial_override_valid(custom_serial)) {
			custom_serial[0] = '\0';
		}
		ann_device_mask_serial(raw_serial, masked_serial, sizeof(masked_serial));
		snprintf(resp, resp_cap,
		    "OK\n"
		    "model=%s\n"
		    "osversion=%s\n"
		    "kernel=%s\n"
		    "serial_masked=%s\n"
		    "serial_raw=%s\n"
		    "serial_custom=%s\n"
		    "mlb_custom=%s\n"
		    "END\n",
		    model, osversion, kversion, masked_serial, raw_serial, custom_serial, custom_mlb);
		return true;
	}

	if (strcmp(argv[0], "LIST_CRASHES") == 0 && argc == 1) {
		struct ann_crash_entry entries[ANN_CRASH_LIST_LIMIT];
		size_t count = 0;
		(void)ann_crash_list(ctx->crash_dir_mobile, ctx->crash_dir_root,
		    entries, ANN_CRASH_LIST_LIMIT, &count);
		size_t pos = 0;
		int n = snprintf(resp, resp_cap, "OK\n");
		if (n < 0 || (size_t)n >= resp_cap) {
			return true;
		}
		pos = (size_t)n;
		for (size_t i = 0; i < count; i++) {
			n = snprintf(resp + pos, resp_cap - pos, "CRASH %c %llu %lld %s\n",
			    entries[i].source, (unsigned long long)entries[i].size,
			    (long long)entries[i].mtime, entries[i].name);
			if (n < 0 || pos + (size_t)n >= resp_cap) {
				break;
			}
			pos += (size_t)n;
		}
		(void)snprintf(resp + pos, resp_cap - pos, "END\n");
		return true;
	}

	if (strcmp(argv[0], "READ_CRASH") == 0 && argc == 3) {
		if (strlen(argv[1]) != 1 || (argv[1][0] != 'm' && argv[1][0] != 'r')) {
			snprintf(resp, resp_cap, "ERR %d invalid_source\n", EINVAL);
			return true;
		}
		if (!ann_crash_filename_valid(argv[2])) {
			snprintf(resp, resp_cap, "ERR %d invalid_filename\n", EINVAL);
			return true;
		}
		size_t body_cap = (resp_cap > 128) ? (resp_cap - 128) : 0;
		if (body_cap < 64) {
			snprintf(resp, resp_cap, "ERR %d buffer_too_small\n", EOVERFLOW);
			return true;
		}
		char *san = malloc(body_cap);
		if (san == NULL) {
			snprintf(resp, resp_cap, "ERR %d out_of_memory\n", ENOMEM);
			return true;
		}
		struct ann_diag_redact_stats stats;
		memset(&stats, 0, sizeof(stats));
		int rc = ann_crash_read_sanitized(ctx->crash_dir_mobile, ctx->crash_dir_root,
		    argv[1][0], argv[2], san, body_cap, &stats);
		if (rc != 0) {
			free(san);
			snprintf(resp, resp_cap, "ERR %d read_crash_failed\n", rc);
			return true;
		}
		snprintf(resp, resp_cap, "OK redacted=%u\n%s", stats.total, san);
		free(san);
		return true;
	}

	return false;
}
