/* The socket thread owns the job slot. The worker owns a duplicate of the
 * requesting socket so it never delays replies to other clients. */
#ifdef ANN_SETTINGSD_NO_DARWIN_IO
static int package_peer_test_deny;
#endif

static bool
package_peer_allowed(int fd)
{
#ifdef ANN_SETTINGSD_NO_DARWIN_IO
	(void)fd;
	return !package_peer_test_deny;
#else
	uid_t uid;
	gid_t gid;
	if (getpeereid(fd, &uid, &gid) != 0) return false;
	if (uid == 0) return true;
	if (uid != 501) return false;

	/* mobile is shared by many apps. Limit package changes to K90 Control. */
	pid_t pid = 0;
	socklen_t len = sizeof(pid);
	if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &len) || pid <= 0) return false;
	typedef int (*pid_path_fn)(int, void *, uint32_t);
	pid_path_fn pid_path = (pid_path_fn)dlsym(RTLD_DEFAULT, "proc_pidpath");
	char file[4096] = "";
	if (!pid_path || pid_path(pid, file, sizeof(file)) <= 0) return false;
	const char *p = strncmp(file, "/private/", 9) == 0 ? file + 8 : file;
	static const char base[] = "/var/containers/Bundle/Application/";
	if (strncmp(p, base, sizeof(base) - 1)) return false;
	const char *app = strchr(p + sizeof(base) - 1, '/');
	if (!app || strcmp(app, "/AnnibaleControl.app/AnnibaleControl")) return false;
	char *leaf = strrchr(file, '/');
	if ((size_t)(leaf - file) + sizeof("/Info.plist") > sizeof(file)) return false;
	memcpy(leaf, "/Info.plist", sizeof("/Info.plist"));
	int plist = open(file, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (plist < 0) return false;
	UInt8 bytes[16384];
	ssize_t n = read(plist, bytes, sizeof(bytes));
	close(plist);
	if (n <= 0 || n == (ssize_t)sizeof(bytes)) return false;
	CFDataRef data = CFDataCreateWithBytesNoCopy(NULL, bytes, n, kCFAllocatorNull);
	if (!data) return false;
	CFPropertyListRef info = CFPropertyListCreateWithData(NULL, data, kCFPropertyListImmutable, NULL, NULL);
	CFRelease(data);
	if (!info) return false;
	CFTypeRef bid = CFGetTypeID(info) == CFDictionaryGetTypeID() ?
	    CFDictionaryGetValue(info, CFSTR("CFBundleIdentifier")) : NULL;
	bool ok = bid && CFEqual(bid, CFSTR("com.annibale.control"));
	CFRelease(info);
	return ok;
#endif
}

static void *
package_job(void *arg)
{
	struct ann_daemon_ctx *ctx = arg;
	char response[256];
	ann_settingsd_handle_request(ctx, ctx->package_action, response, sizeof(response));
	(void)write_all(ctx->package_fd, response, strlen(response));
	close(ctx->package_fd);
	__atomic_store_n(&ctx->package_busy, false, __ATOMIC_RELEASE);
	return NULL;
}

static bool
route_package_request(struct ann_daemon_ctx *ctx, int fd, const char *req)
{
	char line[ANN_RPC_MAX_LINE + 1], *args[3];
	memcpy(line, req, strlen(req) + 1);
	int argc = split_tokens(line, args, 3);
	if (!argc) return false;
	static const char *const actions[] = {
	    "INSTALL_JB", "WIPE_JB", "ARCHIVE_JB", "RESTORE_JB",
	    "INSTALL_IRISIN_ROOTLESS", "INSTALL_IRISIN_ROOTHIDE", "INSTALL_OWNGOAL",
	    "INSTALL_APPLE_AUTH", "REMOVE_APPLE_AUTH"
	};
	const char *action = NULL;
	for (size_t i = 0; i < sizeof(actions) / sizeof(actions[0]); ++i) {
		if (!strcmp(args[0], actions[i])) action = actions[i];
	}
	bool toggle = !strcmp(args[0], "SET_JB") || !strcmp(args[0], "SET_TWEAKS") ||
	    !strcmp(args[0], "LIST_JB_DAEMONS") || !strcmp(args[0], "SET_JB_DAEMON") ||
	    !strcmp(args[0], "RESPRING") || !strcmp(args[0], "GET_APPLE_AUTH") ||
	    !strcmp(args[0], "GET_JB_PROGRESS");
	if (!action && !toggle) return false;
	if (!package_peer_allowed(fd)) {
		const char denied[] = "ERR 13 permission_denied\n";
		(void)write_all(fd, denied, sizeof(denied) - 1);
		return true;
	}
	/* Read-only status queries stay on the socket thread and answer during package jobs. */
	if (!strcmp(args[0], "GET_APPLE_AUTH") || !strcmp(args[0], "GET_JB_PROGRESS")) return false;
	if (__atomic_load_n(&ctx->package_busy, __ATOMIC_ACQUIRE)) {
		const char busy[] = "ERR 16 package_busy\n";
		(void)write_all(fd, busy, sizeof(busy) - 1);
		return true;
	}
	if (toggle || argc != 1) return false;
	if (ctx->package_joinable) {
		(void)pthread_join(ctx->package_thread, NULL);
		ctx->package_joinable = false;
	}
	ctx->package_fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
	ctx->package_action = action;
	__atomic_store_n(&ctx->package_busy, true, __ATOMIC_RELEASE);
	if (ctx->package_fd >= 0 && pthread_create(&ctx->package_thread, NULL, package_job, ctx) == 0) {
		ctx->package_joinable = true;
	} else {
		if (ctx->package_fd >= 0) close(ctx->package_fd);
		__atomic_store_n(&ctx->package_busy, false, __ATOMIC_RELEASE);
		const char failed[] = "ERR 5 package_start_failed\n";
		(void)write_all(fd, failed, sizeof(failed) - 1);
	}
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
	(void)ann_jbd_restart_prefix(&ctx->jbd, &ctx->jb_paths, ANN_JBD_KEEPALIVE_PREFIX,
	    ctx->boot_safemode, crash_sm);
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
