/*
 * annibale_jb_daemons_launchd.inc - Confined launchctl/icli backend for
 * LaunchDaemons declaring MachServices, Sockets, WatchPaths, QueueDirectories,
 * or LaunchEvents, plus one-shot OwnGoal companion XPC seeding and service
 * reconciliation.
 *
 * Included by annibale_jb_daemons.c to keep every C source file <= 1200 lines.
 */

#define JBD_TOOL_OUTPUT_MAX    8192u
#define JBD_TOOL_TIMEOUT_POLLS 400u /* 400 * 25 ms = 10 s */

static const char *const k_owngoal_companion_labels[] = {
	"wiki.qaq.ighostvtd",
	"wiki.qaq.filad",
	"wiki.qaq.xrashd",
	"wiki.qaq.inspectord",
};

static void
jbd_sleep_25ms(void)
{
	struct timespec ts = { .tv_sec = 0, .tv_nsec = 25000000L };
	(void)nanosleep(&ts, NULL);
}

static bool
confined_root_tool(const struct ann_jb_paths *paths, const char *jb_prog,
    char *resolved_out, size_t resolved_cap)
{
	char real_buf[PATH_MAX];
	if (!ann_jbd_program_confined(paths, jb_prog, real_buf, sizeof(real_buf))) {
		return false;
	}
	struct stat st;
	if (lstat(real_buf, &st) != 0 || !S_ISREG(st.st_mode) ||
	    st.st_uid != geteuid() || (st.st_mode & 0022) != 0) {
		return false;
	}
	int wn = snprintf(resolved_out, resolved_cap, "%s", real_buf);
	return wn > 0 && (size_t)wn < resolved_cap;
}

static void
drain_nonblock_fd(int fd, char *out_buf, size_t out_cap, size_t *io_pos)
{
	char discard[512];
	for (;;) {
		char *dst = discard;
		size_t room = sizeof(discard);
		if (out_buf != NULL && out_cap > 1 && *io_pos + 1 < out_cap) {
			dst = out_buf + *io_pos;
			room = out_cap - 1 - *io_pos;
		}
		ssize_t r = read(fd, dst, room);
		if (r > 0) {
			if (dst != discard) {
				*io_pos += (size_t)r;
			}
			continue;
		}
		if (r < 0 && errno == EINTR) {
			continue;
		}
		break;
	}
}

static int
run_confined_tool_capture(const char *tool_path, char *const argv[],
    char *out_buf, size_t out_cap, int *out_exit)
{
	if (out_buf != NULL && out_cap > 0) {
		out_buf[0] = '\0';
	}
	if (out_exit != NULL) {
		*out_exit = -1;
	}
	int pfd[2] = { -1, -1 };
	if (pipe(pfd) != 0) {
		return errno ? errno : EIO;
	}
	(void)fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
	(void)fcntl(pfd[1], F_SETFD, FD_CLOEXEC);
	int fl = fcntl(pfd[0], F_GETFL, 0);
	if (fl >= 0) {
		(void)fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);
	}

	posix_spawn_file_actions_t fa;
	if (posix_spawn_file_actions_init(&fa) != 0) {
		int err = errno ? errno : ENOMEM;
		close(pfd[0]);
		close(pfd[1]);
		return err;
	}
	posix_spawnattr_t attr;
	if (posix_spawnattr_init(&attr) != 0) {
		int err = errno ? errno : ENOMEM;
		posix_spawn_file_actions_destroy(&fa);
		close(pfd[0]);
		close(pfd[1]);
		return err;
	}
#ifdef POSIX_SPAWN_CLOEXEC_DEFAULT
	(void)posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT);
#endif
	int rc = posix_spawn_file_actions_addopen(&fa, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
	if (rc == 0) rc = posix_spawn_file_actions_adddup2(&fa, pfd[1], STDOUT_FILENO);
	if (rc == 0) rc = posix_spawn_file_actions_adddup2(&fa, pfd[1], STDERR_FILENO);
	if (rc == 0) rc = posix_spawn_file_actions_addclose(&fa, pfd[0]);
	if (rc == 0) rc = posix_spawn_file_actions_addclose(&fa, pfd[1]);

	char *envp[] = {
		"PATH=/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:/usr/bin:/bin:/usr/sbin:/sbin",
		"HOME=/var/root",
		"TMPDIR=/private/var/tmp",
		"DISABLE_TWEAKS=1",
		NULL,
	};
	pid_t pid = 0;
	if (rc == 0) {
		rc = posix_spawn(&pid, tool_path, &fa, &attr, argv, envp);
	}
	posix_spawnattr_destroy(&attr);
	posix_spawn_file_actions_destroy(&fa);
	close(pfd[1]);
	if (rc != 0) {
		close(pfd[0]);
		return rc;
	}

	size_t pos = 0;
	int status = 0;
	bool reaped = false;
	for (unsigned poll_i = 0; poll_i <= JBD_TOOL_TIMEOUT_POLLS; poll_i++) {
		drain_nonblock_fd(pfd[0], out_buf, out_cap, &pos);
		pid_t w = waitpid(pid, &status, WNOHANG);
		if (w == pid) {
			reaped = true;
			break;
		}
		if (w < 0 && errno != EINTR) {
			break;
		}
		if (poll_i < JBD_TOOL_TIMEOUT_POLLS) {
			jbd_sleep_25ms();
		}
	}
	if (!reaped) {
		(void)kill(pid, SIGKILL);
		for (unsigned k = 0; k < 10; k++) {
			if (waitpid(pid, &status, WNOHANG) == pid) {
				break;
			}
			jbd_sleep_25ms();
		}
		close(pfd[0]);
		if (out_buf != NULL && out_cap > 0) {
			out_buf[pos < out_cap ? pos : out_cap - 1] = '\0';
		}
		return ETIMEDOUT;
	}
	drain_nonblock_fd(pfd[0], out_buf, out_cap, &pos);
	close(pfd[0]);
	if (out_buf != NULL && out_cap > 0) {
		out_buf[pos < out_cap ? pos : out_cap - 1] = '\0';
	}
	if (out_exit != NULL) {
		*out_exit = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
	}
	return 0;
}

static int32_t
parse_launchd_print_pid(const char *text)
{
	if (text == NULL) {
		return 0;
	}
	const char *line = text;
	while (*line != '\0') {
		const char *nl = strchr(line, '\n');
		const char *end = (nl != NULL) ? nl : (line + strlen(line));
		const char *p = line;
		while (p < end && (*p == ' ' || *p == '\t')) {
			p++;
		}
		if ((size_t)(end - p) > 6 && strncmp(p, "pid = ", 6) == 0) {
			p += 6;
			long val = 0;
			int digits = 0;
			while (p < end && *p >= '0' && *p <= '9' && digits < 9) {
				val = val * 10 + (*p - '0');
				p++;
				digits++;
			}
			if (digits > 0 && (p == end || *p == '\r' || *p == ' ' || *p == '\t') &&
			    val > 1 && val <= INT32_MAX) {
				return (int32_t)val;
			}
		}
		if (nl == NULL) {
			break;
		}
		line = nl + 1;
	}
	return 0;
}

static int
posix_launchd_status(void *opaque, const struct ann_jb_paths *paths,
    const char *label, int32_t *out_pid)
{
	(void)opaque;
	if (out_pid != NULL) {
		*out_pid = 0;
	}
	if (paths == NULL || !ann_jbd_label_valid(label)) {
		return 0;
	}
	char tool[PATH_MAX];
	char out[JBD_TOOL_OUTPUT_MAX];
	int code = -1;
	if (confined_root_tool(paths, "/var/jb/usr/bin/launchctl", tool, sizeof(tool))) {
		char target[160];
		snprintf(target, sizeof(target), "system/%s", label);
		char *argv[] = { tool, "print", target, NULL };
		if (run_confined_tool_capture(tool, argv, out, sizeof(out), &code) == 0 && code == 0) {
			if (out_pid != NULL) {
				*out_pid = parse_launchd_print_pid(out);
			}
			return 1;
		}
		return 0;
	}
	if (confined_root_tool(paths, "/var/jb/usr/bin/icli", tool, sizeof(tool))) {
		char *argv[] = { tool, "svc", "print", "--human", (char *)(uintptr_t)label, NULL };
		if (run_confined_tool_capture(tool, argv, out, sizeof(out), &code) == 0 && code == 0) {
			if (out_pid != NULL) {
				*out_pid = parse_launchd_print_pid(out);
			}
			return 1;
		}
	}
	return 0;
}

static int
posix_launchd_load(void *opaque, const struct ann_jb_paths *paths,
    const char *label, const char *plist_path, int32_t *out_pid)
{
	if (out_pid != NULL) {
		*out_pid = 0;
	}
	if (paths == NULL || !ann_jbd_label_valid(label) ||
	    plist_path == NULL || plist_path[0] != '/') {
		return EINVAL;
	}
	struct stat pst;
	if (lstat(plist_path, &pst) != 0 || !S_ISREG(pst.st_mode) ||
	    pst.st_uid != geteuid() || (pst.st_mode & 0022) != 0) {
		return EACCES;
	}
	char tool[PATH_MAX];
	int code = -1;
	if (confined_root_tool(paths, "/var/jb/usr/bin/launchctl", tool, sizeof(tool))) {
		char target[160];
		snprintf(target, sizeof(target), "system/%s", label);
		char *bootout_argv[] = { tool, "bootout", target, NULL };
		(void)run_confined_tool_capture(tool, bootout_argv, NULL, 0, NULL);
		char *enable_argv[] = { tool, "enable", target, NULL };
		(void)run_confined_tool_capture(tool, enable_argv, NULL, 0, NULL);
		char *bootstrap_argv[] = { tool, "bootstrap", "system", (char *)(uintptr_t)plist_path, NULL };
		int rc = run_confined_tool_capture(tool, bootstrap_argv, NULL, 0, &code);
		if (rc != 0 || code != 0) {
			char *load_argv[] = { tool, "load", "-w", (char *)(uintptr_t)plist_path, NULL };
			rc = run_confined_tool_capture(tool, load_argv, NULL, 0, &code);
			if (rc != 0) {
				return rc;
			}
		}
		if (posix_launchd_status(opaque, paths, label, out_pid) > 0) {
			return 0;
		}
		return (code == 0) ? 0 : EIO;
	}
	if (confined_root_tool(paths, "/var/jb/usr/bin/icli", tool, sizeof(tool))) {
		char *argv[] = { tool, "svc", "load", "--human", "--enable", (char *)(uintptr_t)plist_path, NULL };
		int rc = run_confined_tool_capture(tool, argv, NULL, 0, &code);
		if (rc != 0) {
			return rc;
		}
		if (code != 0) {
			return EIO;
		}
		(void)posix_launchd_status(opaque, paths, label, out_pid);
		return 0;
	}
	return ENOENT;
}

static int
posix_launchd_unload(void *opaque, const struct ann_jb_paths *paths,
    const char *label, const char *plist_path)
{
	if (paths == NULL || !ann_jbd_label_valid(label)) {
		return EINVAL;
	}
	char tool[PATH_MAX];
	if (confined_root_tool(paths, "/var/jb/usr/bin/launchctl", tool, sizeof(tool))) {
		char target[160];
		snprintf(target, sizeof(target), "system/%s", label);
		char *bootout_argv[] = { tool, "bootout", target, NULL };
		(void)run_confined_tool_capture(tool, bootout_argv, NULL, 0, NULL);
		if (plist_path != NULL && plist_path[0] == '/' &&
		    posix_launchd_status(opaque, paths, label, NULL) > 0) {
			char *unload_argv[] = { tool, "unload", (char *)(uintptr_t)plist_path, NULL };
			(void)run_confined_tool_capture(tool, unload_argv, NULL, 0, NULL);
		}
		return 0;
	}
	if (confined_root_tool(paths, "/var/jb/usr/bin/icli", tool, sizeof(tool))) {
		char *rm_argv[] = { tool, "svc", "remove", "--human", (char *)(uintptr_t)label, NULL };
		int code = -1;
		(void)run_confined_tool_capture(tool, rm_argv, NULL, 0, &code);
		if (code != 0 && plist_path != NULL && plist_path[0] == '/') {
			char *un_argv[] = { tool, "svc", "unload", "--human", (char *)(uintptr_t)plist_path, NULL };
			(void)run_confined_tool_capture(tool, un_argv, NULL, 0, NULL);
		}
		return 0;
	}
	return 0;
}

static bool
jbd_seed_marker_path(const struct ann_jbd_mgr *mgr, char *out, size_t cap)
{
	if (mgr == NULL || mgr->allow_file[0] != '/') {
		return false;
	}
	int n = snprintf(out, cap, "%s.owngoal-seeded", mgr->allow_file);
	return n > 0 && (size_t)n < cap;
}

/*
 * Seed newly installed OwnGoal local GUI companion XPC services once into the
 * allowlist while recording each seeded label in <allow_file>.owngoal-seeded.
 * Subsequent manual disables in AnnibaleControl remain off across reboots and
 * future OwnGoal reinstalls; network services such as com.openssh.sshd are
 * never seeded.
 */
static void
seed_owngoal_defaults_locked(struct ann_jbd_mgr *mgr,
    const struct parsed_daemon *found, size_t n_found)
{
	char seed_path[576];
	if (!jbd_seed_marker_path(mgr, seed_path, sizeof(seed_path))) {
		return;
	}
	char seeded[ANN_JBD_MAX_DAEMONS][128];
	size_t n_seeded = load_allowlist(seed_path, seeded);
	char allowed[ANN_JBD_MAX_DAEMONS][128];
	size_t n_allow = load_allowlist(mgr->allow_file, allowed);
	bool seed_changed = false;
	bool allow_changed = false;

	for (size_t c = 0; c < sizeof(k_owngoal_companion_labels) / sizeof(k_owngoal_companion_labels[0]); c++) {
		const char *want = k_owngoal_companion_labels[c];
		bool installed = false;
		for (size_t i = 0; i < n_found; i++) {
			if (strcmp(found[i].label, want) == 0) {
				installed = true;
				break;
			}
		}
		if (!installed || allowlist_has(seeded, n_seeded, want)) {
			continue;
		}
		if (n_seeded < ANN_JBD_MAX_DAEMONS) {
			snprintf(seeded[n_seeded++], 128, "%s", want);
			seed_changed = true;
		}
		if (!allowlist_has(allowed, n_allow, want) && n_allow < ANN_JBD_MAX_DAEMONS) {
			snprintf(allowed[n_allow++], 128, "%s", want);
			allow_changed = true;
		}
	}
	if (allow_changed) {
		if (save_allowlist(mgr->allow_file, allowed, n_allow) != 0) {
			return;
		}
	}
	if (seed_changed) {
		(void)save_allowlist(seed_path, seeded, n_seeded);
	}
}

int
ann_jbd_reconcile_owngoal(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths,
    bool boot_safemode, bool crash_safemode)
{
	if (mgr == NULL || paths == NULL) {
		return EINVAL;
	}
	jbd_lock(mgr);
	remember_paths_locked(mgr, paths);
	struct ann_jb_state jb;
	ann_jb_query_state(paths, boot_safemode, crash_safemode, &jb);
	if (!jb.jb_present || !jb.jb_linked || jb.jb_conflict) {
		jbd_unlock(mgr);
		return 0;
	}
	reap_tracked(mgr);
	struct parsed_daemon *found = calloc(ANN_JBD_MAX_DAEMONS, sizeof(*found));
	if (found == NULL) {
		jbd_unlock(mgr);
		return ENOMEM;
	}
	size_t n = discover_daemons(paths, found, ANN_JBD_MAX_DAEMONS);
	seed_owngoal_defaults_locked(mgr, found, n);
	char allowed[ANN_JBD_MAX_DAEMONS][128];
	size_t n_allow = load_allowlist(mgr->allow_file, allowed);
	bool can_run = jb.jb_enabled && !boot_safemode && !crash_safemode;
	for (size_t i = 0; i < n; i++) {
		if (can_run && allowlist_has(allowed, n_allow, found[i].label)) {
			if (daemon_keepalive_supervised(&found[i])) {
				struct ann_jbd_supervise *sup = ensure_sup(mgr, found[i].label);
				if (sup != NULL) {
					sup_reset(sup);
				}
			}
			(void)start_parsed_daemon_locked(mgr, paths, &found[i], NULL);
		} else if (found[i].uses_launchd) {
			stop_one_daemon_locked(mgr, paths, found[i].label, found[i].plist_path, true, false);
		}
	}
	free(found);
	jbd_unlock(mgr);
	return 0;
}

int
ann_jbd_restart_prefix(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths,
    const char *label_prefix, bool boot_safemode, bool crash_safemode)
{
	if (mgr == NULL || paths == NULL || label_prefix == NULL || label_prefix[0] == '\0') {
		return EINVAL;
	}
	size_t plen = strlen(label_prefix);
	jbd_lock(mgr);
	remember_paths_locked(mgr, paths);
	for (size_t i = mgr->tracked_count; i > 0; i--) {
		const char *lbl = mgr->tracked[i - 1].label;
		if (strncmp(lbl, label_prefix, plen) == 0) {
			char copy[128];
			snprintf(copy, sizeof(copy), "%s", lbl);
			stop_one_daemon_locked(mgr, paths, copy, NULL, false, true);
		}
	}
	for (size_t i = mgr->sup_count; i > 0; i--) {
		const char *lbl = mgr->sup[i - 1].label;
		if (strncmp(lbl, label_prefix, plen) == 0) {
			remove_sup(mgr, lbl);
		}
	}
	struct ann_jb_state jb;
	ann_jb_query_state(paths, boot_safemode, crash_safemode, &jb);
	if (boot_safemode || crash_safemode || !jb.jb_enabled || !jb.jb_linked || jb.jb_conflict) {
		jbd_unlock(mgr);
		return 0;
	}
	char allowed[ANN_JBD_MAX_DAEMONS][128];
	size_t n_allow = load_allowlist(mgr->allow_file, allowed);
	if (n_allow == 0) {
		jbd_unlock(mgr);
		return 0;
	}
	struct parsed_daemon *found = calloc(ANN_JBD_MAX_DAEMONS, sizeof(*found));
	if (found == NULL) {
		jbd_unlock(mgr);
		return ENOMEM;
	}
	size_t n = discover_daemons(paths, found, ANN_JBD_MAX_DAEMONS);
	for (size_t i = 0; i < n; i++) {
		if (strncmp(found[i].label, label_prefix, plen) != 0 ||
		    !allowlist_has(allowed, n_allow, found[i].label)) {
			continue;
		}
		if (daemon_keepalive_supervised(&found[i])) {
			struct ann_jbd_supervise *sup = ensure_sup(mgr, found[i].label);
			if (sup != NULL) {
				sup_reset(sup);
			}
		}
		(void)start_parsed_daemon_locked(mgr, paths, &found[i], NULL);
	}
	free(found);
	jbd_unlock(mgr);
	return 0;
}

void
ann_jbd_wipe_state(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths)
{
	if (mgr == NULL) {
		return;
	}
	jbd_lock(mgr);
	jbd_stop_all_locked(mgr, paths);
	(void)unlink(mgr->allow_file);
	char seed_path[576];
	if (jbd_seed_marker_path(mgr, seed_path, sizeof(seed_path))) {
		(void)unlink(seed_path);
	}
	jbd_unlock(mgr);
}

int
ann_jbd_list(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths,
    struct ann_jbd_entry *out_entries, size_t max_entries, size_t *out_count)
{
	if (mgr == NULL || paths == NULL || out_entries == NULL || out_count == NULL) {
		return EINVAL;
	}
	jbd_lock(mgr);
	int rc = jbd_list_locked(mgr, paths, out_entries, max_entries, out_count);
	jbd_unlock(mgr);
	return rc;
}

int
ann_jbd_set_enabled(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths,
    const char *label, bool enable, bool allow_start, int32_t *out_pid)
{
	if (out_pid != NULL) *out_pid = 0;
	if (mgr == NULL || paths == NULL || !ann_jbd_label_valid(label)) {
		return EINVAL;
	}
	jbd_lock(mgr);
	int rc = jbd_set_enabled_locked(mgr, paths, label, enable, allow_start, out_pid);
	jbd_unlock(mgr);
	return rc;
}

int
ann_jbd_boot_start(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths,
    bool boot_safemode, bool crash_safemode, uint32_t *out_started)
{
	if (out_started != NULL) *out_started = 0;
	if (mgr == NULL || paths == NULL) {
		return EINVAL;
	}
	jbd_lock(mgr);
	int rc = jbd_boot_start_locked(mgr, paths, boot_safemode, crash_safemode, out_started);
	jbd_unlock(mgr);
	return rc;
}

void
ann_jbd_stop_label(struct ann_jbd_mgr *mgr, const char *label)
{
	if (mgr == NULL || label == NULL || label[0] == '\0') {
		return;
	}
	jbd_lock(mgr);
	stop_one_daemon_locked(mgr, NULL, label, NULL, false, false);
	jbd_unlock(mgr);
}

bool
ann_jbd_needs_tick(struct ann_jbd_mgr *mgr)
{
	jbd_lock(mgr);
	bool needed = mgr->tracked_count != 0 || mgr->sup_count != 0;
	jbd_unlock(mgr);
	return needed;
}

void
ann_jbd_supervise(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths,
    bool boot_safemode, bool crash_safemode, int64_t now_ms)
{
	if (mgr == NULL || paths == NULL) {
		return;
	}
	jbd_lock(mgr);
	jbd_supervise_locked(mgr, paths, boot_safemode, crash_safemode, now_ms);
	jbd_unlock(mgr);
}

void
ann_jbd_stop_all(struct ann_jbd_mgr *mgr)
{
	if (mgr == NULL) {
		return;
	}
	jbd_lock(mgr);
	jbd_stop_all_locked(mgr, NULL);
	jbd_unlock(mgr);
}

int64_t
ann_jbd_monotonic_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
		return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
	}
	return (int64_t)time(NULL) * 1000;
}

int
ann_respring_springboard(void)
{
#ifdef __APPLE__
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0 };
	size_t sz = 0;
	if (sysctl(mib, 4, NULL, &sz, NULL, 0) != 0 || sz == 0) {
		return errno ? errno : EIO;
	}
	sz += sz / 8 + sizeof(struct kinfo_proc) * 16;
	struct kinfo_proc *procs = malloc(sz);
	if (procs == NULL) {
		return ENOMEM;
	}
	if (sysctl(mib, 4, procs, &sz, NULL, 0) != 0) {
		int err = errno;
		free(procs);
		return err;
	}
	size_t count = sz / sizeof(struct kinfo_proc);
	pid_t sb_pid = 0;
	for (size_t i = 0; i < count; i++) {
		if (strcmp(procs[i].kp_proc.p_comm, "SpringBoard") == 0 &&
		    procs[i].kp_eproc.e_ucred.cr_uid == 501 &&
		    procs[i].kp_proc.p_pid > 1) {
			sb_pid = procs[i].kp_proc.p_pid;
			break;
		}
	}
	free(procs);
	if (sb_pid <= 1) {
		return ENOENT;
	}
	return (kill(sb_pid, SIGTERM) == 0) ? 0 : errno;
#else
	return ENOTSUP;
#endif
}
