/*
 * annibale_jb_daemons.c - Opt-in /var/jb/Library/LaunchDaemons manager and
 * native SpringBoard SIGTERM reload helper for annibale-settingsd (Track #74).
 */
#include "annibale_jb_daemons.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define JBD_PLIST_MAX_BYTES (32u * 1024u)
#define JBD_ALLOW_MAX_BYTES (16u * 1024u)

/* --- Default POSIX Process Backend --- */

static int posix_launchd_load(void *opaque, const struct ann_jb_paths *paths,
    const char *label, const char *plist_path, int32_t *out_pid);
static int posix_launchd_unload(void *opaque, const struct ann_jb_paths *paths,
    const char *label, const char *plist_path);
static int posix_launchd_status(void *opaque, const struct ann_jb_paths *paths,
    const char *label, int32_t *out_pid);
struct parsed_daemon;
static void seed_owngoal_defaults_locked(struct ann_jbd_mgr *mgr,
    const struct parsed_daemon *found, size_t n_found);
static void jbd_sleep_25ms(void);
#define JBD_STOP_WAIT_POLLS 20u /* 20 * 25 ms = 500 ms */

static int
posix_spawn_proc(void *opaque, const char *exec_path, char *const argv[], int32_t *out_pid)
{
	(void)opaque;
	if (exec_path == NULL || argv == NULL || argv[0] == NULL || out_pid == NULL) {
		return EINVAL;
	}
	posix_spawnattr_t attr;
	if (posix_spawnattr_init(&attr) != 0) {
		return errno ? errno : ENOMEM;
	}
#ifdef POSIX_SPAWN_CLOEXEC_DEFAULT
	(void)posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT);
#endif
	char *envp[] = {
		"PATH=/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:/usr/bin:/bin:/usr/sbin:/sbin",
		"HOME=/var/root",
		"TMPDIR=/private/var/tmp",
		NULL,
	};
	pid_t pid = 0;
	int rc = posix_spawn(&pid, exec_path, NULL, &attr, argv, envp);
	posix_spawnattr_destroy(&attr);
	if (rc != 0) {
		return rc;
	}
	*out_pid = (int32_t)pid;
	return 0;
}

static int
posix_signal_proc(void *opaque, int32_t pid, int sig)
{
	(void)opaque;
	if (pid <= 1) {
		return EINVAL;
	}
	if (kill((pid_t)pid, sig) != 0) {
		return (errno == ESRCH) ? 0 : errno;
	}
	return 0;
}

static int
posix_poll_alive(void *opaque, int32_t pid)
{
	(void)opaque;
	if (pid <= 1) {
		return 0;
	}
	int status = 0;
	pid_t w = waitpid((pid_t)pid, &status, WNOHANG);
	if (w == (pid_t)pid) {
		return 0;
	}
	if (w < 0 && errno == ECHILD) {
		return (kill((pid_t)pid, 0) == 0 || errno == EPERM) ? 1 : 0;
	}
	return 1;
}

void
ann_jbd_mgr_init(struct ann_jbd_mgr *mgr)
{
	if (mgr == NULL) {
		return;
	}
	memset(mgr, 0, sizeof(*mgr));
	snprintf(mgr->allow_file, sizeof(mgr->allow_file), "%s", ANN_JBD_ALLOW_FILE_DEFAULT);
	mgr->ops.spawn_proc = posix_spawn_proc;
	mgr->ops.signal_proc = posix_signal_proc;
	mgr->ops.poll_alive = posix_poll_alive;
	mgr->ops.launchd_load = posix_launchd_load;
	mgr->ops.launchd_unload = posix_launchd_unload;
	mgr->ops.launchd_status = posix_launchd_status;
	if (pthread_mutex_init(&mgr->lock, NULL) == 0) {
		mgr->lock_ready = true;
	}
}

static void
jbd_lock(struct ann_jbd_mgr *mgr)
{
	if (mgr->lock_ready) {
		(void)pthread_mutex_lock(&mgr->lock);
	}
}

static void
jbd_unlock(struct ann_jbd_mgr *mgr)
{
	if (mgr->lock_ready) {
		(void)pthread_mutex_unlock(&mgr->lock);
	}
}

/* --- Validation & Confined Path Resolution --- */

bool
ann_jbd_label_valid(const char *label)
{
	if (label == NULL || label[0] == '\0' || label[0] == '.') {
		return false;
	}
	size_t len = strlen(label);
	if (len >= 127) {
		return false;
	}
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)label[i];
		if (!(isalnum(c) || c == '.' || c == '_' || c == '-')) {
			return false;
		}
		if (c == '.' && i + 1 < len && label[i + 1] == '.') {
			return false;
		}
	}
	return true;
}

static bool
plist_name_valid(const char *name)
{
	if (name == NULL || name[0] == '\0' || name[0] == '.') {
		return false;
	}
	size_t len = strlen(name);
	if (len <= 6 || len >= 160 || strcmp(name + len - 6, ".plist") != 0) {
		return false;
	}
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)name[i];
		if (!(isalnum(c) || c == '.' || c == '_' || c == '-')) {
			return false;
		}
		if (c == '.' && i + 1 < len && name[i + 1] == '.') {
			return false;
		}
	}
	return true;
}

bool
ann_jbd_program_confined(const struct ann_jb_paths *paths, const char *program,
    char *resolved_out, size_t resolved_cap)
{
	if (paths == NULL || program == NULL || strncmp(program, "/var/jb/", 8) != 0) {
		return false;
	}
	const char *rel = program + 8;
	if (rel[0] == '\0' || rel[0] == '/') {
		return false;
	}
	/* Reject traversal, control chars, or empty path components. */
	const char *seg = rel;
	while (*seg != '\0') {
		const char *slash = strchr(seg, '/');
		size_t slen = (slash != NULL) ? (size_t)(slash - seg) : strlen(seg);
		if (slen == 0 || (slen == 1 && seg[0] == '.') || (slen == 2 && seg[0] == '.' && seg[1] == '.')) {
			return false;
		}
		for (size_t i = 0; i < slen; i++) {
			unsigned char c = (unsigned char)seg[i];
			if (c < 0x21 || c > 0x7e || c == '\\') {
				return false;
			}
		}
		if (slash == NULL) {
			break;
		}
		seg = slash + 1;
	}
	char store_real[PATH_MAX];
	if (realpath(paths->store_dir, store_real) == NULL) {
		return false;
	}
	char candidate[1024];
	int n = snprintf(candidate, sizeof(candidate), "%s/%s", paths->store_dir, rel);
	if (n < 0 || (size_t)n >= sizeof(candidate)) {
		return false;
	}
	char cand_real[PATH_MAX];
	if (realpath(candidate, cand_real) == NULL) {
		return false;
	}
	size_t sreal_len = strlen(store_real);
	if (strncmp(cand_real, store_real, sreal_len) != 0 || cand_real[sreal_len] != '/') {
		return false;
	}
	struct stat st;
	if (lstat(cand_real, &st) != 0 || !S_ISREG(st.st_mode) || (st.st_mode & 0111) == 0) {
		return false;
	}
	if (resolved_out != NULL && resolved_cap > 0) {
		int wn = snprintf(resolved_out, resolved_cap, "%s", cand_real);
		if (wn < 0 || (size_t)wn >= resolved_cap) {
			return false;
		}
	}
	return true;
}

/* --- Minimal XML LaunchDaemon Plist Parser (Label, Program, ProgramArguments) --- */

struct parsed_daemon {
	char label[128];
	char program[256];
	char plist_path[640];
	char args[ANN_JBD_MAX_ARGS][256];
	size_t argc;
	bool keepalive;
	bool uses_launchd;
};

static const char *
find_tag_value(const char *xml, const char *key_name, const char *val_tag,
    char *out, size_t out_cap)
{
	char needle[160];
	snprintf(needle, sizeof(needle), "<key>%s</key>", key_name);
	const char *k = strstr(xml, needle);
	if (k == NULL) {
		return NULL;
	}
	const char *p = k + strlen(needle);
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
		p++;
	}
	char open_tag[32], close_tag[32];
	snprintf(open_tag, sizeof(open_tag), "<%s>", val_tag);
	snprintf(close_tag, sizeof(close_tag), "</%s>", val_tag);
	if (strncmp(p, open_tag, strlen(open_tag)) != 0) {
		return NULL;
	}
	p += strlen(open_tag);
	const char *end = strstr(p, close_tag);
	if (end == NULL) {
		return NULL;
	}
	size_t len = (size_t)(end - p);
	if (out != NULL && out_cap > 0) {
		if (len >= out_cap) {
			return NULL;
		}
		memcpy(out, p, len);
		out[len] = '\0';
	}
	return end + strlen(close_tag);
}

static bool
parse_launchdaemon_xml(const char *xml, struct parsed_daemon *out)
{
	memset(out, 0, sizeof(*out));
	if (find_tag_value(xml, "Label", "string", out->label, sizeof(out->label)) == NULL) {
		return false;
	}
	if (!ann_jbd_label_valid(out->label)) {
		return false;
	}
	const char *ka = strstr(xml, "<key>KeepAlive</key>");
	if (ka != NULL) {
		const char *p = ka + strlen("<key>KeepAlive</key>");
		while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
		if (strncmp(p, "<true", 5) == 0) {
			p += 5;
			while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
			out->keepalive = (*p == '/' || *p == '>');
		}
	}
	out->uses_launchd =
	    strstr(xml, "<key>MachServices</key>") != NULL ||
	    strstr(xml, "<key>Sockets</key>") != NULL ||
	    strstr(xml, "<key>WatchPaths</key>") != NULL ||
	    strstr(xml, "<key>QueueDirectories</key>") != NULL ||
	    strstr(xml, "<key>LaunchEvents</key>") != NULL;
	(void)find_tag_value(xml, "Program", "string", out->program, sizeof(out->program));
	const char *pa_key = strstr(xml, "<key>ProgramArguments</key>");
	if (pa_key != NULL) {
		const char *arr = strstr(pa_key, "<array>");
		const char *arr_end = (arr != NULL) ? strstr(arr, "</array>") : NULL;
		if (arr != NULL && arr_end != NULL) {
			const char *p = arr + 7;
			while (p < arr_end && out->argc < ANN_JBD_MAX_ARGS) {
				const char *s = strstr(p, "<string>");
				if (s == NULL || s >= arr_end) {
					break;
				}
				s += 8;
				const char *e = strstr(s, "</string>");
				if (e == NULL || e > arr_end) {
					return false;
				}
				size_t len = (size_t)(e - s);
				if (len == 0 || len >= sizeof(out->args[0])) {
					return false;
				}
				memcpy(out->args[out->argc], s, len);
				out->args[out->argc][len] = '\0';
				out->argc++;
				p = e + 9;
			}
		}
	}
	if (out->argc == 0 && out->program[0] != '\0') {
		snprintf(out->args[0], sizeof(out->args[0]), "%s", out->program);
		out->argc = 1;
	}
	return out->argc > 0;
}

static int
read_reg_bounded(const char *path, char *buf, size_t cap)
{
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
	if (!S_ISREG(st.st_mode) || st.st_size <= 0 || (size_t)st.st_size >= cap) {
		close(fd);
		return EINVAL;
	}
	size_t pos = 0;
	while (pos + 1 < cap) {
		ssize_t r = read(fd, buf + pos, cap - 1 - pos);
		if (r < 0) {
			if (errno == EINTR) continue;
			int err = errno;
			close(fd);
			return err;
		}
		if (r == 0) break;
		pos += (size_t)r;
	}
	close(fd);
	buf[pos] = '\0';
	return 0;
}

/* --- Opt-In Allowlist Persistence --- */

static size_t
load_allowlist(const char *path, char labels[ANN_JBD_MAX_DAEMONS][128])
{
	char buf[JBD_ALLOW_MAX_BYTES];
	if (read_reg_bounded(path, buf, sizeof(buf)) != 0) {
		return 0;
	}
	size_t n = 0;
	char *p = buf;
	while (*p != '\0' && n < ANN_JBD_MAX_DAEMONS) {
		char *nl = strchr(p, '\n');
		if (nl != NULL) {
			*nl = '\0';
		}
		if (ann_jbd_label_valid(p)) {
			bool dup = false;
			for (size_t i = 0; i < n; i++) {
				if (strcmp(labels[i], p) == 0) {
					dup = true;
					break;
				}
			}
			if (!dup) {
				snprintf(labels[n++], 128, "%s", p);
			}
		}
		if (nl == NULL) break;
		p = nl + 1;
	}
	return n;
}

static bool
allowlist_has(char labels[ANN_JBD_MAX_DAEMONS][128], size_t n, const char *label)
{
	for (size_t i = 0; i < n; i++) {
		if (strcmp(labels[i], label) == 0) {
			return true;
		}
	}
	return false;
}

static int
save_allowlist(const char *path, char labels[ANN_JBD_MAX_DAEMONS][128], size_t n)
{
	if (path == NULL || path[0] != '/') {
		return EINVAL;
	}
	const char *slash = strrchr(path, '/');
	if (slash != NULL && slash > path) {
		char dir[512];
		size_t dlen = (size_t)(slash - path);
		if (dlen < sizeof(dir)) {
			memcpy(dir, path, dlen);
			dir[dlen] = '\0';
			(void)mkdir(dir, 0755);
		}
	}
	struct stat lst;
	if (lstat(path, &lst) == 0 && S_ISLNK(lst.st_mode)) {
		return ELOOP;
	}
	char buf[JBD_ALLOW_MAX_BYTES];
	size_t pos = 0;
	for (size_t i = 0; i < n; i++) {
		int w = snprintf(buf + pos, sizeof(buf) - pos, "%s\n", labels[i]);
		if (w < 0 || pos + (size_t)w >= sizeof(buf)) {
			return EOVERFLOW;
		}
		pos += (size_t)w;
	}
	char tmp[576];
	int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
	if (tn < 0 || (size_t)tn >= sizeof(tmp)) {
		return ENAMETOOLONG;
	}
	(void)unlink(tmp);
	int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd < 0) {
		return errno;
	}
	size_t off = 0;
	int err = 0;
	while (off < pos) {
		ssize_t w = write(fd, buf + off, pos - off);
		if (w < 0) {
			if (errno == EINTR) continue;
			err = errno;
			break;
		}
		off += (size_t)w;
	}
	if (err == 0 && fsync(fd) != 0) {
		err = errno;
	}
	close(fd);
	if (err != 0) {
		(void)unlink(tmp);
		return err;
	}
	(void)chmod(tmp, 0644);
	if (rename(tmp, path) != 0) {
		err = errno;
		(void)unlink(tmp);
		return err;
	}
	return 0;
}

/* --- Tracked PIDs & Daemon Discovery --- */

static struct ann_jbd_supervise *
find_sup(struct ann_jbd_mgr *mgr, const char *label)
{
	for (size_t i = 0; i < mgr->sup_count; i++) {
		if (strcmp(mgr->sup[i].label, label) == 0) {
			return &mgr->sup[i];
		}
	}
	return NULL;
}

static struct ann_jbd_supervise *
ensure_sup(struct ann_jbd_mgr *mgr, const char *label)
{
	struct ann_jbd_supervise *sup = find_sup(mgr, label);
	if (sup != NULL) {
		return sup;
	}
	if (mgr->sup_count >= ANN_JBD_MAX_DAEMONS) {
		return NULL;
	}
	sup = &mgr->sup[mgr->sup_count++];
	memset(sup, 0, sizeof(*sup));
	snprintf(sup->label, sizeof(sup->label), "%s", label);
	return sup;
}

static void
remove_sup(struct ann_jbd_mgr *mgr, const char *label)
{
	for (size_t i = 0; i < mgr->sup_count; i++) {
		if (strcmp(mgr->sup[i].label, label) == 0) {
			for (size_t j = i + 1; j < mgr->sup_count; j++) {
				mgr->sup[j - 1] = mgr->sup[j];
			}
			mgr->sup_count--;
			return;
		}
	}
}

static void
clear_sup(struct ann_jbd_mgr *mgr)
{
	mgr->sup_count = 0;
}

static void
sup_reset(struct ann_jbd_supervise *sup)
{
	sup->failures = 0;
	sup->next_restart_ms = 0;
	sup->started_ms = 0;
	sup->gave_up = false;
}

static int64_t
sup_backoff_ms(uint32_t failures)
{
	int64_t ms = ANN_JBD_BACKOFF_MIN_MS;
	for (uint32_t i = 1; i < failures && ms < ANN_JBD_BACKOFF_MAX_MS; i++) {
		ms *= 2;
	}
	return ms > ANN_JBD_BACKOFF_MAX_MS ? ANN_JBD_BACKOFF_MAX_MS : ms;
}

static void
sup_record_failure(struct ann_jbd_supervise *sup, int64_t now_ms)
{
	sup->started_ms = 0;
	sup->failures++;
	if (sup->failures >= ANN_JBD_MAX_CONSECUTIVE_FAILURES) {
		sup->gave_up = true;
		sup->next_restart_ms = 0;
	} else {
		sup->next_restart_ms = now_ms + sup_backoff_ms(sup->failures);
	}
}

static bool
daemon_keepalive_supervised(const struct parsed_daemon *pd)
{
	static const char prefix[] = ANN_JBD_KEEPALIVE_PREFIX;
	return pd != NULL && !pd->uses_launchd && pd->keepalive &&
	    strncmp(pd->label, prefix, sizeof(prefix) - 1) == 0;
}

static bool
jbd_env_allowed(const struct ann_jb_paths *paths, bool boot_safemode, bool crash_safemode)
{
	if (paths == NULL || boot_safemode || crash_safemode) {
		return false;
	}
	struct stat st;
	if (lstat(paths->jb_flag, &st) != 0 || !S_ISREG(st.st_mode)) {
		return false;
	}
	char target[sizeof(paths->store_dir)];
	ssize_t n = readlink(paths->jb_link, target, sizeof(target));
	size_t len = strlen(paths->store_dir);
	return n >= 0 && (size_t)n == len && memcmp(target, paths->store_dir, len) == 0;
}

static void
remember_paths_locked(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths)
{
	if (mgr != NULL && paths != NULL && paths->store_dir[0] != '\0') {
		mgr->last_paths = *paths;
		mgr->has_last_paths = true;
	}
}

static void
reap_tracked(struct ann_jbd_mgr *mgr)
{
	size_t keep = 0;
	for (size_t i = 0; i < mgr->tracked_count; i++) {
		if (mgr->tracked[i].is_launchd) {
			if (keep != i) {
				mgr->tracked[keep] = mgr->tracked[i];
			}
			keep++;
			continue;
		}
		int alive = (mgr->ops.poll_alive != NULL)
		    ? mgr->ops.poll_alive(mgr->ops.opaque, mgr->tracked[i].pid)
		    : 0;
		/* Supervised exits are accounted for by ann_jbd_supervise(). */
		if (alive > 0 || find_sup(mgr, mgr->tracked[i].label) != NULL) {
			if (keep != i) {
				mgr->tracked[keep] = mgr->tracked[i];
			}
			keep++;
		}
	}
	mgr->tracked_count = keep;
}

static const struct ann_jbd_tracked *
find_tracked_entry(const struct ann_jbd_mgr *mgr, const char *label)
{
	for (size_t i = 0; i < mgr->tracked_count; i++) {
		if (strcmp(mgr->tracked[i].label, label) == 0) {
			return &mgr->tracked[i];
		}
	}
	return NULL;
}

static int32_t
find_tracked_pid(const struct ann_jbd_mgr *mgr, const char *label)
{
	const struct ann_jbd_tracked *t = find_tracked_entry(mgr, label);
	return (t != NULL && !t->is_launchd) ? t->pid : 0;
}

static void
record_tracked_entry(struct ann_jbd_mgr *mgr, const char *label, int32_t pid,
    bool is_launchd, const char *plist_path)
{
	for (size_t i = 0; i < mgr->tracked_count; i++) {
		if (strcmp(mgr->tracked[i].label, label) == 0) {
			mgr->tracked[i].pid = pid;
			mgr->tracked[i].is_launchd = is_launchd;
			snprintf(mgr->tracked[i].plist_path, sizeof(mgr->tracked[i].plist_path),
			    "%s", plist_path != NULL ? plist_path : "");
			return;
		}
	}
	if (mgr->tracked_count < ANN_JBD_MAX_DAEMONS) {
		struct ann_jbd_tracked *t = &mgr->tracked[mgr->tracked_count++];
		memset(t, 0, sizeof(*t));
		snprintf(t->label, sizeof(t->label), "%s", label);
		t->pid = pid;
		t->is_launchd = is_launchd;
		snprintf(t->plist_path, sizeof(t->plist_path),
		    "%s", plist_path != NULL ? plist_path : "");
	}
}

static void
remove_tracked(struct ann_jbd_mgr *mgr, const char *label)
{
	for (size_t i = 0; i < mgr->tracked_count; i++) {
		if (strcmp(mgr->tracked[i].label, label) == 0) {
			for (size_t j = i + 1; j < mgr->tracked_count; j++) {
				mgr->tracked[j - 1] = mgr->tracked[j];
			}
			mgr->tracked_count--;
			return;
		}
	}
}

static size_t
discover_daemons(const struct ann_jb_paths *paths, struct parsed_daemon *out, size_t max_out)
{
	char ddir[640];
	int n = snprintf(ddir, sizeof(ddir), "%s/%s", paths->store_dir, ANN_JBD_DIR_REL);
	if (n < 0 || (size_t)n >= sizeof(ddir)) {
		return 0;
	}
	char store_real[PATH_MAX];
	if (realpath(paths->store_dir, store_real) == NULL) {
		return 0;
	}
	char ddir_real_prefix[PATH_MAX];
	int pn = snprintf(ddir_real_prefix, sizeof(ddir_real_prefix), "%s/%s/",
	    store_real, ANN_JBD_DIR_REL);
	if (pn < 0 || (size_t)pn >= sizeof(ddir_real_prefix)) {
		return 0;
	}
	size_t ddir_prefix_len = (size_t)pn;

	DIR *dir = opendir(ddir);
	if (dir == NULL) {
		return 0;
	}
	char *xml = malloc(JBD_PLIST_MAX_BYTES);
	if (xml == NULL) {
		closedir(dir);
		return 0;
	}
	size_t count = 0;
	struct dirent *de;
	while ((de = readdir(dir)) != NULL && count < max_out) {
		if (!plist_name_valid(de->d_name)) {
			continue;
		}
		char full[896];
		int fn = snprintf(full, sizeof(full), "%s/%s", ddir, de->d_name);
		if (fn < 0 || (size_t)fn >= sizeof(full)) {
			continue;
		}
		struct stat pst;
		if (lstat(full, &pst) != 0 || !S_ISREG(pst.st_mode) ||
		    pst.st_uid != geteuid() || (pst.st_mode & 0022) != 0) {
			continue;
		}
		char plist_real[PATH_MAX];
		if (realpath(full, plist_real) == NULL ||
		    strncmp(plist_real, ddir_real_prefix, ddir_prefix_len) != 0 ||
		    strlen(plist_real) >= sizeof(out[0].plist_path)) {
			continue;
		}
		if (read_reg_bounded(plist_real, xml, JBD_PLIST_MAX_BYTES) != 0) {
			continue;
		}
		struct parsed_daemon pd;
		if (!parse_launchdaemon_xml(xml, &pd) || !strcmp(pd.label, "wiki.qaq.irisind")) {
			continue;
		}
		if (!ann_jbd_program_confined(paths, pd.args[0], NULL, 0)) {
			continue;
		}
		if (pd.program[0] != '\0' && !ann_jbd_program_confined(paths, pd.program, NULL, 0)) {
			continue;
		}
		snprintf(pd.plist_path, sizeof(pd.plist_path), "%s", plist_real);
		bool dup = false;
		for (size_t i = 0; i < count; i++) {
			if (strcmp(out[i].label, pd.label) == 0) {
				dup = true;
				break;
			}
		}
		if (!dup) {
			out[count++] = pd;
		}
	}
	free(xml);
	closedir(dir);
	return count;
}

static int
start_parsed_daemon_locked(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths,
    const struct parsed_daemon *pd, int32_t *out_pid)
{
	remember_paths_locked(mgr, paths);
	if (pd->uses_launchd) {
		int32_t lpid = 0;
		if (mgr->ops.launchd_status != NULL &&
		    mgr->ops.launchd_status(mgr->ops.opaque, paths, pd->label, &lpid) > 0) {
			record_tracked_entry(mgr, pd->label, lpid, true, pd->plist_path);
			if (out_pid != NULL) {
				*out_pid = lpid;
			}
			return 0;
		}
		if (mgr->ops.launchd_load == NULL) {
			return ENOTSUP;
		}
		int rc = mgr->ops.launchd_load(mgr->ops.opaque, paths, pd->label, pd->plist_path, &lpid);
		if (rc != 0) {
			return rc;
		}
		record_tracked_entry(mgr, pd->label, lpid, true, pd->plist_path);
		if (out_pid != NULL) {
			*out_pid = lpid;
		}
		return 0;
	}
	int32_t existing = find_tracked_pid(mgr, pd->label);
	if (existing > 0) {
		int alive = (mgr->ops.poll_alive != NULL)
		    ? mgr->ops.poll_alive(mgr->ops.opaque, existing)
		    : 0;
		if (alive > 0) {
			if (out_pid != NULL) *out_pid = existing;
			return 0;
		}
		remove_tracked(mgr, pd->label);
	}
	const char *prog = pd->program[0] != '\0' ? pd->program : pd->args[0];
	char resolved[PATH_MAX];
	if (!ann_jbd_program_confined(paths, prog, resolved, sizeof(resolved))) {
		return EACCES;
	}
	if (mgr->ops.spawn_proc == NULL) {
		return ENOTSUP;
	}
	char *argv[ANN_JBD_MAX_ARGS + 1];
	for (size_t i = 0; i < pd->argc && i < ANN_JBD_MAX_ARGS; i++) {
		argv[i] = (char *)(uintptr_t)pd->args[i];
	}
	argv[pd->argc] = NULL;
	int32_t pid = 0;
	int rc = mgr->ops.spawn_proc(mgr->ops.opaque, resolved, argv, &pid);
	if (rc != 0) {
		return rc;
	}
	record_tracked_entry(mgr, pd->label, pid, false, pd->plist_path);
	if (out_pid != NULL) {
		*out_pid = pid;
	}
	return 0;
}

static void
stop_one_daemon_locked(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths,
    const char *label, const char *plist_hint, bool force_launchd_unload, bool wait_exit)
{
	const struct ann_jb_paths *eff_paths = (paths != NULL) ? paths :
	    (mgr->has_last_paths ? &mgr->last_paths : NULL);
	const struct ann_jbd_tracked *t = find_tracked_entry(mgr, label);
	if ((t != NULL && t->is_launchd) || force_launchd_unload) {
		const char *pl = (plist_hint != NULL && plist_hint[0] != '\0') ? plist_hint :
		    ((t != NULL && t->plist_path[0] != '\0') ? t->plist_path : NULL);
		if (eff_paths != NULL && mgr->ops.launchd_unload != NULL) {
			(void)mgr->ops.launchd_unload(mgr->ops.opaque, eff_paths, label, pl);
		}
	} else if (t != NULL && t->pid > 0) {
		int32_t pid = t->pid;
		if (mgr->ops.signal_proc != NULL) {
			(void)mgr->ops.signal_proc(mgr->ops.opaque, pid, SIGTERM);
		}
		if (wait_exit && mgr->ops.poll_alive != NULL) {
			for (unsigned i = 0; i < JBD_STOP_WAIT_POLLS; i++) {
				if (mgr->ops.poll_alive(mgr->ops.opaque, pid) <= 0) {
					break;
				}
				jbd_sleep_25ms();
			}
			if (mgr->ops.poll_alive(mgr->ops.opaque, pid) > 0 && mgr->ops.signal_proc != NULL) {
				(void)mgr->ops.signal_proc(mgr->ops.opaque, pid, SIGKILL);
				(void)mgr->ops.poll_alive(mgr->ops.opaque, pid);
			}
		}
	}
	remove_tracked(mgr, label);
	remove_sup(mgr, label);
}

static int
jbd_list_locked(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths,
    struct ann_jbd_entry *out_entries, size_t max_entries, size_t *out_count)
{
	*out_count = 0;
	reap_tracked(mgr);
	struct ann_jb_state jb;
	ann_jb_query_state(paths, false, false, &jb);
	if (!jb.jb_present) {
		return 0;
	}
	struct parsed_daemon *found = calloc(ANN_JBD_MAX_DAEMONS, sizeof(*found));
	if (found == NULL) {
		return ENOMEM;
	}
	remember_paths_locked(mgr, paths);
	size_t n = discover_daemons(paths, found, ANN_JBD_MAX_DAEMONS);
	char allowed[ANN_JBD_MAX_DAEMONS][128];
	size_t n_allow = load_allowlist(mgr->allow_file, allowed);
	size_t keep = (n < max_entries) ? n : max_entries;
	for (size_t i = 0; i < keep; i++) {
		struct ann_jbd_entry *e = &out_entries[i];
		memset(e, 0, sizeof(*e));
		snprintf(e->label, sizeof(e->label), "%s", found[i].label);
		snprintf(e->program, sizeof(e->program), "%s", found[i].args[0]);
		e->enabled = allowlist_has(allowed, n_allow, found[i].label);
		if (found[i].uses_launchd) {
			int32_t lpid = 0;
			int loaded = (jb.jb_linked && mgr->ops.launchd_status != NULL)
			    ? mgr->ops.launchd_status(mgr->ops.opaque, paths, found[i].label, &lpid)
			    : 0;
			if (loaded > 0) {
				record_tracked_entry(mgr, found[i].label, lpid, true, found[i].plist_path);
				e->pid = lpid > 0 ? lpid : 0;
				e->running = lpid > 0;
			} else {
				remove_tracked(mgr, found[i].label);
				e->pid = 0;
				e->running = false;
			}
		} else {
			int32_t pid = find_tracked_pid(mgr, found[i].label);
			int alive = (pid > 0 && mgr->ops.poll_alive != NULL)
			    ? mgr->ops.poll_alive(mgr->ops.opaque, pid)
			    : 0;
			e->pid = alive > 0 ? pid : 0;
			e->running = alive > 0;
		}
	}
	free(found);
	*out_count = keep;
	return 0;
}

static int
jbd_set_enabled_locked(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths,
    const char *label, bool enable, bool allow_start, int32_t *out_pid)
{
	reap_tracked(mgr);
	struct parsed_daemon *found = calloc(ANN_JBD_MAX_DAEMONS, sizeof(*found));
	if (found == NULL) {
		return ENOMEM;
	}
	size_t n = discover_daemons(paths, found, ANN_JBD_MAX_DAEMONS);
	const struct parsed_daemon *target = NULL;
	for (size_t i = 0; i < n; i++) {
		if (strcmp(found[i].label, label) == 0) {
			target = &found[i];
			break;
		}
	}
	if (enable && target == NULL) {
		free(found);
		return ENOENT;
	}
	char allowed[ANN_JBD_MAX_DAEMONS][128];
	size_t n_allow = load_allowlist(mgr->allow_file, allowed);
	if (enable) {
		if (!allowlist_has(allowed, n_allow, label)) {
			if (n_allow >= ANN_JBD_MAX_DAEMONS) {
				free(found);
				return ENOSPC;
			}
			snprintf(allowed[n_allow++], 128, "%s", label);
		}
	} else {
		size_t out_n = 0;
		for (size_t i = 0; i < n_allow; i++) {
			if (strcmp(allowed[i], label) != 0) {
				if (out_n != i) {
					memcpy(allowed[out_n], allowed[i], 128);
				}
				out_n++;
			}
		}
		n_allow = out_n;
	}
	int rc = save_allowlist(mgr->allow_file, allowed, n_allow);
	if (rc != 0) {
		free(found);
		return rc;
	}
	if (enable && daemon_keepalive_supervised(target)) {
		struct ann_jbd_supervise *sup = ensure_sup(mgr, label);
		if (sup != NULL) {
			sup_reset(sup);
		}
	}
	remember_paths_locked(mgr, paths);
	if (enable && allow_start && target != NULL) {
		rc = start_parsed_daemon_locked(mgr, paths, target, out_pid);
	} else if (!enable) {
		stop_one_daemon_locked(mgr, paths, label,
		    target != NULL ? target->plist_path : NULL,
		    target != NULL && target->uses_launchd, false);
	}
	free(found);
	return rc;
}

static int
jbd_boot_start_locked(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths,
    bool boot_safemode, bool crash_safemode, uint32_t *out_started)
{
	if (boot_safemode || crash_safemode) {
		return 0;
	}
	struct ann_jb_state jb;
	ann_jb_query_state(paths, boot_safemode, crash_safemode, &jb);
	if (!jb.jb_enabled || !jb.jb_linked || jb.jb_conflict) {
		return 0;
	}
	remember_paths_locked(mgr, paths);
	reap_tracked(mgr);
	clear_sup(mgr);
	struct parsed_daemon *found = calloc(ANN_JBD_MAX_DAEMONS, sizeof(*found));
	if (found == NULL) {
		return ENOMEM;
	}
	size_t n = discover_daemons(paths, found, ANN_JBD_MAX_DAEMONS);
	seed_owngoal_defaults_locked(mgr, found, n);
	char allowed[ANN_JBD_MAX_DAEMONS][128];
	size_t n_allow = load_allowlist(mgr->allow_file, allowed);
	if (n_allow == 0) {
		free(found);
		return 0;
	}
	uint32_t started = 0;
	for (size_t i = 0; i < n; i++) {
		if (!allowlist_has(allowed, n_allow, found[i].label)) {
			continue;
		}
		if (daemon_keepalive_supervised(&found[i])) {
			struct ann_jbd_supervise *sup = ensure_sup(mgr, found[i].label);
			if (sup != NULL) {
				sup_reset(sup);
			}
		}
		if (start_parsed_daemon_locked(mgr, paths, &found[i], NULL) == 0) {
			started++;
		}
	}
	free(found);
	if (out_started != NULL) {
		*out_started = started;
	}
	return 0;
}

static void
jbd_stop_all_locked(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths)
{
	const struct ann_jb_paths *eff_paths = (paths != NULL) ? paths :
	    (mgr->has_last_paths ? &mgr->last_paths : NULL);
	for (size_t i = 0; i < mgr->tracked_count; i++) {
		if (mgr->tracked[i].is_launchd) {
			if (eff_paths != NULL && mgr->ops.launchd_unload != NULL) {
				(void)mgr->ops.launchd_unload(mgr->ops.opaque, eff_paths,
				    mgr->tracked[i].label,
				    mgr->tracked[i].plist_path[0] != '\0' ? mgr->tracked[i].plist_path : NULL);
			}
		} else if (mgr->tracked[i].pid > 0 && mgr->ops.signal_proc != NULL) {
			(void)mgr->ops.signal_proc(mgr->ops.opaque, mgr->tracked[i].pid, SIGTERM);
		}
	}
	mgr->tracked_count = 0;
	clear_sup(mgr);

	/* Also unload any discovered launchd jobs loaded directly by package scripts. */
	if (eff_paths != NULL && mgr->ops.launchd_unload != NULL && mgr->ops.launchd_status != NULL) {
		struct parsed_daemon *found = calloc(ANN_JBD_MAX_DAEMONS, sizeof(*found));
		if (found != NULL) {
			size_t n = discover_daemons(eff_paths, found, ANN_JBD_MAX_DAEMONS);
			for (size_t i = 0; i < n; i++) {
				if (!found[i].uses_launchd) {
					continue;
				}
				if (mgr->ops.launchd_status(mgr->ops.opaque, eff_paths, found[i].label, NULL) > 0) {
					(void)mgr->ops.launchd_unload(mgr->ops.opaque, eff_paths,
					    found[i].label, found[i].plist_path);
				}
			}
			free(found);
		}
	}
}

static void
jbd_supervise_locked(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths,
    bool boot_safemode, bool crash_safemode, int64_t now_ms)
{
	remember_paths_locked(mgr, paths);
	if (mgr->tracked_count == 0 && mgr->sup_count == 0) {
		return;
	}
	if (!jbd_env_allowed(paths, boot_safemode, crash_safemode)) {
		jbd_stop_all_locked(mgr, paths);
		return;
	}

	/* Drop exited processes; a supervised exit schedules a bounded retry. */
	size_t keep = 0;
	for (size_t i = 0; i < mgr->tracked_count; i++) {
		if (mgr->tracked[i].is_launchd) {
			if (keep != i) {
				mgr->tracked[keep] = mgr->tracked[i];
			}
			keep++;
			continue;
		}
		int32_t pid = mgr->tracked[i].pid;
		int alive = (mgr->ops.poll_alive != NULL)
		    ? mgr->ops.poll_alive(mgr->ops.opaque, pid)
		    : 0;
		if (alive > 0) {
			if (keep != i) {
				mgr->tracked[keep] = mgr->tracked[i];
			}
			keep++;
			continue;
		}
		struct ann_jbd_supervise *sup = find_sup(mgr, mgr->tracked[i].label);
		if (sup != NULL) {
			sup_record_failure(sup, now_ms);
		}
	}
	mgr->tracked_count = keep;
	if (mgr->sup_count == 0) {
		return;
	}

	bool need_discover = false;
	for (size_t i = 0; i < mgr->sup_count; i++) {
		struct ann_jbd_supervise *sup = &mgr->sup[i];
		if (find_tracked_pid(mgr, sup->label) > 0) {
			if (sup->started_ms == 0) {
				sup->started_ms = now_ms;
			}
			if (sup->failures > 0 && now_ms >= sup->started_ms &&
			    now_ms - sup->started_ms >= ANN_JBD_STABLE_UPTIME_MS) {
				sup->failures = 0;
			}
			sup->next_restart_ms = 0;
			continue;
		}
		if (sup->gave_up) {
			continue;
		}
		if (sup->next_restart_ms == 0) {
			sup->next_restart_ms = now_ms;
		}
		if (now_ms >= sup->next_restart_ms) {
			need_discover = true;
		}
	}
	if (!need_discover) {
		return;
	}

	struct parsed_daemon *found = calloc(ANN_JBD_MAX_DAEMONS, sizeof(*found));
	if (found == NULL) {
		return;
	}
	size_t n = discover_daemons(paths, found, ANN_JBD_MAX_DAEMONS);
	for (size_t i = 0; i < mgr->sup_count; ) {
		struct ann_jbd_supervise *sup = &mgr->sup[i];
		if (find_tracked_pid(mgr, sup->label) > 0 || sup->gave_up ||
		    now_ms < sup->next_restart_ms) {
			i++;
			continue;
		}
		const struct parsed_daemon *target = NULL;
		for (size_t k = 0; k < n; k++) {
			if (strcmp(found[k].label, sup->label) == 0) {
				target = &found[k];
				break;
			}
		}
		if (target == NULL || !daemon_keepalive_supervised(target)) {
			remove_sup(mgr, sup->label);
			continue;
		}
		int32_t new_pid = 0;
		int rc = start_parsed_daemon_locked(mgr, paths, target, &new_pid);
		if (rc == 0) {
			sup->started_ms = now_ms;
			sup->next_restart_ms = 0;
		} else {
			sup_record_failure(sup, now_ms);
		}
		i++;
	}
	free(found);
}

#include "annibale_jb_daemons_launchd.inc"
