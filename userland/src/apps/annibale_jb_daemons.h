/*
 * annibale_jb_daemons.h - Opt-in /var/jb/Library/LaunchDaemons discovery,
 * allowlist persistence, confined spawning, and clean teardown for
 * annibale-settingsd (Track #74).
 *
 * iOS 26 launchd reads only /System/Library/xpc/launchd.plist and ignores
 * /var/jb/Library/LaunchDaemons. Rather than mutating the system launchd
 * cache, annibale-settingsd starts only user-approved daemons whose executable
 * resides strictly inside the managed /var/jb prefix, and skips all third-party
 * daemons whenever Safe Mode is active or /var/jb is disabled.
 */
#ifndef ANNIBALE_JB_DAEMONS_H
#define ANNIBALE_JB_DAEMONS_H

#include "annibale_safemode.h"

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ANN_JBD_ALLOW_FILE_DEFAULT "/private/var/annibale-settings/jb-daemons.enabled"
#define ANN_JBD_DIR_REL            "Library/LaunchDaemons"
#define ANN_JBD_MAX_DAEMONS        32u
#define ANN_JBD_MAX_ARGS           32u

/* Only iAuth's always-on services use controlled KeepAlive supervision. */
#define ANN_JBD_KEEPALIVE_PREFIX        "com.annibale.appleauth."
#define ANN_JBD_BACKOFF_MIN_MS          1000
#define ANN_JBD_BACKOFF_MAX_MS          60000
#define ANN_JBD_STABLE_UPTIME_MS        60000
#define ANN_JBD_MAX_CONSECUTIVE_FAILURES 5u

struct ann_jbd_entry {
	char label[128];
	char program[256];
	bool enabled;
	bool running;
	int32_t pid;
};

struct ann_jbd_tracked {
	char label[128];
	int32_t pid;
	bool is_launchd;
	char plist_path[640];
};

struct ann_jbd_supervise {
	char label[128];
	uint32_t failures;
	int64_t next_restart_ms;
	int64_t started_ms;
	bool gave_up;
};

struct ann_jbd_ops {
	int (*spawn_proc)(void *opaque, const char *exec_path, char *const argv[], int32_t *out_pid);
	int (*signal_proc)(void *opaque, int32_t pid, int sig);
	/* Returns 1 if pid is still running, 0 if exited/gone. */
	int (*poll_alive)(void *opaque, int32_t pid);
	/* Manage launchd plists that declare MachServices, Sockets, or WatchPaths. */
	int (*launchd_load)(void *opaque, const struct ann_jb_paths *paths,
	    const char *label, const char *plist_path, int32_t *out_pid);
	int (*launchd_unload)(void *opaque, const struct ann_jb_paths *paths,
	    const char *label, const char *plist_path);
	/* Returns 1 if loaded in launchd (*out_pid > 0 when active, 0 when idle), 0 if unloaded. */
	int (*launchd_status)(void *opaque, const struct ann_jb_paths *paths,
	    const char *label, int32_t *out_pid);
	void *opaque;
};

struct ann_jbd_mgr {
	char allow_file[512];
	struct ann_jbd_tracked tracked[ANN_JBD_MAX_DAEMONS];
	size_t tracked_count;
	struct ann_jbd_supervise sup[ANN_JBD_MAX_DAEMONS];
	size_t sup_count;
	struct ann_jb_paths last_paths;
	bool has_last_paths;
	struct ann_jbd_ops ops;
	pthread_mutex_t lock;
	bool lock_ready;
};

void ann_jbd_mgr_init(struct ann_jbd_mgr *mgr);
bool ann_jbd_label_valid(const char *label);
bool ann_jbd_program_confined(const struct ann_jb_paths *paths, const char *program,
    char *resolved_out, size_t resolved_cap);

int  ann_jbd_list(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths,
    struct ann_jbd_entry *out_entries, size_t max_entries, size_t *out_count);
int  ann_jbd_set_enabled(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths,
    const char *label, bool enable, bool allow_start, int32_t *out_pid);
int  ann_jbd_boot_start(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths,
    bool boot_safemode, bool crash_safemode, uint32_t *out_started);
/* Stop one tracked daemon and remove its supervision so it cannot be restarted. */
void ann_jbd_stop_label(struct ann_jbd_mgr *mgr, const char *label);
bool ann_jbd_needs_tick(struct ann_jbd_mgr *mgr);
/*
 * Periodic KeepAlive supervision for allowlisted com.annibale.appleauth.*
 * daemons whose plist sets KeepAlive=true. Call with a monotonic millisecond
 * clock. It never blocks on a child process; restart backoff and the
 * consecutive-failure limit bound spawn attempts. Disabling rootless,
 * Safe Mode, or disabling the service stops processes and clears supervision.
 */
void ann_jbd_supervise(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths,
    bool boot_safemode, bool crash_safemode, int64_t now_ms);
/* Monotonic milliseconds for ann_jbd_supervise(). */
int64_t ann_jbd_monotonic_ms(void);
void ann_jbd_stop_all(struct ann_jbd_mgr *mgr);
/* Seed default OwnGoal local XPC companion daemons once, start allowlisted services,
 * and unload non-enabled launchd jobs started by package scripts. */
int  ann_jbd_reconcile_owngoal(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths,
    bool boot_safemode, bool crash_safemode);
/* Gracefully stop any running daemons matching label_prefix and respawn allowlisted ones. */
int  ann_jbd_restart_prefix(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths,
    const char *label_prefix, bool boot_safemode, bool crash_safemode);
/* Stop all tracked and discovered launchd daemons and remove allowlist state files on wipe. */
void ann_jbd_wipe_state(struct ann_jbd_mgr *mgr, const struct ann_jb_paths *paths);

/* Trigger a clean SpringBoard reload (SIGTERM to UID 501 SpringBoard via sysctl KERN_PROC_ALL). */
int  ann_respring_springboard(void);

#ifdef __cplusplus
}
#endif

#endif /* ANNIBALE_JB_DAEMONS_H */
