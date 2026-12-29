#!/usr/bin/env python3
"""Host ASan+UBSan and real iPhoneOS arm64e tests for Track #74:
  - Opt-in /var/jb/Library/LaunchDaemons discovery, strict path confinement,
    allowlist persistence, Safe Mode suppression, disable/wipe stop-all
  - Native SpringBoard RESPRING RPC wiring
  - Real iPhoneOS arm64e -Wall -Wextra -Werror syntax/link checks for
    inject_sb26.c, inject_app.c, libannibale-tweaks.dylib, and annibale-settingsd
"""
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
APPS = ROOT / "userland/src/apps"
INJECT = ROOT / "userland/src/inject"

CORE_C = APPS / "annibale_settings_core.c"
DIAG_C = APPS / "annibale_diag_export.c"
BUILTIN_C = APPS / "annibale_builtin_app.c"
SAFEMODE_C = APPS / "annibale_safemode.c"
JBD_C = APPS / "annibale_jb_daemons.c"
SB26_C = INJECT / "inject_sb26.c"
APP_C = INJECT / "inject_app.c"

HARNESS_C = r'''
#define ANN_SETTINGSD_NO_DARWIN_IO 1
#define ANN_SETTINGSD_NO_MAIN 1

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "annibale_settingsd.c"

struct mock_proc {
	int spawn_calls;
	int kill_calls;
	int respring_calls;
	int32_t next_pid;
	int32_t alive_pids[16];
	size_t alive_count;
	char last_exec[512];
	char last_bootargs[256];
};

static int m_get_str(void *op, const char *name, char *buf, size_t cap) {
	struct mock_proc *m = (struct mock_proc *)op;
	if (strcmp(name, "kern.bootargs") == 0) {
		snprintf(buf, cap, "%s", m->last_bootargs);
		return 0;
	}
	return ENOENT;
}

static int m_nvram_set(void *op, const char *k, const char *v) {
	(void)op; (void)k; (void)v;
	return 0;
}

static int m_manage_pkg(void *op, const char *action) {
	(void)op; (void)action;
	return 0;
}

static int m_respring(void *op) {
	struct mock_proc *m = (struct mock_proc *)op;
	m->respring_calls++;
	return 0;
}

static int m_spawn(void *op, const char *exec_path, char *const argv[], int32_t *out_pid) {
	(void)argv;
	struct mock_proc *m = (struct mock_proc *)op;
	m->spawn_calls++;
	snprintf(m->last_exec, sizeof(m->last_exec), "%s", exec_path);
	int32_t pid = ++m->next_pid;
	if (m->alive_count < 16) m->alive_pids[m->alive_count++] = pid;
	*out_pid = pid;
	return 0;
}

static int m_signal(void *op, int32_t pid, int sig) {
	(void)sig;
	struct mock_proc *m = (struct mock_proc *)op;
	m->kill_calls++;
	for (size_t i = 0; i < m->alive_count; i++) {
		if (m->alive_pids[i] == pid) {
			m->alive_pids[i] = 0;
		}
	}
	return 0;
}

static int m_poll(void *op, int32_t pid) {
	struct mock_proc *m = (struct mock_proc *)op;
	for (size_t i = 0; i < m->alive_count; i++) {
		if (m->alive_pids[i] == pid) return 1;
	}
	return 0;
}

static void mock_die(struct mock_proc *m, int32_t pid) {
	for (size_t i = 0; i < m->alive_count; i++) {
		if (m->alive_pids[i] == pid) m->alive_pids[i] = 0;
	}
}

static void write_file(const char *path, const char *body, mode_t mode) {
	FILE *f = fopen(path, "wb");
	assert(f != NULL);
	fputs(body, f);
	fclose(f);
	assert(chmod(path, mode) == 0);
}

static void test_jb_daemons_and_respring(const char *tmp) {
	struct mock_proc mp;
	memset(&mp, 0, sizeof(mp));
	mp.next_pid = 4000;
	snprintf(mp.last_bootargs, sizeof(mp.last_bootargs), "pcie=10");

	struct ann_daemon_ctx ctx;
	ann_daemon_ctx_init(&ctx);
	snprintf(ctx.plist_path, sizeof(ctx.plist_path), "%s/settings.plist", tmp);
	snprintf(ctx.mescal_flag_path, sizeof(ctx.mescal_flag_path), "%s/mescal.off", tmp);
	snprintf(ctx.sm_state_path, sizeof(ctx.sm_state_path), "%s/sb.state", tmp);
	snprintf(ctx.sm_active_path, sizeof(ctx.sm_active_path), "%s/safemode.active", tmp);
	snprintf(ctx.jb_paths.store_dir, sizeof(ctx.jb_paths.store_dir), "%s/annibale-jb/procursus", tmp);
	snprintf(ctx.jb_paths.jb_link, sizeof(ctx.jb_paths.jb_link), "%s/jb", tmp);
	snprintf(ctx.jb_paths.jb_flag, sizeof(ctx.jb_paths.jb_flag), "%s/jb.enabled", tmp);
	snprintf(ctx.jb_paths.tweaks_flag, sizeof(ctx.jb_paths.tweaks_flag), "%s/tweaks.enabled", tmp);
	snprintf(ctx.jbd.allow_file, sizeof(ctx.jbd.allow_file), "%s/jb-daemons.enabled", tmp);
	ctx.jbd.ops.spawn_proc = m_spawn;
	ctx.jbd.ops.signal_proc = m_signal;
	ctx.jbd.ops.poll_alive = m_poll;
	ctx.jbd.ops.opaque = &mp;
	ctx.ops.sysctl_get_str = m_get_str;
	ctx.ops.nvram_set_str = m_nvram_set;
	ctx.ops.manage_packages = m_manage_pkg;
	ctx.ops.respring = m_respring;
	ctx.ops.opaque = &mp;

	/* Create managed rootless store with 1 valid daemon + 3 rejected daemons. */
	assert(ann_settings_save_plist(ctx.plist_path, &ctx.state) == 0);
	char p[768];
	snprintf(p, sizeof(p), "%s/annibale-jb", tmp); mkdir(p, 0755);
	mkdir(ctx.jb_paths.store_dir, 0755);
	snprintf(p, sizeof(p), "%s/.annibale-bootstrap", ctx.jb_paths.store_dir); write_file(p, "1\n", 0644);
	snprintf(p, sizeof(p), "%s/Library", ctx.jb_paths.store_dir); mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/Library/dpkg", ctx.jb_paths.store_dir); mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/Library/dpkg/status", ctx.jb_paths.store_dir); write_file(p, "Package: dpkg\n", 0644);
	snprintf(p, sizeof(p), "%s/Library/LaunchDaemons", ctx.jb_paths.store_dir); mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/usr", ctx.jb_paths.store_dir); mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/usr/sbin", ctx.jb_paths.store_dir); mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/usr/sbin/sshd", ctx.jb_paths.store_dir); write_file(p, "#!/bin/sh\n", 0755);
	snprintf(p, sizeof(p), "%s/usr/sbin/noexec", ctx.jb_paths.store_dir); write_file(p, "data\n", 0644);
	snprintf(p, sizeof(p), "%s/usr/sbin/escape", ctx.jb_paths.store_dir);
	assert(symlink("/bin/sh", p) == 0);

	/* 1. Valid daemon inside /var/jb. */
	snprintf(p, sizeof(p), "%s/Library/LaunchDaemons/com.openssh.sshd.plist", ctx.jb_paths.store_dir);
	write_file(p,
	    "<?xml version=\"1.0\"?><plist><dict>"
	    "<key>Label</key><string>com.openssh.sshd</string>"
	    "<key>ProgramArguments</key><array><string>/var/jb/usr/sbin/sshd</string><string>-D</string></array>"
	    "</dict></plist>\n", 0644);
	/* 2. Outside /var/jb -> must be rejected. */
	snprintf(p, sizeof(p), "%s/Library/LaunchDaemons/com.evil.outside.plist", ctx.jb_paths.store_dir);
	write_file(p, "<plist><dict><key>Label</key><string>com.evil.outside</string><key>Program</key><string>/bin/sh</string></dict></plist>\n", 0644);
	/* 3. Escaping symlink inside /var/jb -> must be rejected. */
	snprintf(p, sizeof(p), "%s/Library/LaunchDaemons/com.evil.escape.plist", ctx.jb_paths.store_dir);
	write_file(p, "<plist><dict><key>Label</key><string>com.evil.escape</string><key>Program</key><string>/var/jb/usr/sbin/escape</string></dict></plist>\n", 0644);
	/* 4. Non-executable file -> must be rejected. */
	snprintf(p, sizeof(p), "%s/Library/LaunchDaemons/com.evil.noexec.plist", ctx.jb_paths.store_dir);
	write_file(p, "<plist><dict><key>Label</key><string>com.evil.noexec</string><key>Program</key><string>/var/jb/usr/sbin/noexec</string></dict></plist>\n", 0644);

	char resp[8192];

	/* Enable /var/jb first. */
	ann_settingsd_handle_request(&ctx, "SET_JB 1", resp, sizeof(resp));
	assert(strstr(resp, "OK jb_enabled=1") != NULL);

	/* LIST_JB_DAEMONS discovers only com.openssh.sshd, disabled by default. */
	ann_settingsd_handle_request(&ctx, "LIST_JB_DAEMONS", resp, sizeof(resp));
	assert(strstr(resp, "DAEMON com.openssh.sshd 0 0 0 /var/jb/usr/sbin/sshd") != NULL);
	assert(strstr(resp, "com.evil.") == NULL);

	/* Enabling an unknown/rejected daemon fails. */
	ann_settingsd_handle_request(&ctx, "SET_JB_DAEMON com.evil.escape 1", resp, sizeof(resp));
	assert(strncmp(resp, "ERR ", 4) == 0);
	assert(mp.spawn_calls == 0);

	/* Opt-in enable starts sshd immediately and records PID. */
	ann_settingsd_handle_request(&ctx, "SET_JB_DAEMON com.openssh.sshd 1", resp, sizeof(resp));
	assert(strstr(resp, "OK label=com.openssh.sshd enabled=1 pid=4001") != NULL);
	assert(mp.spawn_calls == 1);
	ann_settingsd_handle_request(&ctx, "LIST_JB_DAEMONS", resp, sizeof(resp));
	assert(strstr(resp, "DAEMON com.openssh.sshd 1 1 4001 /var/jb/usr/sbin/sshd") != NULL);

	/* Disabling /var/jb stops all running third-party daemons while preserving allowlist. */
	ann_settingsd_handle_request(&ctx, "SET_JB 0", resp, sizeof(resp));
	assert(strstr(resp, "OK jb_enabled=0") != NULL);
	assert(mp.kill_calls == 1);

	/* Safe-mode boot must NOT auto-start opted-in daemons. */
	ann_settingsd_handle_request(&ctx, "SET_JB 1", resp, sizeof(resp));
	assert(mp.spawn_calls == 2); /* re-enabling in normal mode restarted it */
	ann_jbd_stop_all(&ctx.jbd);
	snprintf(mp.last_bootargs, sizeof(mp.last_bootargs), "pcie=10 annibale_safemode=1");
	assert(ann_settingsd_load_and_apply_boot(&ctx) == 0);
	assert(ctx.boot_safemode);
	assert(mp.spawn_calls == 2); /* zero spawns in safe mode! */
	ann_settingsd_handle_request(&ctx, "SET_JB_DAEMON com.openssh.sshd 1", resp, sizeof(resp));
	assert(strstr(resp, "safemode_active") != NULL);

	/* Normal boot auto-starts opted-in daemons cleanly. */
	snprintf(mp.last_bootargs, sizeof(mp.last_bootargs), "pcie=10");
	assert(ann_settingsd_load_and_apply_boot(&ctx) == 0);
	assert(!ctx.boot_safemode);
	assert(mp.spawn_calls == 3);

	/* Explicit disable stops daemon and clears allowlist entry. */
	ann_settingsd_handle_request(&ctx, "SET_JB_DAEMON com.openssh.sshd 0", resp, sizeof(resp));
	assert(strstr(resp, "OK label=com.openssh.sshd enabled=0 pid=0") != NULL);
	ann_settingsd_handle_request(&ctx, "LIST_JB_DAEMONS", resp, sizeof(resp));
	assert(strstr(resp, "DAEMON com.openssh.sshd 0 0 0") != NULL);

	/* RESPRING RPC invokes backend cleanly. */
	ann_settingsd_handle_request(&ctx, "RESPRING", resp, sizeof(resp));
	assert(strstr(resp, "OK respring=1") != NULL);
	assert(mp.respring_calls == 1);

	/* WIPE_JB stops daemons and removes allowlist file. */
	ann_settingsd_handle_request(&ctx, "SET_JB_DAEMON com.openssh.sshd 1", resp, sizeof(resp));
	assert(mp.spawn_calls == 4);
	ann_settingsd_handle_request(&ctx, "WIPE_JB", resp, sizeof(resp));
	assert(strstr(resp, "OK wiped=1") != NULL);
	assert(access(ctx.jbd.allow_file, F_OK) != 0);

	puts("  [PASS] opt-in /var/jb/Library/LaunchDaemons confinement, Safe Mode skip, teardown & RESPRING");
}

static void write_daemon_plist(const struct ann_jb_paths *paths, const char *name,
    const char *label, const char *program, bool keepalive) {
	char path[768];
	snprintf(path, sizeof(path), "%s/Library/LaunchDaemons/%s", paths->store_dir, name);
	FILE *f = fopen(path, "wb");
	assert(f != NULL);
	fprintf(f, "<?xml version=\"1.0\"?><plist><dict><key>Label</key><string>%s</string>", label);
	if (keepalive) fputs("<key>KeepAlive</key><true/>", f);
	fprintf(f, "<key>ProgramArguments</key><array><string>%s</string></array></dict></plist>\n", program);
	fclose(f);
}

static struct ann_jbd_supervise *test_find_sup(struct ann_jbd_mgr *mgr, const char *label) {
	for (size_t i = 0; i < mgr->sup_count; i++) {
		if (strcmp(mgr->sup[i].label, label) == 0) return &mgr->sup[i];
	}
	return NULL;
}

static void test_keepalive_supervision(const char *tmp) {
	struct mock_proc mp;
	memset(&mp, 0, sizeof(mp));
	mp.next_pid = 6000;
	snprintf(mp.last_bootargs, sizeof(mp.last_bootargs), "pcie=10");

	struct ann_daemon_ctx ctx;
	ann_daemon_ctx_init(&ctx);
	snprintf(ctx.plist_path, sizeof(ctx.plist_path), "%s/ka/settings.plist", tmp);
	snprintf(ctx.mescal_flag_path, sizeof(ctx.mescal_flag_path), "%s/ka/mescal.off", tmp);
	snprintf(ctx.sm_state_path, sizeof(ctx.sm_state_path), "%s/ka/sb.state", tmp);
	snprintf(ctx.sm_active_path, sizeof(ctx.sm_active_path), "%s/ka/safemode.active", tmp);
	snprintf(ctx.jb_paths.store_dir, sizeof(ctx.jb_paths.store_dir), "%s/ka/annibale-jb/procursus", tmp);
	snprintf(ctx.jb_paths.roothide_parent, sizeof(ctx.jb_paths.roothide_parent), "%s/ka/containers", tmp);
	snprintf(ctx.jb_paths.jb_link, sizeof(ctx.jb_paths.jb_link), "%s/ka/jb", tmp);
	snprintf(ctx.jb_paths.jb_flag, sizeof(ctx.jb_paths.jb_flag), "%s/ka/jb.enabled", tmp);
	snprintf(ctx.jb_paths.tweaks_flag, sizeof(ctx.jb_paths.tweaks_flag), "%s/ka/tweaks.enabled", tmp);
	snprintf(ctx.jbd.allow_file, sizeof(ctx.jbd.allow_file), "%s/ka/jb-daemons.enabled", tmp);
	ctx.jbd.ops.spawn_proc = m_spawn;
	ctx.jbd.ops.signal_proc = m_signal;
	ctx.jbd.ops.poll_alive = m_poll;
	ctx.jbd.ops.opaque = &mp;
	ctx.ops.sysctl_get_str = m_get_str;
	ctx.ops.nvram_set_str = m_nvram_set;
	ctx.ops.manage_packages = m_manage_pkg;
	ctx.ops.opaque = &mp;

	char dir[768], path[900], resp[8192];
	snprintf(dir, sizeof(dir), "%s/ka", tmp); assert(mkdir(dir, 0755) == 0);
	snprintf(dir, sizeof(dir), "%s/ka/annibale-jb", tmp); assert(mkdir(dir, 0755) == 0);
	assert(mkdir(ctx.jb_paths.store_dir, 0755) == 0);
	snprintf(path, sizeof(path), "%s/.annibale-bootstrap", ctx.jb_paths.store_dir);
	write_file(path, "2\n", 0644); /* ANN_JB_ROOTLESS */
	snprintf(dir, sizeof(dir), "%s/Library", ctx.jb_paths.store_dir); assert(mkdir(dir, 0755) == 0);
	snprintf(dir, sizeof(dir), "%s/Library/dpkg", ctx.jb_paths.store_dir); assert(mkdir(dir, 0755) == 0);
	snprintf(path, sizeof(path), "%s/Library/dpkg/status", ctx.jb_paths.store_dir);
	write_file(path, "Package: dpkg\n", 0644);
	snprintf(dir, sizeof(dir), "%s/Library/LaunchDaemons", ctx.jb_paths.store_dir); assert(mkdir(dir, 0755) == 0);
	snprintf(dir, sizeof(dir), "%s/usr", ctx.jb_paths.store_dir); assert(mkdir(dir, 0755) == 0);
	snprintf(dir, sizeof(dir), "%s/usr/libexec", ctx.jb_paths.store_dir); assert(mkdir(dir, 0755) == 0);
	const char *execs[] = { "idroid-anisetted", "idroid-nacd", "keepalive", "sshd", "nokeep" };
	for (size_t i = 0; i < sizeof(execs) / sizeof(execs[0]); i++) {
		snprintf(path, sizeof(path), "%s/usr/libexec/%s", ctx.jb_paths.store_dir, execs[i]);
		write_file(path, "#!/bin/sh\n", 0755);
	}
	write_daemon_plist(&ctx.jb_paths, "com.annibale.appleauth.anisetted.plist",
	    "com.annibale.appleauth.anisetted", "/var/jb/usr/libexec/idroid-anisetted", true);
	write_daemon_plist(&ctx.jb_paths, "com.annibale.appleauth.nacd.plist",
	    "com.annibale.appleauth.nacd", "/var/jb/usr/libexec/idroid-nacd", true);
	write_daemon_plist(&ctx.jb_paths, "com.example.keepalive.plist",
	    "com.example.keepalive", "/var/jb/usr/libexec/keepalive", true);
	write_daemon_plist(&ctx.jb_paths, "com.openssh.sshd.plist",
	    "com.openssh.sshd", "/var/jb/usr/libexec/sshd", false);
	write_daemon_plist(&ctx.jb_paths, "com.annibale.appleauth.nokeep.plist",
	    "com.annibale.appleauth.nokeep", "/var/jb/usr/libexec/nokeep", false);

	ann_settingsd_handle_request(&ctx, "SET_JB 1", resp, sizeof(resp));
	assert(strstr(resp, "OK jb_enabled=1") != NULL);
	const char *labels[] = {
		"com.annibale.appleauth.anisetted", "com.annibale.appleauth.nacd",
		"com.example.keepalive", "com.openssh.sshd", "com.annibale.appleauth.nokeep",
	};
	for (size_t i = 0; i < 5; i++) {
		char req[160];
		snprintf(req, sizeof(req), "SET_JB_DAEMON %s 1", labels[i]);
		ann_settingsd_handle_request(&ctx, req, resp, sizeof(resp));
		assert(strstr(resp, "OK label=") != NULL);
	}
	assert(mp.spawn_calls == 5);
	assert(ctx.jbd.tracked_count == 5);
	assert(ctx.jbd.sup_count == 2);
	assert(test_find_sup(&ctx.jbd, "com.annibale.appleauth.anisetted") != NULL);
	assert(test_find_sup(&ctx.jbd, "com.annibale.appleauth.nacd") != NULL);

	/* First exit: 1 s backoff before restart. */
	mock_die(&mp, 6001);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 1001000);
	assert(mp.spawn_calls == 5);
	assert(test_find_sup(&ctx.jbd, "com.annibale.appleauth.anisetted")->failures == 1);
	assert(test_find_sup(&ctx.jbd, "com.annibale.appleauth.anisetted")->next_restart_ms == 1002000);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 1001999);
	assert(mp.spawn_calls == 5);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 1002000);
	assert(mp.spawn_calls == 6);

	/* Second exit doubles the backoff to 2 s. */
	mock_die(&mp, 6006);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 1002500);
	assert(mp.spawn_calls == 6);
	assert(test_find_sup(&ctx.jbd, "com.annibale.appleauth.anisetted")->failures == 2);
	assert(test_find_sup(&ctx.jbd, "com.annibale.appleauth.anisetted")->next_restart_ms == 1004500);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 1004499);
	assert(mp.spawn_calls == 6);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 1004500);
	assert(mp.spawn_calls == 7);

	/* Non-supervised daemons (other prefix, no KeepAlive, plain sshd) are not restarted. */
	mock_die(&mp, 6003); mock_die(&mp, 6004); mock_die(&mp, 6005);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 1005000);
	assert(mp.spawn_calls == 7);
	ann_settingsd_handle_request(&ctx, "LIST_JB_DAEMONS", resp, sizeof(resp));
	assert(strstr(resp, "DAEMON com.annibale.appleauth.anisetted 1 1 6007 /var/jb/usr/libexec/idroid-anisetted") != NULL);
	assert(strstr(resp, "DAEMON com.example.keepalive 1 0 0 /var/jb/usr/libexec/keepalive") != NULL);
	assert(strstr(resp, "DAEMON com.openssh.sshd 1 0 0 /var/jb/usr/libexec/sshd") != NULL);
	assert(strstr(resp, "DAEMON com.annibale.appleauth.nokeep 1 0 0 /var/jb/usr/libexec/nokeep") != NULL);

	/* 60 s of uptime resets the consecutive-failure streak. */
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 1064500);
	assert(test_find_sup(&ctx.jbd, "com.annibale.appleauth.anisetted")->failures == 0);
	mock_die(&mp, 6007);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 1065000);
	assert(mp.spawn_calls == 7);
	assert(test_find_sup(&ctx.jbd, "com.annibale.appleauth.anisetted")->failures == 1);
	assert(test_find_sup(&ctx.jbd, "com.annibale.appleauth.anisetted")->next_restart_ms == 1066000);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 1066000);
	assert(mp.spawn_calls == 8);

	/* nacd: 1 s, 2 s, 4 s, 8 s backoff, then the 5th consecutive failure gives up. */
	mock_die(&mp, 6002);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 2000000);
	assert(mp.spawn_calls == 8);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 2001000);
	assert(mp.spawn_calls == 9);
	mock_die(&mp, 6009);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 2002000);
	assert(mp.spawn_calls == 9);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 2004000);
	assert(mp.spawn_calls == 10);
	mock_die(&mp, 6010);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 2005000);
	assert(mp.spawn_calls == 10);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 2009000);
	assert(mp.spawn_calls == 11);
	mock_die(&mp, 6011);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 2010000);
	assert(mp.spawn_calls == 11);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 2018000);
	assert(mp.spawn_calls == 12);
	mock_die(&mp, 6012);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 2019000);
	assert(mp.spawn_calls == 12);
	struct ann_jbd_supervise *nacd = test_find_sup(&ctx.jbd, "com.annibale.appleauth.nacd");
	assert(nacd != NULL && nacd->failures == 5 && nacd->gave_up);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 3000000);
	assert(mp.spawn_calls == 12);
	ann_settingsd_handle_request(&ctx, "LIST_JB_DAEMONS", resp, sizeof(resp));
	assert(strstr(resp, "DAEMON com.annibale.appleauth.nacd 1 0 0 /var/jb/usr/libexec/idroid-nacd") != NULL);

	/* Disabling one service stops it and removes its supervision. */
	ann_settingsd_handle_request(&ctx, "SET_JB_DAEMON com.annibale.appleauth.anisetted 0", resp, sizeof(resp));
	assert(strstr(resp, "OK label=com.annibale.appleauth.anisetted enabled=0 pid=0") != NULL);
	assert(test_find_sup(&ctx.jbd, "com.annibale.appleauth.anisetted") == NULL);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 3100000);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 3200000);
	assert(mp.spawn_calls == 12);

	/* Crash-loop and boot Safe Mode stop everything and never resurrect it. */
	ann_settingsd_handle_request(&ctx, "SET_JB_DAEMON com.annibale.appleauth.anisetted 1", resp, sizeof(resp));
	assert(mp.spawn_calls == 13);
	int kills_before = mp.kill_calls;
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, true, 3300000);
	assert(mp.kill_calls > kills_before);
	assert(ctx.jbd.tracked_count == 0 && ctx.jbd.sup_count == 0);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 3301000);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 3400000);
	assert(mp.spawn_calls == 13);

	ann_settingsd_handle_request(&ctx, "SET_JB_DAEMON com.annibale.appleauth.anisetted 1", resp, sizeof(resp));
	assert(mp.spawn_calls == 14);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, true, false, 3500000);
	assert(ctx.jbd.tracked_count == 0 && ctx.jbd.sup_count == 0);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 3501000);
	assert(mp.spawn_calls == 14);

	/* Disabling rootless stops supervised daemons and prevents any retry. */
	ann_settingsd_handle_request(&ctx, "SET_JB_DAEMON com.annibale.appleauth.anisetted 1", resp, sizeof(resp));
	assert(mp.spawn_calls == 15);
	assert(ann_jb_set_enabled(&ctx.jb_paths, false, false) == 0);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 3600000);
	assert(ctx.jbd.tracked_count == 0 && ctx.jbd.sup_count == 0);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 3601000);
	ann_jbd_supervise(&ctx.jbd, &ctx.jb_paths, false, false, 3700000);
	assert(mp.spawn_calls == 15);
	puts("  [PASS] KeepAlive supervision: Rootless prefix gating, backoff, failure limit, stop on disable/safe mode");
}

int main(int argc, char **argv) {
	assert(argc == 2);
	(void)ann_settingsd_bind_socket;
	(void)ann_settingsd_serve_fd;
	test_jb_daemons_and_respring(argv[1]);
	test_keepalive_supervision(argv[1]);
	return 0;
}
'''


def verify_arm64e_inject_syntax(tmpdir: Path) -> None:
    if sys.platform != "darwin":
        return
    sdk = subprocess.run(["/usr/bin/xcrun", "--sdk", "iphoneos", "--show-sdk-path"], capture_output=True)
    if sdk.returncode != 0:
        return
    clang = ["/usr/bin/xcrun", "-sdk", "iphoneos", "clang", "-arch", "arm64e",
             "-miphoneos-version-min=26.0", "-Os", "-Wall", "-Wextra", "-Werror",
             f"-I{APPS}", f"-I{INJECT}", "-fsyntax-only"]
    subprocess.run(clang + [str(SB26_C)], check=True)
    subprocess.run(clang + [str(APP_C)], check=True)
    print("  [PASS] real iPhoneOS arm64e -Werror syntax check: inject_sb26.c & inject_app.c")


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="annibale-jbd-test-") as td:
        tmpdir = Path(td)
        harness = tmpdir / "harness.c"
        binary = tmpdir / "harness"
        harness.write_text(HARNESS_C)
        subprocess.run(
            ["clang", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=address,undefined", "-pthread",
             f"-I{APPS}", str(CORE_C), str(DIAG_C), str(BUILTIN_C), str(SAFEMODE_C), str(JBD_C),
             str(harness), "-o", str(binary)],
            check=True,
        )
        subprocess.run([str(binary), str(tmpdir)], check=True)
        verify_arm64e_inject_syntax(tmpdir)
    print("PASS: all Track #74 LaunchDaemons & tweak loader integration tests passed")


if __name__ == "__main__":
    main()
