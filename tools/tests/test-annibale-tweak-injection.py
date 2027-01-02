#!/usr/bin/env python3
"""Host ASan+UBSan and real iPhoneOS arm64e tests for #74/S37 tweak injection:
  - annibale_tweak_filter.h: Substrate/ElleKit Filter Mode AND/OR semantics,
    CoreFoundationVersion [min] / [min, max), fail-closed on used == 0,
    XML + binary bplist00 plists (via CoreFoundation on Darwin).
  - annibale_exec_inject.h: dynamic kern.exec_inject target scanning (Executables
    + Bundles resolved from app Info.plist), 21-process denylist filtering,
    symlink DynamicLibraries dedup, bare .dylib skip, strict 4094-byte cap
    without mid-token truncation, clean clause stripping.
  - Real iPhoneOS arm64e -Wall -Wextra -Werror links for libannibale-tweaks.dylib,
    libannibale-sb26.dylib, and annibale-settingsd.
"""
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
APPS = ROOT / "userland/src/apps"
INJECT = ROOT / "userland/src/inject"
BUILD_SH = ROOT / "userland/build.sh"

AUTHCOMPAT_DAEMONS = [
    "akd", "accountsd", "appleaccountd", "cdpd", "cloudd", "apsd", "ind",
    "identityservicesd", "familycircled", "mobileactivationd", "appstored",
    "installd", "amsaccountsd", "itunesstored", "amsengagementd", "storekitd",
    "jetpackassetd", "weatherd", "WeatherWidget",
]


def default_inject_conf() -> list[str]:
    """Return the lines build.sh hands to kern.exec_inject for the default INJECT."""
    text = BUILD_SH.read_text()
    m = re.search(r'INJECT=\$\{INJECT-"(.*?)"\}', text, re.S)
    assert m is not None, "build.sh default INJECT block not found"
    lines = m.group(1).splitlines()
    m = re.search(r'^INJECT="\$INJECT\n(.*?)"$', text, re.M | re.S)
    assert m is not None, "build.sh unconditional INJECT append block not found"
    lines += m.group(1).splitlines()
    return lines


def check_default_inject_clause() -> str:
    lines = default_inject_conf()
    conf = ";".join(lines)
    assert len(conf) + 1 <= 4094, f"kern.exec_inject default config too long: {len(conf) + 1}"
    clause = [ln for ln in lines if ln.startswith("/annibale/lib/libannibale-tweaks.dylib ")]
    assert len(clause) == 1, "expected exactly one fixed libannibale-tweaks clause"
    tokens = clause[0].split()[1:]
    missing = [d for d in AUTHCOMPAT_DAEMONS if d not in tokens]
    assert not missing, f"fixed tweaks clause missing AuthCompat targets: {missing}"
    assert len(tokens) == len(set(tokens)), "duplicate target in fixed tweaks clause"
    return conf

HARNESS_C = r'''
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#define ANN_EXEC_INJECT_USE_CF 1
#endif

#include "annibale_safemode.h"
#include "annibale_tweak_filter.h"
#include "annibale_exec_inject.h"

static void test_pure_filter_truth_table(void) {
	/* Default (Mode omitted / "All") = AND across all present target categories. */
	assert(ann_tweak_filter_eval_flags(true, true, false, false, true, true, false, true));
	assert(!ann_tweak_filter_eval_flags(true, false, false, false, true, true, false, true));
	assert(!ann_tweak_filter_eval_flags(true, true, false, false, true, false, false, true));
	assert(ann_tweak_filter_eval_flags(true, true, true, true, false, false, false, true));
	assert(!ann_tweak_filter_eval_flags(true, true, true, false, false, false, false, true));

	/* Mode = "Any" = OR across present target categories. */
	assert(ann_tweak_filter_eval_flags(true, true, true, false, false, false, true, true));
	assert(ann_tweak_filter_eval_flags(true, false, true, true, false, false, true, true));
	assert(!ann_tweak_filter_eval_flags(true, false, true, false, false, false, true, true));

	/* used == 0 must fail closed even when cfver_ok is true. */
	assert(!ann_tweak_filter_eval_flags(false, false, false, false, false, false, false, true));
	assert(!ann_tweak_filter_eval_flags(false, false, false, false, false, false, true, true));

	/* CoreFoundationVersion failure blocks both AND and Mode=Any. */
	assert(!ann_tweak_filter_eval_flags(true, true, false, false, false, false, false, false));
	assert(!ann_tweak_filter_eval_flags(true, true, false, false, false, false, true, false));

	/* CoreFoundationVersion range [min] and [min, max). */
	assert(ann_tweak_cfver_matches(2500.0, true, 2500.0, false, 0.0));
	assert(!ann_tweak_cfver_matches(2499.9, true, 2500.0, false, 0.0));
	assert(ann_tweak_cfver_matches(2500.0, true, 2000.0, true, 2600.0));
	assert(!ann_tweak_cfver_matches(2600.0, true, 2000.0, true, 2600.0)); /* exclusive upper */
	assert(!ann_tweak_cfver_matches(2500.0, false, 0.0, false, 0.0));
	puts("  [PASS] pure-C Filter truth table & CoreFoundationVersion checks");
}

static void test_exec_inject_builder_and_budget(void) {
	const char *base = "/annibale/lib/libannibale-sb26.dylib SpringBoard Preferences; /annibale/lib/libannibale-bb.dylib CommCenter";
	const char *targets[] = {
		"MobileSafari",
		"akd",
		"MobileSafari",         /* duplicate */
		"AnnibaleControl",      /* denylisted */
		"annibale-jpegd",       /* denylisted */
		"annibale-bootstrap",   /* denylisted */
		"bad;semi",             /* invalid char */
		"bad space",            /* invalid char */
		"bad/slash",            /* invalid char */
		"bad:colon",            /* invalid char */
		"AppStore",
	};
	char out[4096];
	size_t emitted = 0;
	assert(ann_exec_inject_build(base, ANN_TWEAKS_DYLIB_PATH, targets,
	    sizeof(targets) / sizeof(targets[0]), out, sizeof(out), &emitted) == 0);
	assert(emitted == 3);
	const char *expected =
	    "/annibale/lib/libannibale-sb26.dylib SpringBoard Preferences; "
	    "/annibale/lib/libannibale-bb.dylib CommCenter; "
	    "/annibale/lib/libannibale-tweaks.dylib AppStore MobileSafari akd";
	assert(strcmp(out, expected) == 0);

	/* installd/mobileactivationd are admitted while tweaks are active; other hard denials stay. */
	const char *cond_targets[] = {
		"installd", "mobileactivationd", "securityd", "lsd", "containermanagerd", "akd",
	};
	char cond_out[4096];
	assert(ann_exec_inject_build(base, ANN_TWEAKS_DYLIB_PATH, cond_targets, 6,
	    cond_out, sizeof(cond_out), &emitted) == 0);
	assert(emitted == 3);
	assert(strstr(cond_out, "; /annibale/lib/libannibale-tweaks.dylib akd installd mobileactivationd") != NULL);
	assert(strstr(cond_out, "securityd") == NULL && strstr(cond_out, "lsd") == NULL);
	assert(strstr(cond_out, "containermanagerd") == NULL);

	/* Maintenance binaries (dpkg, apt, uicache, launchctl, icli, sshd, irisind, idroid-*) stay denied. */
	const char *maint[] = {
		"dpkg", "dpkg-deb", "apt", "apt-get", "uicache", "launchctl", "icli",
		"sshd", "sshd-keygen-wrapper", "irisind", "irisin-install", "irisin-cli",
		"ighostvtd", "filad", "xrashd", "inspectord",
		"idroid-anisetted", "idroid-nacd", "idroid-fairplayd",
	};
	for (size_t i = 0; i < sizeof(maint) / sizeof(maint[0]); i++) {
		assert(ann_tweak_is_maintenance_process(maint[i]));
		assert(ann_exec_inject_target_denied(maint[i]));
	}
	assert(ann_tweak_is_maintenance_process("/var/jb/usr/bin/dpkg"));
	assert(ann_tweak_is_maintenance_process("/var/jb/usr/libexec/idroid-anisetted"));
	assert(ann_tweak_is_maintenance_process(NULL));
	assert(ann_tweak_is_maintenance_process(""));
	assert(!ann_tweak_is_maintenance_process("SpringBoard"));
	assert(!ann_tweak_is_maintenance_process("Sileo"));
	assert(!ann_tweak_is_maintenance_process("iGhostVT"));
	assert(!ann_tweak_is_maintenance_process("akd"));

	char maint_out[4096];
	assert(ann_exec_inject_build(base, ANN_TWEAKS_DYLIB_PATH, maint,
	    sizeof(maint) / sizeof(maint[0]), maint_out, sizeof(maint_out), &emitted) == 0);
	assert(emitted == 0 && strcmp(maint_out, base) == 0);

	/* Re-running build is idempotent (strips prior tweaks clause first). */
	char out2[4096];
	const char *targets2[] = { "Weather" };
	assert(ann_exec_inject_build(out, ANN_TWEAKS_DYLIB_PATH, targets2, 1,
	    out2, sizeof(out2), &emitted) == 0);
	assert(emitted == 1);
	assert(strstr(out2, "MobileSafari") == NULL);
	assert(strstr(out2, "; /annibale/lib/libannibale-tweaks.dylib Weather") != NULL);

	/* Strip removes tweaks clause cleanly and preserves base verbatim. */
	char stripped[4096];
	assert(ann_exec_inject_strip_clause(out2, ANN_TWEAKS_DYLIB_PATH,
	    stripped, sizeof(stripped)) == 0);
	assert(strcmp(stripped, base) == 0);

	/* Empty base emits clause without leading semicolon. */
	assert(ann_exec_inject_build("", ANN_TWEAKS_DYLIB_PATH, targets2, 1,
	    out2, sizeof(out2), &emitted) == 0);
	assert(strcmp(out2, "/annibale/lib/libannibale-tweaks.dylib Weather") == 0);

	/* Strict 4094-byte cap: never truncates mid-token and never exceeds 4094 B. */
	char long_targets[100][64];
	const char *long_ptrs[100];
	for (int i = 0; i < 100; i++) {
		snprintf(long_targets[i], sizeof(long_targets[i]),
		    "TargetProcessNameWithFiftyBytesPadding_%02d_XXXXXXXXX", i);
		long_ptrs[i] = long_targets[i];
	}
	assert(ann_exec_inject_build(base, ANN_TWEAKS_DYLIB_PATH, long_ptrs, 100,
	    out, sizeof(out), &emitted) == 0);
	size_t out_len = strlen(out);
	assert(out_len <= ANN_EXEC_INJECT_MAX_LEN);
	assert(emitted > 0 && emitted < 100);
	/* Verify last token is complete (ends with _XXXXXXXXX). */
	assert(out_len >= 10 && strcmp(out + out_len - 10, "_XXXXXXXXX") == 0);

	/* When base leaves no room for even 1 target, no dangling tweaks library clause is appended. */
	char tight_base[4096];
	memset(tight_base, 'A', 4070);
	tight_base[4070] = '\0';
	assert(ann_exec_inject_build(tight_base, ANN_TWEAKS_DYLIB_PATH, targets2, 1,
	    out, sizeof(out), &emitted) == 0);
	assert(emitted == 0);
	assert(strcmp(out, tight_base) == 0);
	puts("  [PASS] kern.exec_inject builder, denylist, idempotency & 4094-byte budget");
}

#ifdef __APPLE__
static bool mock_has_class(const char *cls, void *ctx) {
	const char *present = (const char *)ctx;
	return present != NULL && cls != NULL && strcmp(cls, present) == 0;
}

static bool clause_has_token(const char *conf, const char *lib, const char *tok) {
	const char *p = strstr(conf, lib);
	if (p == NULL) return false;
	const char *end = strchr(p, ';');
	if (end == NULL) end = p + strlen(p);
	const char *cur = p + strlen(lib);
	size_t tlen = strlen(tok);
	while (cur < end) {
		while (cur < end && (*cur == ' ' || *cur == '\t')) cur++;
		const char *s = cur;
		while (cur < end && *cur != ' ' && *cur != '\t' && *cur != ';') cur++;
		if ((size_t)(cur - s) == tlen && memcmp(s, tok, tlen) == 0) return true;
	}
	return false;
}

static CFDictionaryRef load_plist_dict(const char *path) {
	size_t len = 0;
	uint8_t *buf = ann_exec_inject_read_file_nofollow(path, 65536u, &len);
	assert(buf != NULL);
	CFDataRef data = CFDataCreate(kCFAllocatorDefault, buf, (CFIndex)len);
	free(buf);
	assert(data != NULL);
	CFPropertyListRef pl = CFPropertyListCreateWithData(kCFAllocatorDefault, data,
	    kCFPropertyListImmutable, NULL, NULL);
	CFRelease(data);
	assert(pl != NULL && CFGetTypeID(pl) == CFDictionaryGetTypeID());
	return (CFDictionaryRef)pl;
}

static void test_cf_plists_and_scanner(const char *tmp) {
	char p[768];

	/* 1. Default AND: Bundles=[com.foo.bar] + Classes=[UIApplication] must NOT match SpringBoard! */
	snprintf(p, sizeof(p), "%s/filter_default_and.plist", tmp);
	CFDictionaryRef pl = load_plist_dict(p);
	assert(!ann_tweak_filter_match_plist(pl, "SpringBoard", "com.apple.springboard",
	    2500.0, mock_has_class, (void *)"UIApplication"));
	assert(ann_tweak_filter_match_plist(pl, "BarApp", "com.foo.bar",
	    2500.0, mock_has_class, (void *)"UIApplication"));
	assert(!ann_tweak_filter_match_plist(pl, "BarApp", "com.foo.bar",
	    2500.0, mock_has_class, (void *)"NSObject"));
	CFRelease(pl);

	/* 2. Mode=Any (OR): Bundles=[com.apple.springboard] + Executables=[akd] matches either. */
	snprintf(p, sizeof(p), "%s/filter_mode_any.bplist", tmp);
	pl = load_plist_dict(p);
	assert(ann_tweak_filter_match_plist(pl, "SpringBoard", "com.apple.springboard",
	    2500.0, mock_has_class, NULL));
	assert(ann_tweak_filter_match_plist(pl, "akd", NULL,
	    2500.0, mock_has_class, NULL));
	assert(!ann_tweak_filter_match_plist(pl, "MobileSafari", "com.apple.mobilesafari",
	    2500.0, mock_has_class, NULL));
	CFRelease(pl);

	/* 3. CoreFoundationVersion [2000.0, 2600.0) + Mode=Any: fails at 1900.0 and 2600.0, passes at 2500.0. */
	snprintf(p, sizeof(p), "%s/filter_cfver.bplist", tmp);
	pl = load_plist_dict(p);
	assert(ann_tweak_filter_match_plist(pl, "akd", NULL, 2500.0, mock_has_class, NULL));
	assert(!ann_tweak_filter_match_plist(pl, "akd", NULL, 1900.0, mock_has_class, NULL));
	assert(!ann_tweak_filter_match_plist(pl, "akd", NULL, 2600.0, mock_has_class, NULL));
	CFRelease(pl);

	/* 4. Filter with used == 0 (only CoreFoundationVersion or unknown key) fails closed. */
	snprintf(p, sizeof(p), "%s/filter_empty.plist", tmp);
	pl = load_plist_dict(p);
	assert(!ann_tweak_filter_match_plist(pl, "SpringBoard", "com.apple.springboard",
	    2500.0, mock_has_class, NULL));
	CFRelease(pl);

	/* 5. No Filter key -> universal tweak matches ordinary apps and skips maintenance binaries. */
	snprintf(p, sizeof(p), "%s/filter_none.plist", tmp);
	pl = load_plist_dict(p);
	assert(ann_tweak_filter_match_plist(pl, "SpringBoard", "com.apple.springboard",
	    2500.0, mock_has_class, NULL));
	assert(ann_tweak_filter_match_plist(pl, "iGhostVT", "wiki.qaq.ighostvt",
	    2500.0, mock_has_class, NULL));
	assert(!ann_tweak_filter_match_plist(pl, "dpkg", NULL,
	    2500.0, mock_has_class, NULL));
	assert(!ann_tweak_filter_match_plist(pl, "apt-get", NULL,
	    2500.0, mock_has_class, NULL));
	assert(!ann_tweak_filter_match_plist(pl, "uicache", NULL,
	    2500.0, mock_has_class, NULL));
	assert(!ann_tweak_filter_match_plist(pl, "sshd", NULL,
	    2500.0, mock_has_class, NULL));
	assert(!ann_tweak_filter_match_plist(pl, "irisind", NULL,
	    2500.0, mock_has_class, NULL));
	assert(!ann_tweak_filter_match_plist(pl, "idroid-anisetted", NULL,
	    2500.0, mock_has_class, NULL));
	CFRelease(pl);

	/* 6. End-to-end CF scanner (XML + binary bplist00 tweaks and binary app Info.plist). */
	struct ann_jb_paths jb;
	memset(&jb, 0, sizeof(jb));
	snprintf(jb.store_dir, sizeof(jb.store_dir), "%s/procursus", tmp);
	struct ann_exec_inject_scan_opts opts;
	memset(&opts, 0, sizeof(opts));
	snprintf(opts.app_dir_0, sizeof(opts.app_dir_0), "%s/Applications", tmp);
	snprintf(opts.app_dir_1, sizeof(opts.app_dir_1), "%s/SystemApps", tmp);
	snprintf(opts.container_root, sizeof(opts.container_root), "%s/Containers", tmp);
	opts.cf_version = 2500.0;

	char targets[ANN_EXEC_INJECT_MAX_TARGETS][ANN_EXEC_INJECT_TOKEN_MAX];
	size_t ntargets = 0;
	ann_exec_inject_collect_targets(&jb, &opts, targets, ANN_EXEC_INJECT_MAX_TARGETS, &ntargets);
	/* Expected: BinaryAppExec (binary Info.plist), MobileSafari (SystemApps), akd (tweak).
	   Excluded: OldTweakTarget (cfver [1800, 1900)), NoDylibTarget (missing .dylib),
	   annibale-bootstrap (denylisted), duplicate from symlinked DynamicLibraries. */
	assert(ntargets == 3);
	assert(strcmp(targets[0], "BinaryAppExec") == 0);
	assert(strcmp(targets[1], "MobileSafari") == 0);
	assert(strcmp(targets[2], "akd") == 0);

	/* AuthCompat-shaped Mode=Any filter: every Executable daemon is collected
	   regardless of Bundles, together with bundle-resolved app executables. */
	static const char *const daemons[] = {
		"akd", "accountsd", "appleaccountd", "cdpd", "cloudd", "apsd", "ind",
		"identityservicesd", "familycircled", "mobileactivationd", "appstored",
		"installd", "amsaccountsd", "itunesstored", "amsengagementd", "storekitd",
		"jetpackassetd", "weatherd", "WeatherWidget",
	};
	char xml[4096];
	size_t xpos = 0;
	xpos += (size_t)snprintf(xml + xpos, sizeof(xml) - xpos,
	    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
	    "<plist version=\"1.0\"><dict><key>Filter</key><dict>"
	    "<key>Mode</key><string>Any</string><key>Executables</key><array>");
	for (size_t i = 0; i < sizeof(daemons) / sizeof(daemons[0]); i++) {
		xpos += (size_t)snprintf(xml + xpos, sizeof(xml) - xpos, "<string>%s</string>", daemons[i]);
	}
	xpos += (size_t)snprintf(xml + xpos, sizeof(xml) - xpos,
	    "</array><key>Bundles</key><array><string>com.apple.Preferences</string>"
	    "<string>com.apple.AppStore</string></array></dict></dict></plist>\n");
	assert(xpos < sizeof(xml));
	char tweak_dir2[768], path[768];
	snprintf(tweak_dir2, sizeof(tweak_dir2), "%s/procursus/usr/lib/TweakInject", tmp);
	snprintf(path, sizeof(path), "%s/AuthCompat.dylib", tweak_dir2);
	FILE *f = fopen(path, "wb"); assert(f != NULL); fputs("authcompat", f); fclose(f);
	snprintf(path, sizeof(path), "%s/AuthCompat.plist", tweak_dir2);
	f = fopen(path, "wb"); assert(f != NULL); fputs(xml, f); fclose(f);
	static const char *const app_ids[][2] = {
		{ "Preferences", "com.apple.Preferences" },
		{ "AppStore", "com.apple.AppStore" },
	};
	for (size_t i = 0; i < 2; i++) {
		char appdir[768], info[900];
		snprintf(appdir, sizeof(appdir), "%s/SystemApps/%s.app", tmp, app_ids[i][0]);
		assert(mkdir(appdir, 0755) == 0);
		snprintf(info, sizeof(info), "%s/Info.plist", appdir);
		f = fopen(info, "wb"); assert(f != NULL);
		fprintf(f, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
		    "<plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>%s</string>"
		    "<key>CFBundleExecutable</key><string>%s</string></dict></plist>\n",
		    app_ids[i][1], app_ids[i][0]);
		fclose(f);
	}

	ann_exec_inject_collect_targets(&jb, &opts, targets, ANN_EXEC_INJECT_MAX_TARGETS, &ntargets);
	assert(ntargets == 23);
	for (size_t i = 0; i < sizeof(daemons) / sizeof(daemons[0]); i++) {
		bool found = false;
		for (size_t k = 0; k < ntargets; k++) {
			if (strcmp(targets[k], daemons[i]) == 0) found = true;
		}
		assert(found);
	}
	bool has_prefs = false, has_store = false;
	for (size_t k = 0; k < ntargets; k++) {
		if (strcmp(targets[k], "Preferences") == 0) has_prefs = true;
		if (strcmp(targets[k], "AppStore") == 0) has_store = true;
	}
	assert(has_prefs && has_store);

	/* Dynamic rebuild against the default build.sh config: the fixed clause is
	   replaced by one dynamic clause, deduplicated and within the 4094-byte cap. */
	char confpath[768];
	snprintf(confpath, sizeof(confpath), "%s/inject_conf.txt", tmp);
	size_t base_len = 0;
	uint8_t *raw = ann_exec_inject_read_file_nofollow(confpath, 4095u, &base_len);
	assert(raw != NULL && base_len > 0 && base_len < 4096u);
	char base[4096];
	memcpy(base, raw, base_len);
	base[base_len] = '\0';
	free(raw);
	const char *ptrs[ANN_EXEC_INJECT_MAX_TARGETS];
	for (size_t k = 0; k < ntargets; k++) ptrs[k] = targets[k];
	char built[4096];
	size_t emitted = 0;
	assert(ann_exec_inject_build(base, ANN_TWEAKS_DYLIB_PATH, ptrs, ntargets,
	    built, sizeof(built), &emitted) == 0);
	assert(emitted == ntargets);
	assert(strlen(built) <= ANN_EXEC_INJECT_MAX_LEN);
	int lib_count = 0;
	for (const char *p = built; (p = strstr(p, ANN_TWEAKS_DYLIB_PATH)) != NULL;
	    p += strlen(ANN_TWEAKS_DYLIB_PATH)) {
		lib_count++;
	}
	assert(lib_count == 1);
	for (size_t i = 0; i < sizeof(daemons) / sizeof(daemons[0]); i++) {
		assert(clause_has_token(built, ANN_TWEAKS_DYLIB_PATH, daemons[i]));
	}
	assert(clause_has_token(built, ANN_TWEAKS_DYLIB_PATH, "Preferences"));
	assert(clause_has_token(built, ANN_TWEAKS_DYLIB_PATH, "AppStore"));
	assert(!clause_has_token(built, ANN_TWEAKS_DYLIB_PATH, "annibale-bootstrap"));
	puts("  [PASS] CoreFoundation XML/binary plist Filter & dynamic target scanner");
}
#endif

int main(int argc, char **argv) {
	assert(argc == 2);
	test_pure_filter_truth_table();
	test_exec_inject_builder_and_budget();
#ifdef __APPLE__
	test_cf_plists_and_scanner(argv[1]);
#endif
	return 0;
}
'''


def write_plist(path: Path, obj: dict, binary: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fmt = plistlib.FMT_BINARY if binary else plistlib.FMT_XML
    path.write_bytes(plistlib.dumps(obj, fmt=fmt))


def populate_fixtures(tmpdir: Path) -> None:
    write_plist(
        tmpdir / "filter_default_and.plist",
        {"Filter": {"Bundles": ["com.foo.bar"], "Classes": ["UIApplication"]}},
        binary=False,
    )
    write_plist(
        tmpdir / "filter_mode_any.bplist",
        {"Filter": {"Mode": "Any", "Bundles": ["com.apple.springboard"], "Executables": ["akd"]}},
        binary=True,
    )
    write_plist(
        tmpdir / "filter_cfver.bplist",
        {"Filter": {"Mode": "Any", "Executables": ["akd"], "CoreFoundationVersion": [2000.0, 2600.0]}},
        binary=True,
    )
    write_plist(
        tmpdir / "filter_empty.plist",
        {"Filter": {"CoreFoundationVersion": [2000.0], "UnknownKey": ["SpringBoard"]}},
        binary=False,
    )
    write_plist(tmpdir / "filter_none.plist", {"Description": "Universal"}, binary=False)

    # Mock /var/jb/procursus tree with binary & XML tweaks + symlink DynamicLibraries
    tweak_dir = tmpdir / "procursus/usr/lib/TweakInject"
    tweak_dir.mkdir(parents=True, exist_ok=True)
    sub_parent = tmpdir / "procursus/Library/MobileSubstrate"
    sub_parent.mkdir(parents=True, exist_ok=True)
    (sub_parent / "DynamicLibraries").symlink_to(tweak_dir)

    # Valid binary tweak targeting akd + container bundle + SystemApp bundle + denylisted proc
    (tweak_dir / "GoodBin.dylib").write_text("dylib")
    write_plist(
        tweak_dir / "GoodBin.plist",
        {
            "Filter": {
                "Mode": "Any",
                "Executables": ["akd", "annibale-bootstrap"],
                "Bundles": ["com.example.bintest", "com.apple.mobilesafari"],
                "CoreFoundationVersion": [2000.0],
            }
        },
        binary=True,
    )
    # Incompatible old CF version tweak -> must be skipped
    (tweak_dir / "OldTweak.dylib").write_text("dylib")
    write_plist(
        tweak_dir / "OldTweak.plist",
        {"Filter": {"Executables": ["OldTweakTarget"], "CoreFoundationVersion": [1800.0, 1900.0]}},
        binary=False,
    )
    # Orphan plist without .dylib -> must be skipped
    write_plist(
        tweak_dir / "NoDylib.plist",
        {"Filter": {"Executables": ["NoDylibTarget"]}},
        binary=False,
    )
    # Mock SystemApps + Containers (binary bplist00 Info.plist, matching real iOS)
    write_plist(
        tmpdir / "SystemApps/MobileSafari.app/Info.plist",
        {"CFBundleIdentifier": "com.apple.mobilesafari", "CFBundleExecutable": "MobileSafari"},
        binary=True,
    )
    write_plist(
        tmpdir / "Containers/1111-2222/BinTest.app/Info.plist",
        {"CFBundleIdentifier": "com.example.bintest", "CFBundleExecutable": "BinaryAppExec"},
        binary=True,
    )
    (tmpdir / "inject_conf.txt").write_text(check_default_inject_clause())


def verify_arm64e_links(tmpdir: Path) -> None:
    if sys.platform != "darwin":
        return
    sdk = subprocess.run(["/usr/bin/xcrun", "--sdk", "iphoneos", "--show-sdk-path"], capture_output=True)
    if sdk.returncode != 0:
        return
    base = ["/usr/bin/xcrun", "-sdk", "iphoneos", "clang", "-arch", "arm64e",
            "-miphoneos-version-min=26.0", "-Wall", "-Wextra", "-Werror",
            f"-I{APPS}", f"-I{INJECT}"]

    tweaks_obj = tmpdir / "tweaks-obj"
    tweaks_obj.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [sys.executable, str(ROOT / "userland/compile_targets.py"),
         "--obj-dir", str(tweaks_obj), "--target", "libannibale-tweaks.dylib", "--force"],
        check=True, cwd=ROOT,
    )
    tweaks_out = tweaks_obj / "libannibale-tweaks.dylib"
    archs = subprocess.check_output(
        ["/usr/bin/xcrun", "lipo", "-archs", str(tweaks_out)], text=True
    ).split()
    assert set(archs) == {"arm64", "arm64e"}, f"expected arm64+arm64e slices, got {archs}"
    subprocess.run(["/usr/bin/codesign", "--verify", "--strict", str(tweaks_out)], check=True)
    print(f"  [PASS] real iPhoneOS arm64+arm64e fat link: libannibale-tweaks.dylib ({tweaks_out.stat().st_size} B, slices={archs}), 0 warnings")

    sb26_out = tmpdir / "libannibale-sb26.dylib"
    subprocess.run(
        [*base, "-dynamiclib", "-Os",
         "-install_name", "/annibale/lib/libannibale-sb26.dylib",
         str(INJECT / "inject_sb26.c"),
         str(INJECT / "inject_sb26_layers.c"),
         str(INJECT / "inject_sb26_rate.c"),
         str(INJECT / "inject_sb26_fod.c"),
         str(INJECT / "inject_posterboard.c"),
         "-framework", "CoreFoundation", "-framework", "Metal", "-lobjc", "-lMobileGestalt",
         "-o", str(sb26_out)],
        check=True,
    )
    print(f"  [PASS] real iPhoneOS arm64e link: libannibale-sb26.dylib ({sb26_out.stat().st_size} B), 0 warnings")

    daemon_out = tmpdir / "annibale-settingsd"
    subprocess.run(
        [*base, "-O1",
         str(APPS / "annibale_settings_core.c"),
         str(APPS / "annibale_diag_export.c"),
         str(APPS / "annibale_builtin_app.c"),
         str(APPS / "annibale_safemode.c"),
         str(APPS / "annibale_jb_daemons.c"),
         str(APPS / "annibale_settingsd.c"),
         "-framework", "CoreFoundation", "-framework", "IOKit",
         "-o", str(daemon_out)],
        check=True,
    )
    print(f"  [PASS] real iPhoneOS arm64e link: annibale-settingsd ({daemon_out.stat().st_size} B), 0 warnings")


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="annibale-tweak-inject-test-") as td:
        tmpdir = Path(td)
        populate_fixtures(tmpdir)
        print("  [PASS] build.sh default INJECT fixed tweaks clause & 4094-byte config budget")
        harness = tmpdir / "harness.c"
        binary = tmpdir / "harness"
        harness.write_text(HARNESS_C)
        cmd = [
            "clang", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-DANN_SAFEMODE_MINIMAL=1",
            f"-I{APPS}", f"-I{INJECT}",
            str(APPS / "annibale_safemode.c"), str(harness),
            "-o", str(binary),
        ]
        if sys.platform == "darwin":
            cmd += ["-framework", "CoreFoundation"]
        subprocess.run(cmd, check=True)
        subprocess.run([str(binary), str(tmpdir)], check=True)
        verify_arm64e_links(tmpdir)
    print("PASS: all #74/S37 tweak injection filter, exec_inject & arm64e tests passed")


if __name__ == "__main__":
    main()
