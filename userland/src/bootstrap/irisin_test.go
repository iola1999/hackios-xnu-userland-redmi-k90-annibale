// SPDX-License-Identifier: MIT
package main

import (
	"archive/zip"
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestIrisinServiceState(t *testing.T) {
	for _, layout := range []string{"Rootless", "RootHide"} {
		link := "1"
		if layout == "RootHide" {
			link = "0"
		}
		state := "OK\nsafemode_active=0\njb_present=1\njb_enabled=1\njb_conflict=0\njb_linked=" + link + "\njb_layout=" + layoutVersion[layout] + "END\n"
		if !allowIrisin(state, layout) {
			t.Fatal(layout)
		}
		for _, field := range []string{"safemode_active=0", "jb_present=1", "jb_enabled=1", "jb_conflict=0", "jb_linked=" + link, "jb_layout="} {
			if allowIrisin(strings.Replace(state, field, "", 1), layout) {
				t.Fatal("invalid state allowed", layout, field)
			}
		}
	}
}

func TestIrisinDistribution(t *testing.T) {
	inputs := os.Getenv("ANNIBALE_IRISIN_INPUTS")
	if runtime.GOOS == "ios" {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		inputs = filepath.Dir(exe)
	}
	if inputs == "" {
		t.Skip("set ANNIBALE_IRISIN_INPUTS for Irisin 5.2.2")
	}
	for _, layout := range []string{"RootHide", "Rootless"} {
		t.Run(layout, func(t *testing.T) {
			asset, err := irisinSource(layout)
			if err != nil {
				t.Fatal(err)
			}
			parent := fixtureRoot(t)
			inbox := t.TempDir()
			if err = os.Chmod(inbox, 0700); err != nil {
				t.Fatal(err)
			}
			src, err := os.ReadFile(filepath.Join(inputs, asset.Name))
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(inbox, asset.Name), src, 0600); err != nil {
				t.Fatal(err)
			}
			app := filepath.Join(t.TempDir(), "irisin.app")
			rhParent := t.TempDir()
			registered := false
			modifiedReg := 0
			in := installation{layout: layout, base: parent.Name(), prefix: filepath.Join(t.TempDir(), "jb"), inbox: inbox, roothideParent: rhParent, inboxUID: uint32(os.Geteuid())}
			in.run = func(cmd string, args ...string) ([]byte, error) {
				if cmd != appInstaller {
					t.Fatalf("unexpected execution %s", cmd)
				}
				switch args[0] {
				case "install":
					z, e := zip.OpenReader(args[2])
					if e != nil {
						return nil, e
					}
					defer z.Close()
					if _, e = fs.Stat(z, "Payload/irisin.app/irisin"); e != nil {
						return nil, e
					}
					if e = os.Mkdir(app, 0755); e != nil {
						return nil, e
					}
					registered = true
					if e = os.WriteFile(filepath.Join(app, "Info.plist"), []byte("<plist>SBAppUsesLocalNotifications</plist>"), 0644); e != nil {
						return nil, e
					}
					return nil, os.WriteFile(filepath.Join(app, "irisin"), []byte("trollstore-resigned"), 0755)
				case "modify-registration":
					if len(args) != 3 || args[1] != app || args[2] != "User" {
						t.Fatalf("unexpected modify-registration args: %v", args)
					}
					modifiedReg++
					return nil, nil
				case "list":
					if registered {
						return []byte("wiki.qaq.irisin\t" + app + "\n"), nil
					}
					return nil, nil
				case "remove":
					if args[1] != "wiki.qaq.irisin" {
						t.Fatal(args)
					}
					registered = false
					return nil, nil
				}
				t.Fatal(args)
				return nil, nil
			}
			if err = in.install(parent, "26.6.2"); err != nil {
				t.Fatal(err)
			}
			if modifiedReg != 1 {
				t.Fatalf("expected 1 modify-registration call, got %d", modifiedReg)
			}
			storeParent, dir, fullPath, got, ownedParent, e := in.activeStore(parent)
			if e != nil || got != layout || !registered {
				t.Fatal(got, e)
			}
			if ownedParent {
				defer storeParent.Close()
			}
			storeRoot, e := storeParent.OpenRoot(dir)
			if e != nil {
				t.Fatal(e)
			}
			defer storeRoot.Close()
			containerParent, e := os.OpenRoot(filepath.Dir(app))
			if e != nil {
				t.Fatal(e)
			}
			defer containerParent.Close()
			if !irisinBundleMatches(storeRoot, containerParent) {
				t.Fatal("registered container bundle does not match store Applications/irisin.app")
			}
			if layout == "RootHide" {
				if !isJBRootName(dir) || filepath.Dir(fullPath) != rhParent {
					t.Fatalf("unexpected RootHide root %q (%q)", dir, fullPath)
				}
				if gotLink, e := os.Readlink(filepath.Join(fullPath, "usr/bin/.jbroot")); e != nil || gotLink != "../../.jbroot" {
					t.Fatalf("usr/bin/.jbroot = %q (%v)", gotLink, e)
				}
				if gotLink, e := os.Readlink(filepath.Join(fullPath, "rootfs")); e != nil || gotLink != "/" {
					t.Fatalf("rootfs = %q (%v)", gotLink, e)
				}
				if _, e := os.Lstat(filepath.Join(fullPath, "Applications/irisin.app/.jbroot")); !errors.Is(e, fs.ErrNotExist) {
					t.Fatalf("Applications/irisin.app/.jbroot must not exist: %v", e)
				}
			}
			if _, e := os.Lstat(in.prefix); !errors.Is(e, fs.ErrNotExist) {
				t.Fatal("unexpected active prefix")
			}
			if err = in.install(parent, "26.6.2"); !errors.Is(err, fs.ErrExist) {
				t.Fatal("overwrote installation", err)
			}
			if err = in.unregister(storeParent, dir); err != nil || registered {
				t.Fatal("remove", err)
			}
			t.Logf("%s: verified %d bytes; extracted, packaged, checked ownership and removed test registration", layout, len(src))
		})
	}
}

func TestRootHideNameAndLinks(t *testing.T) {
	if !isJBRootName(".jbroot-000114514191980C") {
		t.Fatal("valid roothide name rejected")
	}
	for _, bad := range []string{
		".jbroot-0001145141919810",
		".jbroot-0000000000000000",
		".jbroot-000114514191980",
		".jbroot-+00114514191980C",
		"D1BE64F9-CCD1-415A-A55A-B693BEB15CFA",
	} {
		if isJBRootName(bad) {
			t.Fatalf("invalid roothide name accepted: %s", bad)
		}
	}
	for i := 0; i < 16; i++ {
		name, err := generateJBRootName()
		if err != nil || !isJBRootName(name) {
			t.Fatalf("generated invalid name %q (%v)", name, err)
		}
	}

	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	// Seed a nested Mach-O in usr/libexec/sudo and an app in Applications/Fila.app,
	// plus a non-Mach-O file in usr/share and a legacy /rootfs/dev link.
	for _, sub := range []string{"usr/libexec/sudo", "Applications/Fila.app", "usr/share/doc", "etc/ssh", "usr/sbin", "usr/bin"} {
		if err := root.MkdirAll(sub, 0755); err != nil {
			t.Fatal(err)
		}
	}
	var macho [4]byte
	binary.LittleEndian.PutUint32(macho[:], 0xFEEDFACF)
	for _, rel := range []string{"usr/libexec/sudo/libsudo_util.0.dylib", "Applications/Fila.app/Fila", "usr/sbin/pwd_mkdb", "usr/bin/ssh-keygen"} {
		if err := os.WriteFile(filepath.Join(dir, rel), macho[:], 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "usr/share/doc/readme.txt"), macho[:], 0644); err != nil {
		t.Fatal(err)
	}
	if err := root.Symlink("/rootfs/dev", "dev"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "etc/master.passwd"), []byte("root:*:0:0::0:0:System Administrator:/var/root:/bin/sh\n"), 0600); err != nil {
		t.Fatal(err)
	}

	var calls []string
	mockRun := func(cmd string, args ...string) ([]byte, error) {
		calls = append(calls, filepath.Base(cmd)+" "+strings.Join(args, " "))
		switch filepath.Base(cmd) {
		case "pwd_mkdb":
			_ = os.WriteFile(filepath.Join(dir, "etc/pwd.db"), []byte("db"), 0644)
			_ = os.WriteFile(filepath.Join(dir, "etc/spwd.db"), []byte("sdb"), 0600)
		case "ssh-keygen":
			for _, k := range []string{"etc/ssh/ssh_host_rsa_key", "etc/ssh/ssh_host_ecdsa_key", "etc/ssh/ssh_host_ed25519_key"} {
				_ = os.WriteFile(filepath.Join(dir, k), []byte("key"), 0600)
			}
		}
		return nil, nil
	}

	if err := repairRootHide(root, dir, mockRun); err != nil {
		t.Fatal(err)
	}
	wantLinks := map[string]string{
		".jbroot":                      ".",
		"bin/.jbroot":                  "../.jbroot",
		"usr/bin/.jbroot":              "../../.jbroot",
		"usr/lib/pam/.jbroot":          "../../../.jbroot",
		"usr/libexec/sudo/.jbroot":     "../../../.jbroot",
		"Applications/Fila.app/.jbroot": "../../.jbroot",
		"var/tmp":                      "../tmp",
		"dev":                          "/dev",
		"rootfs":                       "/",
	}
	for rel, want := range wantLinks {
		got, err := root.Readlink(rel)
		if err != nil || got != want {
			t.Fatalf("symlink %s = %q (%v), want %q", rel, got, err, want)
		}
	}
	if _, err := root.Lstat("usr/share/doc/.jbroot"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("usr/share should be skipped, got %v", err)
	}
	if len(calls) != 2 || calls[0] != "pwd_mkdb -p /etc/master.passwd" || calls[1] != "ssh-keygen -A" {
		t.Fatalf("unexpected base tool calls: %v", calls)
	}
	// Second run must be idempotent and skip pwd_mkdb / ssh-keygen.
	calls = nil
	if err := repairRootHide(root, dir, mockRun); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 {
		t.Fatalf("expected idempotent second repair, got calls %v", calls)
	}

	// Verify unregisterRootApps removes only apps inside the managed root.
	var removed []string
	err = unregisterRootApps("/private/var/containers/Bundle/Application/.jbroot-000114514191980C", func(cmd string, args ...string) ([]byte, error) {
		if args[0] == "list" {
			return []byte(
				"wiki.qaq.fila\t/var/containers/Bundle/Application/.jbroot-000114514191980C/Applications/Fila.app\n" +
					"wiki.qaq.ighostvt\t/private/var/containers/Bundle/Application/.jbroot-000114514191980C/Applications/iGhostVT.app\n" +
					"com.example.userapp\t/private/var/containers/Bundle/Application/D1BE64F9-CCD1-415A-A55A-B693BEB15CFA/User.app\n",
			), nil
		}
		if args[0] == "remove" {
			removed = append(removed, args[1])
		}
		return nil, nil
	})
	if err != nil || strings.Join(removed, ",") != "wiki.qaq.fila,wiki.qaq.ighostvt" {
		t.Fatalf("unregisterRootApps removed=%v err=%v", removed, err)
	}
}

func TestIrisinContainerSyncAndUpgrade(t *testing.T) {
	baseDir := t.TempDir()
	storePath := filepath.Join(baseDir, storeDir)
	for _, sub := range []string{
		"usr/bin", "usr/libexec",
		"Applications/irisin.app/Frameworks/WCDBSwift.framework",
		"Library/dpkg",
	} {
		if err := os.MkdirAll(filepath.Join(storePath, sub), 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(storePath, marker), []byte("2\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(storePath, statusFile), []byte("Package: wiki.qaq.irisin\nStatus: install ok installed\n\n"), 0644); err != nil {
		t.Fatal(err)
	}

	var macho532 [16]byte
	binary.LittleEndian.PutUint32(macho532[:4], 0xFEEDFACF)
	copy(macho532[4:], []byte("irisin-5.3.2"))
	for _, tool := range []string{"usr/libexec/irisind", "usr/libexec/irisin-install", "usr/bin/irisin-cli"} {
		if err := os.WriteFile(filepath.Join(storePath, tool), macho532[:], 0755); err != nil {
			t.Fatal(err)
		}
	}
	storeRoot, err := os.OpenRoot(storePath)
	if err != nil {
		t.Fatal(err)
	}
	defer storeRoot.Close()

	// Upgraded 5.3.2 tools fail checkPinnedTools (5.2.2 digest) and pass checkInstalledTools.
	if err := checkPinnedTools(storeRoot); err == nil {
		t.Fatal("upgraded binary unexpectedly passed pinned 5.2.2 digest check")
	}
	if err := checkInstalledTools(storeRoot); err != nil {
		t.Fatalf("upgraded Mach-O tool rejected: %v", err)
	}
	// Non-Mach-O replacement and group-writable permissions must be rejected.
	if err := os.WriteFile(filepath.Join(storePath, "usr/libexec/irisind"), []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := checkInstalledTools(storeRoot); err == nil {
		t.Fatal("non-Mach-O irisind accepted")
	}
	if err := os.WriteFile(filepath.Join(storePath, "usr/libexec/irisind"), macho532[:], 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(storePath, "usr/libexec/irisind"), 0775); err != nil {
		t.Fatal(err)
	}
	if err := checkInstalledTools(storeRoot); err == nil {
		t.Fatal("group-writable irisind accepted")
	}
	if err := os.Chmod(filepath.Join(storePath, "usr/libexec/irisind"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := checkInstalledTools(storeRoot); err != nil {
		t.Fatal(err)
	}

	// Populate store Applications/irisin.app (upgraded 5.3.2) plus stale RootHide .jbroot symlinks.
	if err := os.WriteFile(filepath.Join(storePath, "Applications/irisin.app/Info.plist"), []byte("<plist><string>5.3.2</string></plist>"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(storePath, "Applications/irisin.app/irisin"), macho532[:], 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(storePath, "Applications/irisin.app/Frameworks/WCDBSwift.framework/WCDBSwift"), macho532[:], 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../.jbroot", filepath.Join(storePath, "Applications/irisin.app/.jbroot")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../../.jbroot", filepath.Join(storePath, "Applications/irisin.app/Frameworks/WCDBSwift.framework/.jbroot")); err != nil {
		t.Fatal(err)
	}

	// Simulate broken v0.3.15 container bundle: TrollStore-patched Info.plist + re-signed 5.2.2 binary.
	containerUUID := t.TempDir()
	containerApp := filepath.Join(containerUUID, "irisin.app")
	if err := os.MkdirAll(containerApp, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(containerApp, "Info.plist"), []byte("<plist><key>SBAppUsesLocalNotifications</key><true/></plist>"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(containerApp, "irisin"), []byte("v0.3.15-trollstore-resigned-5.2.2"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(containerApp, "extra-stale-file"), []byte("stale"), 0644); err != nil {
		t.Fatal(err)
	}
	oldID, err := appIdentity(containerApp, "irisin")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(storePath, ".irisin-owner"), []byte(oldID), 0644); err != nil {
		t.Fatal(err)
	}

	registered := true
	modifyCalls := 0
	in := installation{
		layout: "Rootless",
		base:   baseDir,
		prefix: filepath.Join(t.TempDir(), "jb"),
		inbox:  t.TempDir(),
	}
	in.run = func(cmd string, args ...string) ([]byte, error) {
		if cmd != appInstaller {
			t.Fatalf("unexpected command %s", cmd)
		}
		switch args[0] {
		case "list":
			if registered {
				return []byte("wiki.qaq.irisin\t" + containerApp + "\n"), nil
			}
			return nil, nil
		case "modify-registration":
			if len(args) != 3 || args[1] != containerApp || args[2] != "User" {
				t.Fatalf("unexpected modify-registration %v", args)
			}
			modifyCalls++
			return nil, nil
		case "remove":
			if len(args) != 2 || args[1] != "wiki.qaq.irisin" {
				t.Fatalf("unexpected remove %v", args)
			}
			registered = false
			return nil, nil
		}
		t.Fatalf("unexpected args %v", args)
		return nil, nil
	}

	// Self-heal via sync-irisin dispatch.
	if err := in.dispatch("sync-irisin"); err != nil {
		t.Fatalf("sync-irisin failed: %v", err)
	}
	if modifyCalls != 1 {
		t.Fatalf("expected 1 modify-registration call, got %d", modifyCalls)
	}
	containerParent, err := os.OpenRoot(containerUUID)
	if err != nil {
		t.Fatal(err)
	}
	defer containerParent.Close()
	if !irisinBundleMatches(storeRoot, containerParent) {
		t.Fatal("healed container bundle does not match store Applications/irisin.app")
	}
	if _, err := os.Lstat(filepath.Join(containerApp, "extra-stale-file")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("extra stale file survived sync")
	}
	if _, err := os.Lstat(filepath.Join(storePath, "Applications/irisin.app/.jbroot")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("stale .jbroot symlink survived sync")
	}
	// Second sync-irisin must be an idempotent no-op with zero modify-registration calls.
	if err := in.dispatch("sync-irisin"); err != nil {
		t.Fatalf("second sync-irisin failed: %v", err)
	}
	if modifyCalls != 1 {
		t.Fatalf("expected no-op second sync, modifyCalls=%d", modifyCalls)
	}

	// Simulate in-app self-update (5.3.2 -> 5.3.3) updating both store and container, then WIPE_JB unregister.
	var macho533 [16]byte
	binary.LittleEndian.PutUint32(macho533[:4], 0xFEEDFACF)
	copy(macho533[4:], []byte("irisin-5.3.3"))
	if err := os.WriteFile(filepath.Join(storePath, "Applications/irisin.app/irisin"), macho533[:], 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(containerApp, "irisin"), macho533[:], 0755); err != nil {
		t.Fatal(err)
	}
	baseRoot, err := os.OpenRoot(baseDir)
	if err != nil {
		t.Fatal(err)
	}
	defer baseRoot.Close()
	if err := in.unregister(baseRoot, storeDir); err != nil || registered {
		t.Fatalf("in-app self-updated Irisin was not removed on unregister: err=%v registered=%v", err, registered)
	}

	// Independent user replacement matching neither .irisin-owner nor store must survive sync and unregister.
	registered = true
	if err := os.WriteFile(filepath.Join(containerApp, "irisin"), []byte("independent-user-build"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := in.dispatch("sync-irisin"); err != nil {
		t.Fatal(err)
	}
	if b, e := os.ReadFile(filepath.Join(containerApp, "irisin")); e != nil || string(b) != "independent-user-build" {
		t.Fatal("independent user app overwritten by sync-irisin")
	}
	if err := in.unregister(baseRoot, storeDir); err != nil || !registered {
		t.Fatalf("independent user app removed by unregister: err=%v registered=%v", err, registered)
	}
}

func TestIrisinDeviceState(t *testing.T) {
	if runtime.GOOS != "ios" {
		t.Skip("requires the device settings service")
	}
	state, err := settingsState()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(state, "OK\n") || !strings.HasSuffix(state, "\nEND\n") {
		t.Fatal("incomplete settings reply")
	}
	for _, line := range strings.Split(state, "\n") {
		if strings.HasPrefix(line, "jb_") || strings.HasPrefix(line, "safemode_active=") || strings.HasPrefix(line, "irisin_") {
			t.Log(line)
		}
	}
}
