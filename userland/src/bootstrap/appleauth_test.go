// SPDX-License-Identifier: MIT
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ulikunitz/xz"
)

type appleAuthTarEntry struct {
	name     string
	kind     byte
	mode     int64
	content  string
	linkname string
}

func appleAuthControl(version string) string {
	return "Package: " + appleAuthPackage + "\nVersion: " + version + "\nArchitecture: " + appleAuthArchitecture +
		"\nMaintainer: HackiOS\nDescription: Apple Auth compatibility package\n"
}

func appleAuthBaseEntries() []appleAuthTarEntry {
	return []appleAuthTarEntry{
		{name: "./var/", kind: tar.TypeDir, mode: 0755},
		{name: "./var/jb/", kind: tar.TypeDir, mode: 0755},
		{name: "./var/jb/Applications/", kind: tar.TypeDir, mode: 0755},
		{name: "./var/jb/Applications/AppleAuthImporter.app/", kind: tar.TypeDir, mode: 0755},
		{name: "./var/jb/Library/", kind: tar.TypeDir, mode: 0755},
		{name: "./var/jb/Library/LaunchDaemons/", kind: tar.TypeDir, mode: 0755},
		{name: "./var/jb/usr/", kind: tar.TypeDir, mode: 0755},
		{name: "./var/jb/usr/lib/", kind: tar.TypeDir, mode: 0755},
		{name: "./var/jb/usr/lib/TweakInject/", kind: tar.TypeDir, mode: 0755},
		{name: "./var/jb/usr/libexec/", kind: tar.TypeDir, mode: 0755},
		{name: "./var/jb/usr/libexec/idroid-anisetted", mode: 0755, content: "anisetted-v1"},
		{name: "./var/jb/usr/libexec/idroid-nacd", mode: 0755, content: "nacd-v1"},
		{name: "./var/jb/usr/lib/TweakInject/AuthCompat.plist", mode: 0644, content: "<plist/>"},
		{name: "./var/jb/Library/LaunchDaemons/com.annibale.appleauth.anisetted.plist", mode: 0644, content: "job"},
		{name: "./var/jb/Applications/AppleAuthImporter.app/Info.plist", mode: 0644, content: "app-info"},
	}
}

func appleAuthTar(t *testing.T, entries []appleAuthTarEntry, compression string) []byte {
	t.Helper()
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for _, e := range entries {
		kind := e.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Typeflag: kind, Mode: e.mode, Linkname: e.linkname}
		if kind == tar.TypeReg || kind == tar.TypeRegA {
			h.Size = int64(len(e.content))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size != 0 {
			if _, err := io.WriteString(tw, e.content); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	switch compression {
	case "gz":
		w := gzip.NewWriter(&out)
		if _, err := w.Write(raw.Bytes()); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	case "xz":
		w, err := xz.NewWriter(&out)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(raw.Bytes()); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("unknown compression")
	}
	return out.Bytes()
}

func appleAuthAr(t *testing.T, members [][2]interface{}) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteString("!<arch>\n")
	for _, m := range members {
		name, _ := m[0].(string)
		data, _ := m[1].([]byte)
		if len(name) > 16 {
			t.Fatal("ar name too long")
		}
		fmt.Fprintf(&buf, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", name, 0, 0, 0, "100644", len(data))
		buf.Write(data)
		if len(data)%2 == 1 {
			buf.WriteByte('\n')
		}
	}
	return buf.Bytes()
}

func buildAppleAuthDeb(t *testing.T, version, control string, entries []appleAuthTarEntry, compression string) ([]byte, appleAuthAsset, []byte) {
	t.Helper()
	if control == "" {
		control = appleAuthControl(version)
	}
	controlTar := appleAuthTar(t, []appleAuthTarEntry{
		{name: "./", kind: tar.TypeDir, mode: 0755},
		{name: "./control", mode: 0644, content: control},
	}, compression)
	dataTar := appleAuthTar(t, entries, compression)
	deb := appleAuthAr(t, [][2]interface{}{
		{"debian-binary", []byte("2.0\n")},
		{"control.tar." + compression, controlTar},
		{"data.tar." + compression, dataTar},
	})
	digest := sha256.Sum256(deb)
	asset := appleAuthAsset{
		Version:      version,
		Package:      appleAuthPackage,
		Architecture: appleAuthArchitecture,
		Name:         fmt.Sprintf("%s_%s_%s.deb", appleAuthPackage, version, appleAuthArchitecture),
		URL:          appleAuthReleaseBase + version + "/" + fmt.Sprintf("%s_%s_%s.deb", appleAuthPackage, version, appleAuthArchitecture),
		Size:         int64(len(deb)),
		SHA256:       hex.EncodeToString(digest[:]),
	}
	manifest, err := json.Marshal(asset)
	if err != nil {
		t.Fatal(err)
	}
	return deb, asset, manifest
}

type appleAuthTestEnv struct {
	in    installation
	base  string
	store string
	inbox string
}

func newAppleAuthTestEnv(t *testing.T) *appleAuthTestEnv {
	t.Helper()
	base := t.TempDir()
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(base, storeDir)
	if err := os.Mkdir(store, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(store, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store, marker), []byte(layoutVersion["Rootless"]), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(store, marker), 0644); err != nil {
		t.Fatal(err)
	}
	inbox := t.TempDir()
	if err := os.Chmod(inbox, 0700); err != nil {
		t.Fatal(err)
	}
	rh := t.TempDir()
	env := &appleAuthTestEnv{
		base: base, store: store, inbox: inbox,
	}
	env.in = installation{
		base: base, prefix: filepath.Join(t.TempDir(), "jb"), inbox: inbox,
		roothideParent: rh, inboxUID: uint32(os.Geteuid()),
	}
	return env
}

func (e *appleAuthTestEnv) stage(t *testing.T, deb, manifest []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(e.inbox, appleAuthStageName), deb, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(e.inbox, appleAuthStageName), 0600); err != nil {
		t.Fatal(err)
	}
	e.in.appleAuth = manifest
}

func (e *appleAuthTestEnv) writeStoreFile(t *testing.T, rel, content string, mode fs.FileMode) {
	t.Helper()
	full := filepath.Join(e.store, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(full, mode); err != nil {
		t.Fatal(err)
	}
}

func (e *appleAuthTestEnv) readStoreFile(t *testing.T, rel string) (string, fs.FileMode) {
	t.Helper()
	full := filepath.Join(e.store, rel)
	data, err := os.ReadFile(full)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Lstat(full)
	if err != nil {
		t.Fatal(err)
	}
	return string(data), st.Mode().Perm()
}

func captureAppleAuthStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	runErr := fn()
	os.Stdout = old
	w.Close()
	out, readErr := io.ReadAll(r)
	r.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	return string(out), runErr
}

func TestAppleAuthManifest(t *testing.T) {
	asset, err := parseAppleAuthManifest(appleAuthManifest)
	if err != nil {
		t.Fatal(err)
	}
	if asset.Version != "0.7.0-k90.4" || asset.Package != appleAuthPackage ||
		asset.Architecture != appleAuthArchitecture ||
		asset.Name != "com.annibale.appleauth_0.7.0-k90.4_iphoneos-arm64.deb" ||
		asset.URL != "https://github.com/iola1999/hackios-redmi-k90-iauth/releases/download/v0.7.0-k90.4/com.annibale.appleauth_0.7.0-k90.4_iphoneos-arm64.deb" ||
		asset.Size != 2451098 || asset.SHA256 != "f1c148d05066eaf5bdf6e629fa55f79dc35bade2f4ee9eaaf6034f0088f40181" {
		t.Fatalf("unexpected embedded Apple Auth manifest: %+v", asset)
	}
	valid := appleAuthAsset{
		Version: "0.7.0-k90.3", Package: appleAuthPackage, Architecture: appleAuthArchitecture,
		Name: "com.annibale.appleauth_0.7.0-k90.3_iphoneos-arm64.deb",
		URL:  "https://github.com/iola1999/hackios-redmi-k90-iauth/releases/download/v0.7.0-k90.3/com.annibale.appleauth_0.7.0-k90.3_iphoneos-arm64.deb",
		Size: 1234, SHA256: strings.Repeat("a", 64),
	}
	if _, err := parseAppleAuthManifest(mustAppleAuthJSON(t, valid)); err != nil {
		t.Fatal(err)
	}
	asMap := func() map[string]any {
		var m map[string]any
		if err := json.Unmarshal(mustAppleAuthJSON(t, valid), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	bad := map[string]func() []byte{}
	bad["missing"] = func() []byte {
		m := asMap()
		delete(m, "package")
		b, _ := json.Marshal(m)
		return b
	}
	bad["unknown"] = func() []byte {
		m := asMap()
		m["extra"] = 1
		b, _ := json.Marshal(m)
		return b
	}
	bad["trailing"] = func() []byte {
		return append(mustAppleAuthJSON(t, valid), []byte("{}")...)
	}
	modify := func(mut func(*appleAuthAsset)) func() []byte {
		return func() []byte {
			a := valid
			mut(&a)
			return mustAppleAuthJSON(t, a)
		}
	}
	bad["version"] = modify(func(a *appleAuthAsset) { a.Version = "v0.7.0-k90.3" })
	bad["version-dotdot"] = modify(func(a *appleAuthAsset) { a.Version = "0.7..1" })
	bad["package"] = modify(func(a *appleAuthAsset) { a.Package = "com.example.other" })
	bad["arch"] = modify(func(a *appleAuthAsset) { a.Architecture = "iphoneos-arm64e" })
	bad["name"] = modify(func(a *appleAuthAsset) { a.Name = "other.deb" })
	bad["url"] = modify(func(a *appleAuthAsset) { a.URL = "https://example.invalid/appleauth.deb" })
	bad["size-zero"] = modify(func(a *appleAuthAsset) { a.Size = 0 })
	bad["size-large"] = modify(func(a *appleAuthAsset) { a.Size = maxBytes + 1 })
	bad["sha-upper"] = modify(func(a *appleAuthAsset) { a.SHA256 = strings.Repeat("A", 64) })
	bad["sha-short"] = modify(func(a *appleAuthAsset) { a.SHA256 = "abcd" })
	for name, build := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := parseAppleAuthManifest(build()); err == nil {
				t.Fatal("invalid manifest accepted")
			}
		})
	}
}

func mustAppleAuthJSON(t *testing.T, asset appleAuthAsset) []byte {
	t.Helper()
	b, err := json.Marshal(asset)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAppleAuthInstallUpgradeRemove(t *testing.T) {
	env := newAppleAuthTestEnv(t)
	env.writeStoreFile(t, "usr/bin/other", "keep", 0755)
	env.writeStoreFile(t, "usr/libexec/other-helper", "keep-helper", 0755)
	env.writeStoreFile(t, "usr/lib/TweakInject/Other.plist", "keep-tweak", 0644)
	env.writeStoreFile(t, "Library/LaunchDaemons/other.plist", "keep-job", 0644)
	env.writeStoreFile(t, "Applications/Other.app/Info.plist", "keep-app", 0644)

	deb, _, manifest := buildAppleAuthDeb(t, "0.7.0-k90.3", "", appleAuthBaseEntries(), "gz")
	env.stage(t, deb, manifest)
	out, err := captureAppleAuthStdout(t, func() error { return env.in.dispatch("install-apple-auth") })
	if err != nil || out != "OK version=0.7.0-k90.3\n" {
		t.Fatalf("install: stdout=%q err=%v", out, err)
	}
	for rel, want := range map[string]struct {
		content string
		mode    fs.FileMode
	}{
		"usr/libexec/idroid-anisetted":                                 {"anisetted-v1", 0755},
		"usr/libexec/idroid-nacd":                                      {"nacd-v1", 0755},
		"usr/lib/TweakInject/AuthCompat.plist":                         {"<plist/>", 0644},
		"Library/LaunchDaemons/com.annibale.appleauth.anisetted.plist": {"job", 0644},
		"Applications/AppleAuthImporter.app/Info.plist":                {"app-info", 0644},
	} {
		content, mode := env.readStoreFile(t, rel)
		if content != want.content || mode != want.mode {
			t.Fatalf("%s = %q (%v), want %q (%v)", rel, content, mode, want.content, want.mode)
		}
	}
	for _, rel := range []string{"Applications/AppleAuthImporter.app", "usr/lib/TweakInject", "usr/libexec", "Library/LaunchDaemons"} {
		st, err := os.Lstat(filepath.Join(env.store, rel))
		if err != nil || !st.IsDir() || st.Mode().Perm() != 0755 {
			t.Fatalf("directory %s: %v %v", rel, st, err)
		}
	}
	version, _ := env.readStoreFile(t, appleAuthVersion)
	if version != "0.7.0-k90.3\n" {
		t.Fatalf("version file = %q", version)
	}
	record, _ := env.readStoreFile(t, appleAuthRecord)
	if !strings.Contains(record, "package="+appleAuthPackage+"\n") ||
		!strings.Contains(record, "version=0.7.0-k90.3\n") || !strings.Contains(record, "date=") {
		t.Fatalf("record = %q", record)
	}
	filesList, _ := env.readStoreFile(t, appleAuthFiles)
	if rels, err := parseAppleAuthFiles([]byte(filesList)); err != nil || len(rels) == 0 {
		t.Fatalf("files.list: %v %v", rels, err)
	}
	for rel, want := range map[string]string{
		"usr/bin/other": "keep", "usr/libexec/other-helper": "keep-helper",
		"usr/lib/TweakInject/Other.plist":   "keep-tweak",
		"Library/LaunchDaemons/other.plist": "keep-job",
		"Applications/Other.app/Info.plist": "keep-app",
	} {
		if got, _ := env.readStoreFile(t, rel); got != want {
			t.Fatalf("unrelated %s changed: %q", rel, got)
		}
	}
	if _, err := os.Lstat(filepath.Join(env.store, appleAuthStageDir)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("staging directory survived install")
	}

	// Upgrade overwrites target files and state, keeping unrelated files.
	entries := appleAuthBaseEntries()
	for i := range entries {
		if entries[i].name == "./var/jb/usr/libexec/idroid-anisetted" {
			entries[i].content = "anisetted-v2"
		}
	}
	entries = append(entries, appleAuthTarEntry{name: "./var/jb/usr/libexec/idroid-selftest", mode: 0755, content: "selftest-v2"})
	deb2, _, manifest2 := buildAppleAuthDeb(t, "0.7.0-k90.3", "", entries, "gz")
	env.stage(t, deb2, manifest2)
	out, err = captureAppleAuthStdout(t, func() error { return env.in.dispatch("install-apple-auth") })
	if err != nil || out != "OK version=0.7.0-k90.3\n" {
		t.Fatalf("upgrade: stdout=%q err=%v", out, err)
	}
	if got, mode := env.readStoreFile(t, "usr/libexec/idroid-anisetted"); got != "anisetted-v2" || mode != 0755 {
		t.Fatalf("upgraded binary = %q (%v)", got, mode)
	}
	if got, _ := env.readStoreFile(t, "usr/libexec/idroid-selftest"); got != "selftest-v2" {
		t.Fatalf("new file = %q", got)
	}
	if version, _ := env.readStoreFile(t, appleAuthVersion); version != "0.7.0-k90.3\n" {
		t.Fatalf("upgraded version file = %q", version)
	}
	if got, _ := env.readStoreFile(t, "usr/bin/other"); got != "keep" {
		t.Fatal("upgrade removed unrelated file")
	}

	// Remove deletes only recorded entries and state; repeat is idempotent.
	out, err = captureAppleAuthStdout(t, func() error { return env.in.dispatch("remove-apple-auth") })
	if err != nil || out != "OK\n" {
		t.Fatalf("remove: stdout=%q err=%v", out, err)
	}
	for _, rel := range []string{
		"usr/libexec/idroid-anisetted", "usr/libexec/idroid-nacd", "usr/libexec/idroid-selftest",
		"usr/lib/TweakInject/AuthCompat.plist", "Library/LaunchDaemons/com.annibale.appleauth.anisetted.plist",
		"Applications/AppleAuthImporter.app", appleAuthStateDir,
	} {
		if _, err := os.Lstat(filepath.Join(env.store, rel)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s survived remove: %v", rel, err)
		}
	}
	for rel, want := range map[string]string{
		"usr/bin/other": "keep", "usr/libexec/other-helper": "keep-helper",
		"usr/lib/TweakInject/Other.plist":   "keep-tweak",
		"Library/LaunchDaemons/other.plist": "keep-job",
		"Applications/Other.app/Info.plist": "keep-app",
	} {
		if got, _ := env.readStoreFile(t, rel); got != want {
			t.Fatalf("unrelated %s changed: %q", rel, got)
		}
	}
	out, err = captureAppleAuthStdout(t, func() error { return env.in.dispatch("remove-apple-auth") })
	if err != nil || out != "OK\n" {
		t.Fatalf("repeat remove: stdout=%q err=%v", out, err)
	}
}

func TestAppleAuthXZPackage(t *testing.T) {
	env := newAppleAuthTestEnv(t)
	deb, _, manifest := buildAppleAuthDeb(t, "0.7.0-k90.3", "", appleAuthBaseEntries(), "xz")
	env.stage(t, deb, manifest)
	if version, err := env.in.appleAuthInstall(); err != nil || version != "0.7.0-k90.3" {
		t.Fatalf("xz install: %q %v", version, err)
	}
	if got, _ := env.readStoreFile(t, "usr/libexec/idroid-nacd"); got != "nacd-v1" {
		t.Fatalf("xz payload = %q", got)
	}
	if err := env.in.appleAuthRemove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(env.store, appleAuthStateDir)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("state survived xz remove")
	}
}

func TestAppleAuthDistribution(t *testing.T) {
	inputs := os.Getenv("ANNIBALE_APPLEAUTH_INPUTS")
	if inputs == "" {
		t.Skip("set ANNIBALE_APPLEAUTH_INPUTS for the released Apple Auth deb")
	}
	asset, err := parseAppleAuthManifest(appleAuthManifest)
	if err != nil {
		t.Fatal(err)
	}
	deb, err := os.ReadFile(filepath.Join(inputs, asset.Name))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(deb)
	if int64(len(deb)) != asset.Size || hex.EncodeToString(digest[:]) != asset.SHA256 {
		t.Fatal("embedded Apple Auth manifest does not match the release deb")
	}
	env := newAppleAuthTestEnv(t)
	env.stage(t, deb, appleAuthManifest)
	if version, err := env.in.appleAuthInstall(); err != nil || version != "0.7.0-k90.4" {
		t.Fatalf("distribution install: %q %v", version, err)
	}
	for _, rel := range []string{
		"usr/libexec/idroid-anisetted", "usr/libexec/idroid-nacd", "usr/libexec/idroid-fairplayd",
		"usr/libexec/idroid-auth-selftest", "usr/lib/TweakInject/AuthCompat.dylib",
		"usr/lib/TweakInject/AuthCompat.plist",
		"Library/LaunchDaemons/com.annibale.appleauth.anisetted.plist",
		"Applications/AppleAuthImporter.app/AppleAuthImporter",
		"Applications/AppleAuthImporter.app/_CodeSignature/CodeResources",
	} {
		st, err := os.Lstat(filepath.Join(env.store, rel))
		if err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
			t.Fatalf("missing installed %s: %v %v", rel, st, err)
		}
	}
	if got, mode := env.readStoreFile(t, "usr/libexec/idroid-anisetted"); len(got) == 0 || mode != 0755 {
		t.Fatalf("anisetted mode %v", mode)
	}
	if err := env.in.appleAuthRemove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(env.store, appleAuthStateDir)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("state survived distribution remove")
	}
	if _, err := os.Lstat(filepath.Join(env.store, "Applications/AppleAuthImporter.app")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("app survived distribution remove")
	}
}

func TestAppleAuthRejectsStagedFile(t *testing.T) {
	deb, asset, manifest := buildAppleAuthDeb(t, "0.7.0-k90.3", "", appleAuthBaseEntries(), "gz")
	tests := map[string]func(t *testing.T, env *appleAuthTestEnv, asset appleAuthAsset){
		"checksum": func(t *testing.T, env *appleAuthTestEnv, asset appleAuthAsset) {
			bad := asset
			bad.SHA256 = strings.Repeat("0", 64)
			env.stage(t, deb, mustAppleAuthJSON(t, bad))
		},
		"size": func(t *testing.T, env *appleAuthTestEnv, asset appleAuthAsset) {
			bad := asset
			bad.Size++
			env.stage(t, deb, mustAppleAuthJSON(t, bad))
		},
		"owner": func(t *testing.T, env *appleAuthTestEnv, asset appleAuthAsset) {
			env.stage(t, deb, manifest)
			env.in.inboxUID = uint32(os.Geteuid()) + 1
		},
		"mode": func(t *testing.T, env *appleAuthTestEnv, asset appleAuthAsset) {
			env.stage(t, deb, manifest)
			if err := os.Chmod(filepath.Join(env.inbox, appleAuthStageName), 0644); err != nil {
				t.Fatal(err)
			}
		},
		"symlink": func(t *testing.T, env *appleAuthTestEnv, asset appleAuthAsset) {
			elsewhere := filepath.Join(t.TempDir(), "real.deb")
			if err := os.WriteFile(elsewhere, deb, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(elsewhere, filepath.Join(env.inbox, appleAuthStageName)); err != nil {
				t.Fatal(err)
			}
			env.in.appleAuth = manifest
		},
		"missing": func(t *testing.T, env *appleAuthTestEnv, asset appleAuthAsset) {
			env.in.appleAuth = manifest
		},
	}
	for name, setup := range tests {
		t.Run(name, func(t *testing.T) {
			env := newAppleAuthTestEnv(t)
			setup(t, env, asset)
			if _, err := env.in.appleAuthInstall(); err == nil {
				t.Fatal("unsafe staged file accepted")
			}
			if _, err := os.Lstat(filepath.Join(env.store, appleAuthStateDir)); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("state created for rejected input")
			}
			if _, err := os.Lstat(filepath.Join(env.store, "usr/libexec/idroid-anisetted")); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("payload created for rejected input")
			}
		})
	}
}

func TestAppleAuthRejectsMetadata(t *testing.T) {
	for name, control := range map[string]string{
		"package":   "Package: com.example.other\nVersion: 0.7.0-k90.3\nArchitecture: iphoneos-arm64\n",
		"arch":      "Package: com.annibale.appleauth\nVersion: 0.7.0-k90.3\nArchitecture: iphoneos-arm64e\n",
		"version":   "Package: com.annibale.appleauth\nVersion: 0.7.0-k90.0\nArchitecture: iphoneos-arm64\n",
		"duplicate": "Package: com.annibale.appleauth\nVersion: 0.7.0-k90.3\nVersion: 0.7.0-k90.3\nArchitecture: iphoneos-arm64\n",
	} {
		t.Run(name, func(t *testing.T) {
			env := newAppleAuthTestEnv(t)
			deb, _, manifest := buildAppleAuthDeb(t, "0.7.0-k90.3", control, appleAuthBaseEntries(), "gz")
			env.stage(t, deb, manifest)
			if _, err := env.in.appleAuthInstall(); err == nil {
				t.Fatal("wrong package metadata accepted")
			}
			if _, err := os.Lstat(filepath.Join(env.store, appleAuthStateDir)); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("state created for wrong metadata")
			}
		})
	}
}

func TestAppleAuthRejectsUnsafeArchive(t *testing.T) {
	tests := map[string][]appleAuthTarEntry{
		"traversal": {
			{name: "./var/", kind: tar.TypeDir, mode: 0755},
			{name: "./var/jb/", kind: tar.TypeDir, mode: 0755},
			{name: "./var/jb/../escape", mode: 0644, content: "bad"},
		},
		"absolute": {
			{name: "./var/", kind: tar.TypeDir, mode: 0755},
			{name: "./var/jb/", kind: tar.TypeDir, mode: 0755},
			{name: "/var/jb/usr/escape", mode: 0644, content: "bad"},
		},
		"outside-prefix": {
			{name: "./usr/escape", mode: 0644, content: "bad"},
		},
		"duplicate": {
			{name: "./var/", kind: tar.TypeDir, mode: 0755},
			{name: "./var/jb/", kind: tar.TypeDir, mode: 0755},
			{name: "./var/jb/usr/", kind: tar.TypeDir, mode: 0755},
			{name: "./var/jb/usr/dup", mode: 0644, content: "one"},
			{name: "./var/jb/usr/dup", mode: 0644, content: "two"},
		},
		"symlink": {
			{name: "./var/", kind: tar.TypeDir, mode: 0755},
			{name: "./var/jb/", kind: tar.TypeDir, mode: 0755},
			{name: "./var/jb/usr/", kind: tar.TypeDir, mode: 0755},
			{name: "./var/jb/usr/escape", kind: tar.TypeSymlink, mode: 0777, linkname: "/etc/hosts"},
		},
		"hardlink": {
			{name: "./var/", kind: tar.TypeDir, mode: 0755},
			{name: "./var/jb/", kind: tar.TypeDir, mode: 0755},
			{name: "./var/jb/usr/", kind: tar.TypeDir, mode: 0755},
			{name: "./var/jb/usr/escape", kind: tar.TypeLink, mode: 0755, linkname: "/etc/hosts"},
		},
		"device": {
			{name: "./var/", kind: tar.TypeDir, mode: 0755},
			{name: "./var/jb/", kind: tar.TypeDir, mode: 0755},
			{name: "./var/jb/usr/", kind: tar.TypeDir, mode: 0755},
			{name: "./var/jb/usr/dev", kind: tar.TypeChar, mode: 0600},
		},
		"state-path": {
			{name: "./var/", kind: tar.TypeDir, mode: 0755},
			{name: "./var/jb/", kind: tar.TypeDir, mode: 0755},
			{name: "./var/jb/var/", kind: tar.TypeDir, mode: 0755},
			{name: "./var/jb/var/db/", kind: tar.TypeDir, mode: 0755},
			{name: "./var/jb/var/db/annibale-appleauth/", kind: tar.TypeDir, mode: 0755},
			{name: "./var/jb/var/db/annibale-appleauth/version", mode: 0644, content: "bad\n"},
		},
	}
	for name, entries := range tests {
		t.Run(name, func(t *testing.T) {
			env := newAppleAuthTestEnv(t)
			deb, _, manifest := buildAppleAuthDeb(t, "0.7.0-k90.3", "", entries, "gz")
			env.stage(t, deb, manifest)
			if _, err := env.in.appleAuthInstall(); err == nil {
				t.Fatal("unsafe archive accepted")
			}
			for _, rel := range []string{appleAuthStateDir, "usr/escape", "usr/dup", "usr/dev", "usr/libexec/tool"} {
				if _, err := os.Lstat(filepath.Join(env.store, rel)); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("unsafe path created: %s", rel)
				}
			}
			if _, err := os.Lstat(filepath.Join(env.base, "escape")); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("path escaped installation base")
			}
		})
	}
}

func TestAppleAuthImplicitDirectories(t *testing.T) {
	env := newAppleAuthTestEnv(t)
	entries := []appleAuthTarEntry{
		{name: "./var/", kind: tar.TypeDir, mode: 0755},
		{name: "./var/jb/", kind: tar.TypeDir, mode: 0755},
		{name: "./var/jb/usr/libexec/tool", mode: 0755, content: "x"},
	}
	deb, _, manifest := buildAppleAuthDeb(t, "0.7.0-k90.3", "", entries, "gz")
	env.stage(t, deb, manifest)
	if _, err := env.in.appleAuthInstall(); err != nil {
		t.Fatal(err)
	}
	if got, mode := env.readStoreFile(t, "usr/libexec/tool"); got != "x" || mode != 0755 {
		t.Fatalf("tool = %q (%v)", got, mode)
	}
	if err := env.in.appleAuthRemove(); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"usr/libexec/tool", "usr/libexec", "usr", appleAuthStateDir} {
		if _, err := os.Lstat(filepath.Join(env.store, rel)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s survived remove: %v", rel, err)
		}
	}
}

func TestAppleAuthStoreRequirements(t *testing.T) {
	deb, _, manifest := buildAppleAuthDeb(t, "0.7.0-k90.3", "", appleAuthBaseEntries(), "gz")

	t.Run("roothide", func(t *testing.T) {
		base := t.TempDir()
		if err := os.Chmod(base, 0700); err != nil {
			t.Fatal(err)
		}
		rh := t.TempDir()
		jb := filepath.Join(rh, ".jbroot-000114514191980C")
		if err := os.Mkdir(jb, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(jb, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(jb, marker), []byte(layoutVersion["RootHide"]), 0644); err != nil {
			t.Fatal(err)
		}
		inbox := t.TempDir()
		if err := os.Chmod(inbox, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(inbox, appleAuthStageName), deb, 0600); err != nil {
			t.Fatal(err)
		}
		in := installation{base: base, inbox: inbox, roothideParent: rh, inboxUID: uint32(os.Geteuid()), appleAuth: manifest}
		if _, err := in.appleAuthInstall(); err == nil || !strings.Contains(err.Error(), "Rootless store") {
			t.Fatalf("RootHide install accepted: %v", err)
		}
		if err := in.appleAuthRemove(); err == nil || !strings.Contains(err.Error(), "Rootless store") {
			t.Fatalf("RootHide remove accepted: %v", err)
		}
		entries, err := os.ReadDir(jb)
		if err != nil || len(entries) != 1 || entries[0].Name() != marker {
			t.Fatalf("RootHide root changed: %v %v", entries, err)
		}
	})

	t.Run("missing-store", func(t *testing.T) {
		base := t.TempDir()
		if err := os.Chmod(base, 0700); err != nil {
			t.Fatal(err)
		}
		inbox := t.TempDir()
		if err := os.Chmod(inbox, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(inbox, appleAuthStageName), deb, 0600); err != nil {
			t.Fatal(err)
		}
		in := installation{base: base, inbox: inbox, roothideParent: t.TempDir(), inboxUID: uint32(os.Geteuid()), appleAuth: manifest}
		if _, err := in.appleAuthInstall(); err == nil || !strings.Contains(err.Error(), "Rootless store") {
			t.Fatalf("missing store accepted: %v", err)
		}
		if err := in.appleAuthRemove(); err != nil {
			t.Fatalf("remove without store: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(base, storeDir)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("remove created a store")
		}
		missing := installation{base: filepath.Join(t.TempDir(), "absent"), inbox: inbox, roothideParent: t.TempDir(), inboxUID: uint32(os.Geteuid())}
		if err := missing.appleAuthRemove(); err != nil {
			t.Fatalf("remove without base: %v", err)
		}
	})

	t.Run("untrusted-store", func(t *testing.T) {
		env := newAppleAuthTestEnv(t)
		env.stage(t, deb, manifest)
		if err := os.Chmod(env.store, 0777); err != nil {
			t.Fatal(err)
		}
		if _, err := env.in.appleAuthInstall(); err == nil {
			t.Fatal("untrusted store accepted")
		}
		if err := env.in.appleAuthRemove(); err == nil {
			t.Fatal("untrusted store removed")
		}
	})
}

func TestAppleAuthRejectsStoreSymlinks(t *testing.T) {
	deb, _, manifest := buildAppleAuthDeb(t, "0.7.0-k90.3", "", appleAuthBaseEntries(), "gz")
	t.Run("parent", func(t *testing.T) {
		env := newAppleAuthTestEnv(t)
		if err := os.Mkdir(filepath.Join(env.store, "usr"), 0755); err != nil {
			t.Fatal(err)
		}
		outside := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(env.store, "usr/libexec")); err != nil {
			t.Fatal(err)
		}
		env.stage(t, deb, manifest)
		if _, err := env.in.appleAuthInstall(); err == nil {
			t.Fatal("symlinked store parent accepted")
		}
		entries, err := os.ReadDir(outside)
		if err != nil || len(entries) != 0 {
			t.Fatalf("outside directory changed: %v %v", entries, err)
		}
		if _, err := os.Lstat(filepath.Join(env.store, appleAuthStateDir)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("state created through symlink parent")
		}
	})
	t.Run("target", func(t *testing.T) {
		env := newAppleAuthTestEnv(t)
		outside := filepath.Join(t.TempDir(), "secret")
		if err := os.WriteFile(outside, []byte("secret"), 0644); err != nil {
			t.Fatal(err)
		}
		for _, dir := range []string{"usr", "usr/libexec"} {
			if err := os.Mkdir(filepath.Join(env.store, dir), 0755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(outside, filepath.Join(env.store, "usr/libexec/idroid-anisetted")); err != nil {
			t.Fatal(err)
		}
		env.stage(t, deb, manifest)
		if _, err := env.in.appleAuthInstall(); err == nil {
			t.Fatal("symlinked target accepted")
		}
		if data, err := os.ReadFile(outside); err != nil || string(data) != "secret" {
			t.Fatalf("outside file changed: %q %v", data, err)
		}
		if _, err := os.Lstat(filepath.Join(env.store, appleAuthStateDir)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("state created over symlinked target")
		}
	})
}

func TestAppleAuthRemoveSafety(t *testing.T) {
	t.Run("tampered-list", func(t *testing.T) {
		env := newAppleAuthTestEnv(t)
		deb, _, manifest := buildAppleAuthDeb(t, "0.7.0-k90.3", "", appleAuthBaseEntries(), "gz")
		env.stage(t, deb, manifest)
		if _, err := env.in.appleAuthInstall(); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(env.base, "outside")
		if err := os.WriteFile(outside, []byte("keep"), 0644); err != nil {
			t.Fatal(err)
		}
		listPath := filepath.Join(env.store, appleAuthFiles)
		data, err := os.ReadFile(listPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(listPath, append(data, []byte("../outside\n")...), 0644); err != nil {
			t.Fatal(err)
		}
		if err := env.in.appleAuthRemove(); err == nil {
			t.Fatal("tampered files.list accepted")
		}
		if _, err := os.Lstat(filepath.Join(env.store, "usr/libexec/idroid-anisetted")); err != nil {
			t.Fatal("tampered list partially removed payload")
		}
		if data, err := os.ReadFile(outside); err != nil || string(data) != "keep" {
			t.Fatalf("outside file changed: %q %v", data, err)
		}
	})
	t.Run("replaced-by-symlink", func(t *testing.T) {
		env := newAppleAuthTestEnv(t)
		deb, _, manifest := buildAppleAuthDeb(t, "0.7.0-k90.3", "", appleAuthBaseEntries(), "gz")
		env.stage(t, deb, manifest)
		if _, err := env.in.appleAuthInstall(); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(t.TempDir(), "secret")
		if err := os.WriteFile(outside, []byte("secret"), 0644); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(env.store, "usr/libexec/idroid-anisetted")
		if err := os.Remove(target); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, target); err != nil {
			t.Fatal(err)
		}
		if err := env.in.appleAuthRemove(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("recorded symlink survived remove")
		}
		if data, err := os.ReadFile(outside); err != nil || string(data) != "secret" {
			t.Fatalf("symlink target changed: %q %v", data, err)
		}
	})
}
