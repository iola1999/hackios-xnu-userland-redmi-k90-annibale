// SPDX-License-Identifier: MIT
package main

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
)

//go:embed irisin.json
var irisinManifest []byte

// Version 1 belongs to the original Procursus/Sileo installation.
var layoutVersion = map[string]string{"": "1\n", "Rootless": "2\n", "RootHide": "3\n"}

func installedLayout(parent *os.Root, dir string) (string, error) {
	b, err := parent.ReadFile(dir + "/" + marker)
	if err != nil {
		return "", err
	}
	for layout, v := range layoutVersion {
		if string(b) == v {
			return layout, nil
		}
	}
	return "", fs.ErrExist
}

type irisinAsset struct {
	source
	Architecture string
	Version      string
}

func irisinSource(layout string) (irisinAsset, error) {
	var m struct {
		Version            string
		RootHide, Rootless irisinAsset
	}
	if err := json.Unmarshal(irisinManifest, &m); err != nil {
		return irisinAsset{}, err
	}
	s, arch := m.RootHide, "iphoneos-arm64e"
	if layout == "Rootless" {
		s, arch = m.Rootless, "iphoneos-arm64"
	} else if layout != "RootHide" {
		return irisinAsset{}, errors.New("unknown layout")
	}
	if s.Architecture != arch || s.Size <= 0 || s.Size > 64<<20 || m.Version == "" || strings.Trim(m.Version, ".0123456789") != "" {
		return irisinAsset{}, errors.New("invalid Irisin manifest")
	}
	s.Version = m.Version
	s.Name = "wiki.qaq.irisin_" + s.Version + "_" + arch + ".deb"
	return s, nil
}

func (in installation) verifiedIrisin() ([]byte, error) {
	s, err := irisinSource(in.layout)
	if err != nil {
		return nil, err
	}
	files, err := verifySources(in.inbox, in.inboxUID, []source{s.source})
	if err != nil {
		return nil, err
	}
	return files[0], nil
}

// These three executables are identical in the two pinned release archives.
var irisinExecutables = map[string]string{
	"usr/libexec/irisind":        "4403aa0b505b0e590e50df1748f268a54958a8f7ea9e06c1056204e0112f496e",
	"usr/libexec/irisin-install": "da879a31aabf44cb7109bf98daef38b29966065d3732259ed5625bd17f34d5da",
	"usr/bin/irisin-cli":         "7dcf970225632d376fe0056160b2c7adf5f3ac12406f3ff4a7819be03c01de4c",
}

const pinnedIrisinAppSHA256 = "9ea2d4b5c9b97fc9c919d01aef72f653980767c93d4447291ed50bbc106ad3e8"

func checkToolDirs(root *os.Root) error {
	for _, name := range []string{".", "usr", "usr/bin", "usr/libexec"} {
		st, e := root.Lstat(name)
		if e != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
			return errors.New("untrusted tool directory")
		}
	}
	return nil
}

func checkPinnedTools(root *os.Root) error {
	if err := checkToolDirs(root); err != nil {
		return err
	}
	for name, expected := range irisinExecutables {
		st, e := root.Lstat(name)
		if e != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > 32<<20 || st.Mode().Perm()&0122 != 0100 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || st.Sys().(*syscall.Stat_t).Nlink != 1 {
			return fmt.Errorf("invalid tool %s", name)
		}
		data, e := root.ReadFile(name)
		if e != nil {
			return e
		}
		digest := sha256.Sum256(data)
		if hex.EncodeToString(digest[:]) != expected {
			return errors.New("unexpected Irisin tool digest")
		}
	}
	return nil
}

// Runtime verification for serve-irisin, owngoal, and sync-irisin allows APT
// upgrades of wiki.qaq.irisin while enforcing root ownership, go-w permissions,
// single-link regular files, and valid Mach-O headers inside the managed store.
func checkInstalledTools(root *os.Root) error {
	if err := checkToolDirs(root); err != nil {
		return err
	}
	for name := range irisinExecutables {
		st, e := root.Lstat(name)
		if e != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > 32<<20 ||
			st.Mode().Perm()&0122 != 0100 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() ||
			st.Sys().(*syscall.Stat_t).Nlink != 1 || !isMachOFile(root, name) {
			return fmt.Errorf("invalid tool %s", name)
		}
	}
	return nil
}

func writeAtomic(root *os.Root, name, content string) error {
	tmp := name + ".new"
	_ = root.Remove(tmp)
	if err := writeNew(root, tmp, content); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	if err := root.Rename(tmp, name); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	return nil
}

func appIdentityAndBinSHA(app, executable string) (identity, binSHA string, err error) {
	f, err := os.OpenFile(filepath.Join(app, executable), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() == 0 || st.Size() > 64<<20 {
		return "", "", errors.New("invalid installed app")
	}
	idHash := sha256.New()
	binHash := sha256.New()
	_, _ = io.WriteString(idHash, app+"\n")
	if _, err = io.CopyN(io.MultiWriter(idHash, binHash), f, st.Size()); err != nil {
		return "", "", err
	}
	return hex.EncodeToString(idHash.Sum(nil)), hex.EncodeToString(binHash.Sum(nil)), nil
}

func storeAppIdentity(store *os.Root, containerApp, relExec string) (string, error) {
	f, err := store.OpenFile(relExec, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() == 0 || st.Size() > 64<<20 {
		return "", errors.New("invalid store app")
	}
	h := sha256.New()
	_, _ = io.WriteString(h, containerApp+"\n")
	if _, err = io.CopyN(h, f, st.Size()); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func irisinOwnedByStore(store *os.Root, ownerRecord, containerApp string) (bool, string, error) {
	curID, curBinSHA, err := appIdentityAndBinSHA(containerApp, "irisin")
	if err != nil {
		return false, "", err
	}
	if ownerRecord == curID || curBinSHA == pinnedIrisinAppSHA256 {
		return true, curID, nil
	}
	if store != nil {
		if storeID, err := storeAppIdentity(store, containerApp, "Applications/irisin.app/irisin"); err == nil && curID == storeID {
			return true, curID, nil
		}
	}
	return false, curID, nil
}

func validateStoreIrisinBundle(store *os.Root) error {
	for _, req := range []string{"Applications/irisin.app/Info.plist", "Applications/irisin.app/irisin"} {
		st, err := store.Lstat(req)
		if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > 64<<20 {
			return errors.New("incomplete Irisin bundle")
		}
	}
	var total int64
	count := 0
	return fs.WalkDir(store.FS(), "Applications/irisin.app", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		count++
		if count > 4096 {
			return errors.New("oversized Irisin bundle")
		}
		st, err := store.Lstat(p)
		if err != nil {
			return err
		}
		sys := st.Sys().(*syscall.Stat_t)
		if int(sys.Uid) != os.Geteuid() || st.Mode().Perm()&0022 != 0 {
			return fmt.Errorf("untrusted Irisin bundle entry %s", p)
		}
		if st.IsDir() {
			return nil
		}
		if !st.Mode().IsRegular() || sys.Nlink != 1 || st.Size() < 0 || st.Size() > (128<<20)-total {
			return fmt.Errorf("invalid Irisin bundle entry %s", p)
		}
		total += st.Size()
		return nil
	})
}

func irisinBundleMatches(store, containerParent *os.Root) bool {
	checkOwner := func(st fs.FileInfo) bool {
		sys := st.Sys().(*syscall.Stat_t)
		if int(sys.Uid) != os.Geteuid() || st.Mode().Perm()&0022 != 0 {
			return false
		}
		if os.Geteuid() == 0 && sys.Gid != 0 {
			return false
		}
		return true
	}
	var compareDir func(srcDir, dstDir string) bool
	compareDir = func(srcDir, dstDir string) bool {
		srcSt, err1 := store.Lstat(srcDir)
		dstSt, err2 := containerParent.Lstat(dstDir)
		if err1 != nil || err2 != nil || !srcSt.IsDir() || !dstSt.IsDir() || !checkOwner(srcSt) || !checkOwner(dstSt) {
			return false
		}
		srcEntries, err1 := fs.ReadDir(store.FS(), srcDir)
		dstEntries, err2 := fs.ReadDir(containerParent.FS(), dstDir)
		if err1 != nil || err2 != nil || len(srcEntries) != len(dstEntries) {
			return false
		}
		for i := range srcEntries {
			name := srcEntries[i].Name()
			if name != dstEntries[i].Name() {
				return false
			}
			sp := path.Join(srcDir, name)
			dp := path.Join(dstDir, name)
			sst, err1 := store.Lstat(sp)
			dst, err2 := containerParent.Lstat(dp)
			if err1 != nil || err2 != nil || !checkOwner(sst) || !checkOwner(dst) {
				return false
			}
			if sst.IsDir() {
				if !dst.IsDir() || !compareDir(sp, dp) {
					return false
				}
				continue
			}
			if !sst.Mode().IsRegular() || !dst.Mode().IsRegular() ||
				dst.Sys().(*syscall.Stat_t).Nlink != 1 ||
				(sst.Mode().Perm()&0100) != (dst.Mode().Perm()&0100) ||
				sst.Size() != dst.Size() {
				return false
			}
			sf, err1 := store.OpenFile(sp, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err1 != nil {
				return false
			}
			df, err2 := containerParent.OpenFile(dp, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err2 != nil {
				sf.Close()
				return false
			}
			sh := sha256.New()
			dh := sha256.New()
			_, err1 = io.CopyN(sh, sf, sst.Size())
			_, err2 = io.CopyN(dh, df, dst.Size())
			sf.Close()
			df.Close()
			if err1 != nil || err2 != nil || !bytes.Equal(sh.Sum(nil), dh.Sum(nil)) {
				return false
			}
		}
		return true
	}
	return compareDir("Applications/irisin.app", "irisin.app")
}

// Mirror <store>/Applications/irisin.app into the LaunchServices container
// bundle as root-owned (0:0), go-w, byte-identical files so irisind's
// ContainerBundleMirror check succeeds after install, firmware upgrade, and
// APT upgrades of wiki.qaq.irisin.
func (in installation) syncIrisinApp(store *os.Root, containerApp string, requireOwner, refreshRegistration bool) error {
	if containerApp == "" || !filepath.IsAbs(containerApp) || filepath.Clean(containerApp) != containerApp || filepath.Base(containerApp) != "irisin.app" {
		return errors.New("invalid Irisin container path")
	}
	if err := cleanIrisinBundleRootHideLinks(store); err != nil {
		return err
	}
	if err := validateStoreIrisinBundle(store); err != nil {
		return err
	}
	parentDir := filepath.Dir(containerApp)
	dirSt, err := os.Stat(parentDir)
	if err != nil || !dirSt.IsDir() || dirSt.Mode().Perm()&0002 != 0 {
		return errors.New("untrusted Irisin container directory")
	}
	containerParent, err := os.OpenRoot(parentDir)
	if err != nil {
		return err
	}
	defer containerParent.Close()
	if opened, e := containerParent.Stat("."); e != nil || !os.SameFile(dirSt, opened) {
		return errors.New("Irisin container directory changed")
	}
	if _, err = containerParent.Lstat("irisin.app"); errors.Is(err, fs.ErrNotExist) {
		if _, oldErr := containerParent.Lstat(".irisin.app.old"); oldErr == nil {
			_ = containerParent.Rename(".irisin.app.old", "irisin.app")
		}
	}
	_, _, record := in.application()
	var ownerRecord string
	if requireOwner {
		st, e := store.Lstat(record)
		if errors.Is(e, fs.ErrNotExist) {
			return nil
		}
		if e != nil || !st.Mode().IsRegular() || st.Size() != 64 {
			return errors.New("invalid ownership record")
		}
		b, e := store.ReadFile(record)
		if e != nil {
			return e
		}
		ownerRecord = string(b)
		owned, _, e := irisinOwnedByStore(store, ownerRecord, containerApp)
		if e != nil {
			return e
		}
		if !owned {
			return nil
		}
	}
	if irisinBundleMatches(store, containerParent) {
		id, err := appIdentity(containerApp, "irisin")
		if err != nil {
			return err
		}
		if !requireOwner {
			return writeNew(store, record, id)
		}
		if ownerRecord != id {
			return writeAtomic(store, record, id)
		}
		return nil
	}
	_ = containerParent.RemoveAll(".irisin.app.sync")
	_ = containerParent.RemoveAll(".irisin.app.old")
	copyErr := fs.WalkDir(store.FS(), "Applications/irisin.app", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel := strings.TrimPrefix(p, "Applications/irisin.app")
		dst := ".irisin.app.sync" + rel
		st, e := store.Lstat(p)
		if e != nil {
			return e
		}
		if st.IsDir() {
			if e = containerParent.Mkdir(dst, 0755); e != nil {
				return e
			}
			if e = containerParent.Chmod(dst, 0755); e != nil {
				return e
			}
			if os.Geteuid() == 0 {
				if e = containerParent.Chown(dst, 0, 0); e != nil {
					return e
				}
			}
			return nil
		}
		mode := fs.FileMode(0644)
		if st.Mode().Perm()&0100 != 0 {
			mode = 0755
		}
		sf, e := store.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return e
		}
		df, e := containerParent.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
		if e != nil {
			sf.Close()
			return e
		}
		_, copyE := io.CopyN(df, sf, st.Size())
		if copyE == nil {
			copyE = df.Sync()
		}
		closeE := errors.Join(sf.Close(), df.Close())
		if copyE != nil || closeE != nil {
			return errors.Join(copyE, closeE)
		}
		if e = containerParent.Chmod(dst, mode); e != nil {
			return e
		}
		if os.Geteuid() == 0 {
			if e = containerParent.Chown(dst, 0, 0); e != nil {
				return e
			}
		}
		return nil
	})
	if copyErr != nil {
		_ = containerParent.RemoveAll(".irisin.app.sync")
		return copyErr
	}
	if err = containerParent.Rename("irisin.app", ".irisin.app.old"); err != nil {
		_ = containerParent.RemoveAll(".irisin.app.sync")
		return err
	}
	if err = containerParent.Rename(".irisin.app.sync", "irisin.app"); err != nil {
		_ = containerParent.Rename(".irisin.app.old", "irisin.app")
		_ = containerParent.RemoveAll(".irisin.app.sync")
		return err
	}
	_ = containerParent.RemoveAll(".irisin.app.old")
	id, err := appIdentity(containerApp, "irisin")
	if err != nil {
		return err
	}
	if !requireOwner {
		if err = writeNew(store, record, id); err != nil {
			return err
		}
	} else if ownerRecord != id {
		if err = writeAtomic(store, record, id); err != nil {
			return err
		}
	}
	if refreshRegistration && in.run != nil {
		if _, err = in.run(appInstaller, "modify-registration", containerApp, "User"); err != nil {
			return err
		}
	}
	return nil
}

func (in installation) expandIrisin(stage *os.Root, deb []byte, firmware string) error {
	asset, err := irisinSource(in.layout)
	if err != nil {
		return err
	}
	control, data, err := debParts(deb)
	if err != nil {
		return err
	}
	fields, err := readControl(control)
	if err != nil {
		return err
	}
	for _, field := range []string{"Package: wiki.qaq.irisin", "Architecture: " + asset.Architecture, "Version: " + asset.Version} {
		if !strings.Contains("\n"+fields+"\n", "\n"+field+"\n") {
			return errors.New("Irisin control mismatch")
		}
	}
	reader, err := debStream(data)
	if err != nil {
		return err
	}
	tree := archiveTree{root: stage, dirs: map[string]bool{}, irisinLayout: in.layout}
	files, err := tree.extract(reader, false)
	if err != nil {
		return err
	}
	if err = checkPinnedTools(stage); err != nil {
		return err
	}
	for _, file := range []string{"Applications/irisin.app/Info.plist", "Applications/irisin.app/irisin", "Library/LaunchDaemons/wiki.qaq.irisind.plist"} {
		st, e := stage.Lstat(file)
		if e != nil || !st.Mode().IsRegular() || st.Size() == 0 {
			return errors.New("incomplete Irisin package")
		}
	}
	for _, dir := range []string{infoDir, "var/lib/apt/lists/partial", "var/cache/apt/archives/partial", "etc/apt/sources.list.d", "usr/lib", "tmp"} {
		if err = stage.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	if err = stage.Chmod("tmp", os.ModeSticky|0777); err != nil {
		return err
	}
	status := "Package: firmware\nStatus: install ok installed\nPriority: required\nArchitecture: " + asset.Architecture + "\nVersion: " + firmware + "\nDescription: iOS firmware\n\n" + fields + "\nStatus: install ok installed\n\n"
	if err = writeNew(stage, statusFile, status); err != nil {
		return err
	}
	if err = writeNew(stage, infoDir+"wiki.qaq.irisin.list", strings.Join(files, "\n")+"\n"); err != nil {
		return err
	}
	if in.layout == "Rootless" {
		return installRootlessSources(stage)
	}
	return nil
}

func (in installation) dispatch(action string) error {
	switch action {
	case "jb-status":
		state, err := settingsState()
		if err != nil {
			return err
		}
		for _, line := range strings.Split(state, "\n") {
			if strings.HasPrefix(line, "jb_") || strings.HasPrefix(line, "irisin_") || strings.HasPrefix(line, "safemode_active=") {
				fmt.Println(line)
			}
		}
		return nil
	case "install", "remove":
		return in.execute(action)
	case "install-apple-auth":
		version, err := in.appleAuthInstall()
		if err != nil {
			return err
		}
		fmt.Printf("OK version=%s\n", version)
		return nil
	case "remove-apple-auth":
		if err := in.appleAuthRemove(); err != nil {
			return err
		}
		fmt.Println("OK")
		return nil
	case "irisin-rootless":
		in.layout = "Rootless"
	case "irisin-roothide":
		in.layout = "RootHide"
	case "serve-irisin", "owngoal", "stop-irisin", "sync-irisin":
		return in.irisinService(action)
	default:
		return errors.New("unknown package action")
	}
	return in.execute("install")
}

func (in installation) installBase(layout, storePath string) error {
	repos := []string{"deb https://stripe.owngoal.dev 1900 main", "https://apt.owngoal.dev"}
	if layout == "Rootless" {
		repos = []string{"deb https://apt.procurs.us " + procursusSuite + " main", "https://apt.owngoal.dev"}
	}
	args := []string{"install", "-y", "--bootstrap-install"}
	for _, repo := range repos {
		args = append(args, "--repository", repo)
	}
	_, err := in.run(filepath.Join(storePath, "usr/bin/irisin-cli"), append(args, "owngoal-bootstrap-vphone")...)
	return err
}
