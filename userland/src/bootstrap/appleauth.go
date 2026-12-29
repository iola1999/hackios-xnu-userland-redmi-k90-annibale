// SPDX-License-Identifier: MIT
package main

import (
	"archive/tar"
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
	"sort"
	"strings"
	"syscall"
	"time"
)

// appleauth.json pins the released com.annibale.appleauth .deb by name, size
// and sha256. Tests build their own deb and manifest fixtures for the parser
// and installer; TestAppleAuthDistribution checks the actual release file.
//
//go:embed appleauth.json
var appleAuthManifest []byte

const (
	appleAuthPackage      = "com.annibale.appleauth"
	appleAuthArchitecture = "iphoneos-arm64"
	appleAuthStageName    = "appleauth.deb"
	appleAuthManifestName = "appleauth.json"
	appleAuthStateDir     = "var/db/annibale-appleauth"
	appleAuthStageDir     = appleAuthStateDir + "/.stage"
	appleAuthFiles        = appleAuthStateDir + "/files.list"
	appleAuthVersion      = appleAuthStateDir + "/version"
	appleAuthRecord       = appleAuthStateDir + "/record"
	appleAuthReleaseBase  = "https://github.com/iola1999/hackios-redmi-k90-iauth/releases/download/v"
	appleAuthManifestMax  = 64 * 1024
)

type appleAuthAsset struct {
	Version      string `json:"version"`
	Package      string `json:"package"`
	Architecture string `json:"architecture"`
	Name         string `json:"name"`
	URL          string `json:"url"`
	Size         int64  `json:"size"`
	SHA256       string `json:"sha256"`
}

func (in installation) appleAuthSource() []byte {
	if len(in.appleAuth) != 0 {
		return in.appleAuth
	}
	return appleAuthManifest
}

func validAppleAuthVersion(v string) bool {
	if len(v) == 0 || len(v) > 64 || v[0] < '0' || v[0] > '9' {
		return false
	}
	last := v[len(v)-1]
	if last == '.' || last == '-' {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' ||
			c == '.' || c == '-' || c == '+' || c == '~') {
			return false
		}
	}
	return !strings.Contains(v, "..")
}

func parseAppleAuthManifest(data []byte) (appleAuthAsset, error) {
	var asset appleAuthAsset
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	bad := errors.New("invalid Apple Auth manifest")
	if err := dec.Decode(&asset); err != nil {
		return appleAuthAsset{}, bad
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return appleAuthAsset{}, bad
	}
	if asset.Package != appleAuthPackage || asset.Architecture != appleAuthArchitecture ||
		!validAppleAuthVersion(asset.Version) {
		return appleAuthAsset{}, bad
	}
	if asset.Name != fmt.Sprintf("%s_%s_%s.deb", asset.Package, asset.Version, asset.Architecture) ||
		asset.URL != appleAuthReleaseBase+asset.Version+"/"+asset.Name {
		return appleAuthAsset{}, bad
	}
	if asset.Size <= 0 || asset.Size > maxBytes || len(asset.SHA256) != 64 ||
		strings.Trim(asset.SHA256, "0123456789abcdef") != "" {
		return appleAuthAsset{}, bad
	}
	return asset, nil
}

// The client only hands over the fixed staging file. Its directory, owner,
// mode and single link are checked before the hashed bytes are parsed.
func verifyAppleAuthInput(inbox string, owner uint32, asset appleAuthAsset) ([]byte, error) {
	bad := errors.New("download: untrusted Apple Auth download")
	dir, err := os.Lstat(inbox)
	if err != nil || !dir.IsDir() || dir.Mode().Perm() != 0700 || dir.Sys().(*syscall.Stat_t).Uid != owner {
		return nil, bad
	}
	root, err := os.OpenRoot(inbox)
	if err != nil {
		return nil, bad
	}
	defer root.Close()
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(dir, opened) || opened.Mode().Perm() != 0700 ||
		opened.Sys().(*syscall.Stat_t).Uid != owner {
		return nil, bad
	}
	entry, err := root.Lstat(appleAuthStageName)
	if err != nil || !entry.Mode().IsRegular() || entry.Size() != asset.Size {
		return nil, errors.New("download: invalid Apple Auth package file")
	}
	f, err := root.OpenFile(appleAuthStageName, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, bad
	}
	st, err := f.Stat()
	if err != nil || !os.SameFile(entry, st) || !st.Mode().IsRegular() || st.Size() != asset.Size ||
		int(st.Sys().(*syscall.Stat_t).Uid) != int(owner) || st.Sys().(*syscall.Stat_t).Nlink != 1 ||
		(st.Mode().Perm() != 0400 && st.Mode().Perm() != 0600) ||
		st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		f.Close()
		return nil, bad
	}
	b := make([]byte, int(asset.Size))
	_, err = io.ReadFull(f, b)
	f.Close()
	sum := sha256.Sum256(b)
	if err != nil || hex.EncodeToString(sum[:]) != asset.SHA256 {
		return nil, errors.New("download: Apple Auth checksum mismatch")
	}
	return b, nil
}

// readAppleAuthStageManifest reads the latest-release manifest written by K90
// Control into the same mobile-owned staging directory as the deb. The file
// checks mirror verifyAppleAuthInput; a missing file lets older Control builds
// continue to use the embedded manifest.
func readAppleAuthStageManifest(inbox string, owner uint32) ([]byte, error) {
	dir, err := os.Lstat(inbox)
	if err != nil {
		return nil, err
	}
	if !dir.IsDir() || dir.Mode().Perm() != 0700 || dir.Sys().(*syscall.Stat_t).Uid != owner {
		return nil, errors.New("download: untrusted Apple Auth staging")
	}
	root, err := os.OpenRoot(inbox)
	if err != nil {
		return nil, errors.New("download: untrusted Apple Auth staging")
	}
	defer root.Close()
	entry, err := root.Lstat(appleAuthManifestName)
	if err != nil {
		return nil, err
	}
	if !entry.Mode().IsRegular() || entry.Size() <= 0 || entry.Size() > appleAuthManifestMax {
		return nil, errors.New("download: invalid Apple Auth manifest file")
	}
	f, err := root.OpenFile(appleAuthManifestName, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("download: invalid Apple Auth manifest file")
	}
	st, err := f.Stat()
	if err != nil || !os.SameFile(entry, st) || !st.Mode().IsRegular() ||
		st.Size() <= 0 || st.Size() > appleAuthManifestMax ||
		int(st.Sys().(*syscall.Stat_t).Uid) != int(owner) || st.Sys().(*syscall.Stat_t).Nlink != 1 ||
		(st.Mode().Perm() != 0400 && st.Mode().Perm() != 0600) ||
		st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		f.Close()
		return nil, errors.New("download: invalid Apple Auth manifest file")
	}
	b := make([]byte, st.Size())
	_, err = io.ReadFull(f, b)
	f.Close()
	if err != nil {
		return nil, errors.New("download: invalid Apple Auth manifest file")
	}
	return b, nil
}

func checkAppleAuthControl(stanza string, asset appleAuthAsset) error {
	fields := make(map[string]string)
	for _, line := range strings.Split(stanza, "\n") {
		if line == "" || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		key, value, ok := strings.Cut(line, ": ")
		if !ok || key == "" {
			return errors.New("unexpected Apple Auth package metadata")
		}
		if _, duplicate := fields[key]; duplicate {
			return errors.New("unexpected Apple Auth package metadata")
		}
		fields[key] = value
	}
	if fields["Package"] != appleAuthPackage || fields["Architecture"] != appleAuthArchitecture ||
		fields["Version"] != asset.Version {
		return errors.New("unexpected Apple Auth package metadata")
	}
	return nil
}

func sortAppleAuthPaths(paths []string, deepestFirst bool) {
	sort.Slice(paths, func(i, j int) bool {
		di, dj := strings.Count(paths[i], "/"), strings.Count(paths[j], "/")
		if di != dj {
			return (di < dj) != deepestFirst
		}
		return (paths[i] < paths[j]) != deepestFirst
	})
}

func ensureStoreDirectory(root *os.Root, rel string, mode fs.FileMode) error {
	if !fs.ValidPath(rel) || rel == "." {
		return errors.New("unsafe Apple Auth store directory")
	}
	current := ""
	for _, part := range strings.Split(rel, "/") {
		if current == "" {
			current = part
		} else {
			current += "/" + part
		}
		st, err := root.Lstat(current)
		if errors.Is(err, fs.ErrNotExist) {
			if err = root.Mkdir(current, mode); err != nil {
				return errors.New("unsafe Apple Auth store directory")
			}
			if err = root.Chmod(current, mode); err != nil {
				return err
			}
			continue
		}
		if err != nil || !st.IsDir() || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || st.Mode().Perm()&0022 != 0 {
			return errors.New("unsafe Apple Auth store directory")
		}
	}
	return nil
}

func checkStoreDirectory(root *os.Root, rel string) error {
	st, err := root.Lstat(rel)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || !st.IsDir() || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || st.Mode().Perm()&0022 != 0 {
		return errors.New("unsafe Apple Auth store directory")
	}
	return nil
}

func checkStoreFile(root *os.Root, rel string) error {
	st, err := root.Lstat(rel)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || !st.Mode().IsRegular() || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() ||
		st.Sys().(*syscall.Stat_t).Nlink != 1 || st.Mode().Perm()&0022 != 0 {
		return errors.New("unsafe Apple Auth store file")
	}
	return nil
}

// Only regular files and directories under ./var/jb are accepted. Links and
// device nodes are rejected, so every extracted path is a plain entry in the
// private staging tree.
func extractAppleAuth(stage *os.Root, data []byte) (dirs, files []string, err error) {
	stream, err := debStream(data)
	if err != nil {
		return nil, nil, errors.New("invalid Apple Auth data archive")
	}
	tr := tar.NewReader(stream)
	seen := make(map[string]bool)
	knownDirs := make(map[string]bool)
	var total int64
	count := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, errors.New("invalid Apple Auth data archive")
		}
		if h.Typeflag != tar.TypeDir && h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA {
			return nil, nil, errors.New("unsupported Apple Auth entry type")
		}
		rel, err := entryName(h)
		if err != nil {
			return nil, nil, errors.New("invalid Apple Auth path")
		}
		if rel == "" {
			continue
		}
		if rel == appleAuthStateDir || strings.HasPrefix(rel, appleAuthStateDir+"/") {
			return nil, nil, errors.New("reserved Apple Auth path")
		}
		count++
		if count > 12000 || h.Size < 0 || h.Mode&07000 != 0 {
			return nil, nil, errors.New("unsupported Apple Auth archive")
		}
		if seen[rel] {
			return nil, nil, errors.New("duplicate Apple Auth entry")
		}
		seen[rel] = true
		var missing []string
		for parent := path.Dir(rel); parent != "." && !knownDirs[parent]; parent = path.Dir(parent) {
			missing = append(missing, parent)
		}
		for i := len(missing) - 1; i >= 0; i-- {
			parent := missing[i]
			if err = stage.Mkdir(parent, 0755); err != nil {
				return nil, nil, errors.New("unsafe Apple Auth path")
			}
			if err = stage.Chmod(parent, 0755); err != nil {
				return nil, nil, err
			}
			knownDirs[parent] = true
			seen[parent] = true
			dirs = append(dirs, parent)
		}
		if h.Typeflag == tar.TypeDir {
			if h.Size != 0 {
				return nil, nil, errors.New("invalid Apple Auth directory")
			}
			if err = stage.Mkdir(rel, 0755); err != nil {
				return nil, nil, errors.New("unsafe Apple Auth path")
			}
			if err = stage.Chmod(rel, 0755); err != nil {
				return nil, nil, err
			}
			knownDirs[rel] = true
			dirs = append(dirs, rel)
			continue
		}
		if h.Size > maxBytes-total {
			return nil, nil, errors.New("Apple Auth package too large")
		}
		total += h.Size
		mode := fs.FileMode(0644)
		if h.Mode&0111 != 0 {
			mode = 0755
		}
		f, err := stage.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
		if err != nil {
			return nil, nil, errors.New("unsafe Apple Auth path")
		}
		_, copyErr := io.CopyN(f, tr, h.Size)
		chmodErr := f.Chmod(mode)
		closeErr := f.Close()
		if err := errors.Join(copyErr, chmodErr, closeErr); err != nil {
			return nil, nil, errors.New("cannot extract Apple Auth package")
		}
		files = append(files, rel)
	}
	if len(files) == 0 {
		return nil, nil, errors.New("empty Apple Auth package")
	}
	return dirs, files, nil
}

func readAppleAuthState(root *os.Root, name string) ([]byte, error) {
	st, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() ||
		st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Nlink != 1 ||
		st.Size() < 0 || st.Size() > 4<<20 {
		return nil, errors.New("untrusted Apple Auth state")
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) || !opened.Mode().IsRegular() || opened.Size() != st.Size() {
		return nil, errors.New("untrusted Apple Auth state")
	}
	b := make([]byte, int(st.Size()))
	if _, err = io.ReadFull(f, b); err != nil {
		return nil, errors.New("untrusted Apple Auth state")
	}
	return b, nil
}

func writeAppleAuthState(root *os.Root, name, content string) error {
	final := appleAuthStateDir + "/" + name
	tmp := appleAuthStateDir + "/." + name + ".tmp"
	if st, err := root.Lstat(final); err == nil {
		if !st.Mode().IsRegular() || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() ||
			st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Nlink != 1 {
			return errors.New("untrusted Apple Auth state")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if st, err := root.Lstat(tmp); err == nil {
		if !st.Mode().IsRegular() || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || st.Sys().(*syscall.Stat_t).Nlink != 1 {
			return errors.New("untrusted Apple Auth state")
		}
		if err = root.Remove(tmp); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0644)
	if err != nil {
		return err
	}
	_, werr := io.WriteString(f, content)
	if werr == nil {
		werr = f.Sync()
	}
	cherr := f.Chmod(0644)
	cerr := f.Close()
	if err = errors.Join(werr, cherr, cerr); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	if err = root.Rename(tmp, final); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	return nil
}

func checkAppleAuthStateFiles(root *os.Root) error {
	for _, name := range []string{"files.list", "record", "version"} {
		for _, rel := range []string{appleAuthStateDir + "/" + name, appleAuthStateDir + "/." + name + ".tmp"} {
			st, err := root.Lstat(rel)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil || !st.Mode().IsRegular() || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() ||
				st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Nlink != 1 {
				return errors.New("untrusted Apple Auth state")
			}
		}
	}
	return nil
}

func installAppleAuthPayload(root *os.Root, data []byte, asset appleAuthAsset) (err error) {
	if err = ensureStoreDirectory(root, appleAuthStateDir, 0755); err != nil {
		return err
	}
	if err = checkAppleAuthStateFiles(root); err != nil {
		return err
	}
	success := false
	cleanup := func() {
		_ = root.RemoveAll(appleAuthStageDir)
		_ = root.Remove(appleAuthStateDir)
	}
	defer func() {
		if !success {
			cleanup()
		}
	}()
	if st, e := root.Lstat(appleAuthStageDir); e == nil {
		if !st.IsDir() || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || st.Mode().Perm()&0022 != 0 {
			return errors.New("untrusted Apple Auth staging")
		}
		if e = root.RemoveAll(appleAuthStageDir); e != nil {
			return e
		}
	} else if !errors.Is(e, fs.ErrNotExist) {
		return e
	}
	if err = root.Mkdir(appleAuthStageDir, 0700); err != nil {
		return err
	}
	if err = root.Chmod(appleAuthStageDir, 0700); err != nil {
		return err
	}
	stage, err := root.OpenRoot(appleAuthStageDir)
	if err != nil {
		return err
	}
	dirs, files, err := extractAppleAuth(stage, data)
	closeErr := stage.Close()
	if err = errors.Join(err, closeErr); err != nil {
		return err
	}
	sortAppleAuthPaths(dirs, false)
	for _, rel := range dirs {
		if err = checkStoreDirectory(root, rel); err != nil {
			return err
		}
	}
	for _, rel := range files {
		if err = checkStoreFile(root, rel); err != nil {
			return err
		}
	}
	for _, rel := range dirs {
		st, e := root.Lstat(rel)
		if errors.Is(e, fs.ErrNotExist) {
			if err = root.Mkdir(rel, 0755); err != nil {
				return err
			}
			if err = root.Chmod(rel, 0755); err != nil {
				return err
			}
		} else if e != nil {
			return e
		} else if !st.IsDir() {
			return errors.New("unsafe Apple Auth store directory")
		}
	}
	for _, rel := range files {
		if err = root.Rename(appleAuthStageDir+"/"+rel, rel); err != nil {
			return errors.New("cannot install Apple Auth file")
		}
	}
	if err = root.RemoveAll(appleAuthStageDir); err != nil {
		return err
	}
	all := append(append([]string{}, dirs...), files...)
	sort.Strings(all)
	record := "package=" + asset.Package + "\nversion=" + asset.Version + "\ndate=" + time.Now().UTC().Format(time.RFC3339) + "\n"
	for _, item := range []struct{ name, content string }{
		{"files.list", strings.Join(all, "\n") + "\n"},
		{"record", record},
		{"version", asset.Version + "\n"},
	} {
		if err = writeAppleAuthState(root, item.name, item.content); err != nil {
			return err
		}
	}
	success = true
	return nil
}

func parseAppleAuthFiles(data []byte) ([]string, error) {
	bad := errors.New("invalid Apple Auth file list")
	if len(data) == 0 {
		return nil, nil
	}
	if !bytes.HasSuffix(data, []byte("\n")) {
		return nil, bad
	}
	var rels []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(data[:len(data)-1]), "\n") {
		if line == "" || !fs.ValidPath(line) || line == "." ||
			line == appleAuthStateDir || strings.HasPrefix(line, appleAuthStateDir+"/") ||
			strings.ContainsAny(line, "\x00\r\\") || len(line) > 1000 || seen[line] {
			return nil, bad
		}
		seen[line] = true
		rels = append(rels, line)
		if len(rels) > 20000 {
			return nil, bad
		}
	}
	return rels, nil
}

func removeAppleAuthPayload(root *os.Root) error {
	st, err := root.Lstat(appleAuthStateDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || !st.IsDir() || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || st.Mode().Perm()&0022 != 0 {
		return errors.New("untrusted Apple Auth state")
	}
	var rels []string
	if data, err := readAppleAuthState(root, appleAuthFiles); err == nil {
		if rels, err = parseAppleAuthFiles(data); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var dirs []string
	for _, rel := range rels {
		entry, err := root.Lstat(rel)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if entry.IsDir() {
			dirs = append(dirs, rel)
			continue
		}
		if !entry.Mode().IsRegular() && entry.Mode()&fs.ModeSymlink == 0 {
			return errors.New("unexpected installed Apple Auth entry")
		}
		if err = root.Remove(rel); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	sortAppleAuthPaths(dirs, true)
	for _, rel := range dirs {
		err = root.Remove(rel)
		if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTEMPTY) && !errors.Is(err, syscall.EEXIST) {
			return err
		}
	}
	for _, name := range []string{appleAuthFiles, appleAuthVersion, appleAuthRecord} {
		entry, err := root.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || !entry.Mode().IsRegular() || int(entry.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
			return errors.New("untrusted Apple Auth state")
		}
		if err = root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if stage, err := root.Lstat(appleAuthStageDir); err == nil {
		if !stage.IsDir() || int(stage.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
			return errors.New("untrusted Apple Auth staging")
		}
		if err = root.RemoveAll(appleAuthStageDir); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	err = root.Remove(appleAuthStateDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTEMPTY) && !errors.Is(err, syscall.EEXIST) {
		return err
	}
	return nil
}

func (in installation) appleAuthInstall() (string, error) {
	var asset appleAuthAsset
	var err error
	manifest, merr := readAppleAuthStageManifest(in.inbox, in.inboxUID)
	if merr == nil {
		asset, err = parseAppleAuthManifest(manifest)
		if err != nil {
			return "", errors.New("invalid Apple Auth manifest")
		}
	} else if errors.Is(merr, fs.ErrNotExist) {
		asset, err = parseAppleAuthManifest(in.appleAuthSource())
		if err != nil {
			return "", err
		}
	} else {
		return "", errors.New("untrusted Apple Auth manifest")
	}
	deb, err := verifyAppleAuthInput(in.inbox, in.inboxUID, asset)
	if err != nil {
		return "", err
	}
	control, data, err := debParts(deb)
	if err != nil {
		return "", errors.New("invalid Apple Auth package")
	}
	stanza, err := readControl(control)
	if err != nil {
		return "", errors.New("invalid Apple Auth package metadata")
	}
	if err = checkAppleAuthControl(stanza, asset); err != nil {
		return "", err
	}
	parent, lock, err := in.lockedBase()
	if err != nil {
		return "", err
	}
	defer parent.Close()
	defer lock.Close()
	storeParent, dir, _, layout, ownedParent, err := in.activeStore(parent)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", errors.New("Apple Auth requires a Rootless store")
		}
		return "", errors.New("untrusted Apple Auth store")
	}
	if ownedParent {
		defer storeParent.Close()
	}
	if layout != "Rootless" || dir != storeDir || ownedParent {
		return "", errors.New("Apple Auth requires a Rootless store")
	}
	root, err := storeParent.OpenRoot(dir)
	if err != nil {
		return "", errors.New("untrusted Apple Auth store")
	}
	defer root.Close()
	if err = installAppleAuthPayload(root, data, asset); err != nil {
		return "", err
	}
	return asset.Version, nil
}

func (in installation) appleAuthRemove() error {
	parent, lock, err := in.lockedBase()
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	defer parent.Close()
	defer lock.Close()
	storeParent, dir, _, layout, ownedParent, err := in.activeStore(parent)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return errors.New("untrusted Apple Auth store")
	}
	if ownedParent {
		defer storeParent.Close()
	}
	if layout != "Rootless" || dir != storeDir || ownedParent {
		return errors.New("Apple Auth requires a Rootless store")
	}
	root, err := storeParent.OpenRoot(dir)
	if err != nil {
		return errors.New("untrusted Apple Auth store")
	}
	defer root.Close()
	return removeAppleAuthPayload(root)
}
