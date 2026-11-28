package main

// Immutable versions and recycle bin (Enterprise: the EE bastion puts the
// retention in the ticket, "ver" claim, in days; without it nothing is kept).
//
// Before a file is overwritten or deleted — from the web interface or WebDAV —
// its content is copied to the service's own volume:
//
//	<data>/versions/<backend>/<rid>/<drive>/<entry>/path               original path
//	<data>/versions/<backend>/<rid>/<drive>/<entry>/<created>_<expires>_<op>
//
// <drive> is the owner's drive (u_<hex>) or "common" for a file server, <entry>
// a hash of the path, <created> nanoseconds, <expires> seconds, <op> overwrite
// or delete. Users never reach this tree: neither the web interface nor WebDAV
// expose it, and a workstation with direct access to the file server cannot
// alter it, which is what makes restoring after ransomware possible (#116).
// If a version cannot be kept, the overwrite or delete is refused.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	opOverwrite = "overwrite"
	opDelete    = "delete"
	// A folder delete keeps a version of every file in it; above this many
	// files it is refused (delete it in parts).
	maxVersionedTreeFiles = 20000
	// Longest retention a ticket may ask for (ten years).
	maxVersionDays = 3650
)

var (
	errVersionsOff  = errors.New("versions are not enabled for this drive")
	errVersionKeep  = errors.New("the previous version could not be kept")
	errTreeTooLarge = errors.New("folder too large to delete with versions")
)

type versionStore struct {
	dir string // <data>/versions
	now func() time.Time
	mu  sync.Mutex // serialises writes of one process; names are unique anyway
}

func newVersionStore(dataDir string) *versionStore {
	return &versionStore{dir: filepath.Join(dataDir, "versions"), now: time.Now}
}

// driveRef locates one drive's versions.
type driveRef struct {
	backend string
	rid     int
	drive   string // "u_<hex owner>" or "common"
}

func (s *server) driveRefFor(sess *fileSession, view *driveView) driveRef {
	drive := homeDirName(view.owner)
	if sess.storage.Shared() {
		drive = "common"
	}
	return driveRef{backend: sess.backend, rid: sess.resource, drive: drive}
}

func (v *versionStore) driveDir(d driveRef) string {
	return filepath.Join(v.dir, d.backend, strconv.Itoa(d.rid), d.drive)
}

func entryName(p string) string {
	sum := sha256.Sum256([]byte(p))
	return "e_" + hex.EncodeToString(sum[:20])
}

type fileVersion struct {
	ID      string    `json:"id"`
	Path    string    `json:"path"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
	Op      string    `json:"op"`
	Size    int64     `json:"size"`
}

func parseVersionName(name string) (created time.Time, expires time.Time, op string, ok bool) {
	parts := strings.Split(name, "_")
	if len(parts) != 3 || (parts[2] != opOverwrite && parts[2] != opDelete) {
		return
	}
	c, err1 := strconv.ParseInt(parts[0], 10, 64)
	e, err2 := strconv.ParseInt(parts[1], 10, 64)
	if err1 != nil || err2 != nil {
		return
	}
	return time.Unix(0, c).UTC(), time.Unix(e, 0).UTC(), parts[2], true
}

// keep copies the current content of src (a regular file of the drive, at
// ownerPath in the drive's tree) as a version.
func (v *versionStore) keep(d driveRef, ownerPath string, src Backend, rel, op string, days int) error {
	f, err := src.Open(rel)
	if err != nil {
		return fmt.Errorf("%w: %v", errVersionKeep, err)
	}
	defer f.Close()
	dir := filepath.Join(v.driveDir(d), entryName(ownerPath))
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("%w: %v", errVersionKeep, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "path"), []byte(ownerPath), 0o640); err != nil {
		return fmt.Errorf("%w: %v", errVersionKeep, err)
	}
	now := v.now()
	v.mu.Lock()
	name := fmt.Sprintf("%d_%d_%s", now.UnixNano(), now.Add(time.Duration(days)*24*time.Hour).Unix(), op)
	for {
		if _, err := os.Lstat(filepath.Join(dir, name)); errors.Is(err, fs.ErrNotExist) {
			break
		}
		now = now.Add(time.Nanosecond)
		name = fmt.Sprintf("%d_%d_%s", now.UnixNano(), now.Add(time.Duration(days)*24*time.Hour).Unix(), op)
	}
	v.mu.Unlock()
	tmp := filepath.Join(dir, ".tmp-"+randomHex(8))
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o440)
	if err != nil {
		return fmt.Errorf("%w: %v", errVersionKeep, err)
	}
	_, copyErr := io.Copy(out, f)
	closeErr := out.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("%w: %v %v", errVersionKeep, copyErr, closeErr)
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("%w: %v", errVersionKeep, err)
	}
	return nil
}

// keepTree keeps a version of every regular file under rel (a folder or a
// file), before it is deleted.
func (v *versionStore) keepTree(d driveRef, view *driveView, rel string, days int) error {
	info, err := view.fs.Lstat(rel)
	if err != nil {
		return err
	}
	if info.Mode().IsRegular() {
		return v.keep(d, view.ownerPath(rel), view.fs, rel, opDelete, days)
	}
	if !info.IsDir() || info.Mode()&fs.ModeSymlink != 0 {
		return nil
	}
	var files []string
	err = fs.WalkDir(backendFS{view.fs}, rel, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.Type()&fs.ModeSymlink != 0 || strings.HasPrefix(e.Name(), uploadTempPrefix) {
			if e.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if e.Type().IsRegular() {
			files = append(files, p)
			if len(files) > maxVersionedTreeFiles {
				return errTreeTooLarge
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, p := range files {
		if err := v.keep(d, view.ownerPath(p), view.fs, p, opDelete, days); err != nil {
			return err
		}
	}
	return nil
}

// entries lists every versioned path of a drive with its versions, newest
// first. prefix limits it to a folder ("" = whole drive).
func (v *versionStore) entries(d driveRef, prefix string) (map[string][]fileVersion, error) {
	items, err := os.ReadDir(v.driveDir(d))
	if errors.Is(err, fs.ErrNotExist) {
		return map[string][]fileVersion{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string][]fileVersion{}
	for _, item := range items {
		if !item.IsDir() {
			continue
		}
		dir := filepath.Join(v.driveDir(d), item.Name())
		raw, err := os.ReadFile(filepath.Join(dir, "path"))
		if err != nil {
			continue
		}
		p := string(raw)
		if prefix != "" && !underPath(p, prefix) {
			continue
		}
		list, _ := v.listDir(dir, p)
		if len(list) > 0 {
			out[p] = list
		}
	}
	return out, nil
}

func (v *versionStore) listDir(dir, p string) ([]fileVersion, error) {
	items, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var list []fileVersion
	for _, item := range items {
		created, expires, op, ok := parseVersionName(item.Name())
		if !ok {
			continue
		}
		info, err := item.Info()
		if err != nil {
			continue
		}
		list = append(list, fileVersion{ID: item.Name(), Path: p, Created: created, Expires: expires, Op: op, Size: info.Size()})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Created.After(list[j].Created) })
	return list, nil
}

// versionsOf lists the versions of one path, newest first.
func (v *versionStore) versionsOf(d driveRef, ownerPath string) ([]fileVersion, error) {
	list, err := v.listDir(filepath.Join(v.driveDir(d), entryName(ownerPath)), ownerPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return list, err
}

// open returns a version's content; id must be one listed by versionsOf.
func (v *versionStore) open(d driveRef, ownerPath, id string) (*os.File, fileVersion, error) {
	if _, _, _, ok := parseVersionName(id); !ok || strings.ContainsAny(id, `/\`) {
		return nil, fileVersion{}, errNotFound
	}
	list, err := v.versionsOf(d, ownerPath)
	if err != nil {
		return nil, fileVersion{}, err
	}
	for _, ver := range list {
		if ver.ID == id {
			f, err := os.Open(filepath.Join(v.driveDir(d), entryName(ownerPath), id))
			return f, ver, err
		}
	}
	return nil, fileVersion{}, errNotFound
}

// reap deletes expired versions and empty entries.
func (v *versionStore) reap() (removed int) {
	now := v.now()
	_ = filepath.WalkDir(v.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if _, expires, _, ok := parseVersionName(d.Name()); ok && !expires.After(now) {
			if os.Remove(p) == nil {
				removed++
			}
		}
		return nil
	})
	// Drop entries left with only their "path" file.
	_ = filepath.WalkDir(v.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() || !strings.HasPrefix(d.Name(), "e_") {
			return nil
		}
		items, err := os.ReadDir(p)
		if err == nil && len(items) <= 1 {
			_ = os.RemoveAll(p)
		}
		return fs.SkipDir
	})
	return removed
}

// restoreTo writes a version's content at rel in the view, keeping the
// current content as a version first when there is one.
func (s *server) restoreTo(sess *fileSession, view *driveView, rel string, d driveRef, ownerPath string, src io.Reader) (int64, error) {
	if existing, err := view.fs.Lstat(rel); err == nil {
		if !existing.Mode().IsRegular() {
			return 0, fs.ErrExist
		}
		if err := s.versions.keep(d, ownerPath, view.fs, rel, opOverwrite, sess.versionDays); err != nil {
			return 0, err
		}
	}
	if dir := path.Dir(rel); dir != "." {
		if _, err := view.fs.Lstat(dir); errors.Is(err, fs.ErrNotExist) || errors.Is(err, errNotFound) {
			if err := mkdirAll(view.fs, dir); err != nil {
				return 0, err
			}
		}
	}
	tmp := path.Join(path.Dir(rel), uploadTempPrefix+randomHex(8))
	w, err := view.fs.CreateExcl(tmp)
	if err != nil {
		return 0, err
	}
	n, copyErr := io.Copy(w, src)
	closeErr := w.Close()
	if copyErr != nil || closeErr != nil {
		_ = view.fs.Remove(tmp)
		return 0, fmt.Errorf("restore: %v %v", copyErr, closeErr)
	}
	if err := replaceWith(view.fs, tmp, rel); err != nil {
		return 0, err
	}
	s.invalidateUsage(view.usageKey)
	return n, nil
}

// replaceWith moves tmp onto target, removing a regular file there first
// (a file server's rename never replaces).
func replaceWith(b Backend, tmp, target string) error {
	if existing, err := b.Lstat(target); err == nil && existing.Mode().IsRegular() {
		if err := b.Remove(target); err != nil {
			_ = b.Remove(tmp)
			return err
		}
	}
	if err := b.Rename(tmp, target); err != nil {
		_ = b.Remove(tmp)
		return err
	}
	return nil
}

func mkdirAll(b Backend, dir string) error {
	cur := ""
	for _, part := range strings.Split(dir, "/") {
		if cur == "" {
			cur = part
		} else {
			cur += "/" + part
		}
		if info, err := b.Lstat(cur); err == nil {
			if !info.IsDir() {
				return fs.ErrExist
			}
			continue
		}
		if err := b.Mkdir(cur); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	return nil
}
