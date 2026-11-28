package main

// Storage backends: where the bytes of a drive live.
//
// The service keeps its own metadata (shares.json, audit.jsonl) on its data
// volume whatever the backend; only file contents go through a Backend. The
// bastion chooses the backend of a fileshare resource and names it in the
// session ticket ("be" claim, empty = local), with the backend's settings
// sealed in the "bec" claim (backend_config.go). A name this service does not
// know refuses the session rather than falling back to another store.

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strconv"
)

const defaultBackend = "local"

// File is an open regular file: readable, seekable (range downloads) and
// statable, so it is also an fs.File.
type File interface {
	io.ReadSeekCloser
	Stat() (fs.FileInfo, error)
}

// Backend is the file tree one drive view sees. Every name is a
// slash-separated path relative to the backend root, already cleaned
// (cleanRel), "." being the root. An implementation must refuse any name that
// would leave its root (.., absolute path, symbolic link) on its own, without
// relying on the caller's checks, and must never follow a symbolic link.
type Backend interface {
	// Lstat describes an entry without following a symbolic link.
	Lstat(name string) (fs.FileInfo, error)
	// ReadDir lists a directory, in no particular order.
	ReadDir(name string) ([]fs.DirEntry, error)
	// Open opens a regular file for reading.
	Open(name string) (File, error)
	// CreateExcl creates a new file for writing; it fails if name exists.
	CreateExcl(name string) (io.WriteCloser, error)
	Mkdir(name string) error
	// Rename moves an entry within this backend, replacing nothing.
	Rename(from, to string) error
	Remove(name string) error
	RemoveAll(name string) error
	// Sub returns a backend rooted at directory dir. It stays valid after
	// the receiver is closed and must be closed on its own.
	Sub(dir string) (Backend, error)
	Close() error
}

// Storage hands out the drive of each user of a space. One Storage serves one
// drive session; Close releases what it holds (a network connection).
type Storage interface {
	// Home opens the drive of user in space rid, creating it if needed.
	Home(rid int, user string) (Backend, error)
	// Shared reports a drive common to every user of the resource (an
	// existing file server) rather than one drive per user: no sharing
	// between users and no quota there, the file server applies its own.
	Shared() bool
	Close() error
}

// A backendFactory opens the Storage of one drive session from the settings
// the bastion sealed in its ticket (nil when it sent none).
type backendFactory func(cfg *backendConfig) (Storage, error)

var (
	errUnknownBackend = errors.New("unknown storage backend")
	errBackendConfig  = errors.New("invalid storage backend settings")
)

// ── local disk ───────────────────────────────────────────────────────────

// localStorage keeps drives on the service's own volume, under the layout
// described in store.go. All access goes through os.Root, which refuses any
// path (.., absolute, symlink) that would leave the directory it was opened on.
type localStorage struct{ store *store }

func (localStorage) Shared() bool { return false }
func (localStorage) Close() error { return nil }

func localFactory(st *store) backendFactory {
	return func(cfg *backendConfig) (Storage, error) {
		if cfg != nil {
			return nil, fmt.Errorf("%w: the local backend takes none", errBackendConfig)
		}
		return localStorage{st}, nil
	}
}

func (l localStorage) Home(rid int, user string) (Backend, error) {
	dir, err := l.store.homeDir(rid, user)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return localBackend{root}, nil
}

type localBackend struct{ root *os.Root }

func (b localBackend) Lstat(name string) (fs.FileInfo, error) { return b.root.Lstat(name) }

func (b localBackend) ReadDir(name string) ([]fs.DirEntry, error) {
	dir, err := b.root.Open(name)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	return dir.ReadDir(-1)
}

func (b localBackend) Open(name string) (File, error) { return b.root.Open(name) }

func (b localBackend) CreateExcl(name string) (io.WriteCloser, error) {
	return b.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
}

func (b localBackend) Mkdir(name string) error      { return b.root.Mkdir(name, 0o750) }
func (b localBackend) Rename(from, to string) error { return b.root.Rename(from, to) }
func (b localBackend) Remove(name string) error     { return b.root.Remove(name) }
func (b localBackend) RemoveAll(name string) error  { return b.root.RemoveAll(name) }
func (b localBackend) Close() error                 { return b.root.Close() }

func (b localBackend) Sub(dir string) (Backend, error) {
	root, err := b.root.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return localBackend{root}, nil
}

// ── fs.FS view, for fs.WalkDir (archives, usage) ─────────────────────────

type backendFS struct{ b Backend }

func (f backendFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	info, err := f.b.Lstat(name)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return &dirFile{info: info}, nil
	}
	return f.b.Open(name)
}

// ReadDir follows the fs.ReadDirFS contract: entries sorted by name.
func (f backendFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrInvalid}
	}
	entries, err := f.b.ReadDir(name)
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	return entries, nil
}

// dirFile is what Open returns for a directory; fs.WalkDir lists directories
// through ReadDir, never through the file.
type dirFile struct{ info fs.FileInfo }

func (d *dirFile) Stat() (fs.FileInfo, error) { return d.info, nil }
func (d *dirFile) Close() error               { return nil }
func (d *dirFile) Read([]byte) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: d.info.Name(), Err: errors.New("is a directory")}
}

// treeSize adds up the regular files of a backend, as the quota counts them.
func treeSize(b Backend) int64 {
	var total int64
	_ = fs.WalkDir(backendFS{b}, ".", func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, err := d.Info(); err == nil && info.Mode().IsRegular() {
			total += info.Size()
		}
		return nil
	})
	return total
}

// usageKey identifies a drive in the usage cache.
func usageKey(backend string, rid int, owner string) string {
	return backend + "|" + strconv.Itoa(rid) + "|" + owner
}

func backendNotFound(name string) error { return fmt.Errorf("%w %q", errUnknownBackend, name) }
