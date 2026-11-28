package main

// WebDAV access to a drive, for native clients (the agent mounts it as a
// drive letter or volume). Enterprise: the service only opens a WebDAV
// session from a ticket carrying "dav": true, which only the EE bastion signs
// (backend/src/pro/fileshare_dav.cc).
//
//   POST /files/api/r/{rid}/session {"ticket": ..., "mode": "token"}
//        → {"token": ...}; no cookie. Renew the same way before it expires.
//   ANY  /files/dav/r/{rid}/...  with "Authorization: Bearer <token>"
//
// The token is never accepted by the cookie API and the cookie never by
// WebDAV: a browser cannot be led to make WebDAV requests on its own (no
// CSRF), and a WebDAV client cannot drive the web interface. The tree is the
// user's drive (or the common drive of a file server); every write goes
// through the same Backend, quota and audit as the web interface. Locks are
// kept in memory, per drive, for Office's concurrent editing.

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/webdav"
)

const davPrefix = "/files/dav/r/"

var errDavNotAllowed = errors.New("WebDAV is not enabled for this ticket")

// davLocks hands out one lock system per drive: per user for personal
// drives, per resource for a common drive (every user edits the same files).
type davLocks struct {
	mu    sync.Mutex
	locks map[string]webdav.LockSystem
}

func (l *davLocks) forSession(sess *fileSession) webdav.LockSystem {
	key := sess.backend + "|" + strconv.Itoa(sess.resource)
	if !sess.storage.Shared() {
		key += "|" + sess.user
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.locks == nil {
		l.locks = make(map[string]webdav.LockSystem)
	}
	ls, ok := l.locks[key]
	if !ok {
		ls = webdav.NewMemLS()
		l.locks[key] = ls
	}
	return ls
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func (s *server) handleDav(w http.ResponseWriter, r *http.Request) {
	if s.cfg.secret == nil {
		writeError(w, http.StatusServiceUnavailable, "File share service is not configured")
		return
	}
	rid, ok := resourceID(r)
	if !ok {
		writeError(w, http.StatusNotFound, "Not found")
		return
	}
	token := bearerToken(r)
	s.mu.Lock()
	sess := s.sessions[token]
	s.mu.Unlock()
	if token == "" || sess == nil || !sess.dav || sess.resource != rid || sess.expires.Before(s.now()) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="EndoriumFort drive"`)
		writeError(w, http.StatusUnauthorized, "Drive session required")
		return
	}
	prefix := davPrefix + strconv.Itoa(rid)
	handler := &webdav.Handler{
		Prefix:     prefix,
		FileSystem: &davFS{s: s, sess: sess, r: r},
		LockSystem: s.davLocks.forSession(sess),
		Logger: func(req *http.Request, err error) {
			s.auditDav(req, sess, prefix, err)
		},
	}
	handler.ServeHTTP(w, r)
}

// auditDav journals what changes or reads file contents; listings
// (PROPFIND), OPTIONS and lock refreshes are too frequent to journal.
func (s *server) auditDav(r *http.Request, sess *fileSession, prefix string, err error) {
	action := map[string]string{
		http.MethodGet: "download", http.MethodPut: "upload", http.MethodDelete: "delete",
		"MKCOL": "mkdir", "MOVE": "rename", "COPY": "copy",
	}[r.Method]
	if action == "" {
		return
	}
	ev := auditEvent{Action: action, Root: "home", Path: strings.TrimPrefix(r.URL.Path, prefix), Detail: "webdav"}
	if dest := r.Header.Get("Destination"); dest != "" {
		if u, perr := url.Parse(dest); perr == nil {
			ev.Target = strings.TrimPrefix(u.Path, prefix)
		}
	}
	if err != nil {
		ev.Outcome = "denied"
		ev.Detail = "webdav: " + err.Error()
	}
	s.record(r, sess, ev)
}

// ── file system over the session's drive ─────────────────────────────────

type davFS struct {
	s    *server
	sess *fileSession
	r    *http.Request
}

func (d *davFS) view() (*driveView, error) { return d.s.openView(d.sess, "home") }

// rel turns a WebDAV name ("/a/b") into a backend name, hiding upload
// temporaries.
func davRel(name string) (string, error) {
	rel, err := cleanRel(name)
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(path.Base(rel), uploadTempPrefix) {
		return "", fs.ErrNotExist
	}
	return rel, nil
}

// davErr maps service errors onto the ones the WebDAV handler understands.
func davErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errNotFound):
		return fs.ErrNotExist
	case errors.Is(err, errForbidden):
		return fs.ErrPermission
	}
	return err
}

func (d *davFS) writableView() (*driveView, error) {
	view, err := d.view()
	if err != nil {
		return nil, err
	}
	if !view.writable {
		view.Close()
		return nil, fs.ErrPermission // read-only share, or a ransomware lockdown
	}
	return view, nil
}

func (d *davFS) Stat(_ context.Context, name string) (os.FileInfo, error) {
	rel, err := davRel(name)
	if err != nil {
		return nil, err
	}
	view, err := d.view()
	if err != nil {
		return nil, davErr(err)
	}
	defer view.Close()
	info, err := view.fs.Lstat(rel)
	if err != nil {
		return nil, davErr(err)
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return nil, fs.ErrNotExist
	}
	return info, nil
}

func (d *davFS) Mkdir(_ context.Context, name string, _ os.FileMode) error {
	rel, err := davRel(name)
	if err != nil {
		return err
	}
	if rel == "." {
		return fs.ErrExist
	}
	if !validName(path.Base(rel)) {
		return fs.ErrInvalid
	}
	view, err := d.writableView()
	if err != nil {
		return davErr(err)
	}
	defer view.Close()
	return davErr(view.fs.Mkdir(rel))
}

func (d *davFS) RemoveAll(_ context.Context, name string) error {
	rel, err := davRel(name)
	if err != nil {
		return err
	}
	if rel == "." {
		return fs.ErrPermission // the root of a drive stays
	}
	view, err := d.writableView()
	if err != nil {
		return davErr(err)
	}
	defer view.Close()
	if d.sess.versionDays > 0 {
		if err := d.s.versions.keepTree(d.s.driveRefFor(d.sess, view), view, rel, d.sess.versionDays); err != nil {
			return err
		}
	}
	if err := view.fs.RemoveAll(rel); err != nil {
		return davErr(err)
	}
	d.s.watch(d.sess, writeEvent{kind: "delete", name: view.ownerPath(rel)})
	d.s.invalidateUsage(view.usageKey)
	_ = d.s.store.pathDeleted(d.sess.resource, view.owner, view.ownerPath(rel))
	return nil
}

func (d *davFS) Rename(_ context.Context, oldName, newName string) error {
	from, err := davRel(oldName)
	if err != nil {
		return err
	}
	to, err := davRel(newName)
	if err != nil {
		return err
	}
	if from == "." || to == "." || !validName(path.Base(to)) {
		return fs.ErrInvalid
	}
	view, err := d.writableView()
	if err != nil {
		return davErr(err)
	}
	defer view.Close()
	if err := view.fs.Rename(from, to); err != nil {
		return davErr(err)
	}
	_ = d.s.store.pathMoved(d.sess.resource, view.owner, view.ownerPath(from), view.ownerPath(to))
	d.s.watch(d.sess, writeEvent{kind: "rename", name: view.ownerPath(to)})
	return nil
}

func (d *davFS) OpenFile(_ context.Context, name string, flag int, _ os.FileMode) (webdav.File, error) {
	rel, err := davRel(name)
	if err != nil {
		return nil, err
	}
	if flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND) == 0 {
		return d.openRead(rel)
	}
	if flag&os.O_APPEND != 0 {
		return nil, fs.ErrInvalid
	}
	return d.openWrite(rel)
}

func (d *davFS) openRead(rel string) (webdav.File, error) {
	view, err := d.view()
	if err != nil {
		return nil, davErr(err)
	}
	info, err := view.fs.Lstat(rel)
	if err != nil {
		view.Close()
		return nil, davErr(err)
	}
	switch {
	case info.IsDir() && info.Mode()&fs.ModeSymlink == 0:
		return &davDir{view: view, rel: rel, info: info}, nil
	case info.Mode().IsRegular():
		f, err := view.fs.Open(rel)
		if err != nil {
			view.Close()
			return nil, davErr(err)
		}
		return &davReadFile{File: f, view: view}, nil
	}
	view.Close()
	return nil, fs.ErrNotExist
}

// openWrite writes beside the target and swaps it in on Close, so a cut
// upload never leaves half a file in place of the previous one.
func (d *davFS) openWrite(rel string) (webdav.File, error) {
	if rel == "." || !validName(path.Base(rel)) {
		return nil, fs.ErrInvalid
	}
	view, err := d.writableView()
	if err != nil {
		return nil, davErr(err)
	}
	if existing, err := view.fs.Lstat(rel); err == nil && !existing.Mode().IsRegular() {
		view.Close()
		return nil, fs.ErrExist
	}
	// Bytes to expect: a PUT announces them (-1 when chunked), a LOCK on a
	// missing name creates an empty file, a COPY writes an unknown amount.
	var expected int64 = -1
	switch d.r.Method {
	case http.MethodPut:
		expected = d.r.ContentLength
	case "LOCK":
		expected = 0
	}
	if d.s.cfg.quota > 0 && !d.sess.storage.Shared() && expected > 0 {
		used, err := d.s.usageOfView(d.sess, view)
		if err == nil && used+expected > d.s.cfg.quota {
			view.Close()
			return nil, fs.ErrPermission
		}
	}
	if expected > d.s.cfg.maxUpload {
		view.Close()
		return nil, fs.ErrPermission
	}
	tmp := path.Join(path.Dir(rel), uploadTempPrefix+randomHex(8))
	w, err := view.fs.CreateExcl(tmp)
	if err != nil {
		view.Close()
		return nil, davErr(err)
	}
	return &davWriteFile{d: d, view: view, w: w, tmp: tmp, target: rel, expected: expected, modified: time.Now()}, nil
}

// ── files ────────────────────────────────────────────────────────────────

type davReadFile struct {
	File
	view *driveView
}

func (f *davReadFile) Readdir(int) ([]fs.FileInfo, error) { return nil, fs.ErrInvalid }
func (f *davReadFile) Write([]byte) (int, error)          { return 0, fs.ErrPermission }
func (f *davReadFile) Close() error {
	err := f.File.Close()
	f.view.Close()
	return err
}

type davDir struct {
	view *driveView
	rel  string
	info fs.FileInfo
	read bool
}

func (d *davDir) Read([]byte) (int, error)       { return 0, fs.ErrInvalid }
func (d *davDir) Write([]byte) (int, error)      { return 0, fs.ErrPermission }
func (d *davDir) Seek(int64, int) (int64, error) { return 0, nil }
func (d *davDir) Stat() (fs.FileInfo, error)     { return d.info, nil }
func (d *davDir) Close() error                   { d.view.Close(); return nil }
func (d *davDir) Readdir(count int) ([]fs.FileInfo, error) {
	if d.read {
		if count > 0 {
			return nil, io.EOF
		}
		return nil, nil
	}
	d.read = true
	items, err := d.view.fs.ReadDir(d.rel)
	if err != nil {
		return nil, davErr(err)
	}
	out := make([]fs.FileInfo, 0, len(items))
	for _, item := range items {
		if strings.HasPrefix(item.Name(), uploadTempPrefix) || item.Type()&fs.ModeSymlink != 0 {
			continue
		}
		if info, err := item.Info(); err == nil {
			out = append(out, info)
		}
	}
	return out, nil
}

type davWriteFile struct {
	d        *davFS
	view     *driveView
	w        io.WriteCloser
	tmp      string
	target   string
	expected int64 // bytes announced; -1 when unknown (chunked PUT, COPY)
	written  int64
	modified time.Time
	failed   bool
	closed   bool
}

func (f *davWriteFile) Write(p []byte) (int, error) {
	next := f.written + int64(len(p))
	if (f.expected >= 0 && next > f.expected) || next > f.d.s.cfg.maxUpload {
		f.failed = true
		return 0, errors.New("more data than announced or allowed")
	}
	n, err := f.w.Write(p)
	f.written += int64(n)
	if err != nil {
		f.failed = true
	}
	return n, err
}

func (f *davWriteFile) Read([]byte) (int, error)           { return 0, fs.ErrInvalid }
func (f *davWriteFile) Seek(int64, int) (int64, error)     { return f.written, nil }
func (f *davWriteFile) Readdir(int) ([]fs.FileInfo, error) { return nil, fs.ErrInvalid }
func (f *davWriteFile) Stat() (fs.FileInfo, error)         { return writtenInfo{f}, nil }

// Close swaps the new file in, unless the upload was cut short.
func (f *davWriteFile) Close() error {
	if f.closed {
		return nil
	}
	f.closed = true
	defer f.view.Close()
	closeErr := f.w.Close()
	complete := !f.failed && closeErr == nil && (f.expected < 0 || f.written == f.expected)
	if !complete {
		_ = f.view.fs.Remove(f.tmp)
		if closeErr != nil {
			return closeErr
		}
		return errors.New("upload incomplete")
	}
	sess := f.d.sess
	var before, after []byte
	replaced := false
	if existing, err := f.view.fs.Lstat(f.target); err == nil && existing.Mode().IsRegular() {
		replaced = true
		if sess.versionDays > 0 {
			before = sampleOf(f.view.fs, f.target)
		}
	}
	if sess.versionDays > 0 {
		after = sampleOf(f.view.fs, f.tmp)
	}
	if replaced && sess.versionDays > 0 {
		if err := f.d.s.versions.keep(f.d.s.driveRefFor(sess, f.view), f.view.ownerPath(f.target), f.view.fs, f.target, opOverwrite, sess.versionDays); err != nil {
			_ = f.view.fs.Remove(f.tmp)
			return err
		}
	}
	if err := replaceWith(f.view.fs, f.tmp, f.target); err != nil {
		return davErr(err)
	}
	f.d.s.invalidateUsage(f.view.usageKey)
	f.d.s.watch(sess, writeEvent{kind: "write", name: f.view.ownerPath(f.target), before: before, after: after, override: replaced})
	return nil
}

type writtenInfo struct{ f *davWriteFile }

func (i writtenInfo) Name() string       { return path.Base(i.f.target) }
func (i writtenInfo) Size() int64        { return i.f.written }
func (i writtenInfo) Mode() fs.FileMode  { return 0o640 }
func (i writtenInfo) ModTime() time.Time { return i.f.modified }
func (i writtenInfo) IsDir() bool        { return false }
func (i writtenInfo) Sys() any           { return nil }
