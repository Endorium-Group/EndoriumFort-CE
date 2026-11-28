package main

// Web API over versions (versions.go): list and restore a file's versions,
// the recycle bin of a folder, and restoring a folder as it was at a date.
// All need versions enabled for the session (ticket "ver" claim, EE).
//
//	GET  /files/api/r/{rid}/versions?root=&path=   versions of a file
//	POST /files/api/r/{rid}/versions/restore      {root, path, id}
//	GET  /files/api/r/{rid}/trash?root=&path=      deleted files under a folder
//	POST /files/api/r/{rid}/restore-folder        {root, path, at}

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (s *server) versionView(w http.ResponseWriter, r *http.Request, sess *fileSession, root string, ev auditEvent, write bool) (*driveView, bool) {
	if sess.versionDays <= 0 {
		s.fail(w, r, sess, ev, errVersionsOff)
		return nil, false
	}
	view, err := s.openViewRaw(sess, root) // restoring stays allowed during a lockdown
	if err != nil {
		s.fail(w, r, sess, ev, err)
		return nil, false
	}
	if write && !view.writable {
		view.Close()
		s.fail(w, r, sess, ev, errForbidden)
		return nil, false
	}
	return view, true
}

// viewRelOf maps a drive path (owner-relative) back into the view, or false
// when it lies outside it.
func viewRelOf(view *driveView, ownerPath string) (string, bool) {
	switch {
	case view.onlyName != "":
		return view.onlyName, ownerPath == view.base
	case view.base == "":
		return ownerPath, true
	case ownerPath == view.base:
		return ".", true
	case strings.HasPrefix(ownerPath, view.base+"/"):
		return strings.TrimPrefix(ownerPath, view.base+"/"), true
	}
	return "", false
}

func (s *server) handleListVersions(w http.ResponseWriter, r *http.Request, sess *fileSession) {
	q := r.URL.Query()
	ev := auditEvent{Action: "versions.list", Root: q.Get("root"), Path: q.Get("path")}
	view, ok := s.versionView(w, r, sess, q.Get("root"), ev, false)
	if !ok {
		return
	}
	defer view.Close()
	rel, err := view.resolve(q.Get("path"))
	if err == nil && rel == "." && view.onlyName == "" {
		err = errBadPath
	}
	if err != nil {
		s.fail(w, r, sess, ev, err)
		return
	}
	if view.onlyName != "" {
		rel = view.onlyName
	}
	list, err := s.versions.versionsOf(s.driveRefFor(sess, view), view.ownerPath(rel))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Versions unavailable")
		return
	}
	if list == nil {
		list = []fileVersion{}
	}
	for i := range list {
		list[i].Path = "/" + rel
	}
	writeJSON(w, http.StatusOK, map[string]any{"versions": list, "versionDays": sess.versionDays})
}

func (s *server) handleRestoreVersion(w http.ResponseWriter, r *http.Request, sess *fileSession) {
	var req struct {
		Root string `json:"root"`
		Path string `json:"path"`
		ID   string `json:"id"`
	}
	ev := auditEvent{Action: "version.restore"}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body")
		return
	}
	ev.Root, ev.Path, ev.Detail = req.Root, req.Path, req.ID
	view, ok := s.versionView(w, r, sess, req.Root, ev, true)
	if !ok {
		return
	}
	defer view.Close()
	rel, err := view.resolve(req.Path)
	if err == nil && rel == "." && view.onlyName == "" {
		err = errBadPath
	}
	if err != nil {
		s.fail(w, r, sess, ev, err)
		return
	}
	if view.onlyName != "" {
		rel = view.onlyName
	}
	d := s.driveRefFor(sess, view)
	ownerPath := view.ownerPath(rel)
	f, _, err := s.versions.open(d, ownerPath, req.ID)
	if err != nil {
		s.fail(w, r, sess, ev, err)
		return
	}
	defer f.Close()
	n, err := s.restoreTo(sess, view, rel, d, ownerPath, f)
	if err != nil {
		s.fail(w, r, sess, ev, err)
		return
	}
	ev.Bytes = n
	s.record(r, sess, ev)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "size": n})
}

type trashItem struct {
	Path      string    `json:"path"`
	ID        string    `json:"id"`
	DeletedAt time.Time `json:"deletedAt"`
	Expires   time.Time `json:"expires"`
	Size      int64     `json:"size"`
}

// handleTrash lists files deleted under a folder that do not exist any more,
// with the version that holds their last content.
func (s *server) handleTrash(w http.ResponseWriter, r *http.Request, sess *fileSession) {
	q := r.URL.Query()
	ev := auditEvent{Action: "trash.list", Root: q.Get("root"), Path: q.Get("path")}
	view, ok := s.versionView(w, r, sess, q.Get("root"), ev, false)
	if !ok {
		return
	}
	defer view.Close()
	rel, err := view.resolve(q.Get("path"))
	if err != nil {
		s.fail(w, r, sess, ev, err)
		return
	}
	prefix := view.ownerPath(rel)
	if rel == "." && view.base == "" {
		prefix = ""
	}
	entries, err := s.versions.entries(s.driveRefFor(sess, view), prefix)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Recycle bin unavailable")
		return
	}
	items := []trashItem{}
	for ownerPath, list := range entries {
		last := list[0]
		if last.Op != opDelete {
			continue
		}
		vrel, inside := viewRelOf(view, ownerPath)
		if !inside {
			continue
		}
		if _, err := view.fs.Lstat(vrel); err == nil {
			continue // recreated since
		}
		items = append(items, trashItem{Path: "/" + vrel, ID: last.ID, DeletedAt: last.Created, Expires: last.Expires, Size: last.Size})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].DeletedAt.After(items[j].DeletedAt) })
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "versionDays": sess.versionDays})
}

// handleRestoreFolder brings every versioned file under a folder back to its
// content at a date: for each, the first version kept after that date holds
// the content it had then. Files unchanged since are left alone, and so are
// files created after the date.
func (s *server) handleRestoreFolder(w http.ResponseWriter, r *http.Request, sess *fileSession) {
	var req struct {
		Root string `json:"root"`
		Path string `json:"path"`
		At   string `json:"at"`
	}
	ev := auditEvent{Action: "folder.restore"}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body")
		return
	}
	ev.Root, ev.Path, ev.Detail = req.Root, req.Path, req.At
	at, err := time.Parse(time.RFC3339, req.At)
	if err != nil {
		writeError(w, http.StatusBadRequest, "at must be an RFC 3339 date")
		return
	}
	view, ok := s.versionView(w, r, sess, req.Root, ev, true)
	if !ok {
		return
	}
	defer view.Close()
	rel, err := view.resolve(req.Path)
	if err != nil {
		s.fail(w, r, sess, ev, err)
		return
	}
	if info, err := view.fs.Lstat(rel); err == nil && !info.IsDir() {
		s.fail(w, r, sess, ev, errBadPath)
		return
	}
	prefix := view.ownerPath(rel)
	if rel == "." && view.base == "" {
		prefix = ""
	}
	d := s.driveRefFor(sess, view)
	entries, err := s.versions.entries(d, prefix)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Versions unavailable")
		return
	}
	restored, failed := 0, 0
	for ownerPath, list := range entries {
		// list is newest first: the oldest version created after `at`.
		var pick *fileVersion
		for i := range list {
			if list[i].Created.After(at) {
				pick = &list[i]
			}
		}
		if pick == nil {
			continue
		}
		vrel, inside := viewRelOf(view, ownerPath)
		if !inside || vrel == "." {
			continue
		}
		f, _, err := s.versions.open(d, ownerPath, pick.ID)
		if err == nil {
			_, err = s.restoreTo(sess, view, vrel, d, ownerPath, f)
			f.Close()
		}
		if err != nil {
			failed++
			continue
		}
		restored++
	}
	ev.Bytes = int64(restored)
	if failed > 0 {
		ev.Outcome = "error"
		ev.Detail += " failed=" + strconv.Itoa(failed)
	}
	s.record(r, sess, ev)
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "restored": restored, "failed": failed})
}
