package main

// Per-file and per-folder traceability (issue #107).
//
// Every journal line says where the item lives, whatever root it was reached
// through: server.record fills owner/file/fileTarget from the session's view,
// so an access through a share is filed under the owner's path, and a later
// revocation of the share does not lose the link.
//
// POST /internal/spaces/{rid}/audit, with a bastion-signed audit order (same
// format as a purge order, type "audit"), returns the journal lines about a
// path in the drive space: the item itself, what is inside it (a folder), and
// operations on the folders containing it (a folder downloaded as zip, moved,
// deleted or shared). The whole journal chain is checked on the way, so the
// answer says whether the history it comes from is intact.

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	traceDefaultLimit = 500
	traceMaxLimit     = 2000
)

// locate fills the event's owner/file fields from its root and path.
func (s *server) locate(sess *fileSession, ev *auditEvent) {
	if ev.File != "" {
		return
	}
	shared := sess != nil && sess.storage != nil && sess.storage.Shared()
	locateEvent(ev, shared, func(id string) (share, bool) {
		sh, found, err := s.store.findShare(ev.Resource, id)
		return sh, found && err == nil
	})
}

// locateEvent maps an event's root-relative paths to its drive owner's paths.
// findShare resolves a share root ("share:<id>"); it may be nil.
func locateEvent(ev *auditEvent, shared bool, findShare func(id string) (share, bool)) {
	if !fileAction(ev.Action) {
		return
	}
	owner := ev.User
	if shared {
		owner = ""
	}
	id, isShare := strings.CutPrefix(ev.Root, "share:")
	// share.create / share.revoke carry the owner's own path.
	if !isShare || strings.HasPrefix(ev.Action, "share.") {
		if ev.Root != "" && ev.Root != "home" && !isShare {
			return
		}
		ev.Owner, ev.File, ev.FileTarget = owner, drivePath(ev.Path), ""
		if ev.Target != "" && ev.Action != "share.create" && ev.Action != "share.revoke" {
			ev.FileTarget = drivePath(ev.Target)
		}
		return
	}
	if findShare == nil {
		return
	}
	sh, ok := findShare(id)
	if !ok {
		return
	}
	ev.Owner = sh.Owner
	ev.File = sharePath(sh, ev.Path)
	if ev.Target != "" {
		ev.FileTarget = sharePath(sh, ev.Target)
	}
}

// fileAction tells whether an action is about an item of a drive (not the
// session or the space as a whole, nor a search of the journal).
func fileAction(action string) bool {
	return !strings.HasPrefix(action, "session.") && !strings.HasPrefix(action, "space.") &&
		!strings.HasPrefix(action, "audit.")
}

// drivePath normalises a client path to "/a/b" ("" when it is invalid or empty).
func drivePath(p string) string {
	if p == "" {
		return ""
	}
	rel, err := cleanRel(p)
	if err != nil {
		return ""
	}
	if rel == "." {
		return "/"
	}
	return "/" + rel
}

func sharePath(sh share, p string) string {
	if !sh.IsDir {
		return "/" + sh.Path
	}
	rel, err := cleanRel(p)
	if err != nil {
		return ""
	}
	if rel == "." {
		return "/" + sh.Path
	}
	return "/" + sh.Path + "/" + rel
}

// ── query ────────────────────────────────────────────────────────────────

type traceQuery struct {
	Path  string    `json:"path"`
	Owner string    `json:"owner"`
	From  time.Time `json:"from"`
	To    time.Time `json:"to"`
	Limit int       `json:"limit"`
}

type traceEvent struct {
	auditEvent
	Line int `json:"line"`
	// "item": the path itself; "inside": something in that folder;
	// "parent": an operation on a folder that contains it.
	Scope string `json:"scope"`
}

type traceResult struct {
	Events    []traceEvent `json:"events"`
	Truncated bool         `json:"truncated"`
	Scanned   int          `json:"scanned"`
	// Chain check over the whole journal.
	ChainIntact bool   `json:"chainIntact"`
	BrokenAt    int    `json:"brokenAt,omitempty"`
	Head        string `json:"head"`
}

// within reports how path p relates to the queried path q ("" = unrelated).
func within(p, q string) string {
	switch {
	case p == "":
		return ""
	case p == q:
		return "item"
	case q == "/" || strings.HasPrefix(p, q+"/"):
		return "inside"
	case p == "/" || strings.HasPrefix(q, p+"/"):
		return "parent"
	}
	return ""
}

var scopeRank = map[string]int{"": 0, "parent": 1, "inside": 2, "item": 3}

// traceMatch tells whether an event belongs to the query, and how.
func traceMatch(ev *auditEvent, rid int, q traceQuery, path string) string {
	if ev.Resource != rid {
		return ""
	}
	if !q.From.IsZero() || !q.To.IsZero() {
		ts, err := time.Parse(time.RFC3339Nano, ev.Time)
		if err != nil || (!q.From.IsZero() && ts.Before(q.From)) || (!q.To.IsZero() && ts.After(q.To)) {
			return ""
		}
	}
	if ev.File == "" && ev.FileTarget == "" {
		return ""
	}
	if q.Owner != "" && ev.Owner != q.Owner {
		return ""
	}
	// A rename matches on either end; keep the closer relation.
	scope := within(ev.File, path)
	if t := within(ev.FileTarget, path); scopeRank[t] > scopeRank[scope] {
		scope = t
	}
	// Listing a parent folder says nothing about the item.
	if scope == "parent" && ev.Action == "list" {
		return ""
	}
	return scope
}

// traceJournal scans the journal once: it checks the hash chain and keeps the
// last `limit` matching lines.
func traceJournal(r io.Reader, rid int, q traceQuery, findShare func(id string) (share, bool)) (traceResult, error) {
	res := traceResult{ChainIntact: true, Events: []traceEvent{}}
	path := drivePath(q.Path)
	if path == "" {
		path = "/"
	}
	limit := q.Limit
	if limit <= 0 {
		limit = traceDefaultLimit
	}
	if limit > traceMaxLimit {
		limit = traceMaxLimit
	}
	reader := bufio.NewReaderSize(r, 64*1024)
	prev := ""
	for lineNo := 1; ; lineNo++ {
		line, err := reader.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			break // a line still being written has no newline yet
		}
		if err != nil {
			return res, err
		}
		line = line[:len(line)-1]
		res.Scanned++
		var ev auditEvent
		if jerr := json.Unmarshal(line, &ev); jerr != nil || ev.Prev != prev {
			if res.ChainIntact {
				res.ChainIntact, res.BrokenAt = false, lineNo
			}
		}
		sum := sha256.Sum256(line)
		prev = hex.EncodeToString(sum[:])
		// Lines written before owner/file were journalled.
		if ev.File == "" && ev.FileTarget == "" {
			locateEvent(&ev, false, findShare)
		}
		scope := traceMatch(&ev, rid, q, path)
		if scope == "" {
			continue
		}
		res.Events = append(res.Events, traceEvent{auditEvent: ev, Line: lineNo, Scope: scope})
		if len(res.Events) > limit {
			res.Events = res.Events[1:]
			res.Truncated = true
		}
	}
	res.Head = prev
	// Newest first.
	for i, j := 0, len(res.Events)-1; i < j; i, j = i+1, j-1 {
		res.Events[i], res.Events[j] = res.Events[j], res.Events[i]
	}
	return res, nil
}

func (s *server) handleAuditQuery(w http.ResponseWriter, r *http.Request) {
	if s.cfg.secret == nil {
		writeError(w, http.StatusServiceUnavailable, "File share service is not configured")
		return
	}
	rid, ok := resourceID(r)
	if !ok {
		writeError(w, http.StatusNotFound, "Not found")
		return
	}
	var body struct {
		Order string `json:"order"`
		traceQuery
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body")
		return
	}
	now := s.now()
	ev := auditEvent{Action: "audit.query", Resource: rid, Path: body.Path, Target: body.Owner}
	claims, err := verifyOrder(s.cfg.secret, body.Order, ticketAudit, now)
	if err == nil && claims.Resource != rid {
		err = errors.New("order issued for another resource")
	}
	if err == nil && !s.replay.use(claims.Nonce, time.Unix(claims.Expires, 0), now) {
		err = errTicketReplayed
	}
	ev.User = claims.User
	if err != nil {
		ev.Outcome, ev.Detail = "denied", err.Error()
		s.audit.write(withIP(r, ev))
		writeError(w, http.StatusUnauthorized, "Invalid audit order")
		return
	}
	if body.Path != "" && drivePath(body.Path) == "" {
		writeError(w, http.StatusBadRequest, "Invalid path")
		return
	}
	var res traceResult
	if s.audit == nil || s.audit.path == "" {
		res = traceResult{ChainIntact: true, Events: []traceEvent{}}
	} else {
		f, err := os.Open(s.audit.path)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Journal unavailable")
			return
		}
		res, err = traceJournal(f, rid, body.traceQuery, func(id string) (share, bool) {
			sh, found, ferr := s.store.findShare(rid, id)
			return sh, found && ferr == nil
		})
		_ = f.Close()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Journal unreadable")
			return
		}
	}
	// The search itself is journalled, but written past server.record so it
	// carries no file location and is never traced as an access to the file.
	ev.Detail = "matches=" + strconv.Itoa(len(res.Events))
	s.audit.write(withIP(r, ev))
	writeJSON(w, http.StatusOK, res)
}

func withIP(r *http.Request, ev auditEvent) auditEvent {
	ev.RemoteIP = clientIP(r)
	if ev.Outcome == "" {
		ev.Outcome = "ok"
	}
	return ev
}
