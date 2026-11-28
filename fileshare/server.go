package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	cookieName  = "ef_files"
	csrfHeader  = "X-EF-Files"
	apiPrefix   = "/files/api/r/"
	maxJSONBody = 64 << 10
)

type fileSession struct {
	token     string
	user      string
	userID    int
	resource  int
	sessionID int
	backend   string  // storage backend name, a key of server.backends
	storage   Storage // where this drive's files live; closed with the session
	dav       bool    // a WebDAV token session (dav.go), never a cookie one
	// Days versions are kept (versions.go); 0 = none.
	versionDays int
	expires     time.Time
}

// closeSessions releases the storage of sessions already removed from the
// map (network backends hold a connection). Called without s.mu held.
func closeSessions(list []*fileSession) {
	for _, sess := range list {
		if sess.storage != nil {
			_ = sess.storage.Close()
		}
	}
}

type server struct {
	cfg      config
	store    *store
	backends map[string]backendFactory
	audit    *auditLog
	replay   *replayGuard
	views    *viewRegistry
	now      func() time.Time

	mu       sync.Mutex
	sessions map[string]*fileSession

	usageMu sync.Mutex
	usage   map[string]usageEntry

	davLocks davLocks
	versions *versionStore
	guard    *ransomwareGuard
}

func newServer(cfg config, st *store, audit *auditLog) *server {
	return &server{
		cfg:      cfg,
		store:    st,
		backends: map[string]backendFactory{defaultBackend: localFactory(st)},
		versions: newVersionStore(cfg.dataDir),
		guard:    newRansomwareGuard(loadRansomwareConfig(), cfg.dataDir),
		audit:    audit,
		replay:   newReplayGuard(),
		views:    &viewRegistry{items: make(map[string]*viewRecord)},
		now:      time.Now,
		sessions: make(map[string]*fileSession),
		usage:    make(map[string]usageEntry),
	}
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("POST /internal/spaces/{rid}/purge", s.handlePurge)
	mux.HandleFunc("POST /internal/spaces/{rid}/audit", s.handleAuditQuery)
	mux.HandleFunc("POST /internal/spaces/{rid}/view", s.handleViewOpen)
	mux.HandleFunc("GET /internal/view/{id}/{$}", s.handleViewPage)
	mux.HandleFunc("GET /internal/view/{id}/doc", s.handleViewDoc)
	mux.HandleFunc("POST /files/api/r/{rid}/session", s.handleOpenSession)
	mux.HandleFunc("DELETE /files/api/r/{rid}/session", s.authed(s.handleCloseSession))
	mux.HandleFunc("GET /files/api/r/{rid}/me", s.authed(s.handleMe))
	mux.HandleFunc("GET /files/api/r/{rid}/list", s.authed(s.handleList))
	mux.HandleFunc("GET /files/api/r/{rid}/download", s.authed(s.handleDownload))
	mux.HandleFunc("PUT /files/api/r/{rid}/upload", s.authed(s.handleUpload))
	mux.HandleFunc("POST /files/api/r/{rid}/mkdir", s.authed(s.handleMkdir))
	mux.HandleFunc("POST /files/api/r/{rid}/rename", s.authed(s.handleRename))
	mux.HandleFunc("POST /files/api/r/{rid}/delete", s.authed(s.handleDelete))
	mux.HandleFunc("GET /files/api/r/{rid}/shares", s.authed(s.handleListShares))
	mux.HandleFunc("POST /files/api/r/{rid}/shares", s.authed(s.handleCreateShare))
	mux.HandleFunc("DELETE /files/api/r/{rid}/shares/{id}", s.authed(s.handleDeleteShare))
	mux.HandleFunc(davPrefix+"{rid}/", s.handleDav)
	mux.HandleFunc("GET /files/api/r/{rid}/versions", s.authed(s.handleListVersions))
	mux.HandleFunc("POST /files/api/r/{rid}/versions/restore", s.authed(s.handleRestoreVersion))
	mux.HandleFunc("GET /files/api/r/{rid}/trash", s.authed(s.handleTrash))
	mux.HandleFunc("POST /files/api/r/{rid}/restore-folder", s.authed(s.handleRestoreFolder))
	return securityHeaders(mux)
}

// Every answer is private, never cached, never rendered as a page.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
		h.Set("Cache-Control", "no-store")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func (s *server) reapLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	ticks := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := s.now()
			var expired []*fileSession
			s.mu.Lock()
			for token, sess := range s.sessions {
				if sess.expires.Before(now) {
					delete(s.sessions, token)
					expired = append(expired, sess)
				}
			}
			s.mu.Unlock()
			closeSessions(expired)
			if ticks++; ticks%10 == 0 {
				if n := s.versions.reap(); n > 0 {
					s.audit.write(auditEvent{Action: "versions.expire", Outcome: "ok", Bytes: int64(n)})
				}
			}
		}
	}
}

// ── helpers ──────────────────────────────────────────────────────────────

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxJSONBody))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func clientIP(r *http.Request) string {
	if ip := strings.TrimSpace(r.Header.Get("X-Real-IP")); ip != "" {
		return ip
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func resourceID(r *http.Request) (int, bool) {
	rid, err := strconv.Atoi(r.PathValue("rid"))
	return rid, err == nil && rid > 0
}

func (s *server) secureCookie(r *http.Request) bool {
	switch s.cfg.cookieSecure {
	case "1", "true", "yes":
		return true
	case "0", "false", "no":
		return false
	}
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func cookiePath(rid int) string { return apiPrefix + strconv.Itoa(rid) + "/" }

// authed resolves the session cookie of the resource in the URL and enforces
// the CSRF header on anything that changes state.
func (s *server) authed(next func(http.ResponseWriter, *http.Request, *fileSession)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.secret == nil {
			writeError(w, http.StatusServiceUnavailable, "File share service is not configured")
			return
		}
		rid, ok := resourceID(r)
		if !ok {
			writeError(w, http.StatusNotFound, "Not found")
			return
		}
		if r.Method != http.MethodGet && r.Header.Get(csrfHeader) != "1" {
			writeError(w, http.StatusForbidden, "Missing "+csrfHeader+" header")
			return
		}
		cookie, err := r.Cookie(cookieName)
		if err != nil || cookie.Value == "" {
			writeError(w, http.StatusUnauthorized, "File share session required")
			return
		}
		s.mu.Lock()
		sess := s.sessions[cookie.Value]
		s.mu.Unlock()
		// A WebDAV token is never a cookie session (dav.go).
		if sess == nil || sess.dav || sess.resource != rid || sess.expires.Before(s.now()) {
			writeError(w, http.StatusUnauthorized, "File share session expired")
			return
		}
		next(w, r, sess)
	}
}

func (s *server) record(r *http.Request, sess *fileSession, ev auditEvent) {
	if sess != nil {
		ev.User = sess.user
		ev.Resource = sess.resource
		ev.SessionID = sess.sessionID
	}
	ev.RemoteIP = clientIP(r)
	s.locate(sess, &ev)
	if ev.Outcome == "" {
		ev.Outcome = "ok"
	}
	s.audit.write(ev)
}

// ── session ──────────────────────────────────────────────────────────────

func (s *server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "configured": s.cfg.secret != nil})
}

func (s *server) handleOpenSession(w http.ResponseWriter, r *http.Request) {
	if s.cfg.secret == nil {
		writeError(w, http.StatusServiceUnavailable, "File share service is not configured")
		return
	}
	rid, ok := resourceID(r)
	if !ok {
		writeError(w, http.StatusNotFound, "Not found")
		return
	}
	if r.Header.Get(csrfHeader) != "1" {
		writeError(w, http.StatusForbidden, "Missing "+csrfHeader+" header")
		return
	}
	var body struct {
		Ticket string `json:"ticket"`
		// "token": a WebDAV session (dav.go), answered with a token, no cookie.
		Mode string `json:"mode,omitempty"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body")
		return
	}
	now := s.now()
	claims, err := verifyTicket(s.cfg.secret, body.Ticket, now)
	if err == nil && claims.Resource != rid {
		err = errors.New("ticket issued for another resource")
	}
	tokenMode := body.Mode == "token"
	if err == nil && body.Mode != "" && !tokenMode {
		err = errors.New("unknown session mode")
	}
	if err == nil && tokenMode && !claims.Dav {
		err = errDavNotAllowed
	}
	if err == nil && !s.replay.use(claims.Nonce, time.Unix(claims.Expires, 0), now) {
		err = errTicketReplayed
	}
	backend := claims.Backend
	if backend == "" {
		backend = defaultBackend
	}
	var storage Storage
	if err == nil {
		storage, err = s.openStorage(rid, backend, claims.BackendConfig)
	}
	if err != nil {
		s.record(r, nil, auditEvent{Action: "session.open", User: claims.User, Resource: rid,
			Outcome: "denied", Detail: err.Error()})
		writeError(w, http.StatusUnauthorized, "Invalid file share ticket")
		return
	}

	// A file server is reached now, so a wrong password or an unreachable
	// server is reported when the drive opens, not on the first listing.
	if storage.Shared() {
		home, err := storage.Home(rid, claims.User)
		if err != nil {
			_ = storage.Close()
			s.record(r, nil, auditEvent{Action: "session.open", User: claims.User, Resource: rid,
				Outcome: "error", Detail: err.Error()})
			status, msg := statusFor(err)
			writeError(w, status, msg)
			return
		}
		_ = home.Close()
	}

	expires := now.Add(s.cfg.sessionTTL)
	if end := time.Unix(claims.SessionExpires, 0); end.Before(expires) {
		expires = end
	}
	sess := &fileSession{
		token:       randomHex(32),
		user:        claims.User,
		userID:      claims.UserID,
		resource:    rid,
		sessionID:   claims.SessionID,
		backend:     backend,
		storage:     storage,
		dav:         tokenMode,
		versionDays: max(0, min(claims.Ver, maxVersionDays)),
		expires:     expires,
	}
	// A renewal replaces the previous session of the same client: the cookie
	// of a browser, or the bearer token a WebDAV client sends along.
	previous := ""
	if tokenMode {
		previous = bearerToken(r)
	} else if old, err := r.Cookie(cookieName); err == nil {
		previous = old.Value
	}
	var replaced []*fileSession
	s.mu.Lock()
	if prev := s.sessions[previous]; previous != "" && prev != nil && prev.user == sess.user &&
		prev.resource == rid && prev.dav == sess.dav {
		delete(s.sessions, previous)
		replaced = append(replaced, prev)
	}
	s.sessions[sess.token] = sess
	s.mu.Unlock()
	closeSessions(replaced)

	if tokenMode {
		s.record(r, sess, auditEvent{Action: "session.open", Detail: "webdav"})
		writeJSON(w, http.StatusOK, map[string]any{
			"user":       sess.user,
			"resourceId": rid,
			"token":      sess.token,
			"davPath":    davPrefix + strconv.Itoa(rid) + "/",
			"expiresAt":  expires.UTC().Format(time.RFC3339),
			"ttlSeconds": int(time.Until(expires).Seconds()),
		})
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    sess.token,
		Path:     cookiePath(rid),
		Expires:  expires,
		MaxAge:   int(time.Until(expires).Seconds()),
		HttpOnly: true,
		Secure:   s.secureCookie(r),
		SameSite: http.SameSiteStrictMode,
	})
	s.record(r, sess, auditEvent{Action: "session.open"})
	writeJSON(w, http.StatusOK, map[string]any{
		"user":       sess.user,
		"resourceId": rid,
		"expiresAt":  expires.UTC().Format(time.RFC3339),
		"ttlSeconds": int(time.Until(expires).Seconds()),
	})
}

// openStorage opens the storage a ticket asks for: a known backend, with its
// sealed settings when it has some.
func (s *server) openStorage(rid int, backend, sealed string) (Storage, error) {
	factory, known := s.backends[backend]
	if !known {
		return nil, backendNotFound(backend)
	}
	var cfg *backendConfig
	if sealed != "" {
		var err error
		if cfg, err = openBackendConfig(s.cfg.secret, rid, backend, sealed); err != nil {
			return nil, err
		}
	}
	return factory(cfg)
}

func (s *server) handleCloseSession(w http.ResponseWriter, r *http.Request, sess *fileSession) {
	s.mu.Lock()
	delete(s.sessions, sess.token)
	s.mu.Unlock()
	closeSessions([]*fileSession{sess})
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: "", Path: cookiePath(sess.resource), MaxAge: -1,
		HttpOnly: true, Secure: s.secureCookie(r), SameSite: http.SameSiteStrictMode,
	})
	s.record(r, sess, auditEvent{Action: "session.close"})
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *server) handleMe(w http.ResponseWriter, r *http.Request, sess *fileSession) {
	view, err := s.openView(sess, "home")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Drive unavailable")
		return
	}
	defer view.Close()
	// A common drive (a file server) is never walked for its size, has no
	// quota here and no sharing between users: everyone sees the same folder.
	shared := sess.storage.Shared()
	var used, quota int64
	if !shared {
		used, quota = s.usageOf(view.usageKey, view.fs), s.cfg.quota
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":           sess.user,
		"resourceId":     sess.resource,
		"expiresAt":      sess.expires.UTC().Format(time.RFC3339),
		"usedBytes":      used,
		"quotaBytes":     quota,
		"maxUploadBytes": s.cfg.maxUpload,
		"commonDrive":    shared,
		"versionDays":    sess.versionDays,
		"lockdown":       lockdownView(s, sess),
		"sharing":        !shared,
	})
}
