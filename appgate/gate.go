package main

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	cookieName   = "__ef_app"
	enterPath    = "/__ef/enter"
	logoutPath   = "/__ef/logout"
	healthPath   = "/__ef/healthz"
	bastionGrace = 60 * time.Second // keep serving while the bastion is briefly unreachable
)

// A browser's access to one application, opened from a bastion ticket.
type appSession struct {
	token     string
	user      string
	resource  int
	sessionID int
	host      string
	target    *url.URL
	expires   time.Time
	checkedAt time.Time // last time the bastion said the session is active
	// Server-side sign-in (#134): the application's cookies stay here, and
	// HTTP authentication is answered here; nil / empty otherwise.
	jar                  *cookiejar.Jar
	basicUser, basicPass string
	dlp                  *dlpPolicy  // transfer rules (#135), nil = none
	relay                *relayRoute // behind a relay (#160), nil = direct
}

type sessionKey struct{}

type gate struct {
	cfg    config
	audit  *auditLog
	replay *replayGuard
	client *http.Client // to the bastion
	tls    *tls.Config  // to the applications
	now    func() time.Time
	// isActive asks the bastion; replaced in tests.
	isActive func(sessionID int) (bool, error)
	// notify replaces the report of a blocked transfer to the bastion (tests).
	notify func(body []byte)

	mu       sync.Mutex
	sessions map[string]*appSession
	proxies  map[string]*httputil.ReverseProxy
}

func newGate(cfg config, audit *auditLog, tc *tls.Config) *gate {
	g := &gate{
		cfg:      cfg,
		audit:    audit,
		replay:   &replayGuard{seen: map[string]time.Time{}},
		client:   &http.Client{Timeout: 5 * time.Second, Transport: directTransport(nil)},
		tls:      tc,
		now:      time.Now,
		sessions: map[string]*appSession{},
		proxies:  map[string]*httputil.ReverseProxy{},
	}
	g.isActive = g.askBastion
	return g
}

// ── entry points ─────────────────────────────────────────────────────────

func (g *gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == healthPath {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
		return
	}
	host := requestHost(r)
	// The applications domain may change in the console (#133): the gate
	// trusts the host signed in each ticket and binds its cookie to it.
	// EF_APP_DOMAIN, when set, only narrows what it answers for.
	if host == "" || (g.cfg.domain != "" && (!strings.HasSuffix(host, "."+g.cfg.domain) ||
		strings.Contains(strings.TrimSuffix(host, "."+g.cfg.domain), "."))) {
		g.page(w, http.StatusNotFound, "Application inconnue", "Cette adresse ne correspond à aucune application publiée.")
		return
	}
	switch r.URL.Path {
	case enterPath:
		g.enter(w, r, host)
		return
	case logoutPath:
		g.logout(w, r)
		return
	}
	sess := g.sessionFor(r, host)
	if sess == nil {
		g.page(w, http.StatusUnauthorized, "Accès terminé",
			"Votre accès à cette application a expiré ou n'a pas été ouvert. Rouvrez-la depuis le bastion.")
		return
	}
	if ok, status := g.stillActive(sess, r); !ok {
		if status == http.StatusServiceUnavailable {
			g.page(w, status, "Bastion injoignable", "La session ne peut pas être vérifiée pour le moment. Réessayez dans un instant.")
			return
		}
		g.page(w, http.StatusUnauthorized, "Session terminée",
			"La session ouverte sur le bastion est terminée. Rouvrez l'application depuis le bastion.")
		return
	}
	g.forward(w, r, sess)
}

// enter trades a bastion ticket for a cookie on this application's host.
func (g *gate) enter(w http.ResponseWriter, r *http.Request, host string) {
	now := g.now()
	ev := auditEvent{Action: "app.open", Host: host, RemoteIP: clientIP(r)}
	if g.cfg.secret == nil {
		g.page(w, http.StatusServiceUnavailable, "Service non configuré", "L'accès direct aux applications n'est pas configuré.")
		return
	}
	claims, err := verifyTicket(g.cfg.secret, r.URL.Query().Get("t"), now)
	if err == nil && !strings.EqualFold(claims.Host, host) {
		err = errors.New("ticket issued for another application")
	}
	var target *url.URL
	if err == nil {
		target, err = parseTarget(claims.Target)
	}
	if err == nil && !g.replay.use(claims.Nonce, time.Unix(claims.Expires, 0), now) {
		err = errTicketReplayed
	}
	ev.User, ev.Resource, ev.SessionID = claims.User, claims.Resource, claims.SessionID
	if err != nil {
		ev.Outcome, ev.Detail = "denied", err.Error()
		g.audit.write(ev)
		g.page(w, http.StatusUnauthorized, "Lien invalide", "Ce lien d'accès est invalide ou a déjà servi. Rouvrez l'application depuis le bastion.")
		return
	}
	expires := now.Add(g.cfg.sessionTTL)
	if claims.SessionExpires > 0 {
		if end := time.Unix(claims.SessionExpires, 0); end.Before(expires) {
			expires = end
		}
	}
	sess := &appSession{token: randomHex(32), user: claims.User, resource: claims.Resource,
		sessionID: claims.SessionID, host: host, target: target, expires: expires, checkedAt: now,
		dlp: claims.DLP, relay: claims.Relay}
	landing := "/"
	if claims.Login != "" {
		// Signed in before the browser gets in; a failure leaves the
		// application's own sign-in page in front of the user.
		lev := auditEvent{Action: "app.login", User: claims.User, Resource: claims.Resource,
			SessionID: claims.SessionID, Host: host, RemoteIP: clientIP(r)}
		login, err := openLogin(g.cfg.secret, claims.Login, loginAAD(claims))
		var res loginResult
		if err != nil {
			res.detail = err.Error()
		} else {
			res = g.signIn(sess, login)
			login.Password = ""
		}
		if res.ok {
			lev.Detail = res.detail
			landing = res.landing
		} else {
			lev.Outcome, lev.Detail = "failed", res.detail
		}
		g.audit.write(lev)
	}
	g.mu.Lock()
	// A new ticket replaces this browser's previous access to the application.
	if old, err := r.Cookie(cookieName); err == nil {
		g.dropLocked(old.Value)
	}
	g.sessions[sess.token] = sess
	g.mu.Unlock()
	ev.Detail = target.Host
	g.audit.write(ev)
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: sess.token, Path: "/", HttpOnly: true,
		Secure: g.secureCookie(r), SameSite: http.SameSiteLaxMode,
		MaxAge: int(time.Until(expires) / time.Second),
	})
	w.Header().Set("Cache-Control", "no-store")
	if !strings.HasPrefix(landing, "/") || strings.HasPrefix(landing, "//") {
		landing = "/"
	}
	http.Redirect(w, r, landing, http.StatusSeeOther)
}

func (g *gate) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		g.mu.Lock()
		sess := g.sessions[c.Value]
		g.dropLocked(c.Value)
		g.mu.Unlock()
		if sess != nil {
			g.audit.write(auditEvent{Action: "app.close", User: sess.user, Resource: sess.resource,
				SessionID: sess.sessionID, Host: sess.host, Detail: "logout", RemoteIP: clientIP(r)})
		}
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	g.page(w, http.StatusOK, "Déconnecté", "Votre accès à cette application est fermé.")
}

func (g *gate) sessionFor(r *http.Request, host string) *appSession {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil
	}
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	for token, s := range g.sessions {
		if !s.expires.After(now) {
			g.dropLocked(token)
		}
	}
	sess := g.sessions[c.Value]
	if sess == nil || sess.host != host {
		return nil
	}
	return sess
}

// stillActive re-checks the bastion session every checkEvery; an ended
// session closes the access, an unreachable bastion is tolerated briefly.
func (g *gate) stillActive(sess *appSession, r *http.Request) (bool, int) {
	now := g.now()
	g.mu.Lock()
	fresh := now.Sub(sess.checkedAt) < g.cfg.checkEvery
	g.mu.Unlock()
	if fresh {
		return true, 0
	}
	active, err := g.isActive(sess.sessionID)
	if err != nil {
		g.mu.Lock()
		within := now.Sub(sess.checkedAt) < bastionGrace
		g.mu.Unlock()
		if within {
			return true, 0
		}
		return false, http.StatusServiceUnavailable
	}
	if !active {
		g.mu.Lock()
		g.dropLocked(sess.token)
		g.mu.Unlock()
		g.audit.write(auditEvent{Action: "app.close", User: sess.user, Resource: sess.resource,
			SessionID: sess.sessionID, Host: sess.host, Detail: "bastion session ended", RemoteIP: clientIP(r)})
		return false, http.StatusUnauthorized
	}
	g.mu.Lock()
	sess.checkedAt = now
	g.mu.Unlock()
	return true, 0
}

// askBastion: GET <bastion>/internal/appgate/sessions/<sid>, signed with the
// shared secret over "appgate|<sid>|<unix time>".
func (g *gate) askBastion(sessionID int) (bool, error) {
	if g.cfg.bastion == "" {
		return false, errors.New("bastion URL not configured")
	}
	ts := strconv.FormatInt(g.now().Unix(), 10)
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/internal/appgate/sessions/%d", g.cfg.bastion, sessionID), nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("X-EF-Appgate-Time", ts)
	req.Header.Set("X-EF-Appgate-Signature", sessionSignature(g.cfg.secret, sessionID, ts))
	resp, err := g.client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("bastion answered %d", resp.StatusCode)
	}
	var body struct {
		Active bool `json:"active"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body); err != nil {
		return false, err
	}
	return body.Active, nil
}

func eventSignature(secret []byte, ts, bodySum string) string {
	mac := hmac.New(sha256.New, secret)
	fmt.Fprintf(mac, "appgate-event|%s|%s", ts, bodySum)
	return hex.EncodeToString(mac.Sum(nil))
}

func sessionSignature(secret []byte, sessionID int, ts string) string {
	mac := hmac.New(sha256.New, secret)
	fmt.Fprintf(mac, "appgate|%d|%s", sessionID, ts)
	return hex.EncodeToString(mac.Sum(nil))
}

// dropLocked ends an access, and its relay proxy (one per access). g.mu held.
func (g *gate) dropLocked(token string) {
	if s := g.sessions[token]; s != nil && s.relay != nil {
		delete(g.proxies, s.target.String()+"|"+s.relay.Token)
	}
	delete(g.sessions, token)
}

// ── relay ────────────────────────────────────────────────────────────────

func (g *gate) proxyFor(target *url.URL, relay *relayRoute) *httputil.ReverseProxy {
	key := target.String()
	if relay != nil { // one per session: the token is the session's
		key += "|" + relay.Token
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if p := g.proxies[key]; p != nil {
		return p
	}
	p := &httputil.ReverseProxy{
		Transport:     gateTransport(g.tls, relay),
		FlushInterval: -1, // stream as it comes (SSE, long polls, downloads)
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = target.Host
			stripGateCookie(pr.Out)
			if sess, _ := pr.In.Context().Value(sessionKey{}).(*appSession); sess != nil {
				if sess.jar != nil {
					// Signed in by the gate: the application's cookies are the
					// jar's, never the browser's.
					pr.Out.Header.Del("Cookie")
					for _, c := range sess.jar.Cookies(pr.Out.URL) {
						pr.Out.AddCookie(c)
					}
				}
				if sess.basicUser != "" {
					pr.Out.SetBasicAuth(sess.basicUser, sess.basicPass)
				} else {
					pr.Out.Header.Del("Authorization")
				}
			}
			for name := range pr.Out.Header {
				if strings.HasPrefix(strings.ToLower(name), "x-ef-") {
					pr.Out.Header.Del(name)
				}
			}
			pr.SetXForwarded()
		},
	}
	p.ModifyResponse = func(resp *http.Response) error {
		publicOrigin, _ := resp.Request.Context().Value(originKey{}).(string)
		if loc := resp.Header.Get("Location"); loc != "" {
			resp.Header.Set("Location", rewriteLocation(loc, target, publicOrigin))
		}
		sess, _ := resp.Request.Context().Value(sessionKey{}).(*appSession)
		if sess != nil && sess.basicUser != "" {
			// Never let the browser ask for the credential.
			resp.Header.Del("WWW-Authenticate")
		}
		if sess != nil && sess.jar != nil {
			sess.jar.SetCookies(resp.Request.URL, resp.Cookies())
			resp.Header.Del("Set-Cookie")
		} else if cookies := resp.Header.Values("Set-Cookie"); len(cookies) > 0 {
			resp.Header.Del("Set-Cookie")
			for _, c := range cookies {
				resp.Header.Add("Set-Cookie", dropCookieDomain(c))
			}
		}
		if sess != nil && sess.dlp != nil {
			applyResponseRules(resp, sess.dlp)
		}
		return nil
	}
	p.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		if rec, ok := w.(*recorder); ok {
			rec.upstreamErr = err.Error()
		}
		g.page(w, http.StatusBadGateway, "Application injoignable",
			"Le bastion ne parvient pas à joindre cette application. Réessayez dans un instant ou prévenez votre administrateur.")
	}
	g.proxies[key] = p
	return p
}

func (g *gate) forward(w http.ResponseWriter, r *http.Request, sess *appSession) {
	upgrade := strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
	info := &blockInfo{}
	if sess.dlp != nil {
		// Transfer rules (#135): decided before anything reaches the application.
		if sess.dlp.ReadOnly && !safeMethod(r.Method) {
			g.blocked(r, sess, blockInfo{direction: "write", reason: "read-only:read-only access"})
			writeBlocked(w, blockedPage("write", "", "read-only", sess.dlp.Upload))
			return
		}
		bi, cleanup, err := g.inspectUpload(r, sess.dlp.Upload)
		defer cleanup()
		if err != nil {
			bi = &blockInfo{direction: "upload", reason: "blocked:upload could not be inspected"}
		}
		if bi != nil {
			code, _, _ := strings.Cut(bi.reason, ":")
			g.blocked(r, sess, *bi)
			writeBlocked(w, blockedPage("upload", bi.name, code, sess.dlp.Upload))
			return
		}
	}
	rec := &recorder{ResponseWriter: w}
	body := &countingBody{ReadCloser: r.Body}
	if r.Body != nil {
		r.Body = body
	}
	// The public origin rides the request context so ModifyResponse can
	// rewrite redirects to the internal host.
	ctx := context.WithValue(r.Context(), originKey{}, publicOrigin(r, g.secureCookie(r)))
	ctx = context.WithValue(ctx, blockKey{}, info)
	r = r.WithContext(context.WithValue(ctx, sessionKey{}, sess))
	// A download cut mid-stream aborts the handler (http.ErrAbortHandler):
	// the block is journaled on the way out all the same.
	defer func() {
		if info.reason != "" {
			g.blocked(r, sess, *info)
		}
	}()
	g.proxyFor(sess.target, sess.relay).ServeHTTP(rec, r)
	if !worthJournaling(r, rec, upgrade) {
		return
	}
	ev := auditEvent{Action: "app.request", User: sess.user, Resource: sess.resource, SessionID: sess.sessionID,
		Host: sess.host, Method: r.Method, Path: truncate(r.URL.Path, 512), Status: rec.status,
		BytesIn: body.n, BytesOut: rec.n, RemoteIP: clientIP(r)}
	switch {
	case upgrade:
		ev.Action, ev.Detail = "app.websocket", "upgrade"
	case isDownload(rec.Header()):
		ev.Action, ev.Detail = "app.download", rec.Header().Get("Content-Disposition")
	case r.Method != http.MethodGet && r.Method != http.MethodHead && isUpload(r):
		ev.Action = "app.upload"
	}
	if rec.status >= 400 {
		ev.Outcome = "error"
	}
	if rec.upstreamErr != "" {
		ev.Detail = truncate(rec.upstreamErr, 300)
	}
	g.audit.write(ev)
}

// What is worth journaling: navigations, writes, transfers, WebSockets and
// errors — not every script, style or image of a page.
func worthJournaling(r *http.Request, rec *recorder, upgrade bool) bool {
	if upgrade || rec.status >= 400 || isDownload(rec.Header()) {
		return true
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return true
	}
	return strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html")
}

func writeBlocked(w http.ResponseWriter, page []byte) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write(page)
}

func isDownload(h http.Header) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(h.Get("Content-Disposition"))), "attachment")
}

func isUpload(r *http.Request) bool {
	return strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data")
}

// ── helpers ──────────────────────────────────────────────────────────────

// directTransport reaches the applications and the bastion directly: an
// HTTP(S)_PROXY meant for the Internet must not see internal traffic.
func directTransport(tc *tls.Config) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.TLSClientConfig = tc
	return t
}

type originKey struct{}

func parseTarget(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("invalid application target")
	}
	u.Path, u.RawQuery, u.Fragment = "", "", ""
	return u, nil
}

func requestHost(r *http.Request) string {
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.TrimSuffix(host, ".")
}

func publicOrigin(r *http.Request, secure bool) string {
	scheme := "http"
	if secure {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

// rewriteLocation turns a redirect to the internal origin into one to the
// public host; other redirects are left alone.
func rewriteLocation(loc string, target *url.URL, publicOrigin string) string {
	u, err := url.Parse(loc)
	if err != nil || !u.IsAbs() || publicOrigin == "" {
		return loc
	}
	if !strings.EqualFold(u.Host, target.Host) && !strings.EqualFold(u.Hostname(), target.Hostname()) {
		return loc
	}
	pub, err := url.Parse(publicOrigin)
	if err != nil {
		return loc
	}
	u.Scheme, u.Host = pub.Scheme, pub.Host
	return u.String()
}

// dropCookieDomain keeps an application's cookies on its own subdomain: a
// Domain attribute naming the internal host would make the browser drop them.
func dropCookieDomain(setCookie string) string {
	parts := strings.Split(setCookie, ";")
	out := parts[:1]
	for _, p := range parts[1:] {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(p)), "domain=") {
			continue
		}
		out = append(out, p)
	}
	return strings.Join(out, ";")
}

// stripGateCookie removes this service's cookie before the request leaves.
func stripGateCookie(r *http.Request) {
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	for _, c := range cookies {
		if c.Name != cookieName {
			r.AddCookie(c)
		}
	}
}

func (g *gate) secureCookie(r *http.Request) bool {
	switch g.cfg.cookieSecure {
	case "1", "true", "yes":
		return true
	case "0", "false", "no":
		return false
	}
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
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

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (g *gate) page(w http.ResponseWriter, status int, title, text string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>%s</title>
<style>body{font-family:system-ui,sans-serif;background:#f4f5f7;color:#1b2430;display:grid;place-items:center;height:100vh;margin:0}
main{background:#fff;border:1px solid #dde1e6;border-radius:10px;padding:28px 32px;max-width:440px;text-align:center}
h1{font-size:19px;margin:0 0 8px}p{color:#5b6573;margin:0}</style></head>
<body><main><h1>%s</h1><p>%s</p></main></body></html>`, html.EscapeString(title), html.EscapeString(title), html.EscapeString(text))
}

// recorder captures the status and size of a relayed response while still
// letting the reverse proxy stream and hijack (WebSockets).
type recorder struct {
	http.ResponseWriter
	status      int
	n           int64
	upstreamErr string // why the application could not be reached
}

func (r *recorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.n += int64(n)
	return n, err
}

func (r *recorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *recorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := r.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijacking not supported")
	}
	if r.status == 0 {
		r.status = http.StatusSwitchingProtocols
	}
	return hj.Hijack()
}

func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

type countingBody struct {
	io.ReadCloser
	n int64
}

func (c *countingBody) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	c.n += int64(n)
	return n, err
}
