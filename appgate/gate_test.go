package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var testSecret = []byte("0123456789abcdef0123456789abcdef-appgate")

const appHost = "compta.apps.test"

type upstreamSeen struct {
	mu      sync.Mutex
	cookies []string
	hosts   []string
}

func newUpstream(t *testing.T, seen *upstreamSeen) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		seen.mu.Lock()
		seen.cookies = append(seen.cookies, r.Header.Get("Cookie"))
		seen.hosts = append(seen.hosts, r.Host)
		seen.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "APPSESSION", Value: "abc", Domain: "compta.cabinet.local", Path: "/"})
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<h1>Compta</h1>")
	})
	mux.HandleFunc("/redir", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/login?next=1", http.StatusFound)
	})
	mux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Disposition", `attachment; filename="export.csv"`)
		io.WriteString(w, "a;b\n1;2\n")
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		buf.Flush()
		line, _ := buf.ReadString('\n')
		buf.WriteString("echo:" + line)
		buf.Flush()
	})
	srv = httptest.NewServer(mux)
	return srv
}

type harness struct {
	t      *testing.T
	g      *gate
	gw     *httptest.Server
	up     *httptest.Server
	seen   *upstreamSeen
	dir    string
	active bool
	err    error
	now    time.Time
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, seen: &upstreamSeen{}, active: true, now: time.Now()}
	h.up = newUpstream(t, h.seen)
	h.dir = t.TempDir()
	audit, err := openAudit(filepath.Join(h.dir, "audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config{secret: testSecret, domain: "apps.test", bastion: "http://unused",
		sessionTTL: time.Hour, checkEvery: 15 * time.Second, cookieSecure: "0"}
	h.g = newGate(cfg, audit, nil)
	h.g.now = func() time.Time { return h.now }
	h.g.isActive = func(int) (bool, error) { return h.active, h.err }
	h.gw = httptest.NewServer(h.g)
	t.Cleanup(func() { h.gw.Close(); h.up.Close() })
	return h
}

func (h *harness) ticket(mutate func(*ticketClaims)) string {
	c := ticketClaims{Version: 1, Type: "app", User: "marie", UserID: 2, Resource: 7, SessionID: 42,
		Host: appHost, Target: h.up.URL, IssuedAt: h.now.Unix(), Expires: h.now.Add(time.Minute).Unix(),
		SessionExpires: h.now.Add(time.Hour).Unix(), Nonce: randomHex(8)}
	if mutate != nil {
		mutate(&c)
	}
	tk, err := signTicket(testSecret, c)
	if err != nil {
		h.t.Fatal(err)
	}
	return tk
}

// do sends a request to the gate as if for appHost.
func (h *harness) do(method, path string, cookie *http.Cookie, host string) *http.Response {
	h.t.Helper()
	req, _ := http.NewRequest(method, h.gw.URL+path, nil)
	if host == "" {
		host = appHost
	}
	req.Host = host
	if cookie != nil {
		req.AddCookie(cookie)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	return resp
}

func (h *harness) enter() *http.Cookie {
	h.t.Helper()
	resp := h.do("GET", enterPath+"?t="+url.QueryEscape(h.ticket(nil)), nil, "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		h.t.Fatalf("enter: %d", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if c.Name == cookieName {
			if !c.HttpOnly || c.Domain != "" {
				h.t.Fatalf("cookie must be host-only and HttpOnly: %+v", c)
			}
			return c
		}
	}
	h.t.Fatal("no cookie")
	return nil
}

// waitAudit waits for a journal line: the gate journals a request once the
// relay returns, which can be just after the client has the response.
func (h *harness) waitAudit(want string) {
	h.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		raw, _ := os.ReadFile(filepath.Join(h.dir, "audit.jsonl"))
		if strings.Contains(string(raw), want) {
			return
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("audit lacks %s:\n%s", want, raw)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func body(resp *http.Response) string {
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func TestTicketExchangeAndRelay(t *testing.T) {
	h := newHarness(t)
	if resp := h.do("GET", "/", nil, ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no cookie: %d", resp.StatusCode)
	}
	c := h.enter()
	resp := h.do("GET", "/", c, "")
	if resp.StatusCode != 200 || !strings.Contains(body(resp), "Compta") {
		t.Fatalf("relay: %d", resp.StatusCode)
	}
	// The app's cookie stays on the subdomain; the gate's never reaches the app.
	for _, sc := range resp.Header.Values("Set-Cookie") {
		if strings.Contains(strings.ToLower(sc), "domain=") {
			t.Fatalf("domain kept: %s", sc)
		}
	}
	h.seen.mu.Lock()
	if strings.Contains(h.seen.cookies[0], cookieName) || h.seen.hosts[0] != strings.TrimPrefix(h.up.URL, "http://") {
		t.Fatalf("upstream saw cookie %q host %q", h.seen.cookies[0], h.seen.hosts[0])
	}
	h.seen.mu.Unlock()
	// Redirects to the internal origin come back on the public host.
	resp = h.do("GET", "/redir", c, "")
	loc := resp.Header.Get("Location")
	resp.Body.Close()
	if !strings.HasPrefix(loc, "http://"+appHost) || !strings.HasSuffix(loc, "/login?next=1") {
		t.Fatalf("location: %s", loc)
	}
	// The cookie of one application opens no other.
	if resp := h.do("GET", "/", c, "paie.apps.test"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("other app: %d", resp.StatusCode)
	}
	// Download journaled.
	h.do("GET", "/download", c, "").Body.Close()
	for _, want := range []string{`"action":"app.open"`, `"action":"app.request"`, `"action":"app.download"`} {
		h.waitAudit(want)
	}
}

func TestTicketRejected(t *testing.T) {
	h := newHarness(t)
	tk := h.ticket(nil)
	if resp := h.do("GET", enterPath+"?t="+url.QueryEscape(tk), nil, ""); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("first use: %d", resp.StatusCode)
	}
	cases := map[string]string{
		"replay":        tk,
		"other host":    h.ticket(func(c *ticketClaims) { c.Host = "paie.apps.test" }),
		"expired":       h.ticket(func(c *ticketClaims) { c.Expires = h.now.Add(-time.Hour).Unix() }),
		"bad target":    h.ticket(func(c *ticketClaims) { c.Target = "file:///etc/passwd" }),
		"wrong type":    h.ticket(func(c *ticketClaims) { c.Type = "purge" }),
		"bad signature": tk + "00",
	}
	for name, ticket := range cases {
		if resp := h.do("GET", enterPath+"?t="+url.QueryEscape(ticket), nil, ""); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, resp.StatusCode)
		}
	}
	if resp := h.do("GET", "/", nil, "evil.example.com"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("foreign host: %d", resp.StatusCode)
	}
	if resp := h.do("GET", "/", nil, "a.b.apps.test"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("nested host: %d", resp.StatusCode)
	}
}

func TestBastionSessionEnd(t *testing.T) {
	h := newHarness(t)
	c := h.enter()
	// Unreachable bastion: tolerated for the grace period, then refused.
	h.err = errors.New("down")
	h.now = h.now.Add(20 * time.Second)
	if resp := h.do("GET", "/", c, ""); resp.StatusCode != 200 {
		t.Fatalf("within grace: %d", resp.StatusCode)
	}
	h.now = h.now.Add(time.Minute)
	if resp := h.do("GET", "/", c, ""); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("beyond grace: %d", resp.StatusCode)
	}
	// The bastion ends the session: the access closes for good.
	h.err, h.active = nil, false
	if resp := h.do("GET", "/", c, ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("ended: %d", resp.StatusCode)
	}
	h.active = true
	if resp := h.do("GET", "/", c, ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("closed access reopened: %d", resp.StatusCode)
	}
	h.waitAudit(`"action":"app.close"`)
}

func TestWebSocketPassthrough(t *testing.T) {
	h := newHarness(t)
	c := h.enter()
	conn, err := net.Dial("tcp", strings.TrimPrefix(h.gw.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: %s=%s\r\n\r\n",
		appHost, cookieName, c.Value)
	reader := bufio.NewReader(conn)
	status, _ := reader.ReadString('\n')
	if !strings.Contains(status, "101") {
		t.Fatalf("upgrade: %q", status)
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	fmt.Fprint(conn, "hello\n")
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	echo, _ := reader.ReadString('\n')
	if echo != "echo:hello\n" {
		t.Fatalf("echo: %q", echo)
	}
	conn.Close()
	h.waitAudit(`"action":"app.websocket"`)
}

func TestSessionSignature(t *testing.T) {
	a := sessionSignature(testSecret, 42, "1700000000")
	if a == sessionSignature(testSecret, 43, "1700000000") || a == sessionSignature([]byte("other"), 42, "1700000000") || len(a) != 64 {
		t.Fatal("signature must bind the secret and the session")
	}
}

func TestNoStaticDomain(t *testing.T) {
	h := newHarness(t)
	h.g.cfg.domain = "" // the domain is managed in the console
	c := h.enter()
	if resp := h.do("GET", "/", c, ""); resp.StatusCode != 200 {
		t.Fatalf("relay without a static domain: %d", resp.StatusCode)
	}
	// The cookie still opens its own host only.
	if resp := h.do("GET", "/", c, "evil.example.com"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("other host: %d", resp.StatusCode)
	}
}
