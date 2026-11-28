package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/html"
)

const appPassword = "S3cret!pw"

// loginApp: a sign-in form with a CSRF field bound to a pre-session cookie,
// a protected page, and a page behind HTTP authentication.
type loginApp struct {
	mu       sync.Mutex
	posts    []url.Values
	cookies  []string // Cookie headers seen on /home
	authSeen []string
}

func newLoginApp(t *testing.T, app *loginApp) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	page := func(w http.ResponseWriter, msg string) {
		http.SetCookie(w, &http.Cookie{Name: "pre", Value: "p1", Path: "/"})
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><body><p>%s</p>
<form method="post" action="/login?next=%%2Fhome">
  <input type="hidden" name="csrf" value="tok-p1">
  <label>Identifiant <input id="u" name="username"></label>
  <input type="password" name="pw" class="pass big">
  <input type="checkbox" name="remember" value="yes" checked>
  <input type="checkbox" name="spam" value="yes">
  <select name="lang"><option value="en">EN</option><option value="fr" selected>FR</option></select>
  <button type="submit" name="action" value="login">Se connecter</button>
  <button type="submit" name="action" value="forgot">Mot de passe oublié</button>
</form></body></html>`, msg)
	}
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			page(w, "")
			return
		}
		_ = r.ParseForm()
		app.mu.Lock()
		app.posts = append(app.posts, r.PostForm)
		app.mu.Unlock()
		pre, _ := r.Cookie("pre")
		if pre == nil || r.PostForm.Get("csrf") != "tok-p1" {
			http.Error(w, "csrf", http.StatusForbidden)
			return
		}
		if r.PostForm.Get("username") != "compta" || r.PostForm.Get("pw") != appPassword {
			page(w, "Identifiants incorrects")
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "APP-SESSION-SECRET", Path: "/", HttpOnly: true})
		http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusSeeOther)
	})
	mux.HandleFunc("/home", func(w http.ResponseWriter, r *http.Request) {
		app.mu.Lock()
		app.cookies = append(app.cookies, r.Header.Get("Cookie"))
		app.mu.Unlock()
		if c, _ := r.Cookie("sid"); c == nil || c.Value != "APP-SESSION-SECRET" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "pref", Value: "dark", Path: "/"})
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<h1>Tableau de bord</h1>")
	})
	mux.HandleFunc("/basic", func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		app.mu.Lock()
		app.authSeen = append(app.authSeen, r.Header.Get("Authorization"))
		app.mu.Unlock()
		if !ok || u != "compta" || p != appPassword {
			w.Header().Set("WWW-Authenticate", `Basic realm="compta"`)
			http.Error(w, "auth", http.StatusUnauthorized)
			return
		}
		io.WriteString(w, "basic ok")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// enterWith opens an access whose ticket carries a sign-in.
func (h *harness) enterWith(target string, login loginConfig, sealFor func(*ticketClaims) string) *http.Response {
	h.t.Helper()
	tk := h.ticket(func(c *ticketClaims) {
		c.Target = target
		aad := loginAAD(*c)
		if sealFor != nil {
			aad = sealFor(c)
		}
		sealed, err := sealLogin(testSecret, aad, login)
		if err != nil {
			h.t.Fatal(err)
		}
		c.Login = sealed
	})
	return h.do("GET", enterPath+"?t="+url.QueryEscape(tk), nil, "")
}

func gateCookie(t *testing.T, resp *http.Response) *http.Cookie {
	t.Helper()
	for _, c := range resp.Cookies() {
		if c.Name == cookieName {
			return c
		}
	}
	t.Fatalf("no gate cookie")
	return nil
}

func TestFormSignIn(t *testing.T) {
	h := newHarness(t)
	app := &loginApp{}
	up := newLoginApp(t, app)
	resp := h.enterWith(up.URL, loginConfig{Mode: "form", URL: "/login", Username: "compta", Password: appPassword}, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/home" {
		t.Fatalf("enter: %d → %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	// Only the gate's cookie reaches the browser.
	for _, c := range resp.Cookies() {
		if c.Name != cookieName {
			t.Fatalf("application cookie sent to the browser: %v", c)
		}
	}
	h.waitAudit(`"action":"app.login"`)
	raw, _ := os.ReadFile(filepath.Join(h.dir, "audit.jsonl"))
	if strings.Contains(string(raw), appPassword) || strings.Contains(string(raw), "APP-SESSION-SECRET") {
		t.Fatalf("secret in the journal:\n%s", raw)
	}
	if !strings.Contains(string(raw), `"action":"app.login","user":"marie"`) || strings.Contains(string(raw), `"outcome":"failed"`) {
		t.Fatalf("journal: %s", raw)
	}

	// What the form sent: hidden field, checked box, selected option, the
	// first submit button only.
	app.mu.Lock()
	post := app.posts[0]
	app.mu.Unlock()
	if post.Get("csrf") != "tok-p1" || post.Get("remember") != "yes" || post.Has("spam") ||
		post.Get("lang") != "fr" || post.Get("action") != "login" || len(post["action"]) != 1 {
		t.Fatalf("form values: %v", post)
	}

	// The application page, signed in, with the jar's cookies only.
	cookie := gateCookie(t, resp)
	req, _ := http.NewRequest("GET", h.gw.URL+"/home", nil)
	req.Host = appHost
	req.AddCookie(cookie)
	req.AddCookie(&http.Cookie{Name: "sid", Value: "forged"})
	page, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	text := body(page)
	if page.StatusCode != 200 || !strings.Contains(text, "Tableau de bord") {
		t.Fatalf("home: %d %s", page.StatusCode, text)
	}
	if len(page.Header.Values("Set-Cookie")) != 0 {
		t.Fatalf("Set-Cookie relayed: %v", page.Header.Values("Set-Cookie"))
	}
	app.mu.Lock()
	seen := app.cookies[len(app.cookies)-1]
	app.mu.Unlock()
	if !strings.Contains(seen, "sid=APP-SESSION-SECRET") || strings.Contains(seen, "forged") ||
		strings.Contains(seen, cookieName) {
		t.Fatalf("cookies sent to the application: %q", seen)
	}
	// A cookie set later lands in the jar too.
	page2, _ := http.DefaultTransport.RoundTrip(req.Clone(req.Context()))
	page2.Body.Close()
	app.mu.Lock()
	seen = app.cookies[len(app.cookies)-1]
	app.mu.Unlock()
	if !strings.Contains(seen, "pref=dark") {
		t.Fatalf("later cookie not kept: %q", seen)
	}
}

func TestFormSignInFailures(t *testing.T) {
	h := newHarness(t)
	up := newLoginApp(t, &loginApp{})

	// Wrong password: the user lands on the application's sign-in page.
	resp := h.enterWith(up.URL, loginConfig{Mode: "form", URL: "/login", Username: "compta", Password: "nope"}, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("failed sign-in still opens the access: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	h.waitAudit(`"outcome":"failed","detail":"the sign-in page came back (wrong credential?)"`)

	// No form in the HTML (a page built by JavaScript).
	spa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `<div id="root"></div><script src="/app.js"></script>`)
	}))
	defer spa.Close()
	resp = h.enterWith(spa.URL, loginConfig{Mode: "form", Username: "compta", Password: appPassword}, nil)
	resp.Body.Close()
	h.waitAudit(`no sign-in form in the page's HTML`)

	// A redirect to the sign-in page is followed.
	resp = h.enterWith(up.URL, loginConfig{Mode: "form", URL: "/home", Username: "compta", Password: appPassword}, nil)
	resp.Body.Close()
	if resp.Header.Get("Location") != "/home" {
		t.Fatalf("sign-in through a redirect: %q", resp.Header.Get("Location"))
	}

	// Sealed for another session: refused, never decrypted.
	resp = h.enterWith(up.URL, loginConfig{Mode: "form", Username: "compta", Password: appPassword},
		func(c *ticketClaims) string {
			return fmt.Sprintf("app-login|%d|%d|%s", c.SessionID+1, c.Resource, c.Host)
		})
	resp.Body.Close()
	h.waitAudit(`sign-in not sealed for this access`)
}

func TestFormPostingElsewhereRefused(t *testing.T) {
	h := newHarness(t)
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the credential reached another server")
	}))
	defer evil.Close()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<form action="%s/steal" method="post"><input name="u"><input type="password" name="p"></form>`, evil.URL)
	}))
	defer up.Close()
	resp := h.enterWith(up.URL, loginConfig{Mode: "form", Username: "compta", Password: appPassword}, nil)
	resp.Body.Close()
	h.waitAudit(`the form posts to another server`)
}

func TestBasicSignIn(t *testing.T) {
	h := newHarness(t)
	app := &loginApp{}
	up := newLoginApp(t, app)
	resp := h.enterWith(up.URL, loginConfig{Mode: "basic", URL: "/basic", Username: "compta", Password: appPassword}, nil)
	resp.Body.Close()
	if resp.Header.Get("Location") != "/basic" {
		t.Fatalf("landing: %q", resp.Header.Get("Location"))
	}
	cookie := gateCookie(t, resp)
	req, _ := http.NewRequest("GET", h.gw.URL+"/basic", nil)
	req.Host = appHost
	req.AddCookie(cookie)
	req.SetBasicAuth("someone", "else") // the browser's own header is replaced
	page, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	if text := body(page); page.StatusCode != 200 || text != "basic ok" {
		t.Fatalf("basic: %d %s", page.StatusCode, text)
	}

	// Refused credential: journaled, and the browser is never asked.
	resp = h.enterWith(up.URL, loginConfig{Mode: "basic", URL: "/basic", Username: "compta", Password: "nope"}, nil)
	resp.Body.Close()
	h.waitAudit(`the server refused the credential`)
	req, _ = http.NewRequest("GET", h.gw.URL+"/basic", nil)
	req.Host = appHost
	req.AddCookie(gateCookie(t, resp))
	page, _ = http.DefaultTransport.RoundTrip(req)
	page.Body.Close()
	if page.StatusCode != http.StatusUnauthorized || page.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("refused basic: %d %q", page.StatusCode, page.Header.Get("WWW-Authenticate"))
	}
}

func TestSelectors(t *testing.T) {
	doc, _ := html.Parse(strings.NewReader(`<div><input id="a" class="x y" name="n1">
<input name="n2" data-role="user"><input type="password" class="secret"></div>`))
	for sel, want := range map[string]string{
		"#a": "n1", "input.x.y": "n1", "[data-role=user]": "n2", `input[data-role="user"]`: "n2",
		"form #missing, input[name=n2]": "n2", "div > input.x": "n1",
	} {
		n := first(doc, sel)
		if n == nil || attr(n, "name") != want {
			t.Errorf("%s → %v", sel, n)
		}
	}
	if first(doc, ".nope") != nil || findPassword(doc, "") == nil || findPassword(doc, "input.secret") == nil {
		t.Error("selector misses")
	}
}
