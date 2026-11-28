package main

// Server-side sign-in (#134). When the bastion's Enterprise module hands a
// sign-in over, the ticket carries it sealed for the gate ("lg" claim:
// AES-256-GCM under a key derived from the shared secret, bound to the
// session, resource and host). On /__ef/enter the gate signs in to the
// application itself — HTTP authentication, or the sign-in form posted from
// the page's HTML — into a cookie jar of its own. From then on the
// application's cookies stay in that jar: none is sent to the browser, and
// the browser's own cookies are not forwarded. The credential and the
// application's session cookie never reach the device.
//
// A form built by JavaScript (no <form> in the page's HTML) cannot be posted
// from here: such applications sign in in the isolated browser instead.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/html"
)

// The sign-in, as sealed by the bastion (app_access.cc).
type loginConfig struct {
	Mode           string `json:"m"`   // basic | form
	URL            string `json:"url"` // sign-in page path ("" = start page)
	UserSelector   string `json:"us"`
	PassSelector   string `json:"ps"`
	SubmitSelector string `json:"ss"`
	Username       string `json:"u"`
	Password       string `json:"p"`
}

const (
	loginTimeout  = 20 * time.Second
	loginMaxBody  = 2 << 20
	loginKeyLabel = "endoriumfort-appgate-login/v1"
)

func loginAAD(c ticketClaims) string {
	return fmt.Sprintf("app-login|%d|%d|%s", c.SessionID, c.Resource, c.Host)
}

func loginKey(secret []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(loginKeyLabel))
	return mac.Sum(nil)
}

func openLogin(secret []byte, sealed, aad string) (*loginConfig, error) {
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(raw) < 12+16 {
		return nil, errors.New("malformed sign-in")
	}
	block, err := aes.NewCipher(loginKey(secret))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, raw[:12], raw[12:], []byte(aad))
	if err != nil {
		return nil, errors.New("sign-in not sealed for this access")
	}
	var c loginConfig
	if err := json.Unmarshal(plain, &c); err != nil || (c.Mode != "basic" && c.Mode != "form") {
		return nil, errors.New("malformed sign-in")
	}
	for i := range plain {
		plain[i] = 0
	}
	return &c, nil
}

// sealLogin is the bastion's side, for the tests.
func sealLogin(secret []byte, aad string, c loginConfig) (string, error) {
	plain, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(loginKey(secret))
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := []byte(randomHex(6)) // 12 bytes
	return base64.RawURLEncoding.EncodeToString(append(nonce, gcm.Seal(nil, nonce, plain, []byte(aad))...)), nil
}

// loginResult: ok, a detail for the journal (never the credential) and where
// to send the browser afterwards (a path on the application).
type loginResult struct {
	ok      bool
	detail  string
	landing string
}

// signIn runs the sign-in for a new access, into sess.jar.
func (g *gate) signIn(sess *appSession, c *loginConfig) loginResult {
	jar, _ := cookiejar.New(nil)
	sess.jar = jar
	client := &http.Client{Transport: gateTransport(g.tls, sess.relay), Jar: jar, Timeout: loginTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			return nil
		}}
	start := *sess.target
	start.Path = "/"
	if c.URL != "" {
		if u, err := url.Parse(c.URL); err == nil && u.Host == "" && strings.HasPrefix(u.Path, "/") {
			start.Path, start.RawQuery = u.Path, u.RawQuery
		}
	}
	if c.Mode == "basic" {
		sess.basicUser, sess.basicPass = c.Username, c.Password
		req, _ := http.NewRequest(http.MethodGet, start.String(), nil)
		req.SetBasicAuth(c.Username, c.Password)
		resp, err := client.Do(req)
		if err != nil {
			return loginResult{detail: "application unreachable: " + truncate(err.Error(), 200)}
		}
		drain(resp)
		if resp.StatusCode == http.StatusUnauthorized {
			return loginResult{detail: "the server refused the credential"}
		}
		return loginResult{ok: true, detail: "basic", landing: start.RequestURI()}
	}

	page, err := client.Get(start.String())
	if err != nil {
		return loginResult{detail: "application unreachable: " + truncate(err.Error(), 200)}
	}
	body, _ := io.ReadAll(io.LimitReader(page.Body, loginMaxBody))
	page.Body.Close()
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return loginResult{detail: "unreadable sign-in page"}
	}
	pass := findPassword(doc, c.PassSelector)
	if pass == nil {
		return loginResult{detail: "no sign-in form in the page's HTML (built by JavaScript? use the isolated browser)"}
	}
	form := ancestor(pass, "form")
	if form == nil {
		return loginResult{detail: "the password field is not in a form"}
	}
	values, err := formValues(doc, form, pass, c)
	if err != nil {
		return loginResult{detail: err.Error()}
	}
	action := page.Request.URL
	if a := attr(form, "action"); strings.TrimSpace(a) != "" {
		if action, err = page.Request.URL.Parse(strings.TrimSpace(a)); err != nil {
			return loginResult{detail: "invalid form action"}
		}
	}
	// The credential goes to the application, nowhere else.
	if !strings.EqualFold(action.Host, sess.target.Host) || action.Scheme != sess.target.Scheme {
		return loginResult{detail: "the form posts to another server (" + action.Host + "): refused"}
	}
	method := strings.ToUpper(attr(form, "method"))
	var req *http.Request
	if method == http.MethodGet {
		u := *action
		u.RawQuery = values.Encode()
		req, _ = http.NewRequest(http.MethodGet, u.String(), nil)
	} else {
		req, _ = http.NewRequest(http.MethodPost, action.String(), strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	origin := page.Request.URL.Scheme + "://" + page.Request.URL.Host
	req.Header.Set("Origin", origin)
	req.Header.Set("Referer", page.Request.URL.String())
	resp, err := client.Do(req)
	if err != nil {
		return loginResult{detail: "sign-in failed: " + truncate(err.Error(), 200)}
	}
	after, _ := io.ReadAll(io.LimitReader(resp.Body, loginMaxBody))
	resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return loginResult{detail: "the application answered " + strconv.Itoa(resp.StatusCode)}
	}
	if resp.StatusCode >= 400 {
		return loginResult{detail: "the application answered " + strconv.Itoa(resp.StatusCode)}
	}
	if next, err := html.Parse(bytes.NewReader(after)); err == nil && findPassword(next, c.PassSelector) != nil {
		return loginResult{detail: "the sign-in page came back (wrong credential?)"}
	}
	landing := "/"
	if final := resp.Request.URL; strings.EqualFold(final.Host, sess.target.Host) {
		landing = final.RequestURI()
	}
	return loginResult{ok: true, detail: "form", landing: landing}
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, loginMaxBody))
	resp.Body.Close()
}

// formValues: what a browser would send for the form, with the credential in
// the user and password fields and the submit button that was "clicked".
func formValues(doc, form, pass *html.Node, c *loginConfig) (url.Values, error) {
	var user *html.Node
	if c.UserSelector != "" {
		user = first(doc, c.UserSelector)
	}
	var fields []*html.Node
	walk(form, func(n *html.Node) {
		if n.Type == html.ElementNode && (n.Data == "input" || n.Data == "select" || n.Data == "textarea" || n.Data == "button") {
			fields = append(fields, n)
		}
	})
	if user == nil {
		// The text field closest before the password field, else the first.
		for i := len(fields) - 1; i >= 0; i-- {
			if fields[i] == pass {
				for j := i - 1; j >= 0; j-- {
					if isTextInput(fields[j]) {
						user = fields[j]
						break
					}
				}
				break
			}
		}
		if user == nil {
			for _, f := range fields {
				if isTextInput(f) {
					user = f
					break
				}
			}
		}
	}
	if user == nil && c.Username != "" {
		return nil, errors.New("no user name field in the sign-in form")
	}
	var submit *html.Node
	if c.SubmitSelector != "" {
		submit = first(doc, c.SubmitSelector)
	}
	values := url.Values{}
	submitted := false
	for _, f := range fields {
		name := attr(f, "name")
		typ := strings.ToLower(attr(f, "type"))
		if name == "" || hasAttr(f, "disabled") {
			continue
		}
		switch {
		case f == pass:
			values.Add(name, c.Password)
		case f == user:
			values.Add(name, c.Username)
		case f.Data == "button" || (f.Data == "input" && (typ == "submit" || typ == "image")):
			// Only the button used to submit is sent: the chosen one, else
			// the first (implicit submission).
			if (submit != nil && f == submit) || (submit == nil && !submitted) {
				values.Add(name, attr(f, "value"))
				submitted = true
			}
		case f.Data == "input" && (typ == "checkbox" || typ == "radio"):
			if hasAttr(f, "checked") {
				v := attr(f, "value")
				if v == "" {
					v = "on"
				}
				values.Add(name, v)
			}
		case f.Data == "input" && (typ == "reset" || typ == "file"):
		case f.Data == "select":
			values.Add(name, selectValue(f))
		case f.Data == "textarea":
			values.Add(name, text(f))
		default:
			values.Add(name, attr(f, "value"))
		}
	}
	return values, nil
}

func isTextInput(n *html.Node) bool {
	if n.Data != "input" || hasAttr(n, "disabled") {
		return false
	}
	switch strings.ToLower(attr(n, "type")) {
	case "", "text", "email", "tel":
		return true
	}
	return false
}

func findPassword(doc *html.Node, selector string) *html.Node {
	if selector != "" {
		return first(doc, selector)
	}
	var found *html.Node
	walk(doc, func(n *html.Node) {
		if found == nil && n.Type == html.ElementNode && n.Data == "input" &&
			strings.EqualFold(attr(n, "type"), "password") {
			found = n
		}
	})
	return found
}

func selectValue(n *html.Node) string {
	var firstOpt, chosen *html.Node
	walk(n, func(o *html.Node) {
		if o.Type == html.ElementNode && o.Data == "option" {
			if firstOpt == nil {
				firstOpt = o
			}
			if chosen == nil && hasAttr(o, "selected") {
				chosen = o
			}
		}
	})
	if chosen == nil {
		chosen = firstOpt
	}
	if chosen == nil {
		return ""
	}
	if hasAttr(chosen, "value") {
		return attr(chosen, "value")
	}
	return strings.TrimSpace(text(chosen))
}

// ── tiny HTML helpers ────────────────────────────────────────────────────

func walk(n *html.Node, fn func(*html.Node)) {
	fn(n)
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		walk(c, fn)
	}
}

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val
		}
	}
	return ""
}

func hasAttr(n *html.Node, key string) bool {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return true
		}
	}
	return false
}

func text(n *html.Node) string {
	var b strings.Builder
	walk(n, func(c *html.Node) {
		if c.Type == html.TextNode {
			b.WriteString(c.Data)
		}
	})
	return b.String()
}

func ancestor(n *html.Node, tag string) *html.Node {
	for p := n.Parent; p != nil; p = p.Parent {
		if p.Type == html.ElementNode && p.Data == tag {
			return p
		}
	}
	return nil
}

// first returns the first element matching a CSS selector. Supported: a
// comma-separated list of compound selectors (tag, #id, .class, [attr],
// [attr=value]); with combinators, only the last compound is used — the
// gate reads HTML, it does not lay pages out.
func first(doc *html.Node, selector string) *html.Node {
	var found *html.Node
	for _, part := range strings.Split(selector, ",") {
		fields := strings.Fields(strings.NewReplacer(">", " ", "+", " ", "~", " ").Replace(part))
		if len(fields) == 0 {
			continue
		}
		compound, ok := parseCompound(fields[len(fields)-1])
		if !ok {
			continue
		}
		walk(doc, func(n *html.Node) {
			if found == nil && n.Type == html.ElementNode && compound.matches(n) {
				found = n
			}
		})
		if found != nil {
			return found
		}
	}
	return nil
}

type attrTest struct {
	key, value string
	hasValue   bool
}

type compound struct {
	tag     string
	id      string
	classes []string
	attrs   []attrTest
}

func parseCompound(s string) (compound, bool) {
	var c compound
	i := 0
	readName := func() string {
		start := i
		for i < len(s) && (s[i] == '-' || s[i] == '_' || s[i] == ':' ||
			(s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= '0' && s[i] <= '9')) {
			i++
		}
		return s[start:i]
	}
	c.tag = strings.ToLower(readName())
	if c.tag == "*" {
		c.tag = ""
	}
	for i < len(s) {
		switch s[i] {
		case '#':
			i++
			c.id = readName()
		case '.':
			i++
			c.classes = append(c.classes, readName())
		case '[':
			end := strings.IndexByte(s[i:], ']')
			if end < 0 {
				return c, false
			}
			body := s[i+1 : i+end]
			i += end + 1
			key, value, hasValue := strings.Cut(body, "=")
			value = strings.Trim(value, `"'`)
			c.attrs = append(c.attrs, attrTest{strings.TrimSpace(key), value, hasValue})
		case '*':
			i++
		default:
			return c, false
		}
	}
	return c, true
}

func (c compound) matches(n *html.Node) bool {
	if c.tag != "" && n.Data != c.tag {
		return false
	}
	if c.id != "" && attr(n, "id") != c.id {
		return false
	}
	if len(c.classes) > 0 {
		have := strings.Fields(attr(n, "class"))
		for _, want := range c.classes {
			ok := false
			for _, h := range have {
				ok = ok || h == want
			}
			if !ok {
				return false
			}
		}
	}
	for _, a := range c.attrs {
		if !hasAttr(n, a.key) || (a.hasValue && attr(n, a.key) != a.value) {
			return false
		}
	}
	return true
}
