package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// openDav opens a WebDAV token session; mutate shapes the ticket.
func (h *harness) openDav(user string, rid int, mutate func(*ticketClaims), bearer string) (string, *httptest.ResponseRecorder) {
	h.t.Helper()
	tk := ticketFor(h.t, user, rid, func(c *ticketClaims) {
		c.Dav = true
		if mutate != nil {
			mutate(c)
		}
	})
	body, _ := json.Marshal(map[string]string{"ticket": tk, "mode": "token"})
	req := httptest.NewRequest("POST", "/files/api/r/"+strconv.Itoa(rid)+"/session", bytes.NewReader(body))
	req.Header.Set(csrfHeader, "1")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.h.ServeHTTP(rec, req)
	var out struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out.Token, rec
}

func (h *harness) dav(method, target, token string, body io.Reader, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, davPrefix+"1"+target, body)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.h.ServeHTTP(rec, req)
	return rec
}

func TestDavSessionNeedsTheDavClaim(t *testing.T) {
	h := newHarness(t)
	if _, rec := h.openDav("alice", 1, func(c *ticketClaims) { c.Dav = false }, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("token mode without dav claim: %d", rec.Code)
	}
	tk := ticketFor(t, "alice", 1, func(c *ticketClaims) { c.Dav = true })
	body, _ := json.Marshal(map[string]string{"ticket": tk, "mode": "weird"})
	if rec := h.do("POST", "/files/api/r/1/session", nil, bytes.NewReader(body), true); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown mode: %d", rec.Code)
	}
	token, rec := h.openDav("alice", 1, nil, "")
	if rec.Code != 200 || token == "" {
		t.Fatalf("token mode: %d %s", rec.Code, rec.Body)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieName {
			t.Fatal("token mode must not set the cookie")
		}
	}
}

func TestDavAndCookieSessionsStayApart(t *testing.T) {
	h := newHarness(t)
	token, _ := h.openDav("alice", 1, nil, "")
	cookie := h.login("alice", 1)
	if rec := h.dav("PROPFIND", "/", "", nil, map[string]string{"Depth": "0"}); rec.Code != http.StatusUnauthorized ||
		!strings.Contains(rec.Header().Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("no token: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	if rec := h.dav("PROPFIND", "/", cookie.Value, nil, map[string]string{"Depth": "0"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("cookie session used as a WebDAV token: %d", rec.Code)
	}
	if rec := h.do("GET", "/files/api/r/1/list", &http.Cookie{Name: cookieName, Value: token}, nil, false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("WebDAV token used as a cookie: %d", rec.Code)
	}
	req := httptest.NewRequest("PROPFIND", davPrefix+"2/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("token of resource 1 on resource 2: %d", rec.Code)
	}
}

func TestDavFileOperations(t *testing.T) {
	h := newHarness(t)
	token, _ := h.openDav("alice", 1, nil, "")
	if rec := h.dav("MKCOL", "/Dossiers", token, nil, nil); rec.Code != http.StatusCreated {
		t.Fatalf("MKCOL: %d %s", rec.Code, rec.Body)
	}
	if rec := h.dav("PUT", "/Dossiers/bilan.txt", token, strings.NewReader("version 1"), nil); rec.Code != http.StatusCreated {
		t.Fatalf("PUT: %d %s", rec.Code, rec.Body)
	}
	if rec := h.dav("PUT", "/Dossiers/bilan.txt", token, strings.NewReader("version 2, longer"), nil); rec.Code != http.StatusCreated {
		t.Fatalf("PUT over: %d %s", rec.Code, rec.Body)
	}
	if rec := h.dav("GET", "/Dossiers/bilan.txt", token, nil, nil); rec.Code != 200 || rec.Body.String() != "version 2, longer" {
		t.Fatalf("GET: %d %q", rec.Code, rec.Body)
	}
	if rec := h.dav("GET", "/Dossiers/bilan.txt", token, nil, map[string]string{"Range": "bytes=0-8"}); rec.Code != http.StatusPartialContent || rec.Body.String() != "version 2" {
		t.Fatalf("range GET: %d %q", rec.Code, rec.Body)
	}
	rec := h.dav("PROPFIND", "/Dossiers/", token, nil, map[string]string{"Depth": "1"})
	if rec.Code != http.StatusMultiStatus || !strings.Contains(rec.Body.String(), "bilan.txt") || strings.Contains(rec.Body.String(), uploadTempPrefix) {
		t.Fatalf("PROPFIND: %d %s", rec.Code, rec.Body)
	}
	if rec := h.dav("COPY", "/Dossiers/bilan.txt", token, nil, map[string]string{"Destination": davPrefix + "1/Dossiers/copie.txt"}); rec.Code != http.StatusCreated {
		t.Fatalf("COPY: %d %s", rec.Code, rec.Body)
	}
	if rec := h.dav("MOVE", "/Dossiers/copie.txt", token, nil, map[string]string{"Destination": davPrefix + "1/Dossiers/archive.txt"}); rec.Code != http.StatusCreated {
		t.Fatalf("MOVE: %d %s", rec.Code, rec.Body)
	}
	// The web interface sees the same drive.
	cookie := h.login("alice", 1)
	list := h.do("GET", "/files/api/r/1/list?path=/Dossiers", cookie, nil, false).Body.String()
	if !strings.Contains(list, "archive.txt") || strings.Contains(list, "copie.txt") {
		t.Fatalf("web listing after MOVE: %s", list)
	}
	if rec := h.dav("DELETE", "/Dossiers", token, nil, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE: %d %s", rec.Code, rec.Body)
	}
	if rec := h.dav("DELETE", "/", token, nil, nil); rec.Code < 400 {
		t.Fatalf("DELETE of the drive root: %d", rec.Code)
	}
	for _, p := range []string{"/../u_626f62/x", "/%2e%2e/x"} {
		if rec := h.dav("GET", p, token, nil, nil); rec.Code == 200 {
			t.Fatalf("%s leaked", p)
		}
	}
	raw, _ := os.ReadFile(filepath.Join(h.dir, "audit.jsonl"))
	if !bytes.Contains(raw, []byte(`"action":"upload"`)) || !bytes.Contains(raw, []byte(`webdav`)) {
		t.Fatal("WebDAV writes are not journaled")
	}
}

// A PUT cut short (fewer bytes than announced) keeps the previous file.
func TestDavCutUploadKeepsPreviousFile(t *testing.T) {
	h := newHarness(t)
	token, _ := h.openDav("alice", 1, nil, "")
	if rec := h.dav("PUT", "/doc.txt", token, strings.NewReader("intact"), nil); rec.Code != http.StatusCreated {
		t.Fatalf("PUT: %d", rec.Code)
	}
	req := httptest.NewRequest("PUT", davPrefix+"1/doc.txt", strings.NewReader("trunc"))
	req.ContentLength = 1000
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.h.ServeHTTP(rec, req)
	if rec.Code < 400 {
		t.Fatalf("cut PUT accepted: %d", rec.Code)
	}
	if got := h.dav("GET", "/doc.txt", token, nil, nil).Body.String(); got != "intact" {
		t.Fatalf("previous file lost: %q", got)
	}
	home, _ := h.srv.store.homeDir(1, "alice")
	items, _ := os.ReadDir(home)
	for _, it := range items {
		if strings.HasPrefix(it.Name(), uploadTempPrefix) {
			t.Fatalf("temporary left behind: %s", it.Name())
		}
	}
}

func TestDavQuotaAndLocks(t *testing.T) {
	h := newHarness(t) // quota 4 MiB, max upload 1 MiB
	token, _ := h.openDav("alice", 1, nil, "")
	big := bytes.Repeat([]byte("x"), 2<<20)
	if rec := h.dav("PUT", "/big.bin", token, bytes.NewReader(big), nil); rec.Code < 400 {
		t.Fatalf("upload over the size limit: %d", rec.Code)
	}
	lockBody := `<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>office</D:owner></D:lockinfo>`
	rec := h.dav("LOCK", "/report.docx", token, strings.NewReader(lockBody), map[string]string{"Timeout": "Second-60"})
	lock := rec.Header().Get("Lock-Token")
	if rec.Code != http.StatusCreated || lock == "" {
		t.Fatalf("LOCK: %d %s", rec.Code, rec.Body)
	}
	// Another session of the same user must respect the lock.
	other, _ := h.openDav("alice", 1, nil, "")
	if rec := h.dav("PUT", "/report.docx", other, strings.NewReader("x"), nil); rec.Code != http.StatusLocked {
		t.Fatalf("PUT on a locked file without the token: %d", rec.Code)
	}
	if rec := h.dav("PUT", "/report.docx", token, strings.NewReader("doc"), map[string]string{"If": "(" + lock + ")"}); rec.Code != http.StatusCreated {
		t.Fatalf("PUT with the lock token: %d %s", rec.Code, rec.Body)
	}
	if rec := h.dav("UNLOCK", "/report.docx", token, nil, map[string]string{"Lock-Token": lock}); rec.Code != http.StatusNoContent {
		t.Fatalf("UNLOCK: %d", rec.Code)
	}
}

// Renewing with the previous token in Authorization replaces that session.
func TestDavRenewalReplacesToken(t *testing.T) {
	h := newHarness(t)
	first, _ := h.openDav("alice", 1, nil, "")
	second, rec := h.openDav("alice", 1, nil, first)
	if rec.Code != 200 || second == "" || second == first {
		t.Fatalf("renewal: %d", rec.Code)
	}
	if rec := h.dav("PROPFIND", "/", first, nil, map[string]string{"Depth": "0"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("replaced token still works: %d", rec.Code)
	}
	if rec := h.dav("PROPFIND", "/", second, nil, map[string]string{"Depth": "0"}); rec.Code != http.StatusMultiStatus {
		t.Fatalf("new token: %d", rec.Code)
	}
}
