package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// dlpApp: an application with files to download and an upload endpoint.
type dlpApp struct {
	mu      sync.Mutex
	posts   int
	lastLen int
}

func newDLPApp(t *testing.T, app *dlpApp) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("ETag", `"v1"`)
		io.WriteString(w, "<h1>Accueil</h1>")
	})
	mux.HandleFunc("/export", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/csv")
		w.Header().Set("Content-Disposition", `attachment; filename="clients.csv"`)
		io.WriteString(w, "nom;iban\nDupont;FR76...\n")
	})
	mux.HandleFunc("/report.pdf", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Length", "2097152")
		w.Write(bytes.Repeat([]byte("p"), 2<<20)) // 2 MB, with a Content-Length
	})
	mux.HandleFunc("/small.pdf", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pdf")
		io.WriteString(w, "%PDF-1.7 small")
	})
	mux.HandleFunc("/stream.bin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		for i := 0; i < 3; i++ { // 3 MB, chunked: no length known in advance
			w.Write(bytes.Repeat([]byte("s"), 1<<20))
			w.(http.Flusher).Flush()
		}
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		app.mu.Lock()
		app.posts++
		app.lastLen = len(b)
		app.mu.Unlock()
		io.WriteString(w, "ok")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

type dlpHarness struct {
	*harness
	app     *dlpApp
	cookie  *http.Cookie
	mu      sync.Mutex
	reports []map[string]any
}

func newDLPHarness(t *testing.T, policy dlpPolicy) *dlpHarness {
	h := &dlpHarness{harness: newHarness(t), app: &dlpApp{}}
	up := newDLPApp(t, h.app)
	h.g.notify = func(body []byte) {
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		h.mu.Lock()
		h.reports = append(h.reports, m)
		h.mu.Unlock()
	}
	tk := h.ticket(func(c *ticketClaims) { c.Target = up.URL; c.DLP = &policy })
	resp := h.do("GET", enterPath+"?t="+url.QueryEscape(tk), nil, "")
	resp.Body.Close()
	h.cookie = gateCookie(t, resp)
	return h
}

func (h *dlpHarness) send(method, path, ctype string, body io.Reader) (*http.Response, string, error) {
	req, _ := http.NewRequest(method, h.gw.URL+path, body)
	req.Host = appHost
	req.AddCookie(h.cookie)
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		return nil, "", err
	}
	b, rerr := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b), rerr
}

func (h *dlpHarness) report(t *testing.T, want string) map[string]any {
	t.Helper()
	h.waitAudit(`"action":"app.blocked"`)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		h.mu.Lock()
		for _, r := range h.reports {
			if b, _ := json.Marshal(r); strings.Contains(string(b), want) {
				h.mu.Unlock()
				return r
			}
		}
		h.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no report with %s: %v", want, h.reports)
	return nil
}

func multipartBody(t *testing.T, field, name string, size int) (string, *bytes.Buffer) {
	t.Helper()
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	mw.WriteField("comment", "trimestre")
	if name != "" {
		w, _ := mw.CreateFormFile(field, name)
		w.Write(bytes.Repeat([]byte("x"), size))
	}
	mw.Close()
	return mw.FormDataContentType(), &b
}

func TestDownloadBlocked(t *testing.T) {
	h := newDLPHarness(t, dlpPolicy{Download: dlpTransfer{Mode: "block"}, NoCache: true,
		CSP: "default-src 'self'"})
	resp, text, _ := h.send("GET", "/export", "", nil)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(text, "Transfert bloqué") ||
		!strings.Contains(text, "clients.csv") || strings.Contains(text, "Dupont") {
		t.Fatalf("download not blocked: %d %s", resp.StatusCode, text)
	}
	r := h.report(t, `"clients.csv"`)
	if r["type"] != "dlp.blocked" || r["direction"] != "download" || r["user"] != "marie" {
		t.Fatalf("report: %v", r)
	}
	h.waitAudit(`"action":"app.blocked"`)

	// Pages still go through, with the imposed headers.
	resp, text, _ = h.send("GET", "/page", "", nil)
	if resp.StatusCode != 200 || text != "<h1>Accueil</h1>" ||
		resp.Header.Get("Content-Security-Policy") != "default-src 'self'" ||
		!strings.Contains(resp.Header.Get("Cache-Control"), "no-store") || resp.Header.Get("ETag") != "" {
		t.Fatalf("page: %d %q %v", resp.StatusCode, text, resp.Header)
	}
	// A PDF is a file too.
	if resp, _, _ := h.send("GET", "/small.pdf", "", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("pdf: %d", resp.StatusCode)
	}
}

func TestDownloadTypesAndSize(t *testing.T) {
	h := newDLPHarness(t, dlpPolicy{Download: dlpTransfer{Mode: "types", Types: []string{"pdf", "bin"}, MaxMb: 1}})
	if resp, text, _ := h.send("GET", "/small.pdf", "", nil); resp.StatusCode != 200 || !strings.HasPrefix(text, "%PDF") {
		t.Fatalf("allowed type: %d", resp.StatusCode)
	}
	if resp, _, _ := h.send("GET", "/export", "", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("csv not in the list: %d", resp.StatusCode)
	}
	h.report(t, `file type .csv not allowed`)
	resp, text, _ := h.send("GET", "/report.pdf", "", nil)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(text, "1 Mo") {
		t.Fatalf("2 MB pdf over 1 MB: %d", resp.StatusCode)
	}
	h.report(t, `larger than 1 MB`)
	// Unknown length: cut once past the limit, never delivered whole.
	resp, text, err := h.send("GET", "/stream.bin", "", nil)
	if err == nil && len(text) >= 3<<20 {
		t.Fatalf("stream delivered whole: %d bytes", len(text))
	}
	if len(text) > 1<<20 {
		t.Fatalf("more than the limit left: %d bytes", len(text))
	}
	h.report(t, `(cut)`)
}

func TestUploadRules(t *testing.T) {
	h := newDLPHarness(t, dlpPolicy{Upload: dlpTransfer{Mode: "types", Types: []string{"pdf"}, MaxMb: 1}})
	posts := func() int { h.app.mu.Lock(); defer h.app.mu.Unlock(); return h.app.posts }

	ctype, body := multipartBody(t, "file", "facture.pdf", 1000)
	if resp, text, _ := h.send("POST", "/upload", ctype, body); resp.StatusCode != 200 || text != "ok" {
		t.Fatalf("allowed upload: %d %s", resp.StatusCode, text)
	}
	if posts() != 1 || h.app.lastLen < 1000 {
		t.Fatalf("upload not relayed whole: %d %d", posts(), h.app.lastLen)
	}
	ctype, body = multipartBody(t, "file", "outil.exe", 1000)
	if resp, _, _ := h.send("POST", "/upload", ctype, body); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("exe accepted: %d", resp.StatusCode)
	}
	h.report(t, `outil.exe`)
	ctype, body = multipartBody(t, "file", "gros.pdf", 2<<20)
	if resp, _, _ := h.send("POST", "/upload", ctype, body); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("2 MB accepted: %d", resp.StatusCode)
	}
	if posts() != 1 {
		t.Fatalf("a refused upload reached the application")
	}
	// A form without a file, or an API call, is not an upload.
	ctype, body = multipartBody(t, "", "", 0)
	if resp, _, _ := h.send("POST", "/upload", ctype, body); resp.StatusCode != 200 {
		t.Fatalf("form without a file refused: %d", resp.StatusCode)
	}
	if resp, _, _ := h.send("POST", "/upload", "application/json", strings.NewReader(`{"a":1}`)); resp.StatusCode != 200 {
		t.Fatalf("json refused: %d", resp.StatusCode)
	}
	// A raw upload is checked as one file.
	if resp, _, _ := h.send("PUT", "/upload/data.zip", "application/zip", strings.NewReader("PK")); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("raw zip accepted: %d", resp.StatusCode)
	}
}

func TestReadOnly(t *testing.T) {
	h := newDLPHarness(t, dlpPolicy{ReadOnly: true})
	if resp, _, _ := h.send("GET", "/page", "", nil); resp.StatusCode != 200 {
		t.Fatalf("read refused: %d", resp.StatusCode)
	}
	resp, text, _ := h.send("POST", "/upload", "application/x-www-form-urlencoded", strings.NewReader("a=1"))
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(text, "lecture seule") {
		t.Fatalf("write in read-only: %d %s", resp.StatusCode, text)
	}
	h.app.mu.Lock()
	posts := h.app.posts
	h.app.mu.Unlock()
	if posts != 0 {
		t.Fatal("the write reached the application")
	}
	h.report(t, `read-only access`)
	// Downloads are not restricted by read-only alone.
	if resp, _, _ := h.send("GET", "/export", "", nil); resp.StatusCode != 200 {
		t.Fatalf("download: %d", resp.StatusCode)
	}
}

func TestReportSigned(t *testing.T) {
	h := newHarness(t)
	got := make(chan *http.Request, 1)
	var gotBody []byte
	bastion := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		got <- r
		w.WriteHeader(http.StatusNoContent)
	}))
	defer bastion.Close()
	h.g.cfg.bastion = bastion.URL
	h.g.report([]byte(`{"type":"dlp.blocked"}`))
	r := <-got
	if r.URL.Path != "/internal/appgate/events" || string(gotBody) != `{"type":"dlp.blocked"}` {
		t.Fatalf("report: %s %s", r.URL.Path, gotBody)
	}
	// "appgate-event|<time>|<sha256 hex of the body>", as app_access.cc checks.
	sum := sha256.Sum256(gotBody)
	if r.Header.Get("X-EF-Appgate-Signature") != eventSignature(testSecret, r.Header.Get("X-EF-Appgate-Time"), hex.EncodeToString(sum[:])) {
		t.Fatal("bad signature")
	}
}
