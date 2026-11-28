package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func viewOrder(t *testing.T, user, root, p string, mutate func(*ticketClaims)) string {
	return purgeOrder(t, 1, func(c *ticketClaims) {
		c.Type, c.User, c.ViewRoot, c.ViewPath, c.ViewLabel = ticketView, user, root, p, "Cabinet"
		c.SessionID, c.SessionExpires = 7, time.Now().Add(time.Hour).Unix()
		if mutate != nil {
			mutate(c)
		}
	})
}

func (h *harness) openViewer(order string) (int, map[string]any) {
	body, _ := json.Marshal(map[string]string{"order": order})
	rec := h.do("POST", "/internal/spaces/1/view", nil, bytes.NewReader(body), false)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (h *harness) fetch(target string) *httptest.ResponseRecorder {
	return h.do("GET", target, nil, nil, false)
}

func TestViewShareListsButNeverDownloads(t *testing.T) {
	h := newHarness(t)
	alice := h.login("alice", 1)
	bob := h.login("bob", 1)
	h.postJSON(alice, "mkdir", pathRequest{Path: "/", Name: "dossiers"})
	h.upload(alice, "home", "/dossiers", "bilan.pdf", "%PDF-1.4 secret")
	rec := h.postJSON(alice, "shares", map[string]any{"path": "/dossiers", "grantee": "bob", "mode": "view"})
	var sh shareView
	_ = json.Unmarshal(rec.Body.Bytes(), &sh)
	if sh.Mode != "view" {
		t.Fatalf("share mode: %+v", sh)
	}
	list := h.do("GET", "/files/api/r/1/list?root=share:"+sh.ID+"&path=/", bob, nil, true)
	if list.Code != 200 || !strings.Contains(list.Body.String(), `"viewOnly":true`) ||
		!strings.Contains(list.Body.String(), "bilan.pdf") {
		t.Fatalf("list: %d %s", list.Code, list.Body)
	}
	for _, p := range []string{"/bilan.pdf", "/"} {
		if r := h.do("GET", "/files/api/r/1/download?root=share:"+sh.ID+"&path="+p, bob, nil, true); r.Code != 403 {
			t.Fatalf("download %s via view share: %d", p, r.Code)
		}
	}
	if r := h.postJSON(bob, "mkdir", pathRequest{Root: "share:" + sh.ID, Path: "/", Name: "x"}); r.Code != 403 {
		t.Fatalf("write in view share: %d", r.Code)
	}
	// A single file shared "view" stays view (rw is still turned into ro).
	rec = h.postJSON(alice, "shares", map[string]any{"path": "/dossiers/bilan.pdf", "grantee": "carol", "mode": "view"})
	_ = json.Unmarshal(rec.Body.Bytes(), &sh)
	if sh.Mode != "view" {
		t.Fatalf("file share mode: %+v", sh)
	}

	// The viewer shows it, with the grantee's watermark.
	rec = h.postJSON(alice, "shares", map[string]any{"path": "/dossiers", "grantee": "dave", "mode": "view"})
	_ = json.Unmarshal(rec.Body.Bytes(), &sh)
	code, out := h.openViewer(viewOrder(t, "dave", "share:"+sh.ID, "/bilan.pdf", nil))
	if code != 200 || out["kind"] != "pdf" {
		t.Fatalf("open viewer: %d %v", code, out)
	}
	page := h.fetch(out["path"].(string))
	if page.Code != 200 || !strings.Contains(page.Body.String(), `const who = "dave · Cabinet"`) ||
		!strings.Contains(page.Body.String(), `<iframe src="doc#toolbar=0`) ||
		page.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("viewer page: %d %s", page.Code, page.Body)
	}
	doc := h.fetch(out["path"].(string) + "doc")
	if doc.Code != 200 || doc.Body.String() != "%PDF-1.4 secret" ||
		doc.Header().Get("Content-Type") != "application/pdf" {
		t.Fatalf("viewer doc: %d %q", doc.Code, doc.Body)
	}
	// Journalled as a view, traced to the owner's file.
	raw, _ := os.ReadFile(filepath.Join(h.dir, "audit.jsonl"))
	if !strings.Contains(string(raw), `"action":"view","user":"dave"`) ||
		!strings.Contains(string(raw), `"owner":"alice","file":"/dossiers/bilan.pdf"`) {
		t.Fatalf("audit: %s", raw)
	}
	// Revoking the share stops the open viewer.
	h.do("DELETE", "/files/api/r/1/shares/"+sh.ID, alice, nil, true)
	if r := h.fetch(out["path"].(string) + "doc"); r.Code != 404 {
		t.Fatalf("doc after revoke: %d", r.Code)
	}
}

func TestViewerChecksOrderAndFile(t *testing.T) {
	h := newHarness(t)
	alice := h.login("alice", 1)
	h.upload(alice, "home", "/", "notes.txt", "<script>alert(1)</script> chiffres")
	h.upload(alice, "home", "/", "outil.exe", "MZ")
	h.upload(alice, "home", "/", "contrat.docx", "PK fake docx")
	order := viewOrder(t, "alice", "home", "/notes.txt", nil)
	code, out := h.openViewer(order)
	if code != 200 || out["kind"] != "text" {
		t.Fatalf("text: %d %v", code, out)
	}
	page := h.fetch(out["path"].(string)).Body.String()
	if strings.Contains(page, "<script>alert") || !strings.Contains(page, "&lt;script&gt;alert(1)&lt;/script&gt; chiffres") {
		t.Fatalf("text not escaped: %s", page)
	}
	if code, _ := h.openViewer(order); code != 401 {
		t.Fatalf("replayed order: %d", code)
	}
	cases := map[string]struct {
		order string
		want  int
	}{
		"other user's file": {viewOrder(t, "bob", "home", "/notes.txt", nil), 404},
		"unknown kind":      {viewOrder(t, "alice", "home", "/outil.exe", nil), 415},
		"office, no conv.":  {viewOrder(t, "alice", "home", "/contrat.docx", nil), 415},
		"folder":            {viewOrder(t, "alice", "home", "/", nil), 400},
		"escape":            {viewOrder(t, "alice", "home", "/../u_626f62/x.pdf", nil), 404},
		"purge order":       {purgeOrder(t, 1, nil), 401},
		"other space":       {viewOrder(t, "alice", "home", "/notes.txt", func(c *ticketClaims) { c.Resource = 2 }), 401},
	}
	for name, c := range cases {
		if code, out := h.openViewer(c.order); code != c.want {
			t.Errorf("%s: got %d %v, want %d", name, code, out, c.want)
		}
	}
	if r := h.fetch("/internal/view/nope/doc"); r.Code != 404 {
		t.Fatalf("unknown id: %d", r.Code)
	}
}

func TestViewerConvertsOffice(t *testing.T) {
	h := newHarness(t)
	// A stand-in for soffice: writes <outdir>/document.pdf from its input.
	conv := filepath.Join(t.TempDir(), "soffice")
	script := "#!/bin/sh\nfor a; do last=$a; done\nwhile [ $# -gt 0 ]; do [ \"$1\" = --outdir ] && out=$2; shift; done\n" +
		"{ printf '%%PDF-converted '; cat \"$last\"; } > \"$out/document.pdf\"\n"
	if err := os.WriteFile(conv, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	h.srv.cfg.officeConvert = conv
	alice := h.login("alice", 1)
	h.upload(alice, "home", "/", "contrat.docx", "PK docx")
	code, out := h.openViewer(viewOrder(t, "alice", "home", "/contrat.docx", nil))
	if code != 200 || out["kind"] != "office" {
		t.Fatalf("office: %d %v", code, out)
	}
	doc := h.fetch(out["path"].(string) + "doc")
	body, _ := io.ReadAll(doc.Body)
	if doc.Code != 200 || string(body) != "%PDF-converted PK docx" {
		t.Fatalf("converted doc: %d %q", doc.Code, body)
	}
}
