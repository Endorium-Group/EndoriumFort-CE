package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func (h *harness) loginVer(user string, rid, days int) *http.Cookie {
	h.t.Helper()
	tk := ticketFor(h.t, user, rid, func(c *ticketClaims) { c.Ver = days })
	body, _ := json.Marshal(map[string]string{"ticket": tk})
	rec := h.do("POST", "/files/api/r/"+strconv.Itoa(rid)+"/session", nil, bytes.NewReader(body), true)
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieName {
			return c
		}
	}
	h.t.Fatalf("login with versions: %d %s", rec.Code, rec.Body)
	return nil
}

func (h *harness) overwrite(c *http.Cookie, dir, name, content string) int {
	req := httptest.NewRequest("PUT", "/files/api/r/1/upload?root=home&overwrite=1&path="+dir+"&name="+name, strings.NewReader(content))
	req.AddCookie(c)
	req.Header.Set(csrfHeader, "1")
	rec := httptest.NewRecorder()
	h.h.ServeHTTP(rec, req)
	return rec.Code
}

func (h *harness) get(c *http.Cookie, path string) string {
	rec := h.do("GET", "/files/api/r/1/download?path="+path, c, nil, false)
	if rec.Code != 200 {
		h.t.Fatalf("download %s: %d %s", path, rec.Code, rec.Body)
	}
	return rec.Body.String()
}

type versionList struct {
	Versions []fileVersion `json:"versions"`
}

func (h *harness) versionsOf(c *http.Cookie, path string) []fileVersion {
	rec := h.do("GET", "/files/api/r/1/versions?root=home&path="+path, c, nil, false)
	if rec.Code != 200 {
		h.t.Fatalf("versions of %s: %d %s", path, rec.Code, rec.Body)
	}
	var out versionList
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out.Versions
}

func TestVersionsOffWithoutTheClaim(t *testing.T) {
	h := newHarness(t)
	c := h.login("alice", 1)
	if code := h.upload(c, "home", "/", "a.txt", "one"); code != 201 {
		t.Fatal(code)
	}
	if code := h.overwrite(c, "/", "a.txt", "two"); code != 201 {
		t.Fatalf("overwrite: %d", code)
	}
	if rec := h.do("GET", "/files/api/r/1/versions?root=home&path=/a.txt", c, nil, false); rec.Code != http.StatusNotFound {
		t.Fatalf("versions without the claim: %d", rec.Code)
	}
	if _, err := os.Stat(filepath.Join(h.dir, "versions")); err == nil {
		t.Fatal("versions kept without the claim")
	}
}

// Acceptance of #101: a file overwritten ten times can be brought back to
// each of its versions.
func TestTenOverwritesAreAllRestorable(t *testing.T) {
	h := newHarness(t)
	c := h.loginVer("alice", 1, 30)
	if code := h.upload(c, "home", "/", "bilan.txt", "version 0"); code != 201 {
		t.Fatal(code)
	}
	for i := 1; i <= 10; i++ {
		if code := h.overwrite(c, "/", "bilan.txt", fmt.Sprintf("version %d", i)); code != 201 {
			t.Fatalf("overwrite %d: %d", i, code)
		}
	}
	list := h.versionsOf(c, "/bilan.txt")
	if len(list) != 10 {
		t.Fatalf("%d versions, want 10", len(list))
	}
	// Newest first: list[k] holds "version 9-k".
	for k := len(list) - 1; k >= 0; k-- {
		want := fmt.Sprintf("version %d", 9-k)
		rec := h.postJSON(c, "versions/restore", map[string]string{"root": "home", "path": "/bilan.txt", "id": list[k].ID})
		if rec.Code != 200 {
			t.Fatalf("restore %s: %d %s", list[k].ID, rec.Code, rec.Body)
		}
		if got := h.get(c, "/bilan.txt"); got != want {
			t.Fatalf("restored %q, want %q", got, want)
		}
	}
	if list[0].Op != opOverwrite || list[0].Expires.Sub(list[0].Created) < 29*24*time.Hour {
		t.Fatalf("version metadata: %+v", list[0])
	}
}

func TestTrashAndRestoreAfterFolderDelete(t *testing.T) {
	h := newHarness(t)
	c := h.loginVer("alice", 1, 30)
	h.postJSON(c, "mkdir", pathRequest{Root: "home", Path: "/", Name: "Dupont"})
	h.postJSON(c, "mkdir", pathRequest{Root: "home", Path: "/Dupont", Name: "2026"})
	h.upload(c, "home", "/Dupont", "contrat.txt", "contrat")
	h.upload(c, "home", "/Dupont/2026", "bilan.txt", "bilan")
	if rec := h.postJSON(c, "delete", pathRequest{Root: "home", Path: "/Dupont"}); rec.Code != 200 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	rec := h.do("GET", "/files/api/r/1/trash?root=home&path=/", c, nil, false)
	var trash struct {
		Items []trashItem `json:"items"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &trash)
	if rec.Code != 200 || len(trash.Items) != 2 {
		t.Fatalf("trash: %d %s", rec.Code, rec.Body)
	}
	for _, item := range trash.Items {
		if rec := h.postJSON(c, "versions/restore", map[string]string{"root": "home", "path": item.Path, "id": item.ID}); rec.Code != 200 {
			t.Fatalf("restore %s: %d %s", item.Path, rec.Code, rec.Body)
		}
	}
	if h.get(c, "/Dupont/2026/bilan.txt") != "bilan" || h.get(c, "/Dupont/contrat.txt") != "contrat" {
		t.Fatal("restored contents differ")
	}
	rec = h.do("GET", "/files/api/r/1/trash?root=home&path=/", c, nil, false)
	_ = json.Unmarshal(rec.Body.Bytes(), &trash)
	if len(trash.Items) != 0 {
		t.Fatalf("restored files still in the trash: %s", rec.Body)
	}
}

// A mass overwrite (what ransomware does) is undone by restoring the folder
// as it was before.
func TestRestoreFolderAtDate(t *testing.T) {
	h := newHarness(t)
	c := h.loginVer("alice", 1, 30)
	h.postJSON(c, "mkdir", pathRequest{Root: "home", Path: "/", Name: "Clients"})
	for i := 0; i < 5; i++ {
		h.upload(c, "home", "/Clients", fmt.Sprintf("f%d.txt", i), fmt.Sprintf("original %d", i))
	}
	before := time.Now().UTC()
	time.Sleep(10 * time.Millisecond)
	for i := 0; i < 5; i++ {
		h.overwrite(c, "/Clients", fmt.Sprintf("f%d.txt", i), "ENCRYPTED")
	}
	h.postJSON(c, "delete", pathRequest{Root: "home", Path: "/Clients/f4.txt"})
	h.upload(c, "home", "/Clients", "RANSOM-NOTE.txt", "pay")
	rec := h.postJSON(c, "restore-folder", map[string]string{"root": "home", "path": "/Clients", "at": before.Format(time.RFC3339Nano)})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"restored":5`) {
		t.Fatalf("restore-folder: %d %s", rec.Code, rec.Body)
	}
	for i := 0; i < 5; i++ {
		if got := h.get(c, fmt.Sprintf("/Clients/f%d.txt", i)); got != fmt.Sprintf("original %d", i) {
			t.Fatalf("f%d.txt = %q", i, got)
		}
	}
	// Files created after the date are left for a person to judge.
	if h.get(c, "/Clients/RANSOM-NOTE.txt") != "pay" {
		t.Fatal("a file created after the date was touched")
	}
}

func TestVersionsExpire(t *testing.T) {
	h := newHarness(t)
	c := h.loginVer("alice", 1, 1)
	h.upload(c, "home", "/", "a.txt", "one")
	h.overwrite(c, "/", "a.txt", "two")
	if len(h.versionsOf(c, "/a.txt")) != 1 {
		t.Fatal("version not kept")
	}
	h.srv.versions.now = func() time.Time { return time.Now().Add(49 * time.Hour) }
	if n := h.srv.versions.reap(); n != 1 {
		t.Fatalf("reaped %d, want 1", n)
	}
	if len(h.versionsOf(c, "/a.txt")) != 0 {
		t.Fatal("expired version still listed")
	}
}

// If the previous content cannot be kept, nothing is overwritten or deleted.
func TestOverwriteRefusedWhenVersionCannotBeKept(t *testing.T) {
	h := newHarness(t)
	c := h.loginVer("alice", 1, 30)
	h.upload(c, "home", "/", "a.txt", "precious")
	if err := os.WriteFile(filepath.Join(h.dir, "versions"), []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := h.overwrite(c, "/", "a.txt", "lost?"); code != http.StatusServiceUnavailable {
		t.Fatalf("overwrite without a place for the version: %d", code)
	}
	if rec := h.postJSON(c, "delete", pathRequest{Root: "home", Path: "/a.txt"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("delete without a place for the version: %d", rec.Code)
	}
	if h.get(c, "/a.txt") != "precious" {
		t.Fatal("content changed although no version could be kept")
	}
}

func TestDavWritesKeepVersions(t *testing.T) {
	h := newHarness(t)
	token, _ := h.openDav("alice", 1, func(c *ticketClaims) { c.Ver = 30 }, "")
	h.dav("PUT", "/doc.txt", token, strings.NewReader("draft"), nil)
	h.dav("PUT", "/doc.txt", token, strings.NewReader("final"), nil)
	if rec := h.dav("DELETE", "/doc.txt", token, nil, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE: %d", rec.Code)
	}
	c := h.loginVer("alice", 1, 30)
	rec := h.do("GET", "/files/api/r/1/trash?root=home&path=/", c, nil, false)
	if !strings.Contains(rec.Body.String(), "/doc.txt") {
		t.Fatalf("WebDAV delete not in the trash: %s", rec.Body)
	}
	entries, _ := h.srv.versions.entries(driveRef{backend: defaultBackend, rid: 1, drive: homeDirName("alice")}, "")
	if len(entries["doc.txt"]) != 2 {
		t.Fatalf("versions of doc.txt: %+v", entries)
	}
}
