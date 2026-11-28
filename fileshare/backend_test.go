package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func (h *harness) loginWith(user string, rid int, backend string) (*http.Cookie, int) {
	h.t.Helper()
	tk := ticketFor(h.t, user, rid, func(c *ticketClaims) { c.Backend = backend })
	body, _ := json.Marshal(map[string]string{"ticket": tk})
	rec := h.do("POST", "/files/api/r/"+strconv.Itoa(rid)+"/session", nil, bytes.NewReader(body), true)
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieName {
			return c, rec.Code
		}
	}
	return nil, rec.Code
}

func TestUnknownBackendRefused(t *testing.T) {
	h := newHarness(t)
	if _, code := h.loginWith("alice", 1, "smb"); code != http.StatusUnauthorized {
		t.Fatalf("unknown backend: %d, want 401", code)
	}
	if _, code := h.loginWith("alice", 1, defaultBackend); code != http.StatusOK {
		t.Fatalf("explicit local backend: %d, want 200", code)
	}
}

// The session's backend decides where the bytes go: a drive opened on a
// second backend never sees, nor counts, the files of the default one.
func TestSessionUsesItsBackend(t *testing.T) {
	h := newHarness(t)
	altDir := t.TempDir()
	h.srv.backends["alt"] = localFactory(newStore(altDir))

	local := h.login("alice", 1)
	alt, code := h.loginWith("alice", 1, "alt")
	if code != http.StatusOK {
		t.Fatalf("login on alt: %d", code)
	}
	if code := h.upload(alt, "home", "/", "on-alt.txt", "alt bytes"); code != 201 {
		t.Fatalf("upload on alt: %d", code)
	}
	if _, err := os.Stat(filepath.Join(altDir, "spaces", "1", "home", homeDirName("alice"), "on-alt.txt")); err != nil {
		t.Fatalf("file not written to the alt backend: %v", err)
	}
	if rec := h.do("GET", "/files/api/r/1/download?path=/on-alt.txt", local, nil, false); rec.Code != http.StatusNotFound {
		t.Fatalf("local drive sees the alt file: %d", rec.Code)
	}
	var me struct {
		UsedBytes int64 `json:"usedBytes"`
	}
	rec := h.do("GET", "/files/api/r/1/me", local, nil, false)
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil || me.UsedBytes != 0 {
		t.Fatalf("local usage counts the alt drive: %d (%v)", me.UsedBytes, err)
	}
}

func TestLocalBackendConfined(t *testing.T) {
	st := newStore(t.TempDir())
	home, err := localStorage{st}.Home(1, "alice")
	if err != nil {
		t.Fatal(err)
	}
	defer home.Close()
	outside, _ := st.homeDir(1, "bob")
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("bob"), 0o600); err != nil {
		t.Fatal(err)
	}
	aliceDir, _ := st.homeDir(1, "alice")
	if err := os.Symlink(outside, filepath.Join(aliceDir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := home.Open("link/secret.txt"); err == nil {
		t.Error("opened a file through a symlink")
	}
	if info, err := home.Lstat("link"); err != nil || info.Mode()&fs.ModeSymlink == 0 {
		t.Errorf("Lstat followed the symlink: %v %v", info, err)
	}
	for _, dir := range []string{"..", "../" + homeDirName("bob"), "link"} {
		if sub, err := home.Sub(dir); err == nil {
			sub.Close()
			t.Errorf("Sub(%q) left the drive", dir)
		}
	}
	if w, err := home.CreateExcl("a.txt"); err != nil {
		t.Fatal(err)
	} else {
		w.Close()
	}
	if _, err := home.CreateExcl("a.txt"); err == nil {
		t.Error("CreateExcl replaced an existing file")
	}
}

// Folder downloads walk the backend through backendFS.
func TestFolderArchiveThroughBackend(t *testing.T) {
	h := newHarness(t)
	c := h.login("alice", 1)
	mk, _ := json.Marshal(pathRequest{Root: "home", Path: "/", Name: "docs"})
	if rec := h.do("POST", "/files/api/r/1/mkdir", c, bytes.NewReader(mk), true); rec.Code != 201 {
		t.Fatalf("mkdir: %d", rec.Code)
	}
	for _, name := range []string{"b.txt", "a.txt"} {
		if code := h.upload(c, "home", "/docs", name, "content of "+name); code != 201 {
			t.Fatalf("upload %s: %d", name, code)
		}
	}
	rec := h.do("GET", "/files/api/r/1/download?path=/docs", c, nil, false)
	if rec.Code != 200 {
		t.Fatalf("download folder: %d %s", rec.Code, rec.Body)
	}
	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	if len(names) != 2 || names[0] != "a.txt" || names[1] != "b.txt" {
		t.Fatalf("archive entries: %v", names)
	}
}
