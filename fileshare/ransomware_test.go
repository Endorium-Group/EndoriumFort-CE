package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSuspiciousNamesAndEntropy(t *testing.T) {
	for _, name := range []string{"Dupont/bilan.xlsx.locked", "x.WNCRY", "a.lockbit", "HOW_TO_DECRYPT.txt", "README-RESTORE-FILES.txt", "_readme.txt", "!!!README!!!"} {
		if _, bad := suspiciousName(name); !bad {
			t.Errorf("%q not flagged", name)
		}
	}
	for _, name := range []string{"bilan.xlsx", "README.md", "notes.txt", "photo.jpg", "contrat-locked-v2.pdf", "Restaurant.docx"} {
		if why, bad := suspiciousName(name); bad {
			t.Errorf("%q flagged as %s", name, why)
		}
	}
	text := []byte(strings.Repeat("Bilan comptable du cabinet Dupont, exercice 2026. ", 40))
	random := make([]byte, 4096)
	_, _ = rand.Read(random)
	if !looksEncrypted(text, random) {
		t.Error("text turned into random bytes not seen as encrypted")
	}
	if looksEncrypted(random, random) {
		t.Error("an archive replaced by another counts as encryption")
	}
	if looksEncrypted(text, []byte(strings.Repeat("new text ", 100))) {
		t.Error("an ordinary edit counts as encryption")
	}
}

// encrypt overwrites a file with random bytes, as ransomware does.
func (h *harness) encrypt(c *http.Cookie, name string) int {
	junk := make([]byte, 2048)
	_, _ = rand.Read(junk)
	req := httptest.NewRequest("PUT", "/files/api/r/1/upload?root=home&overwrite=1&path=/Clients&name="+name, bytes.NewReader(junk))
	req.AddCookie(c)
	req.Header.Set(csrfHeader, "1")
	rec := httptest.NewRecorder()
	h.h.ServeHTTP(rec, req)
	return rec.Code
}

// Acceptance of #116: a script encrypting 500 files is stopped before the
// hundredth, and every affected file comes back in one action.
func TestRansomwareStoppedAndUndone(t *testing.T) {
	h := newHarness(t)
	h.srv.cfg.quota = 0
	c := h.loginVer("alice", 1, 30)
	h.postJSON(c, "mkdir", pathRequest{Root: "home", Path: "/", Name: "Clients"})
	original := func(i int) string {
		return strings.Repeat(fmt.Sprintf("Dossier client %d, lettre de mission et pièces. ", i), 20)
	}
	for i := 0; i < 500; i++ {
		if code := h.upload(c, "home", "/Clients", fmt.Sprintf("client-%03d.txt", i), original(i)); code != 201 {
			t.Fatalf("seed %d: %d", i, code)
		}
	}
	encrypted, refused := 0, 0
	for i := 0; i < 500; i++ {
		switch code := h.encrypt(c, fmt.Sprintf("client-%03d.txt", i)); code {
		case http.StatusCreated:
			encrypted++
		case http.StatusLocked:
			refused++
		default:
			t.Fatalf("encrypt %d: unexpected %d", i, code)
		}
	}
	t.Logf("stopped after %d encrypted files, %d refused", encrypted, refused)
	if encrypted >= 100 || refused == 0 {
		t.Fatalf("encrypted %d files before being stopped (refused %d)", encrypted, refused)
	}
	// Renames and deletes are refused too.
	if rec := h.postJSON(c, "rename", pathRequest{Root: "home", Path: "/Clients/client-499.txt", NewName: "client-499.txt.locked"}); rec.Code != http.StatusLocked {
		t.Fatalf("rename while locked: %d", rec.Code)
	}
	var me struct {
		Lockdown *struct {
			Since string `json:"since"`
		} `json:"lockdown"`
	}
	rec := h.do("GET", "/files/api/r/1/me", c, nil, false)
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil || me.Lockdown == nil {
		t.Fatalf("/me does not report the lockdown: %s", rec.Body)
	}
	// One action: restore the folder to just before the attack.
	rec = h.postJSON(c, "restore-folder", map[string]string{"root": "home", "path": "/Clients", "at": me.Lockdown.Since})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), fmt.Sprintf(`"restored":%d`, encrypted)) || !strings.Contains(rec.Body.String(), `"failed":0`) {
		t.Fatalf("restore while locked: %d %s", rec.Code, rec.Body)
	}
	for i := 0; i < 500; i++ {
		if got := h.get(c, fmt.Sprintf("/Clients/client-%03d.txt", i)); got != original(i) {
			t.Fatalf("client-%03d.txt not restored", i)
		}
	}
	raw := h.auditLog()
	if !strings.Contains(raw, `"action":"ransomware.suspected"`) {
		t.Fatal("no ransomware.suspected audit event")
	}
}

func TestLockdownIsPerUserPersistedAndLiftable(t *testing.T) {
	h := newHarness(t)
	alice := h.loginVer("alice", 1, 30)
	bob := h.loginVer("bob", 1, 30)
	h.postJSON(alice, "mkdir", pathRequest{Root: "home", Path: "/", Name: "Clients"})
	for i := 0; i < 25; i++ {
		h.upload(alice, "home", "/Clients", fmt.Sprintf("n%d.txt", i), "plain text")
		h.postJSON(alice, "rename", pathRequest{Root: "home", Path: fmt.Sprintf("/Clients/n%d.txt", i), NewName: fmt.Sprintf("n%d.txt.encrypted", i)})
	}
	if _, locked := h.srv.lockedFor(&fileSession{backend: defaultBackend, resource: 1, user: "alice"}); !locked {
		t.Fatal("ransom extensions did not lock alice")
	}
	if code := h.upload(bob, "home", "/", "work.txt", "bob keeps working"); code != 201 {
		t.Fatalf("bob locked by alice's lockdown: %d", code)
	}
	// A new guard (restart) reads the lockdown back.
	restarted := newRansomwareGuard(loadRansomwareConfig(), h.dir)
	if _, locked := restarted.lockOf(defaultBackend + "|1|alice"); !locked {
		t.Fatal("lockdown lost on restart")
	}
	// The unlock command, run beside the service, lifts it.
	if n := restarted.unlock(1, "alice"); n != 1 {
		t.Fatalf("unlocked %d", n)
	}
	time.Sleep(10 * time.Millisecond)
	if code := h.upload(alice, "home", "/", "after.txt", "ok"); code != 201 {
		t.Fatalf("still locked after unlock: %d", code)
	}
}

// An unlock written in the same mtime tick as the service's last write
// (coarse timestamps: bind mounts, WSL) must still be seen (#212).
func TestUnlockSeenWithUnchangedModTime(t *testing.T) {
	h := newHarness(t)
	alice := h.loginVer("alice", 1, 30)
	h.postJSON(alice, "mkdir", pathRequest{Root: "home", Path: "/", Name: "Clients"})
	for i := 0; i < 25; i++ {
		h.upload(alice, "home", "/Clients", fmt.Sprintf("n%d.txt", i), "plain text")
		h.postJSON(alice, "rename", pathRequest{Root: "home", Path: fmt.Sprintf("/Clients/n%d.txt", i), NewName: fmt.Sprintf("n%d.txt.encrypted", i)})
	}
	if _, locked := h.srv.lockedFor(&fileSession{backend: defaultBackend, resource: 1, user: "alice"}); !locked {
		t.Fatal("ransom extensions did not lock alice")
	}
	file := filepath.Join(h.dir, "lockdowns.json")
	before, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if n := newRansomwareGuard(loadRansomwareConfig(), h.dir).unlock(1, "alice"); n != 1 {
		t.Fatalf("unlocked %d", n)
	}
	if err := os.Chtimes(file, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	if code := h.upload(alice, "home", "/", "after.txt", "ok"); code != 201 {
		t.Fatalf("unlock not seen when the mtime did not change: %d", code)
	}
}

func TestAlertModeDoesNotLock(t *testing.T) {
	h := newHarness(t)
	h.srv.guard.cfg.mode = "alert"
	c := h.loginVer("alice", 1, 30)
	for i := 0; i < 30; i++ {
		if code := h.upload(c, "home", "/", fmt.Sprintf("f%d.locked", i), "x"); code != 201 {
			t.Fatalf("alert mode refused a write: %d", code)
		}
	}
	if !strings.Contains(h.auditLog(), `"detail":"alert only`) {
		t.Fatal("alert mode did not journal the alert")
	}
}

func TestNoGuardWithoutVersions(t *testing.T) {
	h := newHarness(t)
	c := h.login("alice", 1)
	for i := 0; i < 30; i++ {
		if code := h.upload(c, "home", "/", fmt.Sprintf("f%d.locked", i), "x"); code != 201 {
			t.Fatalf("write refused without versions: %d", code)
		}
	}
}

func (h *harness) auditLog() string {
	raw, _ := os.ReadFile(filepath.Join(h.dir, "audit.jsonl"))
	return string(raw)
}
