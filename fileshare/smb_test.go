package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/hirochachacha/go-smb2"
)

func TestBackendConfigSealing(t *testing.T) {
	cfg := backendConfig{Host: "nas.local", Share: "compta", User: "svc", Password: "p@ss"}
	sealed, err := sealBackendConfig(testSecret, 7, "smb", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealed, "p@ss") || strings.Contains(sealed, "nas.local") {
		t.Fatal("sealed settings leak in clear")
	}
	got, err := openBackendConfig(testSecret, 7, "smb", sealed)
	if err != nil || *got != cfg {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	other := []byte("another-secret-of-at-least-32-characters")
	for name, open := range map[string]func() (*backendConfig, error){
		"other resource": func() (*backendConfig, error) { return openBackendConfig(testSecret, 8, "smb", sealed) },
		"other backend":  func() (*backendConfig, error) { return openBackendConfig(testSecret, 7, "local", sealed) },
		"other secret":   func() (*backendConfig, error) { return openBackendConfig(other, 7, "smb", sealed) },
		"tampered": func() (*backendConfig, error) {
			return openBackendConfig(testSecret, 7, "smb", sealed[:len(sealed)-2]+"AA")
		},
		"garbage": func() (*backendConfig, error) { return openBackendConfig(testSecret, 7, "smb", "!!") },
	} {
		if _, err := open(); !errors.Is(err, errBackendConfig) {
			t.Errorf("%s: %v, want errBackendConfig", name, err)
		}
	}
}

func TestServerSettingsValidation(t *testing.T) {
	ok := backendConfig{Host: "nas", Share: "compta", Path: "/cabinet//clients/"}
	if err := ok.validateServerSettings(445); err != nil || ok.Path != "cabinet/clients" || ok.Port != 445 {
		t.Fatalf("valid settings: %+v %v", ok, err)
	}
	for _, bad := range []backendConfig{
		{Host: "", Share: "s"},
		{Host: "a b", Share: "s"},
		{Host: "user@nas", Share: "s"},
		{Host: "nas", Share: ""},
		{Host: "nas", Share: "a/b"},
		{Host: "nas", Share: "c$:"},
		{Host: "nas", Share: "s", Port: 70000},
		{Host: "nas", Share: "s", Path: "../etc"},
		{Host: "nas", Share: "s", Path: "a/../../b"},
		{Host: "nas", Share: "s", Path: `a\b`},
		{Host: "nas", Share: "s", Path: "file:stream"},
	} {
		c := bad
		if err := c.validateServerSettings(445); !errors.Is(err, errBackendConfig) {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestSMBAllowlist(t *testing.T) {
	off, _ := parseSMBAllowlist("")
	if off.enabled() {
		t.Fatal("empty allowlist must disable SMB")
	}
	if _, err := smbFactory(off)(&backendConfig{Host: "nas", Share: "s"}); !errors.Is(err, errUnknownBackend) {
		t.Fatalf("SMB off: %v", err)
	}
	if _, err := parseSMBAllowlist("10.0.0.0/33"); err == nil {
		t.Fatal("bad CIDR accepted")
	}
	list, err := parseSMBAllowlist(" NAS.local, 10.1.0.0/16 ,192.168.1.5")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	cases := map[string]string{
		"nas.local":     "nas.local:445",
		"10.1.2.3":      "10.1.2.3:445",
		"192.168.1.5":   "192.168.1.5:445",
		"localhost":     "", // resolves to loopback, not allowed
		"10.2.0.1":      "",
		"192.168.1.6":   "",
		"other.example": "",
	}
	for host, want := range cases {
		got, err := list.dialTarget(ctx, host, 445)
		if want == "" {
			if err == nil {
				t.Errorf("%s allowed (%s)", host, got)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", host, got, err, want)
		}
	}
	anyHost, _ := parseSMBAllowlist("*")
	if got, err := anyHost.dialTarget(ctx, "files.example", 4450); err != nil || got != "files.example:4450" {
		t.Errorf("any: %q %v", got, err)
	}
}

func TestSMBErrorMapping(t *testing.T) {
	wrap := func(code uint32) error {
		return &os.PathError{Op: "open", Path: "x", Err: &smb2.ResponseError{Code: code}}
	}
	for code, want := range map[uint32]error{
		ntStatusObjectNameNotFound:  fs.ErrNotExist,
		ntStatusObjectPathNotFound:  fs.ErrNotExist,
		ntStatusObjectNameCollision: fs.ErrExist,
		ntStatusAccessDenied:        errForbidden,
		ntStatusObjectNameInvalid:   errBadPath,
	} {
		if err := smbError(wrap(code)); !errors.Is(err, want) {
			t.Errorf("%#x: %v, want %v", code, err, want)
		}
	}
	plain := errors.New("x")
	if smbError(plain) != plain || smbError(nil) != nil {
		t.Error("non-SMB errors must pass through")
	}
}

func TestSMBNamesConfined(t *testing.T) {
	b := &smbBackend{root: "cabinet"}
	for _, name := range []string{"..", "../x", "a/../../x", "/abs", `a\b`, "a:stream", "a//b", "a/./b"} {
		if _, err := b.full(name); err == nil {
			t.Errorf("%q accepted", name)
		}
	}
	if got, err := b.full("clients/dupont.txt"); err != nil || got != "cabinet/clients/dupont.txt" {
		t.Errorf("full: %q %v", got, err)
	}
	if got, _ := b.full("."); got != "cabinet" {
		t.Errorf("root: %q", got)
	}
}

// ── against a real file server ───────────────────────────────────────────
//
// Set EF_FS_SMB_TEST=host:port/share/folder and EF_FS_SMB_TEST_USER,
// EF_FS_SMB_TEST_PASSWORD. The folder must hold clients/dupont.txt, and the
// share root a file racine.txt outside it. The test writes and removes
// items under the folder.

func smbTestConfig(t *testing.T) backendConfig {
	t.Helper()
	spec := os.Getenv("EF_FS_SMB_TEST")
	if spec == "" {
		t.Skip("EF_FS_SMB_TEST not set")
	}
	addr, rest, _ := strings.Cut(spec, "/")
	share, folder, _ := strings.Cut(rest, "/")
	host, portStr, _ := strings.Cut(addr, ":")
	port, _ := strconv.Atoi(portStr)
	return backendConfig{Host: host, Port: port, Share: share, Path: folder,
		User: os.Getenv("EF_FS_SMB_TEST_USER"), Password: os.Getenv("EF_FS_SMB_TEST_PASSWORD")}
}

func (h *harness) loginSMB(user string, rid int, cfg backendConfig) (*http.Cookie, int) {
	h.t.Helper()
	sealed, err := sealBackendConfig(testSecret, rid, smbBackendName, cfg)
	if err != nil {
		h.t.Fatal(err)
	}
	tk := ticketFor(h.t, user, rid, func(c *ticketClaims) {
		c.Backend, c.BackendConfig = smbBackendName, sealed
	})
	body, _ := json.Marshal(map[string]string{"ticket": tk})
	rec := h.do("POST", "/files/api/r/"+strconv.Itoa(rid)+"/session", nil, bytes.NewReader(body), true)
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieName {
			return c, rec.Code
		}
	}
	return nil, rec.Code
}

func TestSMBDriveAgainstFileServer(t *testing.T) {
	cfg := smbTestConfig(t)
	h := newHarness(t)
	allow, _ := parseSMBAllowlist(cfg.Host)
	h.srv.backends[smbBackendName] = smbFactory(allow)

	bad := cfg
	bad.Password = "wrong"
	if _, code := h.loginSMB("alice", 1, bad); code != http.StatusBadGateway {
		t.Fatalf("wrong password: %d, want 502", code)
	}

	alice, code := h.loginSMB("alice", 1, cfg)
	if code != http.StatusOK {
		t.Fatalf("open: %d", code)
	}
	bob, _ := h.loginSMB("bob", 1, cfg)

	var me struct {
		CommonDrive bool  `json:"commonDrive"`
		Sharing     bool  `json:"sharing"`
		QuotaBytes  int64 `json:"quotaBytes"`
	}
	rec := h.do("GET", "/files/api/r/1/me", alice, nil, false)
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil || !me.CommonDrive || me.Sharing || me.QuotaBytes != 0 {
		t.Fatalf("me: %s", rec.Body)
	}

	rec = h.do("GET", "/files/api/r/1/download?path=/clients/dupont.txt", alice, nil, false)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Dupont") {
		t.Fatalf("download: %d %s", rec.Code, rec.Body)
	}
	for _, p := range []string{"../racine.txt", "/../racine.txt", "..%2Fracine.txt"} {
		if rec := h.do("GET", "/files/api/r/1/download?path="+p, alice, nil, false); rec.Code == 200 {
			t.Errorf("left the published folder with %q: %s", p, rec.Body)
		}
	}

	// Write, then see it from another user: one common drive.
	if code := h.upload(alice, "home", "/clients", "note.txt", "bilan 2026"); code != 201 {
		t.Fatalf("upload: %d", code)
	}
	if code := h.upload(alice, "home", "/clients", "note.txt", "again"); code != http.StatusConflict {
		t.Fatalf("upload over an existing file: %d, want 409", code)
	}
	rec = h.do("GET", "/files/api/r/1/download?path=/clients/note.txt", bob, nil, false)
	if rec.Code != 200 || rec.Body.String() != "bilan 2026" {
		t.Fatalf("bob reads alice's file: %d %q", rec.Code, rec.Body)
	}
	post := func(c *http.Cookie, action string, req pathRequest) int {
		body, _ := json.Marshal(req)
		return h.do("POST", "/files/api/r/1/"+action, c, bytes.NewReader(body), true).Code
	}
	if code := post(alice, "mkdir", pathRequest{Root: "home", Path: "/", Name: "tmp-ef"}); code != 201 {
		t.Fatalf("mkdir: %d", code)
	}
	if code := post(alice, "mkdir", pathRequest{Root: "home", Path: "/tmp-ef", Name: "sub"}); code != 201 {
		t.Fatalf("mkdir sub: %d", code)
	}
	if code := h.upload(alice, "home", "/tmp-ef/sub", "a.txt", "a"); code != 201 {
		t.Fatalf("upload in sub: %d", code)
	}
	if code := post(alice, "rename", pathRequest{Root: "home", Path: "/clients/note.txt", NewName: "note-2026.txt"}); code != 200 {
		t.Fatalf("rename: %d", code)
	}
	rec = h.do("GET", "/files/api/r/1/list?path=/clients", alice, nil, false)
	if !strings.Contains(rec.Body.String(), "note-2026.txt") || strings.Contains(rec.Body.String(), "\"note.txt\"") {
		t.Fatalf("list after rename: %s", rec.Body)
	}
	rec = h.do("GET", "/files/api/r/1/download?path=/tmp-ef", alice, nil, false)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("folder archive: %d", rec.Code)
	}
	if code := post(alice, "delete", pathRequest{Root: "home", Path: "/tmp-ef"}); code != 200 {
		t.Fatalf("delete tree: %d", code)
	}
	if code := post(alice, "delete", pathRequest{Root: "home", Path: "/clients/note-2026.txt"}); code != 200 {
		t.Fatalf("delete file: %d", code)
	}
	rec = h.do("GET", "/files/api/r/1/list?path=/", alice, nil, false)
	if strings.Contains(rec.Body.String(), "tmp-ef") {
		t.Fatalf("tree still listed: %s", rec.Body)
	}

	// No sharing between users on a common drive.
	body, _ := json.Marshal(map[string]any{"path": "/clients", "grantee": "bob", "mode": "ro"})
	if rec := h.do("POST", "/files/api/r/1/shares", alice, bytes.NewReader(body), true); rec.Code != http.StatusBadRequest {
		t.Fatalf("share on a common drive: %d", rec.Code)
	}

	// Closing the session releases the connection.
	if rec := h.do("DELETE", "/files/api/r/1/session", alice, nil, true); rec.Code != 200 {
		t.Fatalf("close: %d", rec.Code)
	}
	if rec := h.do("GET", "/files/api/r/1/list", alice, nil, false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("list after close: %d", rec.Code)
	}
}

// Overwriting through the web interface works on a file server (its rename
// never replaces), and keeps a version shared by every user of the drive.
func TestSMBOverwriteAndVersions(t *testing.T) {
	cfg := smbTestConfig(t)
	h := newHarness(t)
	allow, _ := parseSMBAllowlist(cfg.Host)
	h.srv.backends[smbBackendName] = smbFactory(allow)
	sealed, _ := sealBackendConfig(testSecret, 1, smbBackendName, cfg)
	login := func(user string) *http.Cookie {
		tk := ticketFor(t, user, 1, func(c *ticketClaims) { c.Backend, c.BackendConfig, c.Ver = smbBackendName, sealed, 30 })
		body, _ := json.Marshal(map[string]string{"ticket": tk})
		rec := h.do("POST", "/files/api/r/1/session", nil, bytes.NewReader(body), true)
		for _, c := range rec.Result().Cookies() {
			if c.Name == cookieName {
				return c
			}
		}
		t.Fatalf("login %s: %d %s", user, rec.Code, rec.Body)
		return nil
	}
	alice, bob := login("alice"), login("bob")
	if code := h.upload(alice, "home", "/clients", "ver-test.txt", "v1"); code != 201 {
		t.Fatalf("upload: %d", code)
	}
	defer h.postJSON(alice, "delete", pathRequest{Root: "home", Path: "/clients/ver-test.txt"})
	if code := h.overwrite(alice, "/clients", "ver-test.txt", "v2"); code != 201 {
		t.Fatalf("overwrite on the file server: %d", code)
	}
	if got := h.get(bob, "/clients/ver-test.txt"); got != "v2" {
		t.Fatalf("content after overwrite: %q", got)
	}
	list := h.versionsOf(bob, "/clients/ver-test.txt")
	if len(list) != 1 {
		t.Fatalf("bob sees %d versions of a common drive file, want 1", len(list))
	}
	if rec := h.postJSON(bob, "versions/restore", map[string]string{"root": "home", "path": "/clients/ver-test.txt", "id": list[0].ID}); rec.Code != 200 {
		t.Fatalf("restore: %d %s", rec.Code, rec.Body)
	}
	if got := h.get(alice, "/clients/ver-test.txt"); got != "v1" {
		t.Fatalf("restored %q, want v1", got)
	}
	if _, err := os.Stat(filepath.Join(h.dir, "versions", "smb", "1", "common")); err != nil {
		t.Fatalf("common drive versions not on the service volume: %v", err)
	}
}
