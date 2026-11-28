package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func (h *harness) trace(rid string, order string, q map[string]any) (int, traceResult) {
	h.t.Helper()
	body := map[string]any{"order": order}
	for k, v := range q {
		body[k] = v
	}
	raw, _ := json.Marshal(body)
	rec := h.do("POST", "/internal/spaces/"+rid+"/audit", nil, bytes.NewReader(raw), false)
	var res traceResult
	if rec.Code == 200 {
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			h.t.Fatal(err)
		}
	}
	return rec.Code, res
}

func auditOrder(t *testing.T, rid int) string {
	return purgeOrder(t, rid, func(c *ticketClaims) { c.Type = ticketAudit })
}

func actions(res traceResult) []string {
	out := []string{}
	for _, ev := range res.Events {
		out = append(out, ev.User+":"+ev.Action+":"+ev.Scope)
	}
	return out
}

func TestTraceFollowsSharesRenamesAndFolders(t *testing.T) {
	h := newHarness(t)
	alice := h.login("alice", 1)
	bob := h.login("bob", 1)
	h.postJSON(alice, "mkdir", pathRequest{Path: "/", Name: "clients"})
	if code := h.upload(alice, "home", "/clients", "bilan.pdf", "v1"); code != 201 {
		t.Fatalf("upload: %d", code)
	}
	h.upload(alice, "home", "/clients", "autre.pdf", "x")
	rec := h.postJSON(alice, "shares", map[string]any{"path": "/clients", "grantee": "bob", "mode": "rw"})
	var sh shareView
	_ = json.Unmarshal(rec.Body.Bytes(), &sh)
	// Bob reads the file through the share, then renames it.
	if r := h.do("GET", "/files/api/r/1/download?root=share:"+sh.ID+"&path=/bilan.pdf", bob, nil, true); r.Code != 200 {
		t.Fatalf("download via share: %d", r.Code)
	}
	h.postJSON(bob, "rename", pathRequest{Root: "share:" + sh.ID, Path: "/bilan.pdf", NewName: "bilan-2026.pdf"})
	// Alice downloads the whole folder as zip, then revokes the share.
	h.do("GET", "/files/api/r/1/download?root=home&path=/clients", alice, nil, true)
	h.do("DELETE", "/files/api/r/1/shares/"+sh.ID, alice, nil, true)

	code, res := h.trace("1", auditOrder(t, 1), map[string]any{"path": "/clients/bilan.pdf", "owner": "alice"})
	if code != 200 {
		t.Fatalf("trace: %d", code)
	}
	got := actions(res)
	want := []string{"alice:share.revoke:parent", "alice:download:parent", "bob:rename:item",
		"bob:download:item", "alice:share.create:parent", "alice:upload:item", "alice:mkdir:parent"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	if !res.ChainIntact || res.Head == "" {
		t.Fatalf("chain: %+v", res)
	}
	// The renamed name finds the same rename, and the item from then on.
	_, res = h.trace("1", auditOrder(t, 1), map[string]any{"path": "/clients/bilan-2026.pdf"})
	found := false
	for _, ev := range res.Events {
		if ev.Action == "rename" && ev.Scope == "item" && ev.FileTarget == "/clients/bilan-2026.pdf" {
			found = true
		}
	}
	if !found {
		t.Fatalf("rename not traced on its target: %v", actions(res))
	}
	// A folder query sees what happened inside it.
	_, res = h.trace("1", auditOrder(t, 1), map[string]any{"path": "/clients"})
	inside := 0
	for _, ev := range res.Events {
		if ev.Scope == "inside" {
			inside++
		}
	}
	if inside < 4 {
		t.Fatalf("folder query: %v", actions(res))
	}
	// The search is journalled but not traced as a file access.
	_, res = h.trace("1", auditOrder(t, 1), map[string]any{"path": "/"})
	for _, ev := range res.Events {
		if ev.Action == "audit.query" {
			t.Fatalf("audit.query traced: %v", actions(res))
		}
	}
	// Another owner's drive is filtered out.
	_, res = h.trace("1", auditOrder(t, 1), map[string]any{"path": "/clients", "owner": "bob"})
	if len(res.Events) != 0 {
		t.Fatalf("owner filter: %v", actions(res))
	}
}

func TestTraceOrderRejected(t *testing.T) {
	h := newHarness(t)
	cases := map[string]string{
		"purge order":   purgeOrder(t, 1, nil),
		"other space":   auditOrder(t, 2),
		"session token": ticketFor(t, "alice", 1, nil),
		"garbage":       "nope",
	}
	for name, order := range cases {
		if code, _ := h.trace("1", order, nil); code != 401 {
			t.Errorf("%s: got %d", name, code)
		}
	}
	order := auditOrder(t, 1)
	if code, _ := h.trace("1", order, nil); code != 200 {
		t.Fatalf("first use: %d", code)
	}
	if code, _ := h.trace("1", order, nil); code != 401 {
		t.Fatalf("replay: %d", code)
	}
}

func TestTraceDetectsBrokenChain(t *testing.T) {
	h := newHarness(t)
	alice := h.login("alice", 1)
	h.upload(alice, "home", "/", "a.txt", "1")
	h.upload(alice, "home", "/", "b.txt", "2")
	p := filepath.Join(h.dir, "audit.jsonl")
	raw, _ := os.ReadFile(p)
	lines := bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n"))
	// Drop the second line (a.txt upload or the session open).
	kept := append([][]byte{lines[0]}, lines[2:]...)
	if err := os.WriteFile(p, append(bytes.Join(kept, []byte("\n")), '\n'), 0o640); err != nil {
		t.Fatal(err)
	}
	_, res := h.trace("1", auditOrder(t, 1), map[string]any{"path": "/"})
	if res.ChainIntact || res.BrokenAt != 2 {
		t.Fatalf("broken chain not reported: %+v", res)
	}
}

func TestTraceLegacyLinesAndLimit(t *testing.T) {
	legacy := `{"ts":"2026-01-01T00:00:00Z","action":"upload","user":"alice","resourceId":1,"root":"home","path":"/x.txt","outcome":"ok","prev":""}` + "\n"
	res, err := traceJournal(bytes.NewReader([]byte(legacy+legacy)), 1, traceQuery{Path: "/x.txt", Limit: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 1 || !res.Truncated || res.Events[0].Line != 2 || res.Events[0].Owner != "alice" {
		t.Fatalf("legacy/limit: %+v", res)
	}
	if res.ChainIntact { // the second line's prev is not the first's hash
		t.Fatal("chain should be broken")
	}
}
