package main

// Transfer rules (#135). When the bastion's Enterprise module hands them over,
// the signed ticket carries the resource's rules ("dlp" claim) and the gate
// enforces them on every request of that access:
//
//   - read-only: only GET, HEAD and OPTIONS reach the application;
//   - uploads: the request body is spooled and inspected before anything is
//     forwarded (each file of a multipart form, or the whole body of a raw
//     upload): blocked, or only some extensions, up to a size;
//   - downloads (an attachment, or a response that is not part of a page):
//     blocked, or only some extensions, up to a size — the response is
//     replaced by an explanatory page; a download of unknown length is cut
//     when it passes the size;
//   - imposed headers: Cache-Control: no-store, Content-Security-Policy.
//
// Every blocked transfer is journaled (app.blocked) and reported to the
// bastion (POST /internal/appgate/events, signed), which journals
// webapp.dlp.blocked for the security center.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"time"
)

type dlpTransfer struct {
	Mode  string   `json:"mode"` // allow | block | types
	Types []string `json:"types"`
	MaxMb int      `json:"maxMb"`
}

type dlpPolicy struct {
	ReadOnly bool        `json:"readOnly"`
	Download dlpTransfer `json:"download"`
	Upload   dlpTransfer `json:"upload"`
	NoCache  bool        `json:"noCache"`
	CSP      string      `json:"csp"`
}

// The most an upload is spooled for inspection when no size limit applies.
const uploadSpoolMax = 2 << 30

func (t dlpTransfer) restricts() bool { return t.Mode == "block" || t.Mode == "types" || t.MaxMb > 0 }

func (t dlpTransfer) limit() int64 { return int64(t.MaxMb) << 20 }

// check: may a file named `name` of `size` bytes (-1: unknown) pass?
// Returns a reason code and a journal reason when not.
func (t dlpTransfer) check(direction, name string, size int64) (string, string) {
	switch t.Mode {
	case "block":
		return "blocked", direction + "s are not allowed"
	case "types":
		ext := strings.TrimPrefix(strings.ToLower(path.Ext(name)), ".")
		allowed := false
		for _, want := range t.Types {
			allowed = allowed || ext == want
		}
		if !allowed {
			if ext == "" {
				return "type", "file type unknown, only " + strings.Join(t.Types, ", ") + " allowed"
			}
			return "type", "file type ." + ext + " not allowed"
		}
	}
	if t.MaxMb > 0 && size > t.limit() {
		return "size", fmt.Sprintf("larger than %d MB", t.MaxMb)
	}
	return "", ""
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// blockInfo carries a decision taken while relaying back to forward().
type blockInfo struct {
	direction, name, reason string
	size                    int64
}

type blockKey struct{}

// ── uploads ──────────────────────────────────────────────────────────────

// inspectUpload spools a request body and checks every file in it. On a
// pass, the request is rewound onto the spooled copy and nil is returned.
func (g *gate) inspectUpload(r *http.Request, rules dlpTransfer) (*blockInfo, func(), error) {
	noop := func() {}
	if r.Body == nil || r.Body == http.NoBody || safeMethod(r.Method) || !rules.restricts() {
		return nil, noop, nil
	}
	ctype, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	multipartForm := ctype == "multipart/form-data" && params["boundary"] != ""
	if !multipartForm && !rawUpload(ctype, r) {
		return nil, noop, nil // a form or an API call, not a file
	}
	spoolMax := int64(uploadSpoolMax)
	if rules.MaxMb > 0 {
		spoolMax = rules.limit() + 1<<20 // room for the form's own parts
	}
	tmp, err := os.CreateTemp(g.spoolDir(), "upload-*")
	if err != nil {
		return nil, noop, err
	}
	cleanup := func() { tmp.Close(); os.Remove(tmp.Name()) }
	n, err := io.Copy(tmp, io.LimitReader(r.Body, spoolMax+1))
	r.Body.Close()
	if err != nil {
		cleanup()
		return nil, noop, err
	}
	if n > spoolMax {
		cleanup()
		reason := "too large to inspect"
		if rules.MaxMb > 0 {
			reason = fmt.Sprintf("larger than %d MB", rules.MaxMb)
		}
		return &blockInfo{direction: "upload", name: path.Base(r.URL.Path), size: n, reason: "size:" + reason}, noop, nil
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		cleanup()
		return nil, noop, err
	}
	if multipartForm {
		mr := multipart.NewReader(tmp, params["boundary"])
		for {
			part, err := mr.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				cleanup()
				return &blockInfo{direction: "upload", reason: "blocked:unreadable form"}, noop, nil
			}
			if part.FileName() == "" {
				continue
			}
			size, _ := io.Copy(io.Discard, part)
			if code, why := rules.check("upload", part.FileName(), size); code != "" {
				cleanup()
				return &blockInfo{direction: "upload", name: part.FileName(), size: size, reason: code + ":" + why}, noop, nil
			}
		}
	} else {
		name := path.Base(r.URL.Path)
		if _, p, err := mime.ParseMediaType(r.Header.Get("Content-Disposition")); err == nil && p["filename"] != "" {
			name = p["filename"]
		}
		if code, why := rules.check("upload", name, n); code != "" {
			cleanup()
			return &blockInfo{direction: "upload", name: name, size: n, reason: code + ":" + why}, noop, nil
		}
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		cleanup()
		return nil, noop, err
	}
	r.Body = tmp
	r.ContentLength = n
	r.Header.Set("Content-Length", strconv.FormatInt(n, 10))
	r.Header.Del("Transfer-Encoding")
	return nil, cleanup, nil
}

// rawUpload: a body that is a file rather than a form or an API payload.
func rawUpload(ctype string, r *http.Request) bool {
	if r.Header.Get("Content-Disposition") != "" {
		return true
	}
	switch {
	case ctype == "", ctype == "application/x-www-form-urlencoded",
		strings.HasPrefix(ctype, "text/"), strings.Contains(ctype, "json"),
		strings.Contains(ctype, "xml"), ctype == "application/graphql":
		return false
	}
	return true
}

func (g *gate) spoolDir() string {
	dir := path.Join(g.cfg.dataDir, "spool")
	if g.cfg.dataDir == "" {
		dir = os.TempDir()
	}
	_ = os.MkdirAll(dir, 0o700)
	return dir
}

// ── downloads ────────────────────────────────────────────────────────────

// Content types a page is made of: everything else is a file leaving.
var pageTypes = []string{"text/html", "text/css", "text/javascript", "application/javascript",
	"application/x-javascript", "application/json", "application/xml", "text/xml", "image/",
	"font/", "application/font", "application/x-font", "application/wasm", "text/event-stream",
	"text/plain", "application/manifest+json"}

func isFileResponse(resp *http.Response) bool {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || resp.StatusCode == http.StatusNoContent ||
		resp.Request.Method == http.MethodHead {
		return false
	}
	if isDownload(resp.Header) {
		return true
	}
	ctype, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if ctype == "" {
		return false
	}
	for _, p := range pageTypes {
		if strings.HasPrefix(ctype, p) {
			return false
		}
	}
	return true
}

func downloadName(resp *http.Response) string {
	if _, p, err := mime.ParseMediaType(resp.Header.Get("Content-Disposition")); err == nil && p["filename"] != "" {
		return p["filename"]
	}
	name := path.Base(resp.Request.URL.Path)
	if path.Ext(name) == "" {
		ctype, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if exts, _ := mime.ExtensionsByType(ctype); len(exts) > 0 {
			name += exts[0]
		}
	}
	return name
}

// applyResponseRules runs in ModifyResponse.
func applyResponseRules(resp *http.Response, rules *dlpPolicy) {
	if rules.NoCache {
		resp.Header.Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
		resp.Header.Set("Pragma", "no-cache")
		resp.Header.Del("ETag")
		resp.Header.Del("Last-Modified")
	}
	ctype, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if rules.CSP != "" && ctype == "text/html" {
		resp.Header.Set("Content-Security-Policy", rules.CSP)
	}
	if !rules.Download.restricts() || !isFileResponse(resp) {
		return
	}
	info, _ := resp.Request.Context().Value(blockKey{}).(*blockInfo)
	name := downloadName(resp)
	if code, why := rules.Download.check("download", name, resp.ContentLength); code != "" {
		resp.Body.Close()
		if info != nil {
			*info = blockInfo{direction: "download", name: name, size: resp.ContentLength, reason: code + ":" + why}
		}
		page := blockedPage("download", name, code, rules.Download)
		resp.StatusCode, resp.Status = http.StatusForbidden, "403 Forbidden"
		resp.Header = http.Header{}
		resp.Header.Set("Content-Type", "text/html; charset=utf-8")
		resp.Header.Set("Cache-Control", "no-store")
		resp.Header.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		resp.Body = io.NopCloser(bytes.NewReader(page))
		resp.ContentLength = int64(len(page))
		resp.Header.Set("Content-Length", strconv.Itoa(len(page)))
		return
	}
	if rules.Download.MaxMb > 0 && resp.ContentLength < 0 {
		resp.Body = &cappedBody{ReadCloser: resp.Body, left: rules.Download.limit(), info: info,
			name: name, max: rules.Download.MaxMb}
	}
}

// cappedBody cuts a download of unknown length when it passes the limit.
type cappedBody struct {
	io.ReadCloser
	left int64
	n    int64
	info *blockInfo
	name string
	max  int
}

var errDownloadTooLarge = errors.New("download cut: larger than the allowed size")

func (c *cappedBody) Read(p []byte) (int, error) {
	if c.left <= 0 {
		// One byte more tells a file of exactly the limit from a larger one.
		var one [1]byte
		if n, _ := c.ReadCloser.Read(one[:]); n == 0 {
			return 0, io.EOF
		}
		if c.info != nil {
			*c.info = blockInfo{direction: "download", name: c.name, size: c.n + 1,
				reason: fmt.Sprintf("size:larger than %d MB (cut)", c.max)}
		}
		return 0, errDownloadTooLarge
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.ReadCloser.Read(p)
	c.left -= int64(n)
	c.n += int64(n)
	return n, err
}

// ── pages and reports ────────────────────────────────────────────────────

func blockedPage(direction, name, code string, rules dlpTransfer) []byte {
	what := "Le téléchargement"
	if direction == "upload" {
		what = "L'envoi"
	}
	subject := what
	if name != "" && name != "." && name != "/" {
		subject += " de « " + name + " »"
	}
	var why string
	switch code {
	case "read-only":
		why = "Cette application est ouverte en lecture seule : aucune modification n'est transmise."
	case "type":
		why = "Seuls ces types de fichiers sont autorisés : " + strings.Join(rules.Types, ", ") + "."
	case "size":
		why = fmt.Sprintf("La taille dépasse la limite autorisée (%d Mo).", rules.MaxMb)
	default:
		why = "Les règles de cette application ne l'autorisent pas."
	}
	if code == "read-only" {
		subject = "Cette action"
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, `<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>Transfert bloqué</title>
<style>body{font-family:system-ui,sans-serif;background:#f4f5f7;color:#1b2430;display:grid;place-items:center;height:100vh;margin:0}
main{background:#fff;border:1px solid #dde1e6;border-radius:10px;padding:28px 32px;max-width:460px;text-align:center}
h1{font-size:19px;margin:0 0 8px}p{color:#5b6573;margin:0 0 6px}</style></head>
<body><main><h1>Transfert bloqué</h1><p>%s est bloqué.</p><p>%s</p><p>L'événement est enregistré.</p></main></body></html>`,
		html.EscapeString(subject), html.EscapeString(why))
	return b.Bytes()
}

// blocked journals a blocked transfer and reports it to the bastion.
func (g *gate) blocked(r *http.Request, sess *appSession, info blockInfo) {
	code, why, _ := strings.Cut(info.reason, ":")
	if why == "" {
		why = code
	}
	detail := why
	if info.name != "" {
		detail = info.name + ": " + why
	}
	g.audit.write(auditEvent{Action: "app.blocked", User: sess.user, Resource: sess.resource,
		SessionID: sess.sessionID, Host: sess.host, Method: r.Method, Path: truncate(r.URL.Path, 512),
		Status: http.StatusForbidden, BytesIn: info.size, Outcome: "denied",
		Detail: info.direction + ": " + truncate(detail, 300), RemoteIP: clientIP(r)})
	body, _ := json.Marshal(map[string]any{"type": "dlp.blocked", "sessionId": sess.sessionID,
		"resourceId": sess.resource, "user": sess.user, "host": sess.host, "direction": info.direction,
		"method": r.Method, "path": truncate(r.URL.Path, 512), "name": truncate(info.name, 255),
		"size": info.size, "reason": truncate(why, 200), "ip": clientIP(r)})
	go g.report(body)
}

// report: POST <bastion>/internal/appgate/events, signed over
// "appgate-event|<time>|<sha256 of the body>". Best effort.
func (g *gate) report(body []byte) {
	if g.notify != nil {
		g.notify(body)
		return
	}
	if g.cfg.bastion == "" {
		return
	}
	ts := strconv.FormatInt(g.now().Unix(), 10)
	sum := sha256.Sum256(body)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.cfg.bastion+"/internal/appgate/events", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-EF-Appgate-Time", ts)
	req.Header.Set("X-EF-Appgate-Signature", eventSignature(g.cfg.secret, ts, hex.EncodeToString(sum[:])))
	resp, err := g.client.Do(req)
	if err == nil {
		drain(resp)
	}
}
