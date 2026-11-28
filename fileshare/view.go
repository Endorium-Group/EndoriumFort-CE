package main

// Document viewer (issue #106, Enterprise): a document opens in the bastion's
// isolated browser, and only its pixels reach the user's workstation.
//
//   - A "view" share lists its files but never lets them be downloaded
//     (files.go); they open here instead. Any file a user may read can also be
//     opened this way.
//   - POST /internal/spaces/{rid}/view takes a bastion-signed view order (type
//     "view", single use) naming the user, the drive session's backend and
//     the document (vroot + vpath, as the drive UI names it). The service
//     checks the user may read it, exactly as for a download, and answers
//     with a short-lived viewer id.
//   - GET /internal/view/{id}/ is the viewer page, with the watermark (user,
//     time, label) drawn over the document; GET /internal/view/{id}/doc
//     serves the document to that page. Only the isolated browser in the
//     bastion reaches /internal/ (the reverse proxy only exposes /files/), and
//     the bastion pins it to this id's URLs.
//
// PDF and images are shown by the browser itself, text files inline. Office
// documents are turned into PDF by LibreOffice when EF_FS_OFFICE_CONVERTER
// names its binary (soffice), and refused otherwise.

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	viewTTL       = 15 * time.Minute
	maxViews      = 200
	maxTextView   = 1 << 20
	officeTimeout = 90 * time.Second
)

type viewKind string

const (
	viewPDF    viewKind = "pdf"
	viewImage  viewKind = "image"
	viewText   viewKind = "text"
	viewOffice viewKind = "office"
)

var viewKinds = map[string]viewKind{
	".pdf": viewPDF,
	".png": viewImage, ".jpg": viewImage, ".jpeg": viewImage, ".gif": viewImage,
	".webp": viewImage, ".bmp": viewImage,
	".txt": viewText, ".csv": viewText, ".md": viewText, ".log": viewText,
	".json": viewText, ".xml": viewText,
	".doc": viewOffice, ".docx": viewOffice, ".odt": viewOffice, ".rtf": viewOffice,
	".xls": viewOffice, ".xlsx": viewOffice, ".ods": viewOffice,
	".ppt": viewOffice, ".pptx": viewOffice, ".odp": viewOffice,
}

var imageTypes = map[string]string{
	".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
	".gif": "image/gif", ".webp": "image/webp", ".bmp": "image/bmp",
}

// A document opened for viewing: the drive session it was opened under
// (storage included) and what to show.
type viewRecord struct {
	id      string
	sess    *fileSession
	root    string
	rel     string // view-relative path of the file
	name    string
	kind    viewKind
	label   string
	opened  time.Time
	expires time.Time

	mu        sync.Mutex
	converted string // PDF made from an Office document, in convertDir
	convDir   string
}

func (v *viewRecord) close() {
	if v.sess != nil && v.sess.storage != nil {
		_ = v.sess.storage.Close()
	}
	if v.convDir != "" {
		_ = os.RemoveAll(v.convDir)
	}
}

type viewRegistry struct {
	mu    sync.Mutex
	items map[string]*viewRecord
}

func (g *viewRegistry) put(v *viewRecord, now time.Time) bool {
	g.mu.Lock()
	var expired []*viewRecord
	for id, item := range g.items {
		if !item.expires.After(now) {
			delete(g.items, id)
			expired = append(expired, item)
		}
	}
	ok := len(g.items) < maxViews
	if ok {
		g.items[v.id] = v
	}
	g.mu.Unlock()
	for _, item := range expired {
		item.close()
	}
	return ok
}

func (g *viewRegistry) get(id string, now time.Time) *viewRecord {
	g.mu.Lock()
	defer g.mu.Unlock()
	v := g.items[id]
	if v == nil || !v.expires.After(now) {
		return nil
	}
	return v
}

func (s *server) handleViewOpen(w http.ResponseWriter, r *http.Request) {
	if s.cfg.secret == nil {
		writeError(w, http.StatusServiceUnavailable, "File share service is not configured")
		return
	}
	rid, ok := resourceID(r)
	if !ok {
		writeError(w, http.StatusNotFound, "Not found")
		return
	}
	var body struct {
		Order string `json:"order"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body")
		return
	}
	now := s.now()
	claims, err := verifyOrder(s.cfg.secret, body.Order, ticketView, now)
	if err == nil && claims.Resource != rid {
		err = errors.New("order issued for another resource")
	}
	if err == nil && !s.replay.use(claims.Nonce, time.Unix(claims.Expires, 0), now) {
		err = errTicketReplayed
	}
	ev := auditEvent{Action: "view", User: claims.User, Resource: rid, SessionID: claims.SessionID,
		Root: claims.ViewRoot, Path: claims.ViewPath}
	if err != nil {
		ev.Outcome, ev.Detail = "denied", err.Error()
		s.record(r, nil, ev)
		writeError(w, http.StatusUnauthorized, "Invalid view order")
		return
	}
	backend := claims.Backend
	if backend == "" {
		backend = defaultBackend
	}
	storage, err := s.openStorage(rid, backend, claims.BackendConfig)
	if err != nil {
		ev.Outcome, ev.Detail = "error", err.Error()
		s.record(r, nil, ev)
		status, msg := statusFor(err)
		writeError(w, status, msg)
		return
	}
	sess := &fileSession{user: claims.User, userID: claims.UserID, resource: rid,
		sessionID: claims.SessionID, backend: backend, storage: storage}
	rec, err := s.prepareView(sess, claims.ViewRoot, claims.ViewPath)
	if err != nil {
		_ = storage.Close()
		ev.Outcome, ev.Detail = "denied", err.Error()
		s.record(r, sess, ev)
		status, msg := statusFor(err)
		writeError(w, status, msg)
		return
	}
	rec.label = claims.ViewLabel
	rec.opened = now
	rec.expires = now.Add(viewTTL)
	if end := time.Unix(claims.SessionExpires, 0); claims.SessionExpires > 0 && end.Before(rec.expires) {
		rec.expires = end
	}
	if !s.views.put(rec, now) {
		rec.close()
		writeError(w, http.StatusTooManyRequests, "Too many documents open")
		return
	}
	ev.Detail = string(rec.kind)
	s.record(r, sess, ev)
	writeJSON(w, http.StatusOK, map[string]any{"id": rec.id, "path": "/internal/view/" + rec.id + "/",
		"kind": rec.kind, "name": rec.name})
}

// prepareView checks the document like a download would (same view, same
// confinement), without the download ban of a "view" share.
func (s *server) prepareView(sess *fileSession, root, p string) (*viewRecord, error) {
	view, err := s.openView(sess, root)
	if err != nil {
		return nil, err
	}
	defer view.Close()
	rel, err := view.resolve(p)
	if err != nil {
		return nil, err
	}
	if view.onlyName != "" {
		rel = view.onlyName
	}
	if rel == "." {
		return nil, errBadPath
	}
	info, err := view.fs.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errBadPath
	}
	if s.cfg.viewMaxBytes > 0 && info.Size() > s.cfg.viewMaxBytes {
		return nil, errTooLargeToView
	}
	kind := viewKinds[strings.ToLower(path.Ext(rel))]
	if kind == "" {
		return nil, errNotViewable
	}
	if kind == viewOffice && s.cfg.officeConvert == "" {
		return nil, errNotViewable
	}
	return &viewRecord{id: randomHex(24), sess: sess, root: view.rootName, rel: rel,
		name: path.Base(rel), kind: kind}, nil
}

var (
	errNotViewable    = errors.New("this kind of file cannot be shown in the viewer")
	errTooLargeToView = errors.New("file too large for the viewer")
)

// openDoc opens the document of a view record (reopening its drive view each
// time: a share revoked meanwhile stops the viewer).
func (s *server) openDoc(v *viewRecord) (io.ReadSeekCloser, time.Time, error) {
	if v.kind == viewOffice {
		if err := s.convertOffice(v); err != nil {
			return nil, time.Time{}, err
		}
		f, err := os.Open(v.converted)
		if err != nil {
			return nil, time.Time{}, err
		}
		return f, v.opened, nil
	}
	view, err := s.openView(v.sess, v.root)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer view.Close()
	f, err := view.fs.Open(v.rel)
	if err != nil {
		return nil, time.Time{}, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, time.Time{}, err
	}
	return f, info.ModTime(), nil
}

// convertOffice turns the document into a PDF once, with LibreOffice, in a
// private directory under the service's data directory.
func (s *server) convertOffice(v *viewRecord) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.converted != "" {
		return nil
	}
	base := filepath.Join(s.cfg.dataDir, ".viewer")
	if err := os.MkdirAll(base, 0o700); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(base, "conv-")
	if err != nil {
		return err
	}
	v.convDir = dir
	view, err := s.openView(v.sess, v.root)
	if err != nil {
		return err
	}
	src, err := view.fs.Open(v.rel)
	view.Close()
	if err != nil {
		return err
	}
	// A fixed local name: the user's file name never reaches a command line.
	input := filepath.Join(dir, "document"+strings.ToLower(path.Ext(v.rel)))
	out, err := os.OpenFile(input, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err == nil {
		var reader io.Reader = src
		if s.cfg.viewMaxBytes > 0 {
			reader = io.LimitReader(src, s.cfg.viewMaxBytes)
		}
		_, err = io.Copy(out, reader)
		if cerr := out.Close(); err == nil {
			err = cerr
		}
	}
	_ = src.Close()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), officeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.cfg.officeConvert, "--headless", "--norestore",
		"-env:UserInstallation=file://"+filepath.Join(dir, "profile"),
		"--convert-to", "pdf", "--outdir", dir, input)
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "PATH=/usr/bin:/bin"}
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("office conversion failed: %v: %s", err, strings.TrimSpace(string(output)))
	}
	pdf := filepath.Join(dir, "document.pdf")
	if _, err := os.Stat(pdf); err != nil {
		return errors.New("office conversion produced no PDF")
	}
	v.converted = pdf
	return nil
}

func (s *server) viewOf(w http.ResponseWriter, r *http.Request) *viewRecord {
	v := s.views.get(r.PathValue("id"), s.now())
	if v == nil {
		writeError(w, http.StatusNotFound, "Not found")
	}
	return v
}

// Nothing on the viewer page may be cached, framed elsewhere or reach out.
func viewHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
}

func (s *server) handleViewDoc(w http.ResponseWriter, r *http.Request) {
	v := s.viewOf(w, r)
	if v == nil {
		return
	}
	if v.kind == viewText {
		writeError(w, http.StatusNotFound, "Not found")
		return
	}
	f, mod, err := s.openDoc(v)
	if err != nil {
		status, msg := statusFor(err)
		writeError(w, status, msg)
		return
	}
	defer f.Close()
	viewHeaders(w)
	ctype := "application/pdf"
	if v.kind == viewImage {
		ctype = imageTypes[strings.ToLower(path.Ext(v.rel))]
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", "inline")
	// The service-wide headers forbid any framing; the PDF is framed by its
	// own viewer page (same origin), and by nothing else.
	if v.kind == viewImage {
		w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; frame-ancestors 'none'")
	} else {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'self'")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	}
	http.ServeContent(w, r, "", mod, f)
}

func (s *server) handleViewPage(w http.ResponseWriter, r *http.Request) {
	v := s.viewOf(w, r)
	if v == nil {
		return
	}
	var content string
	switch v.kind {
	case viewPDF, viewOffice:
		content = `<iframe src="doc#toolbar=0&amp;navpanes=0" title="document"></iframe>`
	case viewImage:
		content = `<div class="img"><img src="doc" alt=""></div>`
	case viewText:
		f, _, err := s.openDoc(v)
		if err != nil {
			status, msg := statusFor(err)
			writeError(w, status, msg)
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(f, maxTextView))
		_ = f.Close()
		content = `<pre>` + html.EscapeString(string(raw)) + `</pre>`
	}
	mark := v.sess.user
	if v.label != "" {
		mark += " · " + v.label
	}
	viewHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; frame-src 'self'; img-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
	_, _ = io.WriteString(w, `<!doctype html><html><head><meta charset="utf-8"><title>`+
		html.EscapeString(v.name)+`</title><style>
html,body{margin:0;height:100%;overflow:hidden;background:#525659;font-family:system-ui,sans-serif}
iframe{position:fixed;inset:0;border:0;width:100vw;height:100vh;display:block}
.img{height:100%;overflow:auto;display:flex;align-items:flex-start;justify-content:center}
.img img{max-width:100%;margin:24px;background:#fff;box-shadow:0 2px 12px rgba(0,0,0,.4)}
pre{margin:0;height:100%;overflow:auto;box-sizing:border-box;padding:24px 32px;background:#fff;color:#111;font:14px/1.5 ui-monospace,monospace;white-space:pre-wrap}
.wm{position:fixed;inset:0;pointer-events:none;z-index:10;overflow:hidden}
.wm div{position:absolute;inset:-60%;transform:rotate(-28deg);display:flex;flex-wrap:wrap;gap:90px 130px;align-content:flex-start;font:600 17px system-ui,sans-serif;color:rgba(190,30,30,.24)}
.bar{position:fixed;left:0;right:0;bottom:0;z-index:11;padding:4px 10px;background:rgba(20,20,20,.72);color:#fff;font-size:12px;pointer-events:none}
</style></head><body>`+content+`<div class="wm"><div id="wm"></div></div><div class="bar" id="bar"></div>
<script>
const who = `+jsString(mark)+`;
const name = `+jsString(v.name)+`;
function stamp(){
  const d = new Date();
  const p = (n) => String(n).padStart(2, '0');
  const t = p(d.getUTCDate())+'/'+p(d.getUTCMonth()+1)+'/'+d.getUTCFullYear()+' '+p(d.getUTCHours())+':'+p(d.getUTCMinutes())+' UTC';
  const text = who + ' · ' + t;
  const box = document.getElementById('wm');
  box.textContent = '';
  for (let i = 0; i < 160; i++) { const s = document.createElement('span'); s.textContent = text; box.appendChild(s); }
  document.getElementById('bar').textContent = name + ' — lecture seule · view only — ' + text;
}
stamp(); setInterval(stamp, 30000);
document.addEventListener('contextmenu', (e) => e.preventDefault());
document.addEventListener('copy', (e) => e.preventDefault());
</script></body></html>`)
}

// jsString quotes a value for an inline script: JSON-like escaping plus the
// characters that could close the script element.
func jsString(v string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range v {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '<' || r == '>' || r == '&' || r < 0x20 || r == 0x2028 || r == 0x2029:
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
