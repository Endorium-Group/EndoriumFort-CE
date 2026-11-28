package main

// Ransomware detection and cut-off (Enterprise: active only on drives that
// keep versions, i.e. with the ticket's "ver" claim; versions.go is what makes
// the way back possible).
//
// Every write of a user on a drive is scored over a sliding window:
//   - suspicious: an overwrite turning ordinary content into high-entropy
//     content (what encryption produces), a name with a known ransomware
//     extension, a ransom note;
//   - destructive: any overwrite, rename or delete.
// Crossing EF_FS_RANSOMWARE_SUSPICIOUS suspicious events, or
// EF_FS_RANSOMWARE_DESTRUCTIVE destructive ones, within
// EF_FS_RANSOMWARE_WINDOW_SECONDS trips the guard: "ransomware.suspected" is
// journaled and, in "block" mode (EF_FS_RANSOMWARE_MODE, default), the drive
// turns read-only for that user (other users of a common drive keep working)
// for EF_FS_RANSOMWARE_LOCK_HOURS, or until `endoriumfort-files unlock`.
// Restoring versions stays allowed while locked: the drive offers to restore
// everything to the moment just before the first suspicious event. Locks are
// kept in <data>/lockdowns.json so a restart does not lift them.

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var errLocked = errors.New("drive locked after suspicious activity")

type ransomwareConfig struct {
	mode        string // "block" | "alert" | "off"
	window      time.Duration
	suspicious  int
	destructive int
	lockFor     time.Duration
}

func loadRansomwareConfig() ransomwareConfig {
	mode := strings.ToLower(envOr("EF_FS_RANSOMWARE_MODE", "block"))
	if mode != "alert" && mode != "off" {
		mode = "block"
	}
	return ransomwareConfig{
		mode:        mode,
		window:      time.Duration(envInt("EF_FS_RANSOMWARE_WINDOW_SECONDS", 60)) * time.Second,
		suspicious:  int(envInt("EF_FS_RANSOMWARE_SUSPICIOUS", 20)),
		destructive: int(envInt("EF_FS_RANSOMWARE_DESTRUCTIVE", 300)),
		lockFor:     time.Duration(envInt("EF_FS_RANSOMWARE_LOCK_HOURS", 24)) * time.Hour,
	}
}

// ── what looks like ransomware ───────────────────────────────────────────

var ransomExtensions = map[string]bool{}

func init() {
	for _, ext := range strings.Fields(`locked encrypted enc crypt crypted crypto cry
		wncry wnry wcry locky zepto odin thor aesir zzzzz cerber cerber3 ryk ryuk conti
		lockbit lockbit3 akira blackcat alphv phobos eking devos djvu stop ransom pay
		vvv zzz micro xtbl aaa abc ecc exx ezz xyz r5a crinf rrk encrypt crjoker
		globe purge maze egregor revil sodinokibi hive babuk royal play medusa
		blackbasta basta 8base cactus rhysida bianlian clop cl0p`) {
		ransomExtensions[ext] = true
	}
}

var ransomNoteRE = regexp.MustCompile(`(?i)(read_?me|how|help|instruction|recover|restore|decrypt)[^/]*(decrypt|restore|recover|files|unlock|ransom)|^_readme\.txt$|^!+readme!+`)

// suspiciousName reports a ransomware extension or a ransom note.
func suspiciousName(name string) (string, bool) {
	base := strings.ToLower(path.Base(name))
	if ext := strings.TrimPrefix(path.Ext(base), "."); ext != "" && ransomExtensions[ext] {
		return "ransom-extension", true
	}
	if ransomNoteRE.MatchString(base) && (strings.HasSuffix(base, ".txt") || strings.HasSuffix(base, ".html") || strings.HasSuffix(base, ".hta") || !strings.Contains(base, ".")) {
		return "ransom-note", true
	}
	return "", false
}

const entropySample = 64 << 10

// entropy is the Shannon entropy of a sample, in bits per byte (0..8).
func entropy(sample []byte) float64 {
	if len(sample) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range sample {
		counts[b]++
	}
	n := float64(len(sample))
	var h float64
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}
	return h
}

func sampleOf(b Backend, rel string) []byte {
	f, err := b.Open(rel)
	if err != nil {
		return nil
	}
	defer f.Close()
	buf := make([]byte, entropySample)
	n, _ := io.ReadFull(f, buf)
	return buf[:n]
}

// looksEncrypted compares a file's content before and after a write: ordinary
// content (text, documents) turned into near-random bytes. Content that was
// already dense (archives, images) does not count.
func looksEncrypted(before, after []byte) bool {
	if len(after) < 512 || len(before) < 64 {
		return false
	}
	return entropy(after) > 7.2 && entropy(before) < 6.5
}

// ── guard ────────────────────────────────────────────────────────────────

type lockdown struct {
	Since  time.Time `json:"since"` // just before the first event of the burst
	Until  time.Time `json:"until"`
	Reason string    `json:"reason"`
}

type activityEvent struct {
	at         time.Time
	suspicious bool
}

type ransomwareGuard struct {
	cfg  ransomwareConfig
	file string
	now  func() time.Time

	mu       sync.Mutex
	loaded   os.FileInfo // the file as last read or written (nil: never)
	activity map[string][]activityEvent
	alerted  map[string]time.Time
	locks    map[string]lockdown
}

func newRansomwareGuard(cfg ransomwareConfig, dataDir string) *ransomwareGuard {
	g := &ransomwareGuard{cfg: cfg, file: filepath.Join(dataDir, "lockdowns.json"), now: time.Now,
		activity: map[string][]activityEvent{}, alerted: map[string]time.Time{}, locks: map[string]lockdown{}}
	g.mu.Lock()
	g.reload()
	g.mu.Unlock()
	return g
}

// reload re-reads the lockdowns when the file changed under us (the unlock
// command); must be called with g.mu held.
func (g *ransomwareGuard) reload() {
	info, err := os.Stat(g.file)
	if err != nil {
		if len(g.locks) > 0 && errors.Is(err, os.ErrNotExist) && g.loaded != nil {
			g.locks = map[string]lockdown{}
		}
		return
	}
	// Every write is an atomic rename, so a new file means a new inode: the
	// mtime alone misses a rewrite in the same tick on coarse-timestamp
	// filesystems (bind mounts, WSL), and an unlock would go unnoticed (#212).
	if g.loaded != nil && os.SameFile(info, g.loaded) && info.ModTime().Equal(g.loaded.ModTime()) && info.Size() == g.loaded.Size() {
		return
	}
	locks := map[string]lockdown{}
	if raw, err := os.ReadFile(g.file); err == nil && json.Unmarshal(raw, &locks) == nil {
		g.locks = locks
		g.loaded = info
	}
}

func guardKey(sess *fileSession) string {
	return sess.backend + "|" + strconv.Itoa(sess.resource) + "|" + sess.user
}

// save must be called with g.mu held.
func (g *ransomwareGuard) save() {
	raw, err := json.MarshalIndent(g.locks, "", "  ")
	if err != nil {
		return
	}
	tmp := g.file + ".tmp"
	if os.WriteFile(tmp, raw, 0o640) == nil && os.Rename(tmp, g.file) == nil {
		if info, err := os.Stat(g.file); err == nil {
			g.loaded = info
		}
	}
}

// lockOf returns the active lockdown of a key, if any.
func (g *ransomwareGuard) lockOf(key string) (lockdown, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.reload()
	l, ok := g.locks[key]
	if !ok {
		return lockdown{}, false
	}
	if !l.Until.After(g.now()) {
		delete(g.locks, key)
		g.save()
		return lockdown{}, false
	}
	return l, true
}

// unlock lifts the lockdowns matching a resource and, optionally, a user.
func (g *ransomwareGuard) unlock(rid int, user string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.reload()
	n := 0
	for key := range g.locks {
		parts := strings.SplitN(key, "|", 3)
		if len(parts) == 3 && parts[1] == strconv.Itoa(rid) && (user == "" || parts[2] == user) {
			delete(g.locks, key)
			delete(g.activity, key)
			n++
		}
	}
	g.save()
	return n
}

// observe records one write; it returns the lockdown when this event trips
// the guard (in alert mode the lockdown is returned but not stored).
func (g *ransomwareGuard) observe(key string, suspicious bool, reason string) (lockdown, bool) {
	if g.cfg.mode == "off" {
		return lockdown{}, false
	}
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, locked := g.locks[key]; locked {
		return lockdown{}, false
	}
	events := g.activity[key][:0:0]
	for _, e := range g.activity[key] {
		if now.Sub(e.at) <= g.cfg.window {
			events = append(events, e)
		}
	}
	events = append(events, activityEvent{at: now, suspicious: suspicious})
	g.activity[key] = events
	sus, first := 0, now
	for _, e := range events {
		if e.suspicious {
			sus++
			if e.at.Before(first) {
				first = e.at
			}
		}
	}
	tripped := (g.cfg.suspicious > 0 && sus >= g.cfg.suspicious) ||
		(g.cfg.destructive > 0 && len(events) >= g.cfg.destructive)
	if !tripped {
		return lockdown{}, false
	}
	if sus == 0 {
		first = events[0].at
	}
	l := lockdown{Since: first.Add(-time.Second).UTC(), Until: now.Add(g.cfg.lockFor).UTC(), Reason: reason}
	if g.cfg.mode == "block" {
		g.locks[key] = l
		g.save()
		return l, true
	}
	// Alert mode: one alert per window.
	if last, ok := g.alerted[key]; ok && now.Sub(last) < g.cfg.window {
		return lockdown{}, false
	}
	g.alerted[key] = now
	return l, true
}

// ── hooks ────────────────────────────────────────────────────────────────

// writeEvent describes one write for the guard.
type writeEvent struct {
	kind     string // "write" | "rename" | "delete"
	name     string // name written or renamed to
	before   []byte // sample of the content overwritten, nil when new
	after    []byte // sample of the content written
	override bool   // an existing file was replaced
}

// watch scores a write of sess and trips the guard if needed.
func (s *server) watch(sess *fileSession, ev writeEvent) {
	if sess.versionDays <= 0 || s.guard == nil {
		return
	}
	suspicious := false
	reason := ev.kind
	if why, bad := suspiciousName(ev.name); bad {
		suspicious, reason = true, why
	} else if ev.override && looksEncrypted(ev.before, ev.after) {
		suspicious, reason = true, "encrypted-overwrite"
	}
	destructive := ev.override || ev.kind == "rename" || ev.kind == "delete"
	if !suspicious && !destructive {
		return
	}
	l, tripped := s.guard.observe(guardKey(sess), suspicious, reason)
	if !tripped {
		return
	}
	action := "ransomware.suspected"
	detail := "drive locked read-only until " + l.Until.Format(time.RFC3339)
	if s.guard.cfg.mode == "alert" {
		detail = "alert only"
	}
	s.audit.write(auditEvent{Action: action, User: sess.user, Resource: sess.resource, SessionID: sess.sessionID,
		Outcome: "denied", Path: "/" + strings.TrimPrefix(ev.name, "/"),
		Detail: detail + "; last signal " + reason + "; restore point " + l.Since.Format(time.RFC3339)})
}

// lockedFor reports the active lockdown of a session's user on its drive.
func (s *server) lockedFor(sess *fileSession) (lockdown, bool) {
	if s.guard == nil {
		return lockdown{}, false
	}
	return s.guard.lockOf(guardKey(sess))
}

// lockdownView is what /me says about a lockdown (nil when none).
func lockdownView(s *server, sess *fileSession) any {
	l, locked := s.lockedFor(sess)
	if !locked {
		return nil
	}
	return map[string]any{"since": l.Since.Format(time.RFC3339Nano), "until": l.Until.Format(time.RFC3339), "reason": l.Reason}
}
