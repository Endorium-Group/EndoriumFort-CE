package main

// SMB backend: publishes a folder of an existing file server (Windows Server,
// Synology, Samba...) as the drive of a fileshare resource. SMB 2 and 3 only
// (the client never negotiates SMB 1), pure Go, no kernel mount: the container
// stays unprivileged. One connection per drive session, opened on first use
// with the service account the bastion sealed in the ticket, closed with the
// session. The drive is common to every user of the resource (Shared).
//
// Confinement: names are slash paths already cleaned by the caller; this
// backend refuses again any "..", backslash, colon (alternate data streams) or
// NUL, and it never goes through a reparse point (symbolic link, junction):
// every ancestor of a name is checked, the entry itself is opened only when it
// is not one, and removal never descends into one. The file server confines
// the session to its share.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hirochachacha/go-smb2"
)

const (
	smbBackendName = "smb"
	smbDefaultPort = 445
	smbDialTimeout = 10 * time.Second
)

// ── host allowlist (EF_FS_SMB_ALLOWED_HOSTS) ─────────────────────────────

// smbAllowlist is the set of file servers this service may connect to:
// host names (exact, case-insensitive), IP addresses or CIDR ranges, or "*".
// Empty means the SMB backend is off.
type smbAllowlist struct {
	any      bool
	names    map[string]bool
	prefixes []netip.Prefix
}

func parseSMBAllowlist(raw string) (smbAllowlist, error) {
	list := smbAllowlist{names: map[string]bool{}}
	for _, item := range strings.Split(raw, ",") {
		item = strings.ToLower(strings.TrimSpace(item))
		switch {
		case item == "":
		case item == "*":
			list.any = true
		case strings.Contains(item, "/"):
			p, err := netip.ParsePrefix(item)
			if err != nil {
				return list, fmt.Errorf("EF_FS_SMB_ALLOWED_HOSTS: %q: %w", item, err)
			}
			list.prefixes = append(list.prefixes, p.Masked())
		default:
			if addr, err := netip.ParseAddr(item); err == nil {
				list.prefixes = append(list.prefixes, netip.PrefixFrom(addr, addr.BitLen()))
			} else {
				list.names[item] = true
			}
		}
	}
	return list, nil
}

func (l smbAllowlist) enabled() bool {
	return l.any || len(l.names) > 0 || len(l.prefixes) > 0
}

func (l smbAllowlist) allowsAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range l.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// dialTarget returns the address to dial for host:port, or an error when the
// host is not allowed. A host allowed by name is dialled by name; otherwise
// the name is resolved here and only an allowed address is dialled, so a DNS
// answer cannot point the service elsewhere between the check and the dial.
func (l smbAllowlist) dialTarget(ctx context.Context, host string, port int) (string, error) {
	portStr := fmt.Sprint(port)
	if l.any || l.names[strings.ToLower(host)] {
		return net.JoinHostPort(host, portStr), nil
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if l.allowsAddr(addr) {
			return net.JoinHostPort(addr.Unmap().String(), portStr), nil
		}
		return "", fmt.Errorf("file server %s is not in EF_FS_SMB_ALLOWED_HOSTS", host)
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return "", err
	}
	for _, addr := range addrs {
		if l.allowsAddr(addr) {
			return net.JoinHostPort(addr.Unmap().String(), portStr), nil
		}
	}
	return "", fmt.Errorf("file server %s is not in EF_FS_SMB_ALLOWED_HOSTS", host)
}

func smbFactory(allow smbAllowlist) backendFactory {
	return func(cfg *backendConfig) (Storage, error) {
		if !allow.enabled() {
			return nil, fmt.Errorf("%w: SMB is disabled on this service (EF_FS_SMB_ALLOWED_HOSTS)", errUnknownBackend)
		}
		if cfg == nil {
			return nil, fmt.Errorf("%w: the SMB backend needs settings", errBackendConfig)
		}
		c := *cfg
		if err := c.validateServerSettings(smbDefaultPort); err != nil {
			return nil, err
		}
		return &smbStorage{cfg: c, allow: allow}, nil
	}
}

// ── storage: one connection per drive session ────────────────────────────

type smbStorage struct {
	cfg   backendConfig
	allow smbAllowlist

	mu      sync.Mutex
	closed  bool
	conn    net.Conn
	session *smb2.Session
	share   *smb2.Share
}

func (s *smbStorage) Shared() bool { return true }

// mounted returns the share, connecting first if needed.
func (s *smbStorage) mounted() (*smb2.Share, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, fmt.Errorf("%w: drive session closed", errFileServer)
	}
	if s.share != nil {
		return s.share, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), smbDialTimeout)
	defer cancel()
	var conn net.Conn
	if s.cfg.Relay != nil {
		// Behind a relay (#162): the bastion only opens this resource's
		// target and the relay keeps its own allow-list; the address is one
		// of the relay's network, not this service's.
		c, err := s.cfg.Relay.dial(ctx, net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port)))
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errFileServer, err)
		}
		conn = c
	} else {
		target, err := s.allow.dialTarget(ctx, s.cfg.Host, s.cfg.Port)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errFileServer, err)
		}
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", target)
		if err != nil {
			return nil, fmt.Errorf("%w: unreachable: %v", errFileServer, err)
		}
		conn = c
	}
	dialer := &smb2.Dialer{Initiator: &smb2.NTLMInitiator{
		User: s.cfg.User, Password: s.cfg.Password, Domain: s.cfg.Domain,
	}}
	session, err := dialer.DialContext(ctx, conn)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("%w: sign-in failed: %v", errFileServer, err)
	}
	share, err := session.Mount(`\\` + s.cfg.Host + `\` + s.cfg.Share)
	if err != nil {
		_ = session.Logoff()
		conn.Close()
		return nil, fmt.Errorf("%w: share %q: %v", errFileServer, s.cfg.Share, err)
	}
	s.conn, s.session, s.share = conn, session, share
	return share, nil
}

// drop forgets a broken connection so the next request reconnects.
func (s *smbStorage) drop(share *smb2.Share) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.share != share || s.share == nil {
		return
	}
	s.release()
}

func (s *smbStorage) release() {
	if s.share != nil {
		_ = s.share.Umount()
	}
	if s.session != nil {
		_ = s.session.Logoff()
	}
	if s.conn != nil {
		_ = s.conn.Close()
	}
	s.conn, s.session, s.share = nil, nil, nil
}

func (s *smbStorage) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.release()
	return nil
}

// Home is the configured folder, the same for every user.
func (s *smbStorage) Home(int, string) (Backend, error) {
	b := &smbBackend{st: s, root: s.cfg.Path}
	info, err := b.Lstat(".")
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode()&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: the published path is not a folder", errNotFound)
	}
	return b, nil
}

// ── backend ──────────────────────────────────────────────────────────────

type smbBackend struct {
	st   *smbStorage
	root string // slash path inside the share, "" = share root
}

// full maps a backend name to a slash path inside the share.
func (b *smbBackend) full(name string) (string, error) {
	if name == "." || name == "" {
		return b.root, nil
	}
	if !fs.ValidPath(name) || strings.ContainsAny(name, "\\:") {
		return "", errBadPath
	}
	if b.root == "" {
		return name, nil
	}
	return b.root + "/" + name, nil
}

func smbPath(full string) string { return strings.ReplaceAll(full, "/", `\`) }

// within runs op on the mounted share, dropping the connection when it broke.
func (b *smbBackend) within(op func(*smb2.Share) error) error {
	share, err := b.st.mounted()
	if err != nil {
		return err
	}
	err = op(share)
	var transport *smb2.TransportError
	if errors.As(err, &transport) {
		b.st.drop(share)
	}
	return smbError(err)
}

// noLinkBetween checks that no folder between the backend root (excluded)
// and full (excluded) is a reparse point.
func (b *smbBackend) noLinkBetween(share *smb2.Share, full string) error {
	rest := strings.TrimPrefix(strings.TrimPrefix(full, b.root), "/")
	parts := strings.Split(rest, "/")
	cur := b.root
	for _, part := range parts[:len(parts)-1] {
		if cur == "" {
			cur = part
		} else {
			cur += "/" + part
		}
		info, err := share.Lstat(smbPath(cur))
		if err != nil {
			return err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return errLinkRefused
		}
	}
	return nil
}

var errLinkRefused = fmt.Errorf("%w: symbolic link or junction", errForbidden)

// entry resolves name, checks its ancestors, and stats it.
func (b *smbBackend) entry(share *smb2.Share, name string) (string, fs.FileInfo, error) {
	full, err := b.full(name)
	if err != nil {
		return "", nil, err
	}
	if full != b.root {
		if err := b.noLinkBetween(share, full); err != nil {
			return "", nil, err
		}
	}
	info, err := share.Lstat(smbPath(full))
	return full, info, err
}

func (b *smbBackend) Lstat(name string) (fs.FileInfo, error) {
	var info fs.FileInfo
	err := b.within(func(share *smb2.Share) error {
		var err error
		_, info, err = b.entry(share, name)
		return err
	})
	return info, err
}

func (b *smbBackend) ReadDir(name string) ([]fs.DirEntry, error) {
	var out []fs.DirEntry
	err := b.within(func(share *smb2.Share) error {
		full, info, err := b.entry(share, name)
		if err != nil {
			return err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return errLinkRefused
		}
		items, err := share.ReadDir(smbPath(full))
		if err != nil {
			return err
		}
		for _, item := range items {
			if item.Name() == "." || item.Name() == ".." {
				continue
			}
			out = append(out, fs.FileInfoToDirEntry(item))
		}
		return nil
	})
	return out, err
}

func (b *smbBackend) Open(name string) (File, error) {
	var f File
	err := b.within(func(share *smb2.Share) error {
		full, info, err := b.entry(share, name)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errNotFound
		}
		file, err := share.Open(smbPath(full))
		if err != nil {
			return err
		}
		f = file
		return nil
	})
	return f, err
}

func (b *smbBackend) CreateExcl(name string) (io.WriteCloser, error) {
	var w io.WriteCloser
	err := b.within(func(share *smb2.Share) error {
		full, err := b.full(name)
		if err != nil {
			return err
		}
		if err := b.noLinkBetween(share, full); err != nil {
			return err
		}
		file, err := share.OpenFile(smbPath(full), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
		if err != nil {
			return err
		}
		w = file
		return nil
	})
	return w, err
}

func (b *smbBackend) Mkdir(name string) error {
	return b.within(func(share *smb2.Share) error {
		full, err := b.full(name)
		if err != nil {
			return err
		}
		if err := b.noLinkBetween(share, full); err != nil {
			return err
		}
		return share.Mkdir(smbPath(full), 0o750)
	})
}

func (b *smbBackend) Rename(from, to string) error {
	return b.within(func(share *smb2.Share) error {
		src, _, err := b.entry(share, from)
		if err != nil {
			return err
		}
		dst, err := b.full(to)
		if err != nil {
			return err
		}
		if err := b.noLinkBetween(share, dst); err != nil {
			return err
		}
		return share.Rename(smbPath(src), smbPath(dst))
	})
}

func (b *smbBackend) Remove(name string) error {
	return b.within(func(share *smb2.Share) error {
		full, _, err := b.entry(share, name)
		if err != nil {
			return err
		}
		return share.Remove(smbPath(full))
	})
}

// RemoveAll deletes a tree without ever descending into a reparse point:
// a link is removed as an entry, never followed.
func (b *smbBackend) RemoveAll(name string) error {
	return b.within(func(share *smb2.Share) error {
		full, info, err := b.entry(share, name)
		if err != nil {
			return err
		}
		if full == b.root {
			return errBadPath
		}
		return removeTree(share, full, info)
	})
}

func removeTree(share *smb2.Share, full string, info fs.FileInfo) error {
	if info.IsDir() && info.Mode()&fs.ModeSymlink == 0 {
		items, err := share.ReadDir(smbPath(full))
		if err != nil {
			return err
		}
		for _, item := range items {
			if item.Name() == "." || item.Name() == ".." {
				continue
			}
			if err := removeTree(share, full+"/"+item.Name(), item); err != nil {
				return err
			}
		}
	}
	return share.Remove(smbPath(full))
}

func (b *smbBackend) Sub(dir string) (Backend, error) {
	var sub Backend
	err := b.within(func(share *smb2.Share) error {
		full, info, err := b.entry(share, dir)
		if err != nil {
			return err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return errLinkRefused
		}
		if !info.IsDir() {
			return errNotFound
		}
		sub = &smbBackend{st: b.st, root: full}
		return nil
	})
	return sub, err
}

// Close is a no-op: the connection belongs to the drive session.
func (b *smbBackend) Close() error { return nil }

// ── errors ───────────────────────────────────────────────────────────────

// NTSTATUS codes ([MS-ERREF] 2.3.1) mapped onto the errors the handlers know.
const (
	ntStatusNoSuchFile          = 0xC000000F
	ntStatusAccessDenied        = 0xC0000022
	ntStatusObjectNameInvalid   = 0xC0000033
	ntStatusObjectNameNotFound  = 0xC0000034
	ntStatusObjectNameCollision = 0xC0000035
	ntStatusObjectPathInvalid   = 0xC0000039
	ntStatusObjectPathNotFound  = 0xC000003A
	ntStatusObjectPathSyntaxBad = 0xC000003B
	ntStatusSharingViolation    = 0xC0000043
	ntStatusDeletePending       = 0xC0000056
	ntStatusFileIsADirectory    = 0xC00000BA
	ntStatusBadNetworkName      = 0xC00000CC
	ntStatusDirectoryNotEmpty   = 0xC0000101
	ntStatusNotADirectory       = 0xC0000103
	ntStatusCannotDelete        = 0xC0000121
)

// smbError keeps the original error text and adds the fs error it stands for,
// so errors.Is(err, fs.ErrNotExist) and friends work in the handlers.
func smbError(err error) error {
	if err == nil {
		return nil
	}
	var resp *smb2.ResponseError
	if !errors.As(err, &resp) {
		return err
	}
	var kind error
	switch resp.Code {
	case ntStatusNoSuchFile, ntStatusObjectNameNotFound, ntStatusObjectPathNotFound,
		ntStatusBadNetworkName, ntStatusDeletePending:
		kind = fs.ErrNotExist
	case ntStatusObjectNameCollision:
		kind = fs.ErrExist
	case ntStatusAccessDenied, ntStatusSharingViolation, ntStatusCannotDelete:
		kind = errForbidden
	case ntStatusObjectNameInvalid, ntStatusObjectPathInvalid, ntStatusObjectPathSyntaxBad,
		ntStatusFileIsADirectory, ntStatusNotADirectory, ntStatusDirectoryNotEmpty:
		kind = errBadPath
	default:
		return err
	}
	return fmt.Errorf("%w (%v)", kind, err)
}
