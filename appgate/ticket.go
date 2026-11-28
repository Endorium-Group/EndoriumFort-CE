package main

// Tickets are minted by the bastion (POST /api/sessions/<id>/app-ticket) and
// exchanged here, once, for a cookie on the application's subdomain.
// Format: base64url(JSON payload) "." hex(HMAC-SHA256(secret, base64url part)),
// the same as the file share service's tickets.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
)

type ticketClaims struct {
	Version        int    `json:"v"`
	Type           string `json:"typ"`
	User           string `json:"sub"`
	UserID         int    `json:"uid"`
	Resource       int    `json:"rid"`
	SessionID      int    `json:"sid"`
	Host           string `json:"host"`   // public host, e.g. compta.apps.example.com
	Target         string `json:"target"` // upstream origin, e.g. https://compta.cabinet.local:8443
	IssuedAt       int64  `json:"iat"`
	Expires        int64  `json:"exp"`
	SessionExpires int64  `json:"sexp"`
	Nonce          string `json:"jti"`
	// Server-side sign-in (#134), sealed for the gate (login.go); optional.
	Login string `json:"lg,omitempty"`
	// Transfer rules (#135, dlp.go); optional.
	DLP *dlpPolicy `json:"dlp,omitempty"`
	// Behind a relay (#160): through the bastion's internal proxy.
	Relay *relayRoute `json:"rly,omitempty"`
}

var (
	errTicketMalformed = errors.New("malformed ticket")
	errTicketSignature = errors.New("invalid ticket signature")
	errTicketExpired   = errors.New("ticket expired")
	errTicketReplayed  = errors.New("ticket already used")
)

const ticketClockSkew = 30 * time.Second

func signTicket(secret []byte, claims ticketClaims) (string, error) {
	raw, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(body))
	return body + "." + hex.EncodeToString(mac.Sum(nil)), nil
}

func verifyTicket(secret []byte, ticket string, now time.Time) (ticketClaims, error) {
	var claims ticketClaims
	if len(ticket) > 8192 {
		return claims, errTicketMalformed
	}
	body, sig, ok := strings.Cut(ticket, ".")
	if !ok || body == "" || sig == "" {
		return claims, errTicketMalformed
	}
	given, err := hex.DecodeString(sig)
	if err != nil {
		return claims, errTicketMalformed
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(body))
	if !hmac.Equal(given, mac.Sum(nil)) {
		return claims, errTicketSignature
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || json.Unmarshal(raw, &claims) != nil {
		return claims, errTicketMalformed
	}
	if claims.Version != 1 || claims.Type != "app" || claims.User == "" || claims.Resource <= 0 ||
		claims.SessionID <= 0 || claims.Host == "" || claims.Target == "" || claims.Nonce == "" {
		return claims, errTicketMalformed
	}
	if claims.IssuedAt > now.Add(ticketClockSkew).Unix() ||
		claims.Expires < now.Add(-ticketClockSkew).Unix() ||
		(claims.SessionExpires > 0 && claims.SessionExpires < now.Unix()) {
		return claims, errTicketExpired
	}
	return claims, nil
}

// replayGuard remembers used ticket nonces until they would have expired.
type replayGuard struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func (g *replayGuard) use(nonce string, until, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, exp := range g.seen {
		if exp.Before(now) {
			delete(g.seen, k)
		}
	}
	if _, dup := g.seen[nonce]; dup {
		return false
	}
	g.seen[nonce] = until.Add(ticketClockSkew)
	return true
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
