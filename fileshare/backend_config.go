package main

// Backend settings travel in the session ticket ("bec" claim). The ticket goes
// through the browser and is only signed, so the settings, which carry the
// file server's credentials, are sealed: AES-256-GCM under a key derived from
// the ticket secret, with the resource id and backend name as associated data
// so a sealed blob cannot be replayed on another resource or backend. This
// service keeps them in memory for the life of the drive session only.
//
// Format: base64url(nonce(12) || ciphertext || tag). The bastion side is
// seal_backend_config() in backend/src/fileshare.cc.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"path"
	"strconv"
	"strings"
)

const backendConfigKeyLabel = "endoriumfort-fileshare-backend-config/v1"

// backendConfig is where a resource's files live, as the bastion describes
// it. Only the fields a backend needs are set.
type backendConfig struct {
	Host     string `json:"host"`
	Port     int    `json:"port,omitempty"`
	Share    string `json:"share"`
	Path     string `json:"path,omitempty"` // folder inside the share, "" = its root
	User     string `json:"user,omitempty"`
	Password string `json:"password,omitempty"`
	Domain   string `json:"domain,omitempty"`
	// Behind a relay (#162): through the bastion's internal proxy.
	Relay *relayRoute `json:"relay,omitempty"`
}

func backendConfigKey(secret []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(backendConfigKeyLabel))
	return mac.Sum(nil)
}

func backendConfigAAD(rid int, backend string) []byte {
	return []byte(strconv.Itoa(rid) + "|" + backend)
}

func backendGCM(secret []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(backendConfigKey(secret))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// sealBackendConfig is the bastion's half, kept here for tests.
func sealBackendConfig(secret []byte, rid int, backend string, cfg backendConfig) (string, error) {
	plain, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	gcm, err := backendGCM(secret)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, plain, backendConfigAAD(rid, backend))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func openBackendConfig(secret []byte, rid int, backend, sealed string) (*backendConfig, error) {
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil {
		return nil, fmt.Errorf("%w: encoding", errBackendConfig)
	}
	gcm, err := backendGCM(secret)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize()+gcm.Overhead() {
		return nil, fmt.Errorf("%w: too short", errBackendConfig)
	}
	nonce, body := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, body, backendConfigAAD(rid, backend))
	if err != nil {
		return nil, fmt.Errorf("%w: authentication failed", errBackendConfig)
	}
	var cfg backendConfig
	if err := json.Unmarshal(plain, &cfg); err != nil {
		return nil, fmt.Errorf("%w: %v", errBackendConfig, err)
	}
	return &cfg, nil
}

// validateServerSettings checks the location fields shared by network
// backends and normalises the folder path.
func (c *backendConfig) validateServerSettings(defaultPort int) error {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" || len(c.Host) > 253 || strings.ContainsAny(c.Host, " /\\@") {
		return fmt.Errorf("%w: host", errBackendConfig)
	}
	if c.Port == 0 {
		c.Port = defaultPort
	}
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("%w: port", errBackendConfig)
	}
	if c.Share == "" || len(c.Share) > 80 || strings.ContainsAny(c.Share, "/\\:*?\"<>|") {
		return fmt.Errorf("%w: share", errBackendConfig)
	}
	if strings.ContainsAny(c.Path, "\\:\x00") {
		return fmt.Errorf("%w: path", errBackendConfig)
	}
	for _, part := range strings.Split(c.Path, "/") {
		if part == ".." {
			return fmt.Errorf("%w: path", errBackendConfig)
		}
	}
	c.Path = strings.TrimPrefix(path.Clean("/"+c.Path), "/")
	return nil
}

func (c *backendConfig) address() string {
	return net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
}
