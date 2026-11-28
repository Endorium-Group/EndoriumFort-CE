// endoriumfort-appgate — direct web access to published applications (#132).
//
// Each web resource in "direct" access mode gets its own subdomain under the
// applications domain (compta.apps.example.com). The bastion decides who may
// open it (a session through the access policy) and signs a short, single-use
// ticket; this service trades it for a cookie scoped to that subdomain, then
// relays the application — streamed, WebSockets included — while the bastion
// session stays active. It never reads the bastion database.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

type config struct {
	listen       string
	dataDir      string
	secret       []byte
	domain       string // applications domain, e.g. apps.example.com
	bastion      string // bastion API base for session checks, e.g. http://endoriumfort:8080
	sessionTTL   time.Duration
	checkEvery   time.Duration
	skipVerify   bool
	caFile       string
	cookieSecure string
}

func envOr(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv(name))); err == nil {
		return v
	}
	return def
}

func loadSecret() []byte {
	if file := strings.TrimSpace(os.Getenv("ENDORIUMFORT_APPGATE_SECRET_FILE")); file != "" {
		raw, err := os.ReadFile(file)
		if err != nil {
			log.Fatalf("secret file: %v", err)
		}
		return []byte(strings.TrimSpace(string(raw)))
	}
	return []byte(strings.TrimSpace(os.Getenv("ENDORIUMFORT_APPGATE_SECRET")))
}

func loadConfig() config {
	return config{
		listen:       envOr("EF_APP_LISTEN", ":8091"),
		dataDir:      envOr("EF_APP_DATA_DIR", "/data"),
		secret:       loadSecret(),
		domain:       strings.ToLower(strings.Trim(envOr("EF_APP_DOMAIN", ""), ".")),
		bastion:      strings.TrimRight(envOr("EF_APP_BASTION_URL", ""), "/"),
		sessionTTL:   time.Duration(envInt("EF_APP_SESSION_TTL_SECONDS", 12*3600)) * time.Second,
		checkEvery:   time.Duration(envInt("EF_APP_CHECK_SECONDS", 15)) * time.Second,
		skipVerify:   envOr("EF_APP_TLS_SKIP_VERIFY", "") == "1",
		caFile:       envOr("EF_APP_CA_FILE", ""),
		cookieSecure: envOr("EF_APP_COOKIE_SECURE", "auto"),
	}
}

// upstreamTLS is how the service checks the applications' certificates:
// the system roots, plus an internal CA, or no check at all (lab only).
func upstreamTLS(cfg config) (*tls.Config, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.skipVerify} //nolint:gosec // opt-in
	if cfg.caFile != "" {
		pem, err := os.ReadFile(cfg.caFile)
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificate in %s", cfg.caFile)
		}
		tc.RootCAs = pool
	}
	return tc, nil
}

const minSecretLen = 32

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		resp, err := http.Get("http://127.0.0.1" + portOf(envOr("EF_APP_LISTEN", ":8091")) + "/__ef/healthz")
		if err != nil || resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		os.Exit(0)
	}
	cfg := loadConfig()
	if err := os.MkdirAll(cfg.dataDir, 0o750); err != nil {
		log.Fatalf("data dir %s: %v", cfg.dataDir, err)
	}
	audit, err := openAudit(cfg.dataDir+"/audit.jsonl", os.Stdout)
	if err != nil {
		log.Fatalf("audit: %v", err)
	}
	if len(cfg.secret) < minSecretLen {
		log.Printf("ENDORIUMFORT_APPGATE_SECRET missing or shorter than %d characters: every ticket is refused", minSecretLen)
		cfg.secret = nil
	}
	if cfg.bastion == "" {
		log.Printf("EF_APP_BASTION_URL is required: every session check fails")
	}
	tc, err := upstreamTLS(cfg)
	if err != nil {
		log.Fatalf("upstream TLS: %v", err)
	}
	g := newGate(cfg, audit, tc)
	srv := &http.Server{
		Addr:              cfg.listen,
		Handler:           g,
		ReadHeaderTimeout: 20 * time.Second,
	}
	log.Printf("endoriumfort-appgate listening on %s for *.%s", cfg.listen, cfg.domain)
	log.Fatal(srv.ListenAndServe())
}

func portOf(listen string) string {
	if i := strings.LastIndex(listen, ":"); i >= 0 {
		return listen[i:]
	}
	return ":8091"
}
