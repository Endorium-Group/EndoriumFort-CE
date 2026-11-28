package main

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// connectProxy stands for the bastion's internal relay proxy: it records
// each CONNECT and carries it to `to`, whatever the target says.
type connectProxy struct {
	mu      sync.Mutex
	targets []string
	tokens  []string
}

func (p *connectProxy) start(t *testing.T, to string) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				p.mu.Lock()
				p.targets = append(p.targets, req.Method+" "+req.Host)
				p.tokens = append(p.tokens, req.Header.Get("Proxy-Authorization"))
				p.mu.Unlock()
				up, err := net.Dial("tcp", to)
				if err != nil {
					return
				}
				defer up.Close()
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	return ln.Addr().String()
}

func TestAppThroughRelay(t *testing.T) {
	h := newHarness(t)
	proxy := &connectProxy{}
	addr := proxy.start(t, strings.TrimPrefix(h.up.URL, "http://"))
	// An address only the relay's network knows: never dialed directly.
	tk := h.ticket(func(c *ticketClaims) {
		c.Target = "http://10.255.0.9:8080"
		c.Relay = &relayRoute{Addr: addr, Token: "42.7.99.mac"}
	})
	resp := h.do("GET", enterPath+"?t="+url.QueryEscape(tk), nil, "")
	resp.Body.Close()
	var cookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == cookieName {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatalf("enter: %d", resp.StatusCode)
	}
	resp = h.do("GET", "/", cookie, "")
	if resp.StatusCode != 200 || !strings.Contains(body(resp), "Compta") {
		t.Fatalf("through the relay: %d", resp.StatusCode)
	}
	proxy.mu.Lock()
	defer proxy.mu.Unlock()
	if len(proxy.targets) == 0 || proxy.targets[0] != "CONNECT 10.255.0.9:8080" ||
		proxy.tokens[0] != "Bearer 42.7.99.mac" {
		t.Fatalf("proxy saw %v %v", proxy.targets, proxy.tokens)
	}

	// The access ends: its proxy goes with it.
	h.g.mu.Lock()
	h.g.dropLocked(cookie.Value)
	n := len(h.g.proxies)
	h.g.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d proxies left", n)
	}
}
