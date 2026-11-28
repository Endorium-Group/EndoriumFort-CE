package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// fakeProxy answers one CONNECT: 200 then echoes, or the given status.
func fakeProxy(t *testing.T, status int, seen chan<- *http.Request) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		seen <- req
		if status != http.StatusOK {
			_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
			return
		}
		// The first bytes of the target arrive with the 200: they must not be lost.
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\nSMB")
		_, _ = io.Copy(c, br)
	}()
	return ln.Addr().String()
}

func TestRelayDial(t *testing.T) {
	seen := make(chan *http.Request, 1)
	r := &relayRoute{Addr: fakeProxy(t, http.StatusOK, seen), Token: "7.3.99.mac"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := r.dial(ctx, "10.0.0.5:445")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	req := <-seen
	if req.Method != http.MethodConnect || req.Host != "10.0.0.5:445" ||
		req.Header.Get("Proxy-Authorization") != "Bearer 7.3.99.mac" {
		t.Fatalf("CONNECT %s host=%s auth=%q", req.Method, req.Host, req.Header.Get("Proxy-Authorization"))
	}
	if _, err := io.WriteString(c, "ping"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 7)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "SMBping" {
		t.Fatalf("got %q, %v", buf, err)
	}
}

func TestRelayDialRefused(t *testing.T) {
	seen := make(chan *http.Request, 1)
	r := &relayRoute{Addr: fakeProxy(t, http.StatusBadGateway, seen), Token: "x"}
	_, err := r.dial(context.Background(), "10.0.0.5:445")
	var relay *errRelay
	if !errors.As(err, &relay) {
		t.Fatalf("err = %v", err)
	}
}

func TestBackendConfigRelay(t *testing.T) {
	var c backendConfig
	if err := json.Unmarshal([]byte(`{"host":"10.0.0.5","share":"Docs","relay":{"a":"bastion:8093","t":"7.3.99.mac"}}`), &c); err != nil {
		t.Fatal(err)
	}
	if c.Relay == nil || c.Relay.Addr != "bastion:8093" || c.Relay.Token != "7.3.99.mac" {
		t.Fatalf("relay route %+v", c.Relay)
	}
}
