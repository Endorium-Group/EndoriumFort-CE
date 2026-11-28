package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"time"
)

// relayRoute is the ticket's "rly" claim (#160): the application sits behind
// a relay, so the gate reaches it through the bastion's internal CONNECT
// proxy with a token the bastion signed for this session, never directly.
type relayRoute struct {
	Addr  string `json:"a"`
	Token string `json:"t"`
}

type errRelay struct{ status string }

func (e *errRelay) Error() string {
	return "the relay for this application could not open the connection (" + e.status + ")"
}

// dial opens addr through the proxy (an http.Transport DialContext).
func (r *relayRoute) dial(ctx context.Context, _ string, addr string) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", r.Addr)
	if err != nil {
		return nil, fmt.Errorf("relay proxy: %w", err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(deadline)
	} else {
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	}
	if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Bearer %s\r\n\r\n",
		addr, addr, r.Token); err != nil {
		c.Close()
		return nil, err
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("relay proxy: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		c.Close()
		return nil, &errRelay{status: resp.Status}
	}
	_ = c.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: c, r: br}, nil
	}
	return c, nil
}

// bufferedConn returns what the response reader already took from the wire.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// gateTransport is directTransport, through the relay when there is one.
func gateTransport(tc *tls.Config, r *relayRoute) *http.Transport {
	t := directTransport(tc)
	if r != nil {
		t.DialContext = r.dial
	}
	return t
}
