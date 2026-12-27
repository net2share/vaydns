package client

import (
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// Every setup step needs the one before it.
func TestStepsWithoutPreviousStep(t *testing.T) {
	resolver, err := NewResolver(ResolverTypeUDP, "127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewTunnelServer("t.example.com", strings.Repeat("01", 32))
	if err != nil {
		t.Fatal(err)
	}
	tunnel, err := NewTunnel(resolver, server)
	if err != nil {
		t.Fatal(err)
	}
	for name, step := range map[string]func() error{
		"InitiateDNSPacketConn": func() error { return tunnel.InitiateDNSPacketConn(server.Addr) },
		"InitiateKCPConn":       func() error { return tunnel.InitiateKCPConn(0) },
		"InitiateNoiseChannel":  tunnel.InitiateNoiseChannel,
		"InitiateSmuxSession":   tunnel.InitiateSmuxSession,
		"OpenStream": func() error {
			_, err := tunnel.OpenStream()
			return err
		},
	} {
		if err := step(); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if err := tunnel.Close(); err != nil {
		t.Error(err)
	}
}

// startHandshake begins a handshake with a server that does not answer.
func startHandshake(t *testing.T) (*Tunnel, <-chan error) {
	tunnel, ln, _ := newTunnelInMemory(t)
	tunnel.HandshakeTimeout = time.Hour
	if err := tunnel.InitiateKCPConn(1000); err != nil {
		t.Fatal(err)
	}
	tunnel.resolverConn = &HTTPPacketConn{limit: new(dohLimit), QueuePacketConn: turbotunnel.NewQueuePacketConn(nil, 0, 0, "")}
	done := make(chan error, 1)
	go func() { done <- tunnel.InitiateNoiseChannel() }()
	ln.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := ln.AcceptKCP(); err != nil {
		t.Fatal(err)
	}
	return tunnel, done
}

// When another goroutine connects again during a handshake, nobody has closed the tunnel.
func TestHandshakeReplaced(t *testing.T) {
	for _, step := range []func(*Tunnel) error{
		(*Tunnel).InitiateResolverConnection,
		func(tunnel *Tunnel) error { return tunnel.InitiateKCPConn(1000) },
	} {
		tunnel, done := startHandshake(t)
		tunnel.Resolver = Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: "127.0.0.1:9", UDPSharedSocket: true}
		if err := step(tunnel); err != nil {
			t.Fatal(err)
		}
		mustEndWith(t, done, errReplaced)
	}
	if errors.Is(errReplaced, net.ErrClosed) {
		t.Error("programs take this for the end of the tunnel")
	}
	tunnel, done := startHandshake(t)
	tunnel.Close()
	mustEndWith(t, done, net.ErrClosed)
}

// The error of a handshake names a pause only while it lasts, and only if the DoH
// resolver has asked for it.
func TestHandshakeDuringPause(t *testing.T) {
	for _, test := range []struct {
		left          time.Duration
		asked, reason bool
	}{
		{time.Hour, true, true},
		{time.Hour, false, false},
		{0, true, false},
	} {
		tunnel, done := startHandshake(t)
		limit := tunnel.resolverConn.(*HTTPPacketConn).limit
		limit.lock.Lock()
		limit.notBefore, limit.asked = time.Now().Add(test.left), test.asked
		limit.lock.Unlock()
		tunnel.kcpConn.Close()
		if err := mustReturn(t, func() error { return <-done }); errors.Is(err, errPaused) != test.reason {
			t.Errorf("%+v: %v", test, err)
		}
	}
}

// stuckChannel is a Noise channel that smux does not read from, as when programs do not
// take their data. Then only Close of the session can end it.
type stuckChannel struct {
	io.ReadWriteCloser
	end    <-chan struct{}
	closed atomic.Bool
}

func (c *stuckChannel) Read([]byte) (int, error) { <-c.end; return 0, io.EOF }

func (c *stuckChannel) Close() error {
	c.closed.Store(true)
	return c.ReadWriteCloser.Close()
}

// A step closes the old layers whichever of them there are.
func TestStepClosesLayers(t *testing.T) {
	for _, withSession := range []bool{false, true} {
		tunnel, _, _ := newTunnelInMemory(t)
		initiateKCP := func() {
			t.Helper()
			if err := tunnel.InitiateKCPConn(1000); err != nil {
				t.Fatal(err)
			}
		}
		initiateKCP()
		end := make(chan struct{})
		defer close(end)
		channel := &stuckChannel{ReadWriteCloser: tunnel.kcpConn, end: end}
		tunnel.noiseChannel = channel
		if withSession {
			if err := tunnel.InitiateSmuxSession(); err != nil {
				t.Fatal(err)
			}
		}
		sess, conn := tunnel.smuxSession, tunnel.kcpConn
		initiateKCP()
		if withSession && !sess.IsClosed() {
			t.Error("the smux session is open")
		}
		if !channel.closed.Load() {
			t.Errorf("with a session: %v: the Noise channel is open", withSession)
		}
		if _, err := conn.Write([]byte("x")); err == nil {
			t.Errorf("with a session: %v: the KCP connection is open", withSession)
		}
	}
}

func TestOutboundWithoutServers(t *testing.T) {
	resolvers := []Resolver{{ResolverType: ResolverTypeUDP, ResolverAddr: "127.0.0.1:9"}}
	servers := []TunnelServer{{Addr: dns.Name{[]byte("t")}}}
	for _, outbound := range []*Outbound{
		NewOutbound(nil, nil),
		NewOutbound(resolvers, nil),
		NewOutbound(nil, servers),
	} {
		if err := outbound.Start("127.0.0.1:0"); err == nil {
			t.Error("no error")
		}
	}
}
