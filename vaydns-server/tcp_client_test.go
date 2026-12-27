package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
	log "github.com/sirupsen/logrus"
)

// These tests run a whole client that uses DNS over TCP, against the real server behind
// resolvers that end, delay, forge or refuse.

func readMessage(conn net.Conn) ([]byte, error) {
	var length [2]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return nil, err
	}
	message := make([]byte, binary.BigEndian.Uint16(length[:]))
	_, err := io.ReadFull(conn, message)
	return message, err
}

func writeMessage(conn net.Conn, message []byte) error {
	_, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(message))), message...))
	return err
}

// tcpResolver is a resolver for DNS over TCP that passes on queries to a server.
type tcpResolver struct {
	*resolverServer
	answers int                 // after so many answers, it ends a connection with end
	end     func(*net.TCPConn)  // nil: Close
	idle    time.Duration       // after this time without a query, it ends a connection
	delay   time.Duration       // it holds back each answer for up to this time
	inject  atomic.Bool         // whether a forged answer is to take the place of the first bytes of a real one, once
	most    int32               // with more queries under way, it answers with FORMERR and wrong IDs from then on
	forge   func([]byte) []byte // what it sends before each answer

	mu     sync.Mutex
	ln     net.Listener
	conns  map[*net.TCPConn]bool
	reject func(*net.TCPConn) // what it does with new connections, instead of answering
}

// start begins to listen, at the same address as before.
func (r *tcpResolver) start(t *testing.T) {
	t.Helper()
	if r.addr == "" {
		r.addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	r.addr = ln.Addr().String()
	r.mu.Lock()
	r.ln, r.conns = ln, make(map[*net.TCPConn]bool)
	r.mu.Unlock()
	t.Cleanup(r.stop)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go r.serve(conn.(*net.TCPConn))
		}
	}()
}

// stop closes all connections and refuses new ones.
func (r *tcpResolver) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ln.Close()
	for conn := range r.conns {
		conn.Close()
	}
}

func (r *tcpResolver) setReject(f func(*net.TCPConn)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reject = f
}

func (r *tcpResolver) serve(conn *net.TCPConn) {
	defer conn.Close()
	r.mu.Lock()
	r.conns[conn] = true
	reject := r.reject
	r.mu.Unlock()
	if reject != nil {
		reject(conn)
		return
	}
	r.opened.Add(1)
	var writing sync.Mutex
	var underWay atomic.Int32
	broken := false
	answers := 0
	for {
		if r.idle > 0 {
			conn.SetReadDeadline(time.Now().Add(r.idle))
		}
		query, err := readMessage(conn)
		if err != nil {
			return
		}
		if n := underWay.Add(1); r.most > 0 && (broken || n > r.most) { // as BIND 9.11
			broken = true
			writing.Lock()
			writeMessage(conn, []byte{query[20], query[21], 0x80, dns.RcodeFormatError, 0, 0, 0, 0, 0, 0, 0, 0})
			writing.Unlock()
			continue
		}
		go func() {
			answer := r.exchange(query)
			underWay.Add(-1)
			if answer == nil {
				return
			}
			if r.inject.CompareAndSwap(true, false) {
				forged := binary.BigEndian.AppendUint16(nil, 40)
				forged = append(append(forged, query[:2]...), 0x81, 0x80|dns.RcodeNameError, 0, 1)
				forged = append(forged, make([]byte, 34)...)
				message := append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...)
				writing.Lock()
				defer writing.Unlock()
				conn.Write(append(forged, message[min(len(forged), len(message)):]...))
				return
			}
			if r.delay > 0 {
				time.Sleep(rand.N(r.delay))
			}
			writing.Lock()
			defer writing.Unlock()
			if r.answers > 0 && answers == r.answers {
				return // lost
			}
			if r.forge != nil {
				writeMessage(conn, r.forge(query))
			}
			writeMessage(conn, answer)
			if answers++; answers != r.answers {
				return
			}
			if r.end != nil {
				r.end(conn)
			} else {
				conn.Close()
			}
		}()
	}
}

// newTCPClient returns a client that asks the resolver at addr.
func newTCPClient(t *testing.T, addr, pubkey string) *client.Tunnel {
	t.Helper()
	tunnel := newClient(t, addr, pubkey)
	tunnel.Resolver.ResolverType = client.ResolverTypeTCP
	t.Cleanup(func() { tunnel.Close() })
	return tunnel
}

// A session goes on whenever and however a resolver ends its connections, and with answers
// in any order and forged ones between them.
func TestTCPResolvers(t *testing.T) {
	serverAddr, pubkey := newEchoServer(t)
	forged := func(change func(*dns.Message)) func([]byte) []byte {
		return func(query []byte) []byte {
			message, err := dns.MessageFromWireFormat(query)
			if err != nil {
				return nil
			}
			message.Flags = 0x8180
			change(&message)
			p, _ := message.WireFormat()
			return p
		}
	}
	for name, resolver := range map[string]*tcpResolver{
		"one answer":              {answers: 1},
		"ten answers":             {answers: 10},
		"ten answers, half-close": {answers: 10, end: func(conn *net.TCPConn) { conn.CloseWrite() }},
		"ten answers, reset":      {answers: 10, end: func(conn *net.TCPConn) { conn.SetLinger(0); conn.Close() }},
		"idle":                    {idle: 20 * time.Millisecond},
		"any order":               {delay: 20 * time.Millisecond},
		"forged NXDOMAIN":         {forge: forged(func(m *dns.Message) { m.Flags |= dns.RcodeNameError })},
		"forged empty answer":     {forge: forged(func(m *dns.Message) {})},
		"forged address": {forge: forged(func(m *dns.Message) {
			m.Answer = []dns.RR{{Name: m.Question[0].Name, Type: dns.RRTypeA, Class: dns.ClassIN, Data: []byte{10, 10, 34, 34}}}
		})},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			resolver.resolverServer = &resolverServer{serverAddr: serverAddr}
			resolver.start(t)
			tunnel := newTCPClient(t, resolver.addr, pubkey)
			stream := connectTunnel(t, tunnel)
			ends := resolver.answers > 0 || resolver.idle > 0
			for i := 0; i < 3 || ends && resolver.opened.Load() < 3; i++ {
				if err := roundTrip(stream, 200); err != nil {
					t.Fatalf("round trip %d, with %d connections: %v", i, resolver.opened.Load(), err)
				}
				if resolver.idle > 0 {
					time.Sleep(2 * resolver.idle)
				}
			}
			if n := resolver.opened.Load(); !ends && n != 1 {
				t.Errorf("%d connections, expected 1", n)
			}
		})
	}
}

// A session survives when the client or the resolver has lost its place in a connection.
func TestTCPLostPlace(t *testing.T) {
	serverAddr, pubkey := newEchoServer(t)
	for name, resolver := range map[string]*tcpResolver{"injected answer": {}, "too many queries": {most: 23}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			resolver.resolverServer = &resolverServer{serverAddr: serverAddr}
			resolver.start(t)
			stream := connectTunnel(t, newTCPClient(t, resolver.addr, pubkey))
			for i := range 2 {
				resolver.inject.Store(resolver.most == 0)
				if err := roundTrip(stream, 1500); err != nil {
					t.Fatalf("round trip %d: %v", i, err)
				}
			}
			if n := resolver.opened.Load(); n < 2 {
				t.Errorf("%d connections", n)
			}
		})
	}
}

// Whatever keeps the client from getting answers, it says so, goes on trying, and works
// when the resolver does.
func TestTCPResolverRecovers(t *testing.T) {
	serverAddr, pubkey := newEchoServer(t)
	for _, test := range []struct {
		name     string
		fault    func(*tcpResolver)
		expected string // in the log
	}{
		{"refuses", (*tcpResolver).stop, "(does the resolver offer DNS over TCP?)"},
		{"ends", func(r *tcpResolver) {
			r.setReject(func(conn *net.TCPConn) { readMessage(conn) })
		}, "has ended the connection without an answer"},
		{"resets", func(r *tcpResolver) {
			r.setReject(func(conn *net.TCPConn) { readMessage(conn); conn.SetLinger(0) })
		}, "has ended the connection without an answer: read tcp"},
		{"web page", func(r *tcpResolver) {
			r.setReject(func(conn *net.TCPConn) {
				readMessage(conn)
				io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\nblocked")
				conn.CloseWrite()
				io.Copy(io.Discard, conn)
			})
		}, "got something that is no answer to a query from the resolver"},
	} {
		t.Run(test.name, func(t *testing.T) {
			hook := recordLog(t, log.InfoLevel)
			resolver := &tcpResolver{resolverServer: &resolverServer{serverAddr: serverAddr}}
			resolver.start(t)
			test.fault(resolver)
			tunnel := newTCPClient(t, resolver.addr, pubkey)
			tunnel.ReconnectMinDelay = 10 * time.Millisecond
			tunnel.ReconnectMaxDelay = 100 * time.Millisecond
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := ln.Addr().String()
			ln.Close()
			done := make(chan error, 1)
			go func() { done <- tunnel.ListenAndServe(addr) }()
			waitFor(t, "the log message", func() bool { return logged(hook, test.expected) > 0 })

			resolver.setReject(nil)
			if test.name == "refuses" {
				resolver.start(t)
			}
			waitFor(t, "the tunnel", func() bool {
				conn, err := net.Dial("tcp", addr)
				if err != nil {
					return false
				}
				defer conn.Close()
				return echo(conn) == nil
			})
			tunnel.Close()
			if err := <-done; !errors.Is(err, net.ErrClosed) {
				t.Errorf("returned %v", err)
			}
		})
	}
}

// A session survives when the resolver is away for a moment.
func TestTCPResolverAway(t *testing.T) {
	serverAddr, pubkey := newEchoServer(t)
	resolver := &tcpResolver{resolverServer: &resolverServer{serverAddr: serverAddr}}
	resolver.start(t)
	var refused atomic.Int32
	tunnel := newTCPClient(t, resolver.addr, pubkey)
	hook := recordLog(t, log.InfoLevel)
	stream := connectTunnel(t, tunnel)
	for i := range 2 {
		if err := roundTrip(stream, 1000); err != nil {
			t.Fatal(err)
		}
		resolver.stop()
		result := make(chan error, 1)
		go func() { result <- roundTrip(stream, 1000) }()
		waitFor(t, "a failed attempt to connect", func() bool {
			return logged(hook, "cannot connect to the resolver: dial tcp "+resolver.addr) > int(refused.Load())
		})
		resolver.start(t)
		if err := <-result; err != nil {
			t.Fatalf("after break %d: %v", i, err)
		}
		refused.Store(int32(logged(hook, "cannot connect to the resolver")))
	}
}

// Without a resolver, the client can ask the server itself.
func TestTCPToServer(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); io.Copy(conn, conn) }()
		}
	}()
	privkey, err := noise.GeneratePrivkey()
	if err != nil {
		t.Fatal(err)
	}
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	dnsConn, dnsListener := listenUDPAndTCP(t)
	addr := dnsConn.LocalAddr().String()
	done := make(chan error, 1)
	go func() {
		done <- run(privkey, domain, upstream.Addr().String(), dnsConn, dnsListener, nil, defaultIdleTimeout, defaultKeepAlive,
			100, 100, turbotunnel.QueueOverflowDrop, turbotunnel.WireConfig{ClientIDSize: turbotunnel.DefaultClientIDSize})
	}()
	tunnel := newTCPClient(t, addr, hex.EncodeToString(noise.PubkeyFromPrivkey(privkey)))
	if err := roundTrip(connectTunnel(t, tunnel), 50_000); err != nil {
		t.Error(err)
	}
	tunnel.Close()
	dnsConn.Close()
	<-done
}
