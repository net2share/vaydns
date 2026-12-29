package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
)

// These tests run a whole client over connections that a program opens or changes, against
// the real server behind resolvers for UDP, TCP, DoT and DoH.

// trustTestServers makes the client trust the certificate of httptest, which is valid for
// 127.0.0.1 and example.com.
func trustTestServers(t *testing.T) {
	t.Setenv("GODEBUG", "x509usefallbackroots=1")
	trustOnce()
}

var trustOnce = sync.OnceFunc(func() {
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	x509.SetFallbackRoots(roots)
})

// resolverServer passes on queries to the server at serverAddr.
type resolverServer struct {
	serverAddr     string
	addr           string // of the resolver
	opened, closed atomic.Int32
	dead           atomic.Bool  // whether it does not answer
	patience       atomic.Int64 // how long it waits for the server, or 0 for 5 seconds
	rate           float64      // over TCP and DoT, it refuses more queries per second on each connection, after 13 at once

	mu     sync.Mutex
	hellos []string // the TLS fingerprints of the clients, for DoT
}

func (r *resolverServer) exchange(query []byte) []byte {
	conn, err := net.Dial("udp", r.serverAddr)
	if err != nil {
		return nil
	}
	defer conn.Close()
	conn.Write(query)
	conn.SetReadDeadline(time.Now().Add(cmp.Or(time.Duration(r.patience.Load()), 5*time.Second)))
	answer := make([]byte, 4096)
	n, err := conn.Read(answer)
	if err != nil || r.dead.Load() {
		return nil
	}
	return answer[:n]
}

func (r *resolverServer) serveHTTP(w http.ResponseWriter, req *http.Request) {
	query, _ := io.ReadAll(req.Body)
	answer := r.exchange(query)
	if answer == nil {
		w.WriteHeader(http.StatusGatewayTimeout)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Write(answer)
}

// serveStream is for TCP and DoT.
func (r *resolverServer) serveStream(conn net.Conn) {
	r.opened.Add(1)
	defer r.closed.Add(1)
	defer conn.Close()
	var writing sync.Mutex
	tokens, last := 13.0, time.Now()
	for {
		var length uint16
		if err := binary.Read(conn, binary.BigEndian, &length); err != nil {
			return
		}
		query := make([]byte, length)
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		if r.rate > 0 {
			tokens = min(13, tokens+time.Since(last).Seconds()*r.rate)
			last = time.Now()
			if tokens < 1 {
				query[2], query[3] = query[2]|0x80, dns.RcodeRefused
				writing.Lock()
				conn.Write(append(binary.BigEndian.AppendUint16(nil, length), query...))
				writing.Unlock()
				continue
			}
			tokens--
		}
		go func() {
			if answer := r.exchange(query); answer != nil {
				writing.Lock()
				defer writing.Unlock()
				conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...))
			}
		}()
	}
}

// startResolver starts a resolver of the given kind: TCP, DoT, DoH/1.1 or DoH/2.
func startResolver(t *testing.T, kind, serverAddr string) *resolverServer {
	t.Helper()
	r := &resolverServer{serverAddr: serverAddr}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(r.serveHTTP))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			r.opened.Add(1)
		case http.StateClosed:
			r.closed.Add(1)
		}
	}
	srv.EnableHTTP2 = kind == "DoH/2"
	srv.StartTLS()
	t.Cleanup(srv.Close)
	r.addr = srv.Listener.Addr().String()
	if kind != "TCP" && kind != "DoT" {
		return r
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if kind == "DoT" {
		ln = tls.NewListener(ln, &tls.Config{
			Certificates: srv.TLS.Certificates,
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				r.mu.Lock()
				defer r.mu.Unlock()
				r.hellos = append(r.hellos, fmt.Sprint(hello.CipherSuites, hello.Extensions, hello.SupportedCurves, " for ", hello.SupportedProtos))
				return nil, nil
			},
		})
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go r.serveStream(conn)
		}
	}()
	r.addr = ln.Addr().String()
	return r
}

// carriers are all ways to reach a resolver.
var carriers = []struct {
	name, kind string
	resolver   client.Resolver
}{
	{"UDP", "UDP", client.Resolver{}},
	{"UDP, 10 queries for a socket", "UDP", client.Resolver{UDPQueriesPerSocket: 10}},
	{"UDP, shared socket", "UDP", client.Resolver{UDPSharedSocket: true}},
	{"TCP", "TCP", client.Resolver{}},
	{"DoT", "DoT", client.Resolver{Fingerprints: "none"}},
	{"DoT with a fingerprint", "DoT", client.Resolver{Fingerprints: "Firefox_120"}},
	{"DoH over HTTP/1.1", "DoH/1.1", client.Resolver{Fingerprints: "none"}},
	{"DoH over HTTP/1.1 with a fingerprint", "DoH/1.1", client.Resolver{Fingerprints: "Firefox_120"}},
	{"DoH over HTTP/2", "DoH/2", client.Resolver{Fingerprints: "none"}},
	{"DoH over HTTP/2 with a fingerprint", "DoH/2", client.Resolver{Fingerprints: "Firefox_120"}},
}

// connectTunnel connects tunnel step by step and returns a stream.
func connectTunnel(t *testing.T, tunnel *client.Tunnel) net.Conn {
	t.Helper()
	for _, step := range []func() error{
		tunnel.InitiateResolverConnection,
		func() error { return tunnel.InitiateDNSPacketConn(tunnel.TunnelServer.Addr) },
		func() error { return tunnel.InitiateKCPConn(0) },
		tunnel.InitiateNoiseChannel,
		tunnel.InitiateSmuxSession,
	} {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	stream, err := tunnel.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	return stream
}

// roundTrip sends n random bytes to an echo server through stream.
func roundTrip(stream net.Conn, n int) error {
	stream.SetDeadline(time.Now().Add(40 * time.Second))
	data, got := make([]byte, n), make([]byte, n)
	rand.Read(data)
	go stream.Write(data)
	if _, err := io.ReadFull(stream, got); err != nil {
		return err
	}
	if !bytes.Equal(data, got) {
		return errors.New("the data has changed")
	}
	return nil
}

// countedConn is a connection that hides its type.
type countedConn struct {
	net.Conn
	close func()
}

func (c *countedConn) Close() error {
	c.close()
	return c.Conn.Close()
}

// The tunnel works over connections that the program opens, protects or carries itself, and
// closes all of them.
func TestResolverConnections(t *testing.T) {
	trustTestServers(t)
	serverAddr, pubkey := newEchoServer(t)
	for _, way := range []string{"DialContext", "SOCKS5", "DialerControl", "Connect"} {
		for _, carrier := range carriers {
			t.Run(way+", "+carrier.name, func(t *testing.T) {
				before := clientGoroutines()
				resolver, r := &resolverServer{addr: serverAddr}, carrier.resolver
				if carrier.kind != "UDP" {
					resolver = startResolver(t, carrier.kind, serverAddr)
				}
				var proxy *socksProxy
				host := resolver.addr
				if way == "SOCKS5" { // only the proxy knows this name
					host = "example.com:" + map[string]string{"UDP": "53", "TCP": "53", "DoT": "853", "DoH/1.1": "443", "DoH/2": "443"}[carrier.kind]
					proxy = newSocksProxy(t, map[string]string{host: resolver.addr})
				}
				switch r.ResolverAddr = host; carrier.kind {
				case "UDP":
					r.ResolverType = client.ResolverTypeUDP
				case "TCP":
					r.ResolverType = client.ResolverTypeTCP
				case "DoT":
					r.ResolverType = client.ResolverTypeDOT
				default:
					r.ResolverType, r.ResolverAddr = client.ResolverTypeDOH, "https://"+host+"/dns-query"
				}

				var used, open atomic.Int32
				counted := func(dial func(ctx context.Context, network, address string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
					return func(ctx context.Context, network, address string) (net.Conn, error) {
						used.Add(1) // a dial that Close ends may still reach the resolver
						conn, err := dial(ctx, network, address)
						if err != nil {
							return nil, err
						}
						open.Add(1)
						return &countedConn{conn, func() { open.Add(-1) }}, nil
					}
				}
				switch way {
				case "DialContext":
					r.DialContext = counted((&net.Dialer{}).DialContext)
				case "SOCKS5":
					r.DialContext = counted(proxy.dial)
				case "DialerControl":
					r.DialerControl = func(_, _ string, c syscall.RawConn) error {
						used.Add(1)
						return c.Control(func(uintptr) {})
					}
				case "Connect":
					inner := r
					r = client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
						used.Add(1)
						ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
						defer cancel()
						return inner.PacketConn(ctx)
					}}
				}

				server, err := client.NewTunnelServer("t.example.com", pubkey)
				if err != nil {
					t.Fatal(err)
				}
				tunnel, err := client.NewTunnel(r, server)
				if err != nil {
					t.Fatal(err)
				}
				defer tunnel.Close()
				if err := roundTrip(connectTunnel(t, tunnel), 500); err != nil {
					t.Fatal(err)
				}
				tunnel.Close()
				waitFor(t, "the end of all connections", func() bool {
					return open.Load() == 0 && resolver.closed.Load() == resolver.opened.Load() && (proxy == nil || proxy.open.Load() == 0)
				})
				waitFor(t, "the end of all goroutines", func() bool { return clientGoroutines() <= before })
				if n := used.Load(); n == 0 || way == "Connect" && n != 1 {
					t.Errorf("%d calls of the function of the program", n)
				}
				if used, opened := used.Load(), resolver.opened.Load(); way != "Connect" && opened > used {
					t.Errorf("%d connections, but only %d through the program", opened, used)
				}
			})
		}
	}
}

// If the resolver answers only a few queries on each connection, the tunnel uses several. The
// program opens all of them, they have the same TLS fingerprint, and Close ends them.
func TestSeveralConnections(t *testing.T) {
	trustTestServers(t)
	serverAddr, pubkey := newEchoServer(t)
	for _, test := range []struct {
		kind         string
		resolverType client.ResolverType
		fingerprints string
	}{{"TCP", client.ResolverTypeTCP, ""}, {"DoT", client.ResolverTypeDOT, "none"}, {"DoT", client.ResolverTypeDOT, "random"}} {
		for _, control := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s,%s,control=%v", test.kind, test.fingerprints, control), func(t *testing.T) {
				handlers := countHandlers()
				resolver := startResolver(t, test.kind, serverAddr)
				resolver.rate = 20
				var used atomic.Int32
				r := client.Resolver{ResolverType: test.resolverType, ResolverAddr: resolver.addr, Fingerprints: test.fingerprints}
				if control {
					r.DialerControl = func(_, _ string, _ syscall.RawConn) error {
						used.Add(1)
						return nil
					}
				} else {
					r.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
						used.Add(1)
						return (&net.Dialer{}).DialContext(ctx, network, address)
					}
				}
				tunnel := newClient(t, resolver.addr, pubkey)
				tunnel.Resolver = r
				defer tunnel.Close()
				stream := connectTunnel(t, tunnel)
				for start := time.Now(); resolver.opened.Load() < 3 && time.Since(start) < 20*time.Second; {
					if err := roundTrip(stream, 1000); err != nil {
						t.Fatal(err)
					}
				}
				stream.Close()
				waitFor(t, "the end of the stream in the server", func() bool { return handlers() == 0 })
				tunnel.Close()
				waitFor(t, "the end of all connections", func() bool { return resolver.closed.Load() == resolver.opened.Load() })
				if n := resolver.opened.Load(); n < 3 || n > used.Load() {
					t.Errorf("%d connections, %d through the program", n, used.Load())
				}
				resolver.mu.Lock()
				defer resolver.mu.Unlock()
				for _, hello := range resolver.hellos {
					if hello != resolver.hellos[0] || !strings.HasSuffix(hello, " for []") { // Knot Resolver refuses HTTP.
						t.Errorf("another TLS fingerprint, or not for DoT:\n%s\n%s", resolver.hellos[0], hello)
					}
				}
			})
		}
	}
}

// clientGoroutines returns how many goroutines belong to the client, without those that
// look again for idle DoH connections, for 11 seconds after Close.
func clientGoroutines() (n int) {
	buf := make([]byte, 1<<22)
	for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
		if strings.Contains(g, "net2share/vaydns/client.") && !strings.Contains(g, "client.(*HTTPPacketConn).Close.") {
			n++
		}
	}
	return n
}

// roundRobin is the one of docs/client-library.md. It sends every query to the next
// resolver. One that does not answer gets only a few.
type roundRobin struct {
	net.PacketConn // for the other methods, which the tunnel does not use
	ctx            context.Context
	cancel         context.CancelFunc // ends all goroutines and connections
	answers        chan []byte

	mu    sync.Mutex
	conns []*member
	next  int
}

type member struct {
	net.PacketConn
	unanswered int // queries since the last answer
}

// openAll returns as soon as one resolver is connected. The others are added when they are.
func openAll(ctx context.Context, resolvers []client.Resolver) (net.PacketConn, error) {
	c := &roundRobin{answers: make(chan []byte)}
	c.ctx, c.cancel = context.WithCancel(ctx) // with what PacketConn needs from the tunnel
	connected := make(chan net.PacketConn, len(resolvers))
	for _, r := range resolvers {
		go c.use(r, connected)
	}
	select {
	case c.PacketConn = <-connected:
		return c, nil
	case <-ctx.Done():
	case <-time.After(10 * time.Second):
	}
	c.cancel()
	return nil, errors.New("no resolver can be reached")
}

// use connects to a resolver, sooner or later, and passes on its answers.
func (c *roundRobin) use(r client.Resolver, connected chan<- net.PacketConn) {
	conn, err := r.PacketConn(c.ctx)
	for err != nil {
		select {
		case <-c.ctx.Done():
			return
		case <-time.After(5 * time.Second):
			conn, err = r.PacketConn(c.ctx)
		}
	}
	context.AfterFunc(c.ctx, func() { conn.Close() }) // also ends ReadFrom
	m := &member{PacketConn: conn}
	c.mu.Lock()
	c.conns = append(c.conns, m)
	c.mu.Unlock()
	connected <- conn
	for {
		p := make([]byte, 4096)
		n, _, err := conn.ReadFrom(p)
		if err != nil {
			return
		}
		c.mu.Lock()
		m.unanswered = 0
		c.mu.Unlock()
		select {
		case c.answers <- p[:n]:
		case <-c.ctx.Done():
			return
		}
	}
}

func (c *roundRobin) WriteTo(p []byte, addr net.Addr) (int, error) {
	var m *member
	c.mu.Lock()
	for range c.conns {
		c.next = (c.next + 1) % len(c.conns)
		m = c.conns[c.next]
		m.unanswered++
		if m.unanswered < 50 || m.unanswered%20 == 0 {
			break
		}
	}
	c.mu.Unlock()
	return m.WriteTo(p, addr)
}

func (c *roundRobin) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case answer := <-c.answers:
		return copy(p, answer), nil, nil
	case <-c.ctx.Done():
		return 0, nil, net.ErrClosed
	}
}

func (c *roundRobin) Close() error {
	c.cancel()
	return nil
}

// newOpenTunnel returns a tunnel over several resolvers, and the number of calls of Open.
func newOpenTunnel(t *testing.T, pubkey string, resolvers []client.Resolver) (*client.Tunnel, *atomic.Int32) {
	t.Helper()
	server, err := client.NewTunnelServer("t.example.com", pubkey)
	if err != nil {
		t.Fatal(err)
	}
	opened := new(atomic.Int32)
	tunnel, err := client.NewTunnel(client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
		opened.Add(1)
		return openAll(ctx, resolvers)
	}}, server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tunnel.Close() })
	return tunnel, opened
}

// A resolver that accepts connections and then stays silent, as in some networks, must not
// hold up the others. When it works again, it is used, too.
func TestRoundRobinSilentResolver(t *testing.T) {
	trustTestServers(t)
	serverAddr, pubkey := newEchoServer(t)
	resolver, later := startResolver(t, "DoT", serverAddr), startResolver(t, "DoT", serverAddr)
	front := newSilentFront(t, later.addr)
	var resolvers []client.Resolver
	for _, addr := range []string{front.Addr().String(), resolver.addr} {
		// With several fingerprints, Connect would try the next one at once.
		resolvers = append(resolvers, client.Resolver{ResolverType: client.ResolverTypeDOT, ResolverAddr: addr, Fingerprints: "Firefox_120"})
	}
	before := clientGoroutines()
	tunnel, opened := newOpenTunnel(t, pubkey, resolvers)
	start := time.Now()
	stream := connectTunnel(t, tunnel)
	if err := roundTrip(stream, 5000); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the tunnel worked only after %v", d)
	}
	front.start()
	waitFor(t, "the use of the other resolver", func() bool { return later.opened.Load() > 0 })
	resolver.dead.Store(true)
	if err := roundTrip(stream, 5000); err != nil {
		t.Errorf("over the other resolver: %v", err)
	}
	if n := opened.Load(); n != 1 {
		t.Errorf("Open was called %d times", n)
	}
	tunnel.Close()
	waitFor(t, "the end of everything", func() bool {
		return resolver.closed.Load() == resolver.opened.Load() && later.closed.Load() == later.opened.Load() &&
			clientGoroutines() <= before && goroutines("(*roundRobin).use") == 0
	})

	// Close also ends the start, when no resolver works.
	front = newSilentFront(t, later.addr)
	resolvers[0].ResolverAddr = front.Addr().String()
	tunnel, _ = newOpenTunnel(t, pubkey, resolvers[:1])
	done := make(chan error, 1)
	go func() { done <- tunnel.InitiateResolverConnection() }()
	waitFor(t, "a connection", func() bool { return front.accepted.Load() > 0 })
	tunnel.Close()
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Errorf("returned %v", err)
	}
	waitFor(t, "the end of everything", func() bool {
		return clientGoroutines() <= before && goroutines("(*roundRobin).use") == 0
	})
}

// silentFront accepts connections to a resolver, but leaves them without an answer until
// it is started.
type silentFront struct {
	net.Listener
	accepted atomic.Int32

	mu      sync.Mutex
	started bool
	held    []net.Conn
}

func newSilentFront(t *testing.T, resolverAddr string) *silentFront {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &silentFront{Listener: ln}
	t.Cleanup(func() { ln.Close(); f.start() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			f.accepted.Add(1)
			f.mu.Lock()
			started := f.started
			if !started {
				f.held = append(f.held, conn)
			}
			f.mu.Unlock()
			if !started {
				continue
			}
			to, err := net.Dial("tcp", resolverAddr)
			if err != nil {
				conn.Close()
				continue
			}
			for _, c := range [][2]net.Conn{{conn, to}, {to, conn}} {
				go func() {
					io.Copy(c[0], c[1])
					c[0].Close()
				}()
			}
		}
	}()
	return f
}

// start ends the connections without an answer, and passes on new ones.
func (f *silentFront) start() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = true
	for _, conn := range f.held {
		conn.Close()
	}
	f.held = nil
}

// brokenConn is a connection through a proxy that may have ended.
type brokenConn struct {
	net.Conn
	broken *atomic.Bool
}

func (c *brokenConn) Write(p []byte) (int, error) {
	if c.broken.Load() {
		return 0, errors.New("the proxy has ended the connection")
	}
	return c.Conn.Write(p)
}

// A session over two resolvers goes on without a pause when the shared connection to one
// of them ends, and DialContext hangs from then on.
func TestRoundRobinHangingDial(t *testing.T) {
	serverAddr, pubkey := newEchoServer(t)
	var broken, hanging atomic.Bool
	proxied := client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: serverAddr, UDPSharedSocket: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if broken.Load() {
				hanging.Store(true)
				<-ctx.Done()
				return nil, ctx.Err()
			}
			conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
			return &brokenConn{conn, &broken}, err
		}}
	tunnel, opened := newOpenTunnel(t, pubkey, []client.Resolver{proxied, {ResolverType: client.ResolverTypeUDP, ResolverAddr: serverAddr}})
	stream := connectTunnel(t, tunnel)
	if err := roundTrip(stream, 5000); err != nil {
		t.Fatal(err)
	}
	broken.Store(true)
	waitFor(t, "another call of DialContext", func() bool { // at most once a second
		if err := roundTrip(stream, 100); err != nil {
			t.Fatal(err)
		}
		return hanging.Load()
	})
	start := time.Now()
	if err := roundTrip(stream, 5000); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("5 KB took %v while DialContext hangs", d)
	}
	if n := opened.Load(); n != 1 {
		t.Errorf("Open was called %d times", n)
	}
}

// When a proxy forgets a connection, the client may get no error at all. It must use
// another one before the session ends.
func TestProxyForgetsConnection(t *testing.T) {
	serverAddr, pubkey := newEchoServer(t)
	proxy := newSocksProxy(t, map[string]string{"example.com:53": serverAddr})
	server, err := client.NewTunnelServer("t.example.com", pubkey)
	if err != nil {
		t.Fatal(err)
	}
	var dials atomic.Int32
	tunnel, err := client.NewTunnel(client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: "example.com:53", UDPSharedSocket: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			dials.Add(1)
			return proxy.dial(ctx, network, address)
		}}, server)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	stream := connectTunnel(t, tunnel)
	if err := roundTrip(stream, 5000); err != nil {
		t.Fatal(err)
	}
	proxy.forget()
	if err := roundTrip(stream, 5000); err != nil {
		t.Fatalf("after the proxy has forgotten the connection: %v", err)
	}
	if n := dials.Load(); n != 2 {
		t.Errorf("%d calls of DialContext, expected 2", n)
	}
}

// A session goes on when one of two resolvers dies, whichever it is.
func TestRoundRobin(t *testing.T) {
	trustTestServers(t)
	serverAddr, pubkey := newEchoServer(t)
	for dying, name := range []string{"UDP", "DoT"} {
		t.Run(name, func(t *testing.T) {
			var udpQueries, udpDead atomic.Int32
			udpAddr := newRelay(t, serverAddr, func(p []byte) []byte {
				if udpDead.Load() != 0 {
					return nil
				}
				udpQueries.Add(1)
				return p
			})
			dot := startResolver(t, "DoT", serverAddr)
			resolvers := []client.Resolver{
				{ResolverType: client.ResolverTypeUDP, ResolverAddr: udpAddr},
				{ResolverType: client.ResolverTypeDOT, ResolverAddr: dot.addr},
			}
			tunnel, opened := newOpenTunnel(t, pubkey, resolvers)
			stream := connectTunnel(t, tunnel)
			if err := roundTrip(stream, 5000); err != nil {
				t.Fatal(err)
			}
			if udpQueries.Load() == 0 || dot.opened.Load() == 0 {
				t.Errorf("%d answers over UDP and %d connections for DoT", udpQueries.Load(), dot.opened.Load())
			}
			if dying == 0 {
				udpDead.Store(1)
			} else {
				dot.dead.Store(true)
			}
			for range 3 {
				if err := roundTrip(stream, 5000); err != nil {
					t.Fatalf("after the end of a resolver: %v", err)
				}
			}
			if n := opened.Load(); n != 1 {
				t.Errorf("Open was called %d times", n)
			}
		})
	}
}

// ListenAndServe opens another transport when the one of the program fails, and goes on.
func TestOpenAfterFailure(t *testing.T) {
	serverAddr, pubkey := newEchoServer(t)
	udp := client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: serverAddr}
	server, err := client.NewTunnelServer("t.example.com", pubkey)
	if err != nil {
		t.Fatal(err)
	}
	conns := make(chan net.PacketConn, 100)
	tunnel, err := client.NewTunnel(client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
		conn, err := udp.PacketConn(ctx)
		if err == nil {
			conns <- conn
		}
		return conn, err
	}}, server)
	if err != nil {
		t.Fatal(err)
	}
	tunnel.ReconnectMinDelay = 10 * time.Millisecond
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	done := make(chan error, 1)
	go func() { done <- tunnel.ListenAndServe(addr) }()
	defer func() { tunnel.Close(); <-done }()
	for i := range 3 {
		conn := <-conns
		waitFor(t, "the tunnel", func() bool {
			local, err := net.Dial("tcp", addr)
			if err != nil {
				return false
			}
			defer local.Close()
			local.SetDeadline(time.Now().Add(5 * time.Second))
			local.Write([]byte("message"))
			_, err = io.ReadFull(local, make([]byte, len("message")))
			return err == nil
		})
		if len(conns) != 0 {
			t.Errorf("another transport after %d failures", i)
		}
		conn.Close() // ReadFrom and WriteTo return an error from now on
	}
}

// socksProxy is a SOCKS5 proxy (RFC 1928) that reaches the addresses in hosts.
type socksProxy struct {
	net.Listener
	hosts map[string]string
	open  atomic.Int32 // connections

	mu           sync.Mutex
	associations []net.Conn // for UDP
}

// forget ends all associations, as when the proxy starts again.
func (p *socksProxy) forget() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, conn := range p.associations {
		conn.Close()
	}
	p.associations = nil
}

func newSocksProxy(t *testing.T, hosts map[string]string) *socksProxy {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	p := &socksProxy{Listener: ln, hosts: hosts}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			p.open.Add(1)
			go func() {
				defer p.open.Add(-1)
				defer conn.Close()
				p.serve(conn)
			}()
		}
	}()
	return p
}

const socksConnect, socksAssociate = 1, 3

// readSocksAddr reads an address with its type.
func readSocksAddr(r io.Reader) (string, error) {
	var b [257]byte
	if _, err := io.ReadFull(r, b[:2]); err != nil {
		return "", err
	}
	var host string
	switch b[0] {
	case 1:
		if _, err := io.ReadFull(r, b[2:5]); err != nil {
			return "", err
		}
		host = net.IP(b[1:5]).String()
	case 3:
		name := make([]byte, b[1])
		if _, err := io.ReadFull(r, name); err != nil {
			return "", err
		}
		host = string(name)
	default:
		return "", fmt.Errorf("address type %d", b[0])
	}
	_, err := io.ReadFull(r, b[:2])
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(b[:])))), err
}

// socksAddr encodes an address with its type.
func socksAddr(address string) []byte {
	host, port, _ := net.SplitHostPort(address)
	n, _ := strconv.Atoi(port)
	b := append([]byte{3, byte(len(host))}, host...)
	if ip := net.ParseIP(host).To4(); ip != nil {
		b = append([]byte{1}, ip...)
	}
	return binary.BigEndian.AppendUint16(b, uint16(n))
}

func (p *socksProxy) serve(conn net.Conn) error {
	var b [3]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil || b != [3]byte{5, 1, 0} {
		return fmt.Errorf("greeting %v, %v", b, err)
	}
	conn.Write([]byte{5, 0}) // no password
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		return err
	}
	address, err := readSocksAddr(conn)
	if err != nil {
		return err
	}
	switch b[1] {
	case socksConnect:
		to, err := net.Dial("tcp", p.hosts[address])
		if err != nil {
			return err
		}
		conn.Write(append([]byte{5, 0, 0}, socksAddr("0.0.0.0:0")...))
		go func() {
			io.Copy(to, conn)
			to.Close()
		}()
		io.Copy(conn, to)
	case socksAssociate:
		relay, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		defer relay.Close()
		p.mu.Lock()
		p.associations = append(p.associations, conn)
		p.mu.Unlock()
		conn.Write(append([]byte{5, 0, 0}, socksAddr(relay.LocalAddr().String())...))
		go p.relay(relay)
		io.Copy(io.Discard, conn) // until the client ends the association
	}
	return nil
}

func (p *socksProxy) relay(relay net.PacketConn) {
	var from net.Addr // the client
	buf := make([]byte, 5000)
	for {
		n, addr, err := relay.ReadFrom(buf)
		if err != nil {
			return
		}
		if from == nil {
			from = addr
		}
		if addr.String() != from.String() {
			relay.WriteTo(slices.Concat([]byte{0, 0, 0}, socksAddr(addr.String()), buf[:n]), from)
			continue
		}
		r := bytes.NewReader(buf[3:n])
		address, err := readSocksAddr(r)
		if err != nil {
			return
		}
		if to, err := net.ResolveUDPAddr("udp", p.hosts[address]); err == nil {
			relay.WriteTo(buf[n-r.Len():n], to)
		}
	}
}

// dial connects through the proxy.
func (p *socksProxy) dial(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", p.Addr().String())
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	command, target := byte(socksConnect), socksAddr(address)
	if network == "udp" {
		command = socksAssociate
	}
	conn.Write(append([]byte{5, 1, 0, 5, command, 0}, target...))
	var b [5]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		conn.Close()
		return nil, err
	}
	relay, err := readSocksAddr(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if network != "udp" {
		return conn, nil
	}
	udp, err := net.Dial("udp", relay)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return &socksUDPConn{udp, conn, append([]byte{0, 0, 0}, target...)}, nil
}

// socksUDPConn sends messages through a proxy.
type socksUDPConn struct {
	net.Conn
	control net.Conn // the association ends with it
	header  []byte
}

func (c *socksUDPConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(slices.Concat(c.header, p))
	return max(n-len(c.header), 0), err
}

func (c *socksUDPConn) Read(p []byte) (int, error) {
	buf := make([]byte, 5000)
	n, err := c.Conn.Read(buf)
	if err != nil {
		return 0, err
	}
	r := bytes.NewReader(buf[3:n])
	if _, err := readSocksAddr(r); err != nil {
		return 0, err
	}
	return r.Read(p)
}

func (c *socksUDPConn) Close() error {
	c.control.Close()
	return c.Conn.Close()
}
