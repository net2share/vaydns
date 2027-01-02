package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
)

// These tests run Connect, Dial, Serve and Close against the real server, over UDP, DoT and
// DoH.

// path is a way to a server that a test can interrupt.
type path struct {
	resolver   client.Resolver
	server     *resolverServer // for the resolver, or nil for UDP
	pubkey     string
	privkey    []byte // of the server, and its address, only for the tests that set them
	serverAddr string
	queries    atomic.Int64
	silent     atomic.Bool            // the server gets no queries
	answers    atomic.Int64           // in a silence: the server gets them, until so many of its answers have arrived
	refuses    atomic.Bool            // the same, and the resolver answers each of them with REFUSED
	other      atomic.Pointer[string] // the address of a server that gets them instead, or nil
	delay      atomic.Int64           // of the queries
	cut        func()                 // the resolver cannot be reached any more
	restore    func()                 // the end of cut
}

// newPath returns a path over a resolver of the kind UDP, TCP, DoT or DoH.
func newPath(t *testing.T, kind, serverAddr, pubkey string) *path {
	t.Helper()
	p := &path{pubkey: pubkey}
	var mu sync.Mutex
	var relay net.PacketConn
	start := func(addr string) string {
		mu.Lock()
		defer mu.Unlock()
		conn, err := listenAgain(func() (net.PacketConn, error) { return net.ListenPacket("udp", addr) })
		if err != nil {
			t.Error(err)
			return ""
		}
		relay = conn
		go p.relay(conn, serverAddr)
		return conn.LocalAddr().String()
	}
	stop := func() {
		mu.Lock()
		defer mu.Unlock()
		relay.Close()
	}
	relayAddr := start("127.0.0.1:0")
	t.Cleanup(stop)
	if kind == "UDP" {
		p.resolver = client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: relayAddr, UDPWorkers: 20}
		p.cut, p.restore = stop, func() { start(relayAddr) }
		return p
	}
	resolverKind := kind // the caller has called trustTestServers
	if kind == "DoH" {
		resolverKind = "DoH/2"
	}
	p.server = startResolver(t, resolverKind, relayAddr)
	proxy := newTCPProxy(t, p.server.addr)
	p.cut, p.restore = proxy.stop, proxy.start
	p.resolver = client.Resolver{ResolverType: client.ResolverTypeDOT, ResolverAddr: proxy.addr}
	switch kind {
	case "TCP":
		p.resolver.ResolverType = client.ResolverTypeTCP
	case "DoH":
		p.resolver = client.Resolver{ResolverType: client.ResolverTypeDOH, ResolverAddr: "https://" + proxy.addr + "/dns-query"}
	}
	return p
}

// listenAgain calls listen until it works. If a port was free for a while, another socket can have
// it, for example a client for a query, for up to 5 seconds.
func listenAgain[T any](listen func() (T, error)) (T, error) {
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		l, err := listen()
		if err == nil || time.Now().After(deadline) {
			return l, err
		}
	}
}

func (p *path) relay(conn net.PacketConn, serverAddr string) {
	for {
		query := make([]byte, 4096)
		n, addr, err := conn.ReadFrom(query)
		if err != nil {
			return
		}
		p.queries.Add(1)
		go func() {
			time.Sleep(time.Duration(p.delay.Load()))
			if p.refuses.Load() && n > 3 {
				query[2], query[3] = query[2]|0x80, 0x80|5
				conn.WriteTo(query[:n], addr)
				return
			}
			if p.silent.Load() && p.answers.Load() <= 0 {
				return
			}
			to := serverAddr
			if other := p.other.Load(); other != nil {
				to = *other
			}
			server, err := net.Dial("udp", to)
			if err != nil {
				return
			}
			defer server.Close()
			server.Write(query[:n])
			server.SetReadDeadline(time.Now().Add(5 * time.Second))
			answer := make([]byte, 4096)
			if n, err := server.Read(answer); err == nil && (!p.silent.Load() || p.answers.Add(-1) >= 0) {
				conn.WriteTo(answer[:n], addr)
			}
		}()
	}
}

// tcpProxy passes on connections, and can go away.
type tcpProxy struct {
	t            *testing.T
	addr, target string
	mu           sync.Mutex
	ln           net.Listener
	conns        []net.Conn
}

func newTCPProxy(t *testing.T, target string) *tcpProxy {
	p := &tcpProxy{t: t, addr: "127.0.0.1:0", target: target}
	p.start()
	t.Cleanup(p.stop)
	return p
}

func (p *tcpProxy) start() {
	p.mu.Lock()
	defer p.mu.Unlock()
	ln, err := listenAgain(func() (net.Listener, error) { return net.Listen("tcp", p.addr) })
	if err != nil {
		p.t.Error(err)
		return
	}
	p.ln, p.addr = ln, ln.Addr().String()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			to, err := net.Dial("tcp", p.target)
			if err != nil {
				conn.Close()
				continue
			}
			p.mu.Lock()
			p.conns = append(p.conns, conn, to)
			if p.ln != ln { // stop does not know them
				conn.Close()
				to.Close()
			}
			p.mu.Unlock()
			go func() { io.Copy(to, conn); to.Close() }()
			go func() { io.Copy(conn, to); conn.Close() }()
		}
	}()
}

func (p *tcpProxy) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ln != nil {
		p.ln.Close()
	}
	p.ln = nil
	for _, conn := range p.conns {
		conn.Close()
	}
	p.conns = nil
}

// countConnections returns how many connections to the resolver the tunnel has open.
func countConnections(tunnel *client.Tunnel) *atomic.Int32 {
	open := new(atomic.Int32)
	tunnel.Resolver.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		open.Add(1)
		return &countedConn{conn, func() { open.Add(-1) }}, nil
	}
	return open
}

// newTunnel returns a tunnel over the path. It is closed at the end of the test.
func (p *path) newTunnel(t *testing.T) *client.Tunnel {
	t.Helper()
	server, err := client.NewTunnelServer("t.example.com", p.pubkey)
	if err != nil {
		t.Fatal(err)
	}
	log := &testOutput{w: t.Output()}
	tunnel := &client.Tunnel{Resolver: p.resolver, TunnelServer: server, Logger: slog.New(slog.NewTextHandler(log, nil))}
	t.Cleanup(func() {
		tunnel.Close()
		log.end()
	})
	return tunnel
}

// testOutput is the output of a test until its end. The last goroutines of a tunnel can still
// log for a moment after Close, which would be a data race then.
type testOutput struct {
	mu sync.Mutex
	w  io.Writer
}

func (o *testOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.w.Write(p)
}

func (o *testOutput) end() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.w = io.Discard
}

// onEachPath runs a test over UDP, DoT and DoH.
func onEachPath(t *testing.T, serve func(net.Conn), test func(*testing.T, *path)) {
	t.Helper()
	trustTestServers(t)
	serverAddr, pubkey := newServer(t, serve)
	for _, kind := range []string{"UDP", "DoT", "DoH"} {
		t.Run(kind, func(t *testing.T) { test(t, newPath(t, kind, serverAddr, pubkey)) })
	}
}

func echoServer(conn net.Conn) { io.Copy(conn, conn) }

// quickOutages sets the times of the tunnel so that it notices the end of a session soon.
func quickOutages(tunnel *client.Tunnel) {
	tunnel.IdleTimeout = time.Second
	tunnel.KeepAlive = 200 * time.Millisecond
	tunnel.HandshakeTimeout = time.Second
	tunnel.ReconnectMinDelay = 10 * time.Millisecond
}

// states records what OnState gets.
type states struct {
	mu  sync.Mutex
	got []state
}

type state struct {
	state client.State
	err   error
}

func recordStates(tunnel *client.Tunnel) *states {
	s := new(states)
	tunnel.OnState = func(st client.State, err error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.got = append(s.got, state{st, err})
	}
	return s
}

func (s *states) all() []state {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.got)
}

// withoutSilence returns all but the errors that say that the session still waits.
func (s *states) withoutSilence() []state {
	return slices.DeleteFunc(s.all(), func(s state) bool { return errors.As(s.err, new(*client.SilentError)) })
}

// failures returns how often the session was lost, or an attempt has failed.
func (s *states) failures() (n int) {
	for _, got := range s.withoutSilence() {
		if got.state == client.StateDisconnected {
			n++
		}
	}
	return n
}

// count returns how often the state was reported.
func (s *states) count(st client.State) (n int) {
	for _, got := range s.all() {
		if got.state == st {
			n++
		}
	}
	return n
}

// within returns a context that ends after the longest time that a test should take.
func within(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func mustDial(t *testing.T, tunnel *client.Tunnel) net.Conn {
	t.Helper()
	conn, err := tunnel.Dial(within(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// Open connections survive an outage that is a bit longer than the time without data after which
// a session ends otherwise.
func TestShortOutage(t *testing.T) {
	trustTestServers(t)
	serverAddr, pubkey := newServer(t, echoServer)
	for _, kind := range []string{"UDP", "DoT"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			p := newPath(t, kind, serverAddr, pubkey)
			tunnel := p.newTunnel(t)
			tunnel.Resolver.UDPSharedSocket = true // no pauses, which could make it too long
			tunnel.IdleTimeout, tunnel.KeepAlive = 6*time.Second, 500*time.Millisecond
			conn := mustDial(t, tunnel)
			echoWorks(t, conn)
			p.silent.Store(true)
			time.Sleep(tunnel.IdleTimeout*3/2 + 200*time.Millisecond)
			p.silent.Store(false)
			echoWithin(t, conn, 10*time.Second)
		})
	}
}

// During an upload, all UDP workers have something to send, and in an outage they all fail. If they paused together, the network could
// be back for seconds before the next query, and the session would end although there was enough time.
func TestUploadInOutage(t *testing.T) {
	t.Parallel()
	survived := 0
	for i := range 3 { // on a very busy machine, the queries can come too late once
		if survivesOutage(t) {
			survived++
		} else {
			t.Logf("session %d has not survived the outage", i)
		}
		if survived == 2 {
			return
		}
	}
	t.Errorf("only %d of 3 sessions have survived the outage", survived)
}

// survivesOutage returns whether the session of an upload goes on after an outage of 6 seconds.
func survivesOutage(t *testing.T) bool {
	var uploaded atomic.Int64
	serverAddr, pubkey := newServer(t, func(conn net.Conn) {
		for data := make([]byte, 4096); ; {
			n, err := conn.Read(data)
			if uploaded.Add(int64(n)); err != nil {
				return
			}
		}
	})
	p := newPath(t, "UDP", serverAddr, pubkey)
	p.resolver.UDPWorkers = client.DefaultUDPWorkers
	p.delay.Store(int64(50 * time.Millisecond))
	tunnel := p.newTunnel(t)
	tunnel.IdleTimeout, tunnel.KeepAlive = 4*time.Second, 500*time.Millisecond // it ends after 8 s
	conn := mustDial(t, tunnel)
	defer conn.Close()
	var ended atomic.Bool
	go func() {
		defer ended.Store(true)
		for data := make([]byte, 32*1024); ; {
			if _, err := conn.Write(data); err != nil {
				return
			}
		}
	}()
	waitFor(t, "the upload", func() bool { return uploaded.Load() > 50_000 })
	p.silent.Store(true)
	time.Sleep(6 * time.Second) // equal pauses would end after 5.6 and 9.3 s
	before := uploaded.Load()
	p.silent.Store(false)
	waitFor(t, "the rest of the upload", func() bool { return uploaded.Load() > before+50_000 || ended.Load() })
	return !ended.Load()
}

// segmentFilter drops the first new segment with data after start, and the same one each time that
// it is sent again.
type segmentFilter struct {
	mu      sync.Mutex
	started bool
	before  map[string]bool // the segments before start: they can still be sent again
	dropped string          // the conversation and the number of the segment
}

func (f *segmentFilter) start() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = true
}

// drops returns whether a packet of KCP has the segment.
func (f *segmentFilter) drops(p []byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for len(p) >= kcp.IKCP_OVERHEAD {
		if p[4] == kcp.IKCP_CMD_PUSH {
			segment := string(p[:4]) + string(p[kcp.IKCP_SN_OFFSET:][:4])
			if !f.started {
				if f.before == nil {
					f.before = make(map[string]bool)
				}
				f.before[segment] = true
			} else if f.dropped == "" && !f.before[segment] {
				f.dropped = segment
			}
			if f.dropped == segment {
				return true
			}
		}
		p = p[min(kcp.IKCP_OVERHEAD+int(binary.LittleEndian.Uint32(p[20:])), len(p)):]
	}
	return false
}

// filteredConn does not send the answers that have the segment.
type filteredConn struct {
	net.PacketConn
	filter *segmentFilter
}

func (c filteredConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if resp, err := dns.MessageFromWireFormat(b); err == nil && len(resp.Answer) == 1 && resp.Answer[0].Type == dns.RRTypeTXT {
		payload, _ := dns.DecodeRDataTXT(resp.Answer[0].Data)
		for len(payload) >= 2 {
			end := 2 + int(binary.BigEndian.Uint16(payload))
			if end > len(payload) {
				break
			}
			if c.filter.drops(payload[2:end]) {
				return len(b), nil
			}
			payload = payload[end:]
		}
	}
	return c.PacketConn.WriteTo(b, addr)
}

// Something on the way may drop a packet each time that it is sent, for example a filter. Then
// the client begins a new session.
func TestPacketThatNeverArrives(t *testing.T) {
	for _, test := range []struct {
		from  string
		after time.Duration // at most
	}{{"client", 20 * time.Second}, {"server", 35 * time.Second}} {
		t.Run(test.from, func(t *testing.T) {
			t.Parallel()
			var queries, answers segmentFilter
			filter := &queries
			if test.from == "server" {
				filter = &answers
			}
			privkey, pubkey := newKey(t)
			server := newFilteredServer(t, privkey, 0, &answers)
			nobody, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer nobody.Close()
			tunnel := newClient(t, newSwitch(t, func(payload []byte) (time.Duration, []string) {
				p := bytes.TrimPrefix(payload[min(idSizeOf(payload), len(payload)):], []byte{0}) // a filler
				if len(p) > 1 && queries.drops(p[1:]) {
					return 0, []string{nobody.LocalAddr().String()}
				}
				return 0, []string{server}
			}), pubkey)
			defer tunnel.Close()
			conn := mustDial(t, tunnel)
			echoWorks(t, conn)
			filter.start()
			start := time.Now()
			conn.SetDeadline(start.Add(60 * time.Second))
			conn.Write([]byte("x"))
			if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
				t.Errorf("the connection ends with %v", err)
			}
			if d := time.Since(start); d > test.after {
				t.Errorf("only after %v", d)
			}
			echoWorks(t, mustDial(t, tunnel))
		})
	}
}

func echoWorks(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := echo(conn); err != nil {
		t.Fatal(err)
	}
}

func openFiles(t *testing.T) int {
	files, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0 // only Linux has it
	}
	return len(files)
}

// Hundreds of streams at once need one session, and only one attempt. All ways to use a
// tunnel share it. Close ends everything and leaves nothing.
func TestShareSession(t *testing.T) {
	onEachPath(t, echoServer, func(t *testing.T, p *path) {
		before := clientGoroutines()
		tunnel := p.newTunnel(t)
		var log strings.Builder
		var mu sync.Mutex
		tunnel.Logger = slog.New(slog.NewTextHandler(lockedWriter{&mu, &log}, nil))
		connections := countConnections(tunnel)
		s := recordStates(tunnel)

		ctx, stop := context.WithCancelCause(t.Context())
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		served := make(chan error, 2)
		go func() { served <- tunnel.Serve(ctx, ln) }()
		addr := freeAddr(t)
		go func() { served <- tunnel.ListenAndServe(addr) }()

		var wg sync.WaitGroup
		const dials = 100
		for i := range dials {
			wg.Go(func() {
				if i%10 == 0 {
					if err := tunnel.Connect(within(t)); err != nil {
						t.Error(err)
					}
				}
				conn, err := tunnel.Dial(within(t))
				if err != nil {
					t.Error(err)
					return
				}
				defer conn.Close()
				if err := echo(conn); err != nil {
					t.Error(err)
				}
			})
		}
		for _, addr := range []string{ln.Addr().String(), addr} {
			wg.Go(func() {
				local := dialLocal(t, "tcp", addr)
				if err := echo(local); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if got := s.all(); len(got) != 1 || got[0].state != client.StateConnected || got[0].err != nil {
			t.Errorf("states: %v", got)
		}

		// Without Serve, the session goes on, because Dial was used.
		conn := mustDial(t, tunnel)
		echoWorks(t, conn)
		reason := errors.New("no more connections")
		stop(reason)
		if err := <-served; !errors.Is(err, reason) {
			t.Errorf("Serve returned %v", err)
		}
		echoWorks(t, conn)

		tunnel.Close()
		if err := <-served; !errors.Is(err, net.ErrClosed) {
			t.Errorf("ListenAndServe returned %v", err)
		}
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
			t.Errorf("a stream is still open: %v", err)
		}
		_, dialErr := tunnel.Dial(t.Context())
		for call, err := range map[string]error{"Dial": dialErr, "Connect": tunnel.Connect(t.Context()), "Serve": tunnel.Serve(t.Context(), ln)} {
			if !errors.Is(err, net.ErrClosed) {
				t.Errorf("%s after Close returned %v", call, err)
			}
		}
		waitFor(t, "the end of all goroutines", func() bool { return clientGoroutines() <= before })
		waitFor(t, "the end of all connections", func() bool { return connections.Load() == 0 })
		if n := s.count(client.StateDisconnected); n != 0 {
			t.Errorf("Close was reported %d times", n)
		}
		mu.Lock()
		defer mu.Unlock()
		if strings.Contains(log.String(), "level=WARN") {
			t.Errorf("warnings although all went well:\n%s", log.String())
		}
	})
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// dialLocal connects to a port that the client opens soon.
func dialLocal(t *testing.T, network, addr string) net.Conn {
	t.Helper()
	var conn net.Conn
	waitFor(t, "the local port", func() bool {
		var err error
		conn, err = net.Dial(network, addr)
		return err == nil
	})
	t.Cleanup(func() { conn.Close() })
	return conn
}

// The first caller gives up. The others, and those that come later, get the session of the
// same attempt.
func TestDialGivesUp(t *testing.T) {
	onEachPath(t, echoServer, func(t *testing.T, p *path) {
		p.delay.Store(int64(200 * time.Millisecond))
		tunnel := p.newTunnel(t)
		s := recordStates(tunnel)
		reason := errors.New("no patience")
		ctx, cancel := context.WithCancelCause(t.Context())
		first := make(chan error, 2)
		go func() {
			_, err := tunnel.Dial(ctx)
			first <- err
		}()
		go func() { first <- tunnel.Connect(ctx) }()
		waitFor(t, "the attempt", func() bool { return p.queries.Load() > 0 })
		second := make(chan error, 1)
		go func() {
			conn, err := tunnel.Dial(context.Background()) // it has no time limit, and needs none
			if err == nil {
				err = echo(conn)
				conn.Close()
			}
			second <- err
		}()
		start := time.Now()
		cancel(reason)
		for range 2 {
			err := <-first
			if !errors.Is(err, reason) {
				t.Errorf("returned %v", err)
			}
			if d := time.Since(start); d > 10*time.Second {
				t.Errorf("returned after %v", d)
			}
		}
		if err := <-second; err != nil {
			t.Error(err)
		}
		if got := s.all(); len(got) != 1 {
			t.Errorf("states: %v", got)
		}
	})
}

// ctx is only for opening a stream, and an attempt also goes on when nobody waits for it.
func TestDialContextIsForOpening(t *testing.T) {
	serverAddr, pubkey := newEchoServer(t)
	p := newPath(t, "UDP", serverAddr, pubkey)
	tunnel := p.newTunnel(t)
	s := recordStates(tunnel)
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(time.Millisecond, cancel)
	if err := tunnel.Connect(ctx); err != nil && !errors.Is(err, context.Canceled) {
		t.Errorf("returned %v", err)
	}
	waitFor(t, "the session", func() bool { return s.count(client.StateConnected) == 1 })
	if err := tunnel.Connect(within(t)); err != nil {
		t.Errorf("Connect with a session returned %v", err)
	}
	ctx, cancel = context.WithCancel(t.Context())
	conn, err := tunnel.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cancel()
	echoWorks(t, conn)
	if _, err := tunnel.Dial(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("returned %v", err)
	}
}

// When an attempt fails, all that wait for it get its error. Nothing goes on in the
// background. During the pause, Dial returns the same error at once. Later, it tries again.
func TestDialFails(t *testing.T) {
	onEachPath(t, echoServer, func(t *testing.T, p *path) {
		if p.server != nil {
			p.server.patience.Store(int64(time.Second))
		}
		goroutinesBefore, filesBefore := clientGoroutines(), openFiles(t)
		p.silent.Store(true)
		tunnel := p.newTunnel(t)
		tunnel.HandshakeTimeout = 300 * time.Millisecond
		tunnel.ReconnectMinDelay = 500 * time.Millisecond
		s := recordStates(tunnel)
		errs := make(chan error, 50)
		for range cap(errs) {
			go func() {
				_, err := tunnel.Dial(context.Background())
				errs <- err
			}()
		}
		first := <-errs
		failed := time.Now()
		var failure *client.ConnectError
		if !errors.As(first, &failure) || !errors.Is(first, os.ErrDeadlineExceeded) {
			t.Fatalf("returned %v", first)
		}
		for range cap(errs) - 1 {
			if err := <-errs; err != first {
				t.Errorf("returned %v instead of the same error", err)
			}
		}
		waitFor(t, "the state", func() bool { return len(s.all()) > 0 }) // OnState does not hold up Dial
		if got := s.all(); len(got) != 1 || got[0] != (state{client.StateDisconnected, first}) {
			t.Errorf("states: %v", got)
		}

		// DoH connections are closed when the requests on them have ended, see patience.
		waitFor(t, "the end of all goroutines", func() bool { return clientGoroutines() <= goroutinesBefore })
		if p.resolver.ResolverType != client.ResolverTypeDOH {
			waitFor(t, "the end of all connections", func() bool { return openFiles(t) <= filesBefore })
		}
		for time.Since(failed) < 400*time.Millisecond {
			if _, err := tunnel.Dial(context.Background()); err != first {
				if time.Since(failed) >= tunnel.ReconnectMinDelay {
					break // this machine is slow
				}
				t.Fatalf("returned %v after %v", err, time.Since(failed))
			}
			time.Sleep(20 * time.Millisecond)
		}
		// Connect does not care about the pause.
		start := time.Now()
		if err := tunnel.Connect(t.Context()); err == first || err == nil {
			t.Errorf("Connect returned %v", err)
		} else if d := time.Since(start); d < tunnel.HandshakeTimeout {
			t.Errorf("Connect returned after %v", d)
		}

		p.silent.Store(false)
		var conn net.Conn
		waitFor(t, "a new attempt", func() bool {
			var err error
			conn, err = tunnel.Dial(t.Context())
			return err == nil
		})
		echoWorks(t, conn)
		conn.Close()
	})
}

// The pause after failures of Dial grows, but only as long as a program that waits can bear.
func TestDialPauses(t *testing.T) {
	t.Parallel()
	var attempts []time.Time
	tunnel := &client.Tunnel{
		Resolver: client.Resolver{Open: func(context.Context) (net.PacketConn, error) {
			attempts = append(attempts, time.Now())
			return nil, errors.New("no transport")
		}},
		ReconnectMinDelay: 100 * time.Millisecond,
		Logger:            slog.New(slog.DiscardHandler),
	}
	var err error
	if tunnel.TunnelServer, err = client.NewTunnelServer("t.example.com", strings.Repeat("01", 32)); err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	for start := time.Now(); len(attempts) < 5 && time.Since(start) < 20*time.Second; time.Sleep(time.Millisecond) {
		if _, err := tunnel.Dial(t.Context()); err == nil || !strings.Contains(err.Error(), "no transport") {
			t.Fatalf("returned %v", err)
		}
	}
	for i, pause := range []time.Duration{100, 200, 400, 800} {
		if d := attempts[i+1].Sub(attempts[i]); d < pause*time.Millisecond || d > pause*time.Millisecond+10*time.Second {
			t.Errorf("pause %d: %v, expected %v", i+1, d, pause*time.Millisecond)
		}
	}
}

// After an outage, Dial and Serve work again, with a new session, whether the server or the
// resolver was gone.
func TestOutageDialServe(t *testing.T) {
	trustTestServers(t)
	serverAddr, pubkey := newEchoServer(t)
	for _, kind := range []string{"UDP", "TCP", "DoT", "DoH"} {
		for _, outage := range []struct {
			name       string
			begin, end func(*path)
		}{
			{"server", func(p *path) { p.silent.Store(true) }, func(p *path) { p.silent.Store(false) }},
			{"resolver", func(p *path) { p.cut() }, func(p *path) { p.restore() }},
		} {
			for _, way := range []string{"Dial", "Serve"} {
				if kind == "TCP" && way == "Dial" {
					continue // as with DoT
				}
				t.Run(kind+" "+outage.name+" "+way, func(t *testing.T) {
					t.Parallel() // most of the time, it waits
					p := newPath(t, kind, serverAddr, pubkey)
					tunnel := p.newTunnel(t)
					quickOutages(tunnel)
					s := recordStates(tunnel)
					open := func() (net.Conn, error) { return tunnel.Dial(t.Context()) }
					if way == "Serve" {
						ln, err := net.Listen("tcp", "127.0.0.1:0")
						if err != nil {
							t.Fatal(err)
						}
						go tunnel.Serve(t.Context(), ln)
						open = func() (net.Conn, error) { return net.Dial("tcp", ln.Addr().String()) }
					}
					conn, err := open()
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					echoWorks(t, conn)
					outage.begin(p)
					waitFor(t, "the end of the session", func() bool { return s.failures() > 0 }) // after 12 seconds
					if err := echo(conn); err == nil {
						t.Error("the stream of the lost session still works")
					}
					if way == "Dial" { // it does nothing by itself
						time.Sleep(50 * time.Millisecond)
						if last := s.all()[len(s.all())-1]; last.err == nil || errors.As(last.err, new(*client.SilentError)) {
							t.Errorf("after the end of the session: %v", last)
						}
						if got := s.withoutSilence(); len(got) != 2 || got[1].err == nil {
							t.Errorf("states: %v", got)
						}
						if _, err := tunnel.Dial(t.Context()); err == nil {
							t.Error("no error during the outage")
						}
					} else { // it tries again
						waitFor(t, "another attempt", func() bool { return s.failures() > 1 })
					}
					outage.end(p)
					waitFor(t, "the end of the outage", func() bool {
						conn, err := open()
						if err != nil {
							return false
						}
						defer conn.Close()
						return echo(conn) == nil
					})
					// OnState runs beside Dial, so it can be a moment later.
					waitFor(t, "the second session in OnState", func() bool { return s.count(client.StateConnected) >= 2 })
					for i, got := range s.all() {
						if (got.state == client.StateConnected) != (got.err == nil) {
							t.Errorf("state %d: %v", i, got)
						}
					}
				})
			}
		}
	}
}

// While nothing comes from the server, a stream would be of no use. So Dial waits until the
// server is there again, or takes the next session. Usually, it does not wait.
func TestDialOnQuietSession(t *testing.T) {
	onEachPath(t, echoServer, func(t *testing.T, p *path) {
		t.Parallel() // most of the time, it waits
		t.Run("comes back", func(t *testing.T) {
			tunnel := p.newTunnel(t)
			tunnel.KeepAlive = 100 * time.Millisecond
			tunnel.IdleTimeout = 20 * time.Second // the session survives
			s := recordStates(tunnel)
			echoWorks(t, mustDial(t, tunnel))
			p.silent.Store(true)
			time.Sleep(time.Second) // much longer than Dial tolerates
			ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
			defer cancel()
			if _, err := tunnel.Dial(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("Dial returned %v", err)
			}
			ctx, cancel = context.WithTimeout(t.Context(), 200*time.Millisecond)
			defer cancel()
			if err := tunnel.Connect(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("Connect returned %v", err)
			}
			result := make(chan error, 1)
			go func() {
				conn, err := tunnel.Dial(within(t))
				if err == nil {
					err = echo(conn)
					conn.Close()
				}
				result <- err
			}()
			select {
			case err := <-result:
				t.Errorf("Dial did not wait: %v", err)
			case <-time.After(200 * time.Millisecond):
			}
			p.silent.Store(false)
			if err := <-result; err != nil {
				t.Error(err)
			}
			if err := tunnel.Connect(t.Context()); err != nil {
				t.Errorf("Connect returned %v", err)
			}
			if n := s.count(client.StateConnected); n != 1 {
				t.Errorf("%d sessions", n)
			}
		})
		t.Run("is lost", func(t *testing.T) {
			tunnel := p.newTunnel(t)
			quickOutages(tunnel)
			tunnel.IdleTimeout = 500 * time.Millisecond // it is lost after 6 seconds
			s := recordStates(tunnel)
			echoWorks(t, mustDial(t, tunnel))
			p.silent.Store(true)
			time.Sleep(time.Second) // longer than Dial tolerates, but the session goes on
			if s.failures() > 0 {
				t.Skip("this machine is too slow")
			}
			go func() {
				waitFor(t, "the end of the session", func() bool { return s.failures() > 0 })
				p.silent.Store(false)
			}()
			echoWorks(t, mustDial(t, tunnel)) // one call, two sessions
			if n := s.count(client.StateConnected); n != 2 {
				t.Errorf("%d sessions", n)
			}
		})
	})
}

// Dial and the connections of Serve wait for one of MaxStreams places. The log says so, but
// not for each.
func TestMaxStreams(t *testing.T) {
	serverAddr, pubkey := newEchoServer(t)
	p := newPath(t, "UDP", serverAddr, pubkey)
	tunnel := p.newTunnel(t)
	tunnel.MaxStreams = 2
	var log strings.Builder
	var mu sync.Mutex
	tunnel.Logger = slog.New(slog.NewTextHandler(lockedWriter{&mu, &log}, nil))
	first, second := mustDial(t, tunnel), mustDial(t, tunnel)
	echoWorks(t, first)

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := tunnel.Dial(ctx); !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "MaxStreams") {
		t.Errorf("a third stream: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go tunnel.Serve(t.Context(), ln)
	local := dialLocal(t, "tcp", ln.Addr().String())
	local.Write([]byte("message"))
	local.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := local.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("a third connection: %v", err)
	}
	first.Close()
	first.Close() // does not make room for another one
	local.SetReadDeadline(time.Now().Add(20 * time.Second))
	if _, err := io.ReadFull(local, make([]byte, len("message"))); err != nil {
		t.Errorf("the connection got no place: %v", err)
	}
	result := make(chan error, 1)
	go func() {
		conn, err := tunnel.Dial(within(t))
		if err == nil {
			err = echo(conn)
			conn.Close()
		}
		result <- err
	}()
	select {
	case err := <-result:
		t.Errorf("a third stream again: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	second.Close()
	if err := <-result; err != nil {
		t.Error(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if n := strings.Count(log.String(), "MaxStreams"); n != 1 {
		t.Errorf("%d messages about MaxStreams:\n%s", n, log.String())
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	io.Writer
}

func (w lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.Writer.Write(p)
}

// The streams of a lost session do not count for the next one, even if the program does not
// close them. A Dial that waited for a place gets one there.
func TestMaxStreamsOfLostSession(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newEchoServer(t)
	p := newPath(t, "UDP", serverAddr, pubkey)
	tunnel := p.newTunnel(t)
	quickOutages(tunnel)
	tunnel.MaxStreams = 1
	s := recordStates(tunnel)
	echoWorks(t, mustDial(t, tunnel))
	p.silent.Store(true)
	go func() {
		waitFor(t, "the end of the session", func() bool { return s.failures() > 0 })
		p.silent.Store(false)
	}()
	echoWorks(t, mustDial(t, tunnel))
	if n := s.count(client.StateConnected); n != 2 {
		t.Errorf("%d sessions", n)
	}
}

// memoryListener is a listener without a network, with connections that have none of the
// extra methods of those for TCP. Errors come from errs.
type memoryListener struct {
	conns  chan net.Conn
	errs   chan error
	once   sync.Once
	closed chan struct{}
}

func newMemoryListener() *memoryListener {
	return &memoryListener{conns: make(chan net.Conn), errs: make(chan error, 10), closed: make(chan struct{})}
}

func (l *memoryListener) Accept() (net.Conn, error) {
	select {
	case err := <-l.errs:
		return nil, err
	default:
	}
	select {
	case conn := <-l.conns:
		return conn, nil
	case err := <-l.errs:
		return nil, err
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *memoryListener) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l *memoryListener) Addr() net.Addr { return &net.UnixAddr{Name: "memory", Net: "memory"} }

func (l *memoryListener) dial(t *testing.T) net.Conn {
	t.Helper()
	ours, theirs := net.Pipe()
	t.Cleanup(func() { ours.Close() })
	select {
	case l.conns <- theirs:
	case <-time.After(20 * time.Second):
		t.Fatal("nobody accepts connections")
	}
	return ours
}

type temporaryError struct{}

func (temporaryError) Error() string   { return "come back later" }
func (temporaryError) Timeout() bool   { return false }
func (temporaryError) Temporary() bool { return true }

// Serve works with every listener. It ends for four reasons, and then closes the listener and
// all connections.
func TestServe(t *testing.T) {
	const farewell = "that is all"
	onEachPath(t, func(conn net.Conn) {
		data := make([]byte, len("message"))
		for {
			if _, err := io.ReadFull(conn, data); err != nil {
				return
			}
			if string(data) == "goodbye" { // the server closes the connection
				io.WriteString(conn, farewell)
				return
			}
			conn.Write(data)
		}
	}, func(t *testing.T, p *path) {
		broken, stop := errors.New("broken"), errors.New("stop")
		for _, end := range []struct {
			name     string
			end      func(*client.Tunnel, net.Listener, context.CancelCauseFunc)
			expected error
		}{
			{"Close", func(tunnel *client.Tunnel, _ net.Listener, _ context.CancelCauseFunc) { tunnel.Close() }, net.ErrClosed},
			{"context", func(_ *client.Tunnel, _ net.Listener, cancel context.CancelCauseFunc) { cancel(stop) }, stop},
			{"listener closed", func(_ *client.Tunnel, ln net.Listener, _ context.CancelCauseFunc) { ln.Close() }, net.ErrClosed},
			{"listener broken", func(_ *client.Tunnel, ln net.Listener, _ context.CancelCauseFunc) {
				ln.(*memoryListener).errs <- broken
			}, broken},
		} {
			for _, network := range []string{"tcp", "unix", "memory"} {
				if end.expected == broken && network != "memory" {
					continue
				}
				if network == "unix" && runtime.GOOS == "windows" {
					continue // there, the program gets a reset instead of the end of the data
				}
				t.Run(end.name+" "+network, func(t *testing.T) {
					before := clientGoroutines()
					var ln net.Listener
					var dial func() net.Conn
					if network == "memory" {
						memory := newMemoryListener()
						memory.errs <- temporaryError{}
						memory.errs <- fmt.Errorf("again: %w", temporaryError{})
						ln, dial = memory, func() net.Conn { return memory.dial(t) }
					} else {
						addr := "127.0.0.1:0"
						if network == "unix" {
							dir, err := os.MkdirTemp("", "")
							if err != nil {
								t.Fatal(err)
							}
							t.Cleanup(func() { os.RemoveAll(dir) })
							addr = filepath.Join(dir, "socket")
						}
						var err error
						if ln, err = net.Listen(network, addr); err != nil {
							t.Fatal(err)
						}
						dial = func() net.Conn { return dialLocal(t, network, ln.Addr().String()) }
					}
					tunnel := p.newTunnel(t)
					tunnel.SessionCheckInterval = time.Millisecond
					s := recordStates(tunnel)
					ctx, cancel := context.WithCancelCause(t.Context())
					defer cancel(nil)
					done := make(chan error, 1)
					go func() { done <- tunnel.Serve(ctx, ln) }()

					var conns []net.Conn
					for range 3 {
						conn := dial()
						echoWorks(t, conn)
						conns = append(conns, conn)
					}
					// The program sees when the server has ended the connection.
					conns[0].Write([]byte("goodbye"))
					conns[0].SetReadDeadline(time.Now().Add(20 * time.Second))
					if data, err := io.ReadAll(conns[0]); err != nil || string(data) != farewell {
						t.Errorf("got %q and %v", data, err)
					}

					end.end(tunnel, ln, cancel)
					select {
					case err := <-done:
						if !errors.Is(err, end.expected) {
							t.Errorf("returned %v, expected %v", err, end.expected)
						}
					case <-time.After(20 * time.Second):
						t.Fatal("still running after 20 seconds")
					}
					if conn, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
						t.Errorf("the listener is still open: %v, %v", conn, err)
					}
					for i, conn := range conns[1:] {
						conn.SetReadDeadline(time.Now().Add(20 * time.Second))
						if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
							t.Errorf("connection %d is still open: %v", i+1, err)
						}
					}
					// The session ends with the only call of Serve, also without Close.
					waitFor(t, "the end of all goroutines", func() bool { return clientGoroutines() <= before })
					if end.name == "Close" {
						return
					}
					waitFor(t, "the last state", func() bool { return s.count(client.StateDisconnected) > 0 })
					if got := s.all(); len(got) != 2 || !errors.Is(got[1].err, end.expected) {
						t.Errorf("states: %v", got)
					}
					// Another call begins again.
					ln2 := newMemoryListener()
					go tunnel.Serve(t.Context(), ln2)
					echoWorks(t, ln2.dial(t))
				})
			}
		}
	})
}

// A connection that the program behind the listener closes on one side ends as it always has.
func TestServeHalfClose(t *testing.T) {
	received := make(chan string, 10)
	serverAddr, pubkey := newServer(t, func(conn net.Conn) {
		data, _ := io.ReadAll(conn)
		received <- string(data)
	})
	tunnel := newPath(t, "UDP", serverAddr, pubkey).newTunnel(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go tunnel.Serve(t.Context(), ln)
	local := dialLocal(t, "tcp", ln.Addr().String())
	local.Write([]byte("message"))
	local.(*net.TCPConn).CloseWrite()
	select {
	case data := <-received:
		if data != "message" {
			t.Errorf("the server got %q", data)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the server gets no end")
	}
	local.SetReadDeadline(time.Now().Add(20 * time.Second))
	if _, err := local.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("the program got %v", err)
	}
}

// Close at any time ends all calls, and leaves nothing behind.
func TestCloseAnytime(t *testing.T) {
	onEachPath(t, echoServer, func(t *testing.T, p *path) {
		before := clientGoroutines()
		var connections []*atomic.Int32
		p.delay.Store(int64(5 * time.Millisecond)) // so that every phase takes some time
		for i := range 30 {
			tunnel := p.newTunnel(t)
			tunnel.Logger = slog.New(slog.DiscardHandler)
			tunnel.OnState = func(client.State, error) { tunnel.Connect(t.Context()) }
			if i%2 == 0 {
				connections = append(connections, countConnections(tunnel))
			}
			ln := newMemoryListener()
			var wg sync.WaitGroup
			for range 3 {
				wg.Go(func() {
					conn, err := tunnel.Dial(t.Context())
					if err == nil {
						defer conn.Close()
						err = echo(conn)
					}
					if err == nil || !errors.Is(err, net.ErrClosed) && err != io.EOF {
						if err != nil {
							t.Errorf("Dial or the stream: %v", err)
						}
					}
				})
			}
			wg.Go(func() {
				if err := tunnel.Connect(t.Context()); err != nil && !errors.Is(err, net.ErrClosed) {
					t.Errorf("Connect: %v", err)
				}
			})
			wg.Go(func() {
				if err := tunnel.Serve(t.Context(), ln); !errors.Is(err, net.ErrClosed) {
					t.Errorf("Serve: %v", err)
				}
			})
			time.Sleep(time.Duration(2*i) * time.Millisecond)
			for range 2 {
				wg.Go(func() { tunnel.Close() })
			}
			wg.Wait()
		}
		waitFor(t, "the end of all goroutines", func() bool { return clientGoroutines() <= before })
		waitFor(t, "the end of all connections", func() bool {
			return !slices.ContainsFunc(connections, func(n *atomic.Int32) bool { return n.Load() > 0 })
		})
	})
}

// OnState may use the tunnel and change its settings.
func TestOnStateUsesTunnel(t *testing.T) {
	onEachPath(t, echoServer, func(t *testing.T, p *path) {
		tunnel := p.newTunnel(t)
		done := make(chan error, 1)
		tunnel.OnState = func(state client.State, err error) {
			tunnel.KeepAlive, tunnel.Resolver, tunnel.Logger, tunnel.OnState = -1, client.Resolver{}, nil, nil // no effect
			conn, err := tunnel.Dial(within(t))
			if err == nil {
				err = echo(conn)
			}
			tunnel.Close()
			done <- err
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		served := make(chan error, 1)
		go func() { served <- tunnel.Serve(t.Context(), ln) }()
		if err := <-done; err != nil {
			t.Error(err)
		}
		if err := <-served; !errors.Is(err, net.ErrClosed) {
			t.Errorf("Serve returned %v", err)
		}
	})
}

// The old steps have a session of their own beside the shared one. Close ends both. After it,
// they and ListenAndServe can start again, but the new calls cannot.
func TestOldWaysAfterClose(t *testing.T) {
	serverAddr, pubkey := newEchoServer(t)
	tunnel := newPath(t, "UDP", serverAddr, pubkey).newTunnel(t)
	tunnel.Close() // some programs always do this first
	for range 2 {
		stream := connectTunnel(t, tunnel)
		echoWorks(t, stream)
		addr := freeAddr(t)
		done := make(chan error, 1)
		go func() { done <- tunnel.ListenAndServe(addr) }()
		echoWorks(t, dialLocal(t, "tcp", addr))
		echoWorks(t, stream)
		if _, err := tunnel.Dial(t.Context()); !errors.Is(err, net.ErrClosed) {
			t.Errorf("Dial returned %v", err)
		}
		tunnel.Close()
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Errorf("ListenAndServe returned %v", err)
		}
		if _, err := stream.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
			t.Errorf("a stream of the steps is still open: %v", err)
		}
	}
}

// If every session breaks at once, Dial does not connect without a pause, and says why.
func TestDialBreakingSessions(t *testing.T) {
	t.Parallel()
	const minDelay = 500 * time.Millisecond
	serverAddr, pubkey := newEchoServer(t)
	relayAddr, sessions := newCorruptingRelay(t, serverAddr)
	tunnel := newClient(t, relayAddr, pubkey)
	tunnel.ReconnectMinDelay = minDelay
	tunnel.Logger = slog.New(slog.DiscardHandler)
	defer tunnel.Close()
	const broken = 4
	start := time.Now()
	for n := 0; n < broken; time.Sleep(time.Millisecond) {
		if time.Since(start) > 20*time.Second {
			t.Fatalf("only %d sessions", n)
		}
		if conn, err := tunnel.Dial(t.Context()); err == nil {
			if err := echo(conn); err == nil {
				t.Error("the data is not corrupted")
			}
			conn.Close()
		} else {
			var failed *client.ConnectError
			if !errors.As(err, &failed) || !strings.Contains(err.Error(), "session") {
				t.Errorf("returned %v", err)
			}
		}
		n = 0
		sessions.Range(func(_, _ any) bool { n++; return true })
	}
	if d := time.Since(start); d < (broken-1)*minDelay {
		t.Errorf("%d sessions in %v", broken, d)
	}
}

// An idle session with Dial costs as much as one with ListenAndServe, and one that has failed
// costs nothing.
func TestNoTrafficAfterFailure(t *testing.T) {
	serverAddr, pubkey := newEchoServer(t)
	p := newPath(t, "UDP", serverAddr, pubkey)
	p.silent.Store(true)
	tunnel := p.newTunnel(t)
	tunnel.HandshakeTimeout = 100 * time.Millisecond
	if err := tunnel.Connect(t.Context()); err == nil {
		t.Fatal("no error")
	}
	runtime.Gosched()
	time.Sleep(100 * time.Millisecond) // what is under way
	before := p.queries.Load()
	time.Sleep(700 * time.Millisecond) // an open transport would poll
	if n := p.queries.Load() - before; n > 0 {
		t.Errorf("%d queries after a failed Connect", n)
	}
}

// Logger learns why a session is lost.
func TestLoggerOfLostSession(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newEchoServer(t)
	p := newPath(t, "UDP", serverAddr, pubkey)
	tunnel := p.newTunnel(t)
	quickOutages(tunnel)
	var log strings.Builder
	var mu sync.Mutex
	tunnel.Logger = slog.New(slog.NewTextHandler(lockedWriter{&mu, &log}, nil))
	s := recordStates(tunnel)
	echoWorks(t, mustDial(t, tunnel))
	p.silent.Store(true)
	waitFor(t, "the end of the session", func() bool { return s.failures() > 0 })
	mu.Lock()
	defer mu.Unlock()
	for _, text := range []string{"level=INFO", " ready", "level=WARN", "no data from the server", " closed"} {
		if !strings.Contains(log.String(), text) {
			t.Errorf("no %q in the log:\n%s", text, log.String())
		}
	}
	if err := s.withoutSilence()[1].err; !strings.Contains(err.Error(), "no data from the server") {
		t.Errorf("OnState got %v", err)
	}
}

// When the server was started again, OnState and Logger learn that this is the reason, and Dial
// has the next session.
func TestReasonOfRestart(t *testing.T) {
	t.Parallel()
	var again atomic.Bool
	resolverAddr, pubkey := twoServers(t, again.Load, unchanged)
	tunnel := (&path{pubkey: pubkey, resolver: client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: resolverAddr}}).newTunnel(t)
	tunnel.IdleTimeout = time.Hour
	var log strings.Builder
	var mu sync.Mutex
	tunnel.Logger = slog.New(slog.NewTextHandler(lockedWriter{&mu, &log}, nil))
	s := recordStates(tunnel)
	echoWorks(t, mustDial(t, tunnel))
	again.Store(true)
	waitFor(t, "the end of the session", func() bool { return s.count(client.StateDisconnected) == 1 })
	const reason = "the server does not have it any more"
	if err := s.all()[1].err; !strings.Contains(err.Error(), reason) {
		t.Errorf("OnState got %v", err)
	}
	// The log says so a moment after the end.
	waitFor(t, "the reason in the log", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return strings.Contains(log.String(), reason)
	})
	echoWorks(t, mustDial(t, tunnel))
}

// When the last call of Serve ends, its connections do, but the session goes on if Dial was
// used, until Close. Serve can be called again.
func TestSessionAfterServe(t *testing.T) {
	serverAddr, pubkey := newEchoServer(t)
	tunnel := newPath(t, "UDP", serverAddr, pubkey).newTunnel(t)
	s := recordStates(tunnel)
	for range 2 {
		ln := newMemoryListener()
		done := make(chan error, 1)
		go func() { done <- tunnel.Serve(t.Context(), ln) }()
		local := ln.dial(t)
		echoWorks(t, local)
		conn := mustDial(t, tunnel)
		ln.Close()
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Errorf("Serve returned %v", err)
		}
		local.SetReadDeadline(time.Now().Add(20 * time.Second))
		if _, err := local.Read(make([]byte, 1)); err != io.EOF {
			t.Errorf("a connection of Serve is still open: %v", err)
		}
		echoWorks(t, conn)
	}
	if got := s.all(); len(got) != 1 {
		t.Errorf("states: %v", got)
	}
}

// A tunnel goes on with the settings that it had in the beginning, also when it connects
// again.
func TestSettingsStay(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newEchoServer(t)
	p := newPath(t, "UDP", serverAddr, pubkey)
	tunnel := p.newTunnel(t)
	quickOutages(tunnel)
	s := recordStates(tunnel)
	echoWorks(t, mustDial(t, tunnel))
	tunnel.Resolver, tunnel.TunnelServer = client.Resolver{}, client.TunnelServer{}
	tunnel.KeepAlive, tunnel.OnState, tunnel.Logger = -1, nil, nil
	p.silent.Store(true)
	waitFor(t, "the end of the session", func() bool { return s.failures() > 0 })
	p.silent.Store(false)
	echoWorks(t, mustDial(t, tunnel))
	waitFor(t, "the second session", func() bool { return s.count(client.StateConnected) == 2 })
}

// When the transport fails, the tunnel does not wait until the server has been silent for long.
func TestBrokenTransport(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newEchoServer(t)
	udp := client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: serverAddr}
	conns := make(chan net.PacketConn, 10)
	tunnel := (&path{pubkey: pubkey, resolver: client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
		conn, err := udp.PacketConn(ctx)
		conns <- conn
		return conn, err
	}}}).newTunnel(t)
	tunnel.IdleTimeout = time.Hour
	s := recordStates(tunnel)
	echoWorks(t, mustDial(t, tunnel))
	(<-conns).Close() // ReadFrom and WriteTo return an error from now on
	waitFor(t, "the end of the session", func() bool { return s.count(client.StateDisconnected) > 0 })
	if err := s.all()[1].err; !strings.Contains(err.Error(), "the connection to the resolver has failed") {
		t.Errorf("OnState got %v", err)
	}
	waitFor(t, "another session", func() bool {
		conn, err := tunnel.Dial(t.Context())
		if err == nil {
			conn.Close()
		}
		return err == nil
	})
}

// After Close, Serve returns net.ErrClosed itself, whatever the listener says.
func TestServeEndsWithClose(t *testing.T) {
	serverAddr, pubkey := newEchoServer(t)
	p := newPath(t, "UDP", serverAddr, pubkey)
	for i := range 200 {
		tunnel := p.newTunnel(t)
		tunnel.Logger = slog.New(slog.DiscardHandler)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- tunnel.Serve(ctx, sulkingListener{newMemoryListener()}) }()
		time.Sleep(time.Duration(i%10) * 100 * time.Microsecond)
		if i%2 == 0 {
			go cancel() // at the same time
		}
		tunnel.Close()
		if err := <-done; !errors.Is(err, net.ErrClosed) && (i%2 != 0 || err != context.Canceled) {
			t.Fatalf("returned %v", err)
		}
		cancel()
		if err := tunnel.Serve(ctx, newMemoryListener()); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("after Close, with a context that has ended: %v", err)
		}
	}
}

// sulkingListener has an error of its own after Close.
type sulkingListener struct{ *memoryListener }

func (l sulkingListener) Accept() (net.Conn, error) {
	conn, err := l.memoryListener.Accept()
	if err != nil {
		return nil, errors.New("leave me alone")
	}
	return conn, nil
}

// ownerListener closes the tunnel, as the objects of some programs do with all that they own.
type ownerListener struct {
	net.Listener
	tunnel *client.Tunnel
	closed *atomic.Int32
}

func (l ownerListener) Close() error {
	l.closed.Add(1)
	l.tunnel.Close()
	return l.Listener.Close()
}

// The listener may close the tunnel, which closes the listener. Serve closes it only once.
func TestListenerClosesTunnel(t *testing.T) {
	serverAddr, pubkey := newEchoServer(t)
	p := newPath(t, "UDP", serverAddr, pubkey)
	for name, end := range map[string]func(context.CancelFunc, *client.Tunnel, net.Listener){
		"context":  func(cancel context.CancelFunc, _ *client.Tunnel, _ net.Listener) { cancel() },
		"tunnel":   func(_ context.CancelFunc, tunnel *client.Tunnel, _ net.Listener) { tunnel.Close() },
		"listener": func(_ context.CancelFunc, _ *client.Tunnel, ln net.Listener) { ln.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			tunnel := p.newTunnel(t)
			memory := newMemoryListener()
			ln := ownerListener{memory, tunnel, new(atomic.Int32)}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- tunnel.Serve(ctx, ln) }()
			echoWorks(t, memory.dial(t))
			ended := make(chan struct{})
			go func() { end(cancel, tunnel, ln); close(ended) }()
			for _, ch := range []func() bool{
				func() bool { return len(done) > 0 },
				func() bool {
					select {
					case <-ended:
						return true
					default:
						return false
					}
				},
			} {
				waitFor(t, "the end", ch)
			}
			expected := int32(1)
			if name == "listener" { // the program has closed it as well
				expected = 2
			}
			if n := ln.closed.Load(); n != expected {
				t.Errorf("the listener was closed %d times", n)
			}
		})
	}
}

// OnState gets the states of several calls of Serve one after another and in the right order,
// although it is slow.
func TestOnStateOrder(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newEchoServer(t)
	for _, way := range []string{"Serve", "ListenAndServe"} {
		t.Run(way, func(t *testing.T) {
			tunnel := newPath(t, "UDP", serverAddr, pubkey).newTunnel(t)
			var running atomic.Bool
			var got []client.State // without a lock: the calls do not overlap
			tunnel.OnState = func(state client.State, err error) {
				if !running.CompareAndSwap(false, true) {
					t.Error("two calls at the same time")
				}
				if (err == nil) != (state == client.StateConnected) {
					t.Errorf("%v with %v", state, err)
				}
				time.Sleep(20 * time.Millisecond)
				got = append(got, state)
				running.Store(false)
			}
			for range 5 {
				done := make(chan error, 1)
				if way == "Serve" {
					ln := newMemoryListener()
					go func() { done <- tunnel.Serve(t.Context(), ln) }()
					echoWorks(t, ln.dial(t))
					ln.Close()
				} else { // it can start again after Close, which is not reported
					addr := freeAddr(t)
					go func() { done <- tunnel.ListenAndServe(addr) }()
					echoWorks(t, dialLocal(t, "tcp", addr))
					tunnel.Close()
				}
				<-done
			}
			time.Sleep(300 * time.Millisecond)
			waitFor(t, "the last call", func() bool { return !running.Load() })
			for i, state := range got {
				if way == "Serve" && (state == client.StateConnected) != (i%2 == 0) || way != "Serve" && state != client.StateConnected {
					t.Fatalf("the states are %v", got)
				}
			}
			if way == "Serve" && len(got) != 10 {
				t.Errorf("%d states", len(got))
			}
		})
	}
}

type panickingListener struct{ *memoryListener }

func (panickingListener) Accept() (net.Conn, error) { panic("oops") }

// A program that recovers from a panic of its listener does not keep a session.
func TestPanicInAccept(t *testing.T) {
	before := clientGoroutines()
	serverAddr, pubkey := newEchoServer(t)
	tunnel := newPath(t, "UDP", serverAddr, pubkey).newTunnel(t)
	func() {
		defer func() {
			if v := recover(); v != "oops" {
				t.Errorf("recovered %v", v)
			}
		}()
		tunnel.Serve(t.Context(), panickingListener{newMemoryListener()})
	}()
	time.Sleep(200 * time.Millisecond) // a session would begin
	waitFor(t, "the end of all goroutines", func() bool { return clientGoroutines() <= before })
}

// closingConn is a connection of Open that takes some time to close.
type closingConn struct {
	net.PacketConn
	closed *atomic.Bool
	sent   *atomic.Int32
}

func (c closingConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.sent.Add(1)
	return c.PacketConn.WriteTo(p, addr)
}

func (c closingConn) Close() error {
	time.Sleep(50 * time.Millisecond)
	defer c.closed.Store(true)
	return c.PacketConn.Close()
}

// When the last Serve ends, everything that it has opened is closed, also during a pause, and
// when Dial was used as well.
func TestServeClosesTransport(t *testing.T) {
	serverAddr, pubkey := newEchoServer(t)
	for _, dial := range []bool{false, true} {
		t.Run(fmt.Sprint("Dial ", dial), func(t *testing.T) {
			p := newPath(t, "UDP", serverAddr, pubkey)
			var last atomic.Pointer[closingConn]
			closed := func() bool { return last.Load().closed.Load() }
			tunnel := p.newTunnel(t)
			inner := p.resolver
			tunnel.Resolver = client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
				conn, err := inner.PacketConn(ctx)
				c := closingConn{conn, new(atomic.Bool), new(atomic.Int32)}
				last.Store(&c)
				return c, err
			}}
			tunnel.HandshakeTimeout = 500 * time.Millisecond
			tunnel.ReconnectMinDelay = time.Hour
			s := recordStates(tunnel)
			failures := 0
			if dial { // a session that is lost, so that Serve connects at once
				mustDial(t, tunnel)
				last.Load().PacketConn.Close()
				waitFor(t, "the end of the session", func() bool { return s.count(client.StateDisconnected) == 1 })
				failures = 1
			}
			p.silent.Store(true)
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- tunnel.Serve(ctx, newMemoryListener()) }()
			waitFor(t, "a failed attempt", func() bool { return s.count(client.StateDisconnected) > failures })
			cancel()
			<-done
			if !dial && !closed() {
				t.Error("the connection to the resolver is still open")
			}
			start := time.Now()
			waitFor(t, "the end of the connection to the resolver", closed)
			if d := time.Since(start); d > 10*time.Second {
				t.Errorf("that took %v", d)
			}
		})
	}
}

// After Close, a connection that Open returns late is closed, and nothing is sent.
func TestOpenReturnsLate(t *testing.T) {
	serverAddr, pubkey := newEchoServer(t)
	inner := newPath(t, "UDP", serverAddr, pubkey).resolver
	tunnel := (&path{pubkey: pubkey}).newTunnel(t)
	var closed atomic.Bool
	var sent atomic.Int32
	opening, late := make(chan struct{}), make(chan struct{})
	tunnel.Resolver.Open = func(ctx context.Context) (net.PacketConn, error) {
		close(opening)
		<-late
		conn, err := inner.PacketConn(context.WithoutCancel(ctx)) // it does not notice the end
		return closingConn{conn, &closed, &sent}, err
	}
	done := make(chan error, 1)
	go func() { done <- tunnel.Connect(t.Context()) }()
	<-opening
	tunnel.Close()
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Errorf("Connect returned %v", err)
	}
	close(late)
	waitFor(t, "the end of the connection", closed.Load)
	if n := sent.Load(); n > 0 {
		t.Errorf("%d queries after Close", n)
	}
}

// Open is called for every attempt, so a program that changes the resolver after some failures
// gets it with the next one.
func TestOpenForEachAttempt(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newEchoServer(t)
	silent, good := newPath(t, "UDP", serverAddr, pubkey), newPath(t, "UDP", serverAddr, pubkey)
	silent.silent.Store(true)
	resolvers := []client.Resolver{silent.resolver, good.resolver}
	tunnel := good.newTunnel(t)
	tunnel.HandshakeTimeout = 500 * time.Millisecond
	tunnel.ReconnectMinDelay = 50 * time.Millisecond // enough for OnState
	var current, failures atomic.Int32
	opened := make(chan int32, 100)
	tunnel.Resolver = client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
		n := current.Load()
		opened <- n
		return resolvers[n].PacketConn(ctx)
	}}
	connected := make(chan struct{}, 100)
	tunnel.OnState = func(_ client.State, err error) {
		if err == nil {
			connected <- struct{}{}
		} else if failures.Add(1) == 3 {
			current.Store(1)
		}
	}
	go tunnel.Serve(t.Context(), newMemoryListener())
	select {
	case <-connected:
	case <-time.After(20 * time.Second):
		t.Fatal("no session")
	}
	for i, expected := range []int32{0, 0, 0, 1} {
		if n := <-opened; n != expected {
			t.Errorf("attempt %d has resolver %d", i+1, n)
		}
	}
}

// Serve does not take over the long pause of earlier calls that have failed.
func TestServeAfterFailures(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newEchoServer(t)
	p := newPath(t, "UDP", serverAddr, pubkey)
	p.silent.Store(true)
	tunnel := p.newTunnel(t)
	tunnel.HandshakeTimeout = 200 * time.Millisecond
	tunnel.ReconnectMinDelay = 500 * time.Millisecond
	tunnel.ReconnectMaxDelay = time.Hour
	var log strings.Builder
	var mu sync.Mutex
	tunnel.Logger = slog.New(slog.NewTextHandler(lockedWriter{&mu, &log}, nil))
	s := recordStates(tunnel)
	for range 6 { // the next pause is 32 seconds
		tunnel.Connect(t.Context())
	}
	start := time.Now()
	go tunnel.Serve(t.Context(), newMemoryListener())
	waitFor(t, "its first attempt", func() bool { return s.count(client.StateDisconnected) == 7 })
	p.silent.Store(false)
	mu.Lock()
	if !strings.Contains(log.String(), "retrying in at most 500ms") {
		t.Errorf("its pauses do not begin again:\n%s", log.String())
	}
	mu.Unlock()
	waitFor(t, "a session", func() bool { return s.count(client.StateConnected) > 0 })
	if d := time.Since(start); d > 12*time.Second {
		t.Errorf("Serve waited for %v", d)
	}
}

// A program that calls Serve in a loop with a listener that fails at once does not flood a
// resolver that refuses connections.
func TestServeInLoop(t *testing.T) {
	t.Parallel()
	const minDelay = 300 * time.Millisecond
	serverAddr, pubkey := newEchoServer(t)
	for _, way := range []string{"Serve", "Serve after Dial", "ListenAndServe"} {
		t.Run(way, func(t *testing.T) {
			tunnel := newPath(t, "TCP", serverAddr, pubkey).newTunnel(t)
			tunnel.Logger = slog.New(slog.DiscardHandler)
			tunnel.ReconnectMinDelay = minDelay
			var dials atomic.Int32
			tunnel.Resolver.DialContext = func(context.Context, string, string) (net.Conn, error) {
				dials.Add(1)
				return nil, errors.New("refused")
			}
			if way == "Serve after Dial" {
				tunnel.Dial(t.Context())
			}
			start := time.Now()
			for calls := 0; time.Since(start) < 4*minDelay; calls++ {
				ln := newMemoryListener()
				time.AfterFunc(time.Duration(calls%3)*time.Millisecond, func() { ln.Close() }) // also when it has begun to connect
				if way == "ListenAndServe" {
					ln2, err := net.Listen("tcp", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					tunnel.ListenAndServe(ln2.Addr().String()) // the port is in use
					ln2.Close()
					continue
				}
				tunnel.Serve(t.Context(), ln)
			}
			if n, most := dials.Load(), int32(time.Since(start)/minDelay)+2; n > most {
				t.Errorf("%d attempts, expected at most %d", n, most)
			}
		})
	}
}

// After a session, the next Serve connects at once, however soon it comes. While it waits
// because of a failure, Dial does not.
func TestServeAgainAtOnce(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newEchoServer(t)
	p := newPath(t, "UDP", serverAddr, pubkey)
	tunnel := p.newTunnel(t)
	tunnel.ReconnectMinDelay = time.Hour
	s := recordStates(tunnel)
	for range 3 {
		ln := newMemoryListener()
		done := make(chan error, 1)
		go func() { done <- tunnel.Serve(t.Context(), ln) }()
		echoWorks(t, ln.dial(t))
		ln.Close()
		<-done
	}
	p.silent.Store(true) // the next attempt does not succeed before Serve ends
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	tunnel.Serve(ctx, newMemoryListener())
	p.silent.Store(false)
	go tunnel.Serve(t.Context(), newMemoryListener())
	time.Sleep(200 * time.Millisecond)
	if n := s.count(client.StateConnected); n != 3 {
		t.Errorf("%d sessions: Serve has not waited after a failure", n)
	}
	echoWorks(t, mustDial(t, tunnel))
}

// A program that closes a tunnel while it connects, and starts it again, does not wait.
func TestListenAgainAtOnce(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newEchoServer(t)
	p := newPath(t, "UDP", serverAddr, pubkey)
	p.silent.Store(true)
	tunnel := p.newTunnel(t)
	tunnel.ReconnectMinDelay = time.Hour
	addr := freeAddr(t)
	done := make(chan error, 1)
	go func() { done <- tunnel.ListenAndServe(addr) }()
	waitFor(t, "the first attempt", func() bool { return p.queries.Load() > 0 })
	tunnel.Close()
	<-done
	p.silent.Store(false)
	go tunnel.ListenAndServe(addr)
	echoWorks(t, dialLocal(t, "tcp", addr))
}

// hangingClose is a connection of Open whose Close does not return before free is closed.
type hangingClose struct {
	net.PacketConn
	free chan struct{}
}

func (c hangingClose) Close() error { <-c.free; return c.PacketConn.Close() }

// OnState learns of a lost session even if the connection to the resolver does not close. Dial
// does not hand out the lost session then.
func TestOnStateWhileCloseHangs(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newEchoServer(t)
	p := newPath(t, "UDP", serverAddr, pubkey)
	tunnel := p.newTunnel(t)
	tunnel.ReconnectMinDelay = time.Hour
	free := make(chan struct{})
	conns := make(chan net.PacketConn, 10)
	tunnel.Resolver = client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
		conn, err := p.resolver.PacketConn(ctx)
		conns <- conn
		return hangingClose{conn, free}, err
	}}
	s := recordStates(tunnel)
	echoWorks(t, mustDial(t, tunnel))
	(<-conns).Close() // it returns errors from now on
	start := time.Now()
	waitFor(t, "the end of the session", func() bool { return s.count(client.StateDisconnected) == 1 })
	if d := time.Since(start); d > 10*time.Second { // without an error, it is 15
		t.Errorf("OnState learned of it after %v", d)
	}
	// Serve does not take the lost session for a living one, which would make it wait for the
	// pause after that.
	go tunnel.Serve(t.Context(), newMemoryListener())
	time.Sleep(100 * time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if conn, err := tunnel.Dial(ctx); err == nil {
		t.Errorf("Dial returned %v", conn)
	}
	close(free)
	waitFor(t, "another session", func() bool { return s.count(client.StateConnected) == 2 })
}

// slowClose is a connection of Open that takes some time to close.
type slowClose struct{ net.PacketConn }

func (c slowClose) Close() error {
	time.Sleep(20 * time.Millisecond)
	return c.PacketConn.Close()
}

// A program ends one Serve and starts the next without waiting for the end of the first. The
// states come in the right order, even if closing the session or logging takes some time.
func TestOnStateOverlap(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newEchoServer(t)
	for _, slow := range []string{"nothing", "Close", "log"} {
		t.Run(slow, func(t *testing.T) {
			p := newPath(t, "UDP", serverAddr, pubkey)
			tunnel := p.newTunnel(t)
			tunnel.Logger = slog.New(slog.DiscardHandler)
			switch slow {
			case "Close":
				tunnel.Resolver = client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
					conn, err := p.resolver.PacketConn(ctx)
					return slowClose{conn}, err
				}}
			case "log":
				tunnel.Logger = slog.New(slog.NewTextHandler(slowWriter{}, &slog.HandlerOptions{Level: slog.LevelDebug}))
			}
			s := recordStates(tunnel)
			var served sync.WaitGroup
			stop := func() {}
			for range 15 {
				stop()
				time.Sleep(time.Millisecond) // the end of the last one has begun
				ln := newMemoryListener()
				ctx, cancel := context.WithCancel(t.Context())
				stop = cancel
				served.Go(func() { tunnel.Serve(ctx, ln) })
				echoWorks(t, ln.dial(t))
			}
			stop()
			served.Wait()
			// Some calls take over the session of the last one, so the number is not fixed.
			waitFor(t, "the last state", func() bool { n := len(s.all()); return n > 0 && n%2 == 0 })
			for i, got := range s.all() {
				if (got.state == client.StateConnected) != (i%2 == 0) || (got.err == nil) != (i%2 == 0) {
					t.Fatalf("state %d is %v", i, got)
				}
			}
		})
	}
}

// A connection that arrives when the session is already dead, but nobody knows it yet, waits
// for the next one.
func TestServeOnDeadSession(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newEchoServer(t)
	p := newPath(t, "UDP", serverAddr, pubkey)
	tunnel := p.newTunnel(t)
	quickOutages(tunnel)
	tunnel.IdleTimeout = 500 * time.Millisecond // it is lost after 6 seconds
	s := recordStates(tunnel)
	ln := newMemoryListener()
	go tunnel.Serve(t.Context(), ln)
	echoWorks(t, ln.dial(t))
	p.silent.Store(true)
	time.Sleep(time.Second)
	if s.failures() > 0 {
		t.Skip("this machine is too slow")
	}
	conn := ln.dial(t)
	waitFor(t, "the end of the session", func() bool { return s.failures() > 0 })
	p.silent.Store(false)
	echoWorks(t, conn)
}

// A stream that does not open gives its place back.
func TestMaxStreamsAfterFailure(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newEchoServer(t)
	p := newPath(t, "UDP", serverAddr, pubkey)
	tunnel := p.newTunnel(t)
	tunnel.KeepAlive = 100 * time.Millisecond
	tunnel.IdleTimeout = 20 * time.Second
	tunnel.MaxStreams = 1
	if err := tunnel.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	p.silent.Store(true)
	time.Sleep(time.Second)
	for range 2 {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		if _, err := tunnel.Dial(ctx); err == nil || strings.Contains(err.Error(), "MaxStreams") {
			t.Errorf("returned %v", err)
		}
		cancel()
	}
	p.silent.Store(false)
	echoWorks(t, mustDial(t, tunnel))
}

// However many errors the listener has, Serve goes on.
func TestServeAfterManyErrors(t *testing.T) {
	serverAddr, pubkey := newEchoServer(t)
	tunnel := newPath(t, "UDP", serverAddr, pubkey).newTunnel(t)
	tunnel.SessionCheckInterval = time.Microsecond
	ln := newMemoryListener()
	go tunnel.Serve(t.Context(), ln)
	for range 300 { // more than the connections that may wait
		ln.errs <- temporaryError{}
	}
	echoWorks(t, ln.dial(t))
}

// A call of Dial that comes when a short session ends does not lead to the next one at once.
func TestDialWhileSessionEnds(t *testing.T) {
	t.Parallel()
	const minDelay = 300 * time.Millisecond
	serverAddr, pubkey := newEchoServer(t)
	relayAddr, sessions := newCorruptingRelay(t, serverAddr)
	tunnel := newClient(t, relayAddr, pubkey)
	tunnel.ReconnectMinDelay = minDelay
	tunnel.Logger = slog.New(slog.NewTextHandler(slowWriter{}, nil))
	defer tunnel.Close()
	start, n := time.Now(), 0
	for ; time.Since(start) < 5*minDelay; time.Sleep(time.Millisecond) {
		if conn, err := tunnel.Dial(t.Context()); err == nil {
			echo(conn)
			conn.Close()
		}
	}
	sessions.Range(func(_, _ any) bool { n++; return true })
	if most := int(time.Since(start)/minDelay) + 1; n > most {
		t.Errorf("%d sessions, expected at most %d", n, most)
	}
}

// closingWriter calls close for the message that a session is ready.
type closingWriter struct{ close func() }

func (w closingWriter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("ready")) {
		w.close()
	}
	return len(p), nil
}

// If Close comes when the session has just been made, that is closed as well, together with its
// KCP connection, which has no goroutine.
func TestCloseWhenReady(t *testing.T) {
	serverAddr, pubkey := newEchoServer(t)
	tunnel := newPath(t, "UDP", serverAddr, pubkey).newTunnel(t)
	tunnel.Logger = slog.New(slog.NewTextHandler(closingWriter{func() { tunnel.Close() }}, nil))
	open := func() int64 { return int64(atomic.LoadUint64(&kcp.DefaultSnmp.CurrEstab)) }
	before := open()
	if err := tunnel.Connect(t.Context()); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Connect returned %v", err)
	}
	start := time.Now()
	waitFor(t, "the end of the KCP connection", func() bool { return open() <= before+1 }) // the server still has its own
	if d := time.Since(start); d > 10*time.Second {                                        // the one of the server ends later
		t.Errorf("that took %v", d)
	}
}

// slowWriter takes time for the message about the end of a session.
type slowWriter struct{}

func (slowWriter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("closed")) {
		time.Sleep(50 * time.Millisecond)
	}
	return len(p), nil
}
