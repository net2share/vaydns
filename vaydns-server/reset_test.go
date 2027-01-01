package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
)

// network is what a phone is connected to. After change, the old connections are dead
// without an error, and new ones work.
type network struct {
	mu     sync.Mutex
	dead   chan struct{}
	fail   atomic.Bool // no new connections
	opened atomic.Int32
	open   atomic.Int32
}

func newNetwork() *network { return &network{dead: make(chan struct{})} }

func (n *network) change() {
	n.mu.Lock()
	defer n.mu.Unlock()
	close(n.dead)
	n.dead = make(chan struct{})
}

// dial is for Resolver.DialContext.
func (n *network) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if n.fail.Load() {
		return nil, errors.New("no network")
	}
	n.mu.Lock()
	dead := n.dead
	n.mu.Unlock()
	conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	n.opened.Add(1)
	n.open.Add(1)
	return &mortalConn{Conn: conn, dead: dead, closed: make(chan struct{}), closing: sync.OnceFunc(func() { n.open.Add(-1) })}, nil
}

type mortalConn struct {
	net.Conn
	dead    <-chan struct{}
	closed  chan struct{}
	once    sync.Once
	closing func()
}

func (c *mortalConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	select {
	case <-c.dead:
		if err == nil {
			<-c.closed
			return 0, net.ErrClosed
		}
	default:
	}
	return n, err
}

func (c *mortalConn) Write(p []byte) (int, error) {
	select {
	case <-c.dead:
		return len(p), nil
	default:
		return c.Conn.Write(p)
	}
}

func (c *mortalConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	c.closing()
	return c.Conn.Close()
}

// restartingServer is a tunnel server that can forget everything.
type restartingServer struct {
	addr, pubkey string
	restart      func()
	delay        atomic.Int64 // of the answers
	old          atomic.Bool  // whether it does not say that it has lost a session, as up to v0.2.9
}

// withoutPacket takes the packets of an answer out if they are shorter than limit.
func withoutPacket(answer []byte, limit int) []byte {
	resp, err := dns.MessageFromWireFormat(answer)
	if err != nil || len(resp.Answer) != 1 {
		return answer
	}
	payload, err := dns.DecodeRDataTXT(resp.Answer[0].Data)
	if err != nil || len(payload) >= limit {
		return answer
	}
	resp.Answer[0].Data = dns.EncodeRDataTXT(nil)
	if empty, err := resp.WireFormat(); err == nil {
		return empty
	}
	return answer
}

func newRestartingServer(t *testing.T, serve func(net.Conn)) *restartingServer {
	t.Helper()
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { upstream.Close() })
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); serve(conn) }()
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
	var target atomic.Pointer[string]
	start := func() {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		addr := conn.LocalAddr().String()
		target.Store(&addr)
		goRun(t, conn, func() {
			run(privkey, oneDomain(domain), upstream.Addr().String(), conn, nil, nil, defaultIdleTimeout, defaultKeepAlive,
				100, 100, turbotunnel.QueueOverflowDrop, turbotunnel.WireConfig{ClientIDSize: turbotunnel.DefaultClientIDSize})
		})
	}
	start()
	r := &restartingServer{pubkey: hex.EncodeToString(noise.PubkeyFromPrivkey(privkey)), restart: start}
	front, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close() })
	go func() {
		for {
			query := make([]byte, 4096)
			n, addr, err := front.ReadFrom(query)
			if err != nil {
				return
			}
			go func() {
				server, err := net.Dial("udp", *target.Load())
				if err != nil {
					return
				}
				defer server.Close()
				server.Write(query[:n])
				server.SetReadDeadline(time.Now().Add(5 * time.Second))
				answer := make([]byte, 4096)
				if n, err := server.Read(answer); err == nil {
					time.Sleep(time.Duration(r.delay.Load()))
					if answer = answer[:n]; r.old.Load() {
						answer = withoutPacket(answer, 2+kcp.IKCP_OVERHEAD)
					}
					front.WriteTo(answer, addr)
				}
			}()
		}
	}()
	r.addr = front.LocalAddr().String()
	return r
}

// onEachResolver is like onEachPath, and also for the other ways to use UDP.
func onEachResolver(t *testing.T, serve func(net.Conn), test func(*testing.T, *path)) {
	t.Helper()
	trustTestServers(t)
	serverAddr, pubkey := newServer(t, serve)
	for _, kind := range []string{"UDP", "shared UDP", "TCP", "DoT", "DoH"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			p := newPath(t, strings.TrimPrefix(kind, "shared "), serverAddr, pubkey)
			p.resolver.UDPSharedSocket = kind == "shared UDP"
			test(t, p)
		})
	}
}

// echoWithin sends something over conn and wants it back within limit.
func echoWithin(t *testing.T, conn net.Conn, limit time.Duration) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(limit))
	defer conn.SetDeadline(time.Time{})
	message := []byte(time.Now().String())
	if _, err := conn.Write(message); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(message))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("no answer within %v: %v", limit, err)
	}
	if !bytes.Equal(got, message) {
		t.Fatalf("got %q, want %q", got, message)
	}
}

// onlyFirstSession checks that the first session is still the only one. OnState does not hold
// up Dial, so it may get that a moment later.
func onlyFirstSession(t *testing.T, states *states) {
	t.Helper()
	waitFor(t, "the first session", func() bool { return len(states.all()) > 0 })
	if got := states.all(); len(got) != 1 {
		t.Errorf("states: %v, want the first session only", got)
	}
}

// After a change of the network, Reset brings the session back soon, with its streams.
func TestReset(t *testing.T) {
	onEachResolver(t, echoServer, func(t *testing.T, p *path) {
		tunnel, network := p.newTunnel(t), newNetwork()
		tunnel.Resolver.DialContext = network.dial
		states := recordStates(tunnel)
		conn := mustDial(t, tunnel)
		echoWithin(t, conn, 20*time.Second)
		for range 2 {
			network.change()
			tunnel.Reset()
			echoWithin(t, conn, 4*time.Second) // without Reset, 5 s or a new session
			time.Sleep(time.Second)            // so that the next one takes effect at once
		}
		// The first change of two comes with the first call, and the second one after it.
		network.change()
		tunnel.Reset()
		time.Sleep(100 * time.Millisecond)
		network.change()
		tunnel.Reset()
		echoWithin(t, conn, 5*time.Second)
		onlyFirstSession(t, states)
		// The old connections do not stay open.
		waitFor(t, "the end of the old connections", func() bool {
			return network.open.Load() <= 1 || p.resolver.ResolverType == client.ResolverTypeUDP && network.open.Load() <= int32(p.resolver.UDPWorkers)
		})
		tunnel.Close()
		waitFor(t, "the end of all connections", func() bool { return network.open.Load() == 0 })
	})
}

// If Reset comes a bit too early, the connection to the resolver still uses the old network.
func TestResetTooEarly(t *testing.T) {
	onEachResolver(t, echoServer, func(t *testing.T, p *path) {
		tunnel, network := p.newTunnel(t), newNetwork()
		tunnel.Resolver.DialContext = network.dial
		states := recordStates(tunnel)
		conn := mustDial(t, tunnel)
		echoWithin(t, conn, 20*time.Second)
		for range 2 { // what the server has answered after the first call says nothing about the second one
			opened := network.opened.Load()
			tunnel.Reset()
			if p.resolver.UDPSharedSocket || p.resolver.ResolverType == client.ResolverTypeTCP || p.resolver.ResolverType == client.ResolverTypeDOT {
				waitFor(t, "the next connection", func() bool { return network.opened.Load() > opened })
			}
			network.change()
			echoWithin(t, conn, 6*time.Second)  // the next attempt comes after 3
			time.Sleep(1500 * time.Millisecond) // until it is over
		}
		onlyFirstSession(t, states)
	})
}

// An old connection that fails does not connect again.
func TestResetOnce(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newServer(t, echoServer)
	p := newPath(t, "UDP", serverAddr, pubkey)
	p.resolver.UDPSharedSocket = true
	tunnel := p.newTunnel(t)
	var opened atomic.Int32
	var first net.Conn
	tunnel.Resolver.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if opened.Add(1) == 1 {
			first = conn
		}
		return conn, err
	}
	conn := mustDial(t, tunnel)
	echoWithin(t, conn, 20*time.Second)
	time.Sleep(1100 * time.Millisecond) // it may connect again only then
	tunnel.Reset()
	waitFor(t, "the second connection", func() bool { return opened.Load() == 2 })
	echoWithin(t, conn, 20*time.Second)
	first.Close()
	time.Sleep(500 * time.Millisecond)
	echoWithin(t, conn, 20*time.Second)
	if n := opened.Load(); n != 2 {
		t.Errorf("%d connections, want 2", n)
	}
}

// Reset does no harm if the network has not changed, however often it is called.
func TestResetNeedless(t *testing.T) {
	const size = 1 << 20
	data := make([]byte, size)
	rand.NewChaCha8([32]byte{}).Read(data)
	onEachResolver(t, func(conn net.Conn) { // gives back what it gets, and before that data
		go conn.Write(data)
		io.Copy(io.Discard, conn)
	}, func(t *testing.T, p *path) {
		p.delay.Store(int64(20 * time.Millisecond))
		tunnel, network := p.newTunnel(t), newNetwork()
		if p.resolver.ResolverType != client.ResolverTypeUDP { // it would limit the speed there
			tunnel.Resolver.DialContext = network.dial
		}
		states := recordStates(tunnel)
		conn := mustDial(t, tunnel)
		begin, done := time.Now(), make(chan struct{})
		go func() {
			defer close(done)
			for time.Since(begin) < 3500*time.Millisecond {
				tunnel.Reset()
				time.Sleep(50 * time.Millisecond)
			}
		}()
		conn.SetDeadline(time.Now().Add(100 * time.Second))
		got := make([]byte, size)
		if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("the download is not complete: %v", err)
		}
		<-done
		time.Sleep(1100 * time.Millisecond) // for the last call
		onlyFirstSession(t, states)
		// The calls take effect after 0, 1, 3 and, if the download takes so long, 7 seconds. DoH uses up to 4 connections. On a slow
		// machine, there can be a few more, but not one for each of the 70 calls.
		opened, limit := network.opened.Load(), int32(10)
		if p.resolver.ResolverType == client.ResolverTypeDOH {
			limit *= 4
		}
		if opened > limit {
			t.Errorf("%d connections, want at most %d", opened, limit)
		}
	})
}

// If the server does not know the session any more, there is a new one soon and without a
// pause, even if nobody calls Dial.
func TestResetForgotten(t *testing.T) {
	trustTestServers(t)
	for _, test := range []struct {
		kind  string
		bytes int           // before. The server takes a packet of a new session for the first one of another.
		late  time.Duration // of the last answers of the server before the restart
		old   bool          // whether the server is as up to v0.2.9
	}{
		{"UDP", 100, 200 * time.Millisecond, false}, {"UDP", 20000, 200 * time.Millisecond, false}, {"UDP", 20000, 800 * time.Millisecond, false},
		{"TCP", 20000, 200 * time.Millisecond, false}, {"DoT", 20000, 200 * time.Millisecond, false}, {"DoH", 20000, 200 * time.Millisecond, false},
		{"UDP", 20000, 200 * time.Millisecond, true}, {"DoT", 20000, 200 * time.Millisecond, true}, {"DoH", 20000, 200 * time.Millisecond, true},
	} {
		t.Run(fmt.Sprint(test), func(t *testing.T) {
			t.Parallel()
			server := newRestartingServer(t, echoServer)
			p := newPath(t, test.kind, server.addr, server.pubkey)
			tunnel, network := p.newTunnel(t), newNetwork()
			if test.kind != "UDP" {
				tunnel.Resolver.DialContext = network.dial
			}
			tunnel.ReconnectMinDelay = time.Hour
			states := recordStates(tunnel)
			conn := mustDial(t, tunnel)
			go conn.Write(make([]byte, test.bytes))
			if _, err := io.ReadFull(conn, make([]byte, test.bytes)); err != nil {
				t.Fatal(err)
			}
			// Some answers of the last server are still on their way.
			server.delay.Store(int64(test.late))
			server.old.Store(test.old)
			go conn.Write([]byte("x"))
			time.Sleep(100 * time.Millisecond)
			server.restart()
			begin := time.Now()
			tunnel.Reset()
			// Without Reset, there would be none, because nobody calls Dial.
			waitFor(t, "the next session", func() bool { return states.count(client.StateConnected) == 2 })
			t.Logf("the next session took %v", time.Since(begin))
			// On a slow machine, there can be a third one: the server says it over the old one,
			// before the new one works, or no answer comes for 3 seconds.
			if n := network.opened.Load(); test.kind == "DoT" && n != 2 && n != 3 {
				t.Errorf("%d connections to the resolver, want 2", n)
			}
			if err := states.all()[1].err; err == nil || !strings.Contains(err.Error(), "does not have it any more") {
				t.Errorf("the reason is %v", err)
			}
			if _, err := io.Copy(io.Discard, conn); !errors.Is(err, net.ErrClosed) {
				t.Errorf("Read of the old stream: %v", err)
			}
			echoWithin(t, mustDial(t, tunnel), 20*time.Second)
		})
	}
}

// Without any answers, the server may still have the session, so that goes on.
func TestResetWhileOffline(t *testing.T) {
	onEachResolver(t, echoServer, func(t *testing.T, p *path) {
		tunnel, network := p.newTunnel(t), newNetwork()
		tunnel.Resolver.DialContext = network.dial
		states := recordStates(tunnel)
		conn := mustDial(t, tunnel)
		echoWithin(t, conn, 20*time.Second)
		network.fail.Store(true)
		network.change()
		tunnel.Reset()                      // too early: there is no network yet
		time.Sleep(3500 * time.Millisecond) // longer than all short pauses
		network.fail.Store(false)
		echoWithin(t, conn, 8*time.Second)

		p.silent.Store(true) // now, connections work, but nobody answers
		tunnel.Reset()
		time.Sleep(3500 * time.Millisecond) // longer than all short pauses
		p.silent.Store(false)
		echoWithin(t, conn, 8*time.Second)
		onlyFirstSession(t, states)
	})
}

// Reset can be called in every situation.
func TestResetAnytime(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newServer(t, echoServer)
	p := newPath(t, "UDP", serverAddr, pubkey)
	(&client.Tunnel{}).Reset()

	tunnel := p.newTunnel(t)
	quickOutages(tunnel)
	calls := make(chan client.State, 100)
	tunnel.OnState = func(s client.State, _ error) { tunnel.Reset(); calls <- s }
	stop := make(chan struct{})
	var callers sync.WaitGroup
	for range 4 {
		callers.Go(func() {
			for {
				select {
				case <-stop:
					return
				case <-time.After(time.Duration(rand.IntN(5)) * time.Millisecond):
					tunnel.Reset()
				}
			}
		})
	}
	p.silent.Store(true)
	if err := tunnel.Connect(within(t)); err == nil { // also in the pause after that
		t.Error("connected without a server")
	}
	p.silent.Store(false)
	time.Sleep(20 * time.Millisecond)
	for range 3 {
		echoWithin(t, mustDial(t, tunnel), 20*time.Second)
	}
	p.silent.Store(true) // lost, in spite of Reset
	waitFor(t, "the end of the session", func() bool {
		select {
		case s := <-calls:
			return s == client.StateDisconnected && len(calls) == 0
		default:
			return false
		}
	})
	p.silent.Store(false)
	echoWithin(t, mustDial(t, tunnel), 20*time.Second)
	tunnel.Close()
	tunnel.Reset()
	close(stop)
	callers.Wait()

	before := p.queries.Load()
	idle := p.newTunnel(t)
	idle.Reset()
	time.Sleep(100 * time.Millisecond)
	if n := p.queries.Load() - before; n > 20 { // of the workers of tunnel
		t.Errorf("Reset without a session has sent %d queries", n)
	}
}

// Without a session, Reset ends the pause after a failure, for Serve and for Dial. The next
// attempt does not use the connection of the failed one, which may be dead.
func TestResetEndsReconnectPause(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newServer(t, echoServer)
	for _, way := range []string{"Serve", "Dial", "Serve with dead connections"} {
		t.Run(way, func(t *testing.T) {
			t.Parallel()
			tunnel, network := newPath(t, "TCP", serverAddr, pubkey).newTunnel(t), newNetwork()
			dead := way == "Serve with dead connections"
			if dead {
				tunnel.HandshakeTimeout = 3 * time.Second // enough for the next one on a busy machine
			}
			tunnel.ReconnectMinDelay = time.Hour
			var dials atomic.Int32
			var reset atomic.Bool
			tunnel.Resolver.DialContext = func(ctx context.Context, n, address string) (net.Conn, error) {
				first := dials.Add(1) == 1
				if first && !dead {
					return nil, errors.New("no network")
				}
				conn, err := network.dial(ctx, n, address)
				if dead && !reset.Load() { // The client also opens a second one to compare.
					network.change()
				}
				return conn, err
			}
			states := recordStates(tunnel)
			if way != "Dial" {
				go tunnel.Serve(t.Context(), newMemoryListener())
			} else if _, err := tunnel.Dial(t.Context()); err == nil {
				t.Fatal("connected without a network")
			}
			waitFor(t, "the first failure", func() bool { return states.count(client.StateDisconnected) == 1 })
			time.Sleep(20 * time.Millisecond) // the pause begins
			reset.Store(true)
			tunnel.Reset()
			if way == "Dial" {
				echoWithin(t, mustDial(t, tunnel), 20*time.Second)
			}
			waitFor(t, "a session", func() bool { return states.count(client.StateConnected) == 1 })
		})
	}
}

// An attempt that hangs in the old network begins again: while it connects to the resolver,
// and during the handshake. Who waits for it gets the result of the next one.
func TestResetRestartsAttempt(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newServer(t, echoServer)
	for _, phase := range []string{"connection", "handshake"} {
		t.Run(phase, func(t *testing.T) {
			tunnel, network := newPath(t, "TCP", serverAddr, pubkey).newTunnel(t), newNetwork()
			tunnel.HandshakeTimeout = time.Hour
			var dials atomic.Int32
			hangs := make(chan struct{})
			tunnel.Resolver.DialContext = func(ctx context.Context, n, address string) (net.Conn, error) {
				if dials.Add(1) > 1 {
					return network.dial(ctx, n, address)
				}
				defer close(hangs)
				if phase == "handshake" {
					conn, err := network.dial(ctx, n, address)
					network.change() // it is dead
					return conn, err
				}
				<-ctx.Done()
				return nil, ctx.Err()
			}
			states := recordStates(tunnel)
			go func() {
				if phase == "handshake" {
					<-hangs
				}
				time.Sleep(100 * time.Millisecond)
				tunnel.Reset()
			}()
			echoWithin(t, mustDial(t, tunnel), 20*time.Second)
			onlyFirstSession(t, states)
		})
	}
}

// Calls without an end keep the tunnel neither from connecting nor busy.
func TestResetStormWithoutSession(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newServer(t, echoServer)
	p := newPath(t, "UDP", serverAddr, pubkey)
	p.delay.Store(int64(500 * time.Millisecond)) // a handshake takes more than a second
	tunnel := p.newTunnel(t)
	tunnel.Resolver.UDPTimeout = 2 * time.Second
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
				tunnel.Reset()
			}
		}
	}()
	echoWithin(t, mustDial(t, tunnel), 20*time.Second)

	// A program that calls it for every failure still leaves pauses.
	refused := newPath(t, "TCP", serverAddr, pubkey).newTunnel(t)
	refused.Resolver.DialContext = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("refused") // on Windows, a real one takes 2 seconds
	}
	refused.ReconnectMinDelay = time.Hour
	var failures atomic.Int32
	refused.OnState = func(client.State, error) { failures.Add(1); refused.Reset() }
	go refused.Serve(t.Context(), newMemoryListener())
	time.Sleep(4 * time.Second)
	if n := failures.Load(); n < 2 || n > 5 {
		t.Errorf("%d attempts in 4 seconds", n)
	}
}

// OnState can call Reset when a session is lost, also while its connection is still closing.
func TestResetInOnState(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newServer(t, echoServer)
	for _, way := range []string{"Serve", "Dial"} {
		t.Run(way, func(t *testing.T) {
			p := newPath(t, "UDP", serverAddr, pubkey)
			tunnel := p.newTunnel(t)
			tunnel.ReconnectMinDelay = time.Hour
			free, conns := make(chan struct{}), make(chan net.PacketConn, 10)
			tunnel.Resolver = client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
				conn, err := p.resolver.PacketConn(ctx)
				conns <- conn
				return hangingClose{conn, free}, err
			}}
			sessions, called := make(chan bool, 10), make(chan bool)
			tunnel.OnState = func(state client.State, _ error) {
				if state == client.StateConnected {
					sessions <- true
					return
				}
				tunnel.Reset()
				close(called)
			}
			if way == "Serve" {
				go tunnel.Serve(t.Context(), newMemoryListener())
			} else {
				mustDial(t, tunnel)
			}
			<-sessions
			(<-conns).Close() // it returns errors from now on
			<-called
			if way == "Dial" {
				time.AfterFunc(100*time.Millisecond, func() { close(free) })
				echoWithin(t, mustDial(t, tunnel), 20*time.Second)
				return
			}
			close(free)
			select {
			case <-sessions:
			case <-time.After(20 * time.Second):
				t.Error("no session after Reset")
			}
		})
	}
}

// If every session breaks at once, there are pauses between them, however the program calls
// Reset.
func TestResetWithBreakingSessions(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newEchoServer(t)
	for _, way := range []string{"connected", "lost", "both", "always"} {
		t.Run(way, func(t *testing.T) {
			t.Parallel()
			relayAddr, sessions := newCorruptingRelay(t, serverAddr)
			tunnel := newClient(t, relayAddr, pubkey)
			defer tunnel.Close()
			connected := make(chan bool, 1000)
			tunnel.OnState = func(state client.State, _ error) {
				if way == "both" || way == state.String() || way == "lost" && state == client.StateDisconnected {
					tunnel.Reset()
				}
				if state == client.StateConnected {
					connected <- true
				}
			}
			ln := newMemoryListener()
			go tunnel.Serve(t.Context(), ln)
			count := func() (n int) {
				sessions.Range(func(_, _ any) bool { n++; return true })
				return n
			}
			begin := time.Now()
			for ; time.Since(begin) < 4*time.Second || count() < 3; time.Sleep(10 * time.Millisecond) {
				if way == "always" {
					tunnel.Reset()
				}
				select {
				case <-connected: // data breaks the session
					go func() {
						ours, theirs := net.Pipe()
						defer ours.Close()
						select {
						case ln.conns <- theirs:
							echo(ours)
						case <-t.Context().Done():
						}
					}()
				default:
				}
			}
			if n, d := count(), time.Since(begin); n > int(3*d.Seconds()) {
				t.Errorf("%d sessions in %v", n, d)
			}
		})
	}
}

// Late answers over the old connection do not end a session that the server still has, even if
// the new connection is slow.
func TestResetWithLateAnswers(t *testing.T) {
	trustTestServers(t)
	serverAddr, pubkey := newServer(t, echoServer)
	resolver := &resolverServer{serverAddr: serverAddr}
	var holds, reset atomic.Bool
	var held atomic.Int32
	var old sync.Map // the addresses of the connections before Reset
	late, slow := make(chan struct{}), make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !reset.Load() {
			old.Store(req.RemoteAddr, nil)
		}
		_, isOld := old.Load(req.RemoteAddr)
		query, _ := io.ReadAll(req.Body)
		switch {
		case !isOld:
			<-slow
		case holds.Load():
			held.Add(1)
			<-late
		}
		answer := resolver.exchange(query)
		if isOld && holds.Load() { // an answer to a poll
			answer = withoutPacket(answer, 4096)
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(answer)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	tunnel := (&path{pubkey: pubkey, resolver: client.Resolver{ResolverType: client.ResolverTypeDOH, ResolverAddr: srv.URL + "/dns-query"}}).newTunnel(t)
	states := recordStates(tunnel)
	conn := mustDial(t, tunnel)
	echoWithin(t, conn, 20*time.Second)
	holds.Store(true)
	waitFor(t, "requests that wait", func() bool {
		conn.Write([]byte("x"))
		return held.Load() >= 6
	})
	reset.Store(true)
	tunnel.Reset()
	time.AfterFunc(time.Second, func() { close(late) })
	time.AfterFunc(4*time.Second, func() { close(slow) })
	if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
		t.Errorf("the session has ended: %v", err)
	}
	time.Sleep(3 * time.Second)
	onlyFirstSession(t, states)
}

// On a slow path, a new connection has more time before the next one replaces it, and answers
// can still come over the old one for the same time. But a second call takes effect after a
// second, because the first one may have been too early, and the new network may be faster.
func TestResetOnSlowPath(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newServer(t, echoServer)
	for _, calls := range []int{1, 2} {
		t.Run(fmt.Sprint(calls), func(t *testing.T) {
			t.Parallel()
			p := newPath(t, "UDP", serverAddr, pubkey)
			p.resolver.UDPWorkers, p.resolver.UDPTimeout = 50, 20*time.Second // no answer is too late
			p.delay.Store(int64(1500 * time.Millisecond))
			tunnel := p.newTunnel(t)
			tunnel.HandshakeTimeout = time.Minute
			var opened atomic.Int32
			var closed atomic.Bool // the first one
			tunnel.Resolver = client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
				conn, err := p.resolver.PacketConn(ctx)
				if opened.Add(1) == 1 {
					conn = noticingConn{conn, func() { closed.Store(true) }}
				}
				return conn, err
			}}
			conn := mustDial(t, tunnel)
			echoWithin(t, conn, 20*time.Second) // so the client knows the round trip
			before := opened.Load()
			p.delay.Store(int64(3400 * time.Millisecond)) // about three round trips, as for DoH
			conn.Write([]byte("x"))
			time.Sleep(100 * time.Millisecond) // it is under way over the old connection
			begin := time.Now()
			tunnel.Reset()
			if calls == 2 {
				waitFor(t, "the first connection", func() bool { return opened.Load() == before+1 })
				tunnel.Reset()
				waitFor(t, "the second one", func() bool { return opened.Load() == before+2 })
				if d := time.Since(begin); d > 4*time.Second { // four round trips would be 6
					t.Errorf("that took %v", d)
				}
			}
			conn.SetReadDeadline(time.Now().Add(20 * time.Second))
			if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
				t.Error(err)
			}
			time.Sleep(time.Until(begin.Add(4 * time.Second)))
			if closed.Load() { // it stays open for 6 seconds as well
				t.Error("the old connection is closed, although answers can still come")
			}
			if n := int(opened.Load() - before); n != calls { // another one would come after 6 seconds
				t.Errorf("%d new connections, want %d", n, calls)
			}
		})
	}
}

// If the new network is much slower than the old one, the attempts get longer until one works.
func TestResetToSlowNetwork(t *testing.T) {
	trustTestServers(t)
	serverAddr, pubkey := newServer(t, echoServer)
	p := newPath(t, "DoH", serverAddr, pubkey)
	tunnel, network := p.newTunnel(t), newNetwork()
	tunnel.IdleTimeout = time.Minute // it takes 9 to 14 seconds, and without longer attempts forever
	var slow atomic.Bool
	tunnel.Resolver.DialContext = func(ctx context.Context, n, address string) (net.Conn, error) {
		if slow.Load() {
			time.Sleep(5 * time.Second) // for the handshakes of TCP and TLS
		}
		return network.dial(ctx, n, address)
	}
	states := recordStates(tunnel)
	conn := mustDial(t, tunnel)
	echoWithin(t, conn, 20*time.Second)
	network.change()
	slow.Store(true)
	p.delay.Store(int64(1200 * time.Millisecond))
	tunnel.Reset()
	echoWithin(t, conn, 40*time.Second)
	onlyFirstSession(t, states)
}

// waitingWriter calls found when text is in a message of the log.
type waitingWriter struct {
	text  string
	found func()
}

func (w waitingWriter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(w.text)) {
		w.found()
	}
	return len(p), nil
}

// The client finds out by itself that the DoH connections are dead, and tries a new one. Reset
// comes while that is under way, and it works only a moment later. The session goes on, and
// all requests after that go over the connections of Reset.
func TestResetDuringAttempt(t *testing.T) {
	trustTestServers(t)
	serverAddr, pubkey := newServer(t, echoServer)
	resolver := &resolverServer{serverAddr: serverAddr}
	var lock sync.Mutex
	requests := make(map[string]int) // by the address of the client
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		lock.Lock()
		requests[req.RemoteAddr]++
		lock.Unlock()
		resolver.serveHTTP(w, req)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	tunnel := (&path{pubkey: pubkey, resolver: client.Resolver{ResolverType: client.ResolverTypeDOH, ResolverAddr: srv.URL + "/dns-query"}}).newTunnel(t)
	network := newNetwork()
	var slow, reset atomic.Bool
	var before sync.Map // the addresses of the connections that were begun before Reset
	attempt := make(chan struct{})
	tunnel.Logger = slog.New(slog.NewTextHandler(waitingWriter{"trying a new connection", sync.OnceFunc(func() { close(attempt) })}, nil))
	tunnel.Resolver.DialContext = func(ctx context.Context, n, address string) (net.Conn, error) {
		early := !reset.Load()
		if slow.Load() {
			time.Sleep(time.Second)
		}
		conn, err := network.dial(ctx, n, address)
		if err == nil && early {
			before.Store(conn.LocalAddr().String(), nil)
		} else if err == nil {
			before.Delete(conn.LocalAddr().String()) // the system can use a port again
		}
		return conn, err
	}
	states := recordStates(tunnel)
	conn := mustDial(t, tunnel)
	for network.opened.Load() < 4 { // otherwise, the client opens another one without an attempt
		data := make([]byte, 100000)
		go conn.Write(data)
		if _, err := io.ReadFull(conn, data); err != nil {
			t.Fatal(err)
		}
	}
	slow.Store(true)
	network.change()
	conn.Write([]byte("x"))
	<-attempt // after 4 seconds
	time.Sleep(500 * time.Millisecond)
	reset.Store(true)
	tunnel.Reset()
	if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second)
	old := func() (n int) {
		lock.Lock()
		defer lock.Unlock()
		for addr, count := range requests {
			if _, ok := before.Load(addr); ok {
				n += count
			}
		}
		return n
	}
	n, all := old(), network.opened.Load()
	for range 5 {
		echoWithin(t, conn, 20*time.Second)
	}
	if later := old(); later > n {
		t.Errorf("%d requests over connections from before Reset", later-n)
	}
	if later := network.opened.Load(); later > all+4 { // DoH uses up to 4
		t.Errorf("%d more connections", later-all)
	}
	onlyFirstSession(t, states)
}

// If a connection that is not needed any more does not close, or not soon, that holds up
// neither the end of the session nor the next one.
func TestResetWhileCloseHangs(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newServer(t, echoServer)
	for _, which := range []string{"old", "late"} {
		t.Run(which, func(t *testing.T) {
			t.Parallel()
			p := newPath(t, "UDP", serverAddr, pubkey)
			tunnel := p.newTunnel(t)
			free, late, closing := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var opened atomic.Int32
			var last atomic.Pointer[net.PacketConn]
			tunnel.Resolver = client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
				n := opened.Add(1)
				if which == "late" && n == 2 { // it is ready only after the next one
					<-late
				}
				conn, err := p.resolver.PacketConn(context.WithoutCancel(ctx))
				if which == "old" && n == 1 || which == "late" && n == 2 {
					return noticingConn{hangingClose{conn, free}, sync.OnceFunc(func() { close(closing) })}, err
				}
				last.Store(&conn)
				return conn, err
			}}
			defer close(free)
			states := recordStates(tunnel)
			go tunnel.Serve(t.Context(), newMemoryListener())
			waitFor(t, "a session", func() bool { return states.count(client.StateConnected) == 1 })
			tunnel.Reset()
			waitFor(t, "the next connection", func() bool { return opened.Load() == 2 })
			if which == "late" {
				tunnel.Reset()
				waitFor(t, "another one", func() bool { return opened.Load() == 3 })
			}
			time.Sleep(2 * time.Second) // the client is sure of the connection after one
			if which == "late" {
				close(late)
				<-closing
			}
			(*last.Load()).Close() // it returns errors from now on
			begin := time.Now()
			waitFor(t, "the end of the session", func() bool { return states.count(client.StateDisconnected) == 1 })
			waitFor(t, "the next one", func() bool { return states.count(client.StateConnected) == 2 })
			if d := time.Since(begin); d > 10*time.Second {
				t.Errorf("that took %v", d)
			}
		})
	}
}

// The connection after Reset has already worked, but breaks before the client is sure of it. The
// client connects again at once, also a second time if that connection is silent, and the session
// goes on.
func TestResetWhenConnectionBreaksSoon(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newServer(t, echoServer)
	for _, silent := range []bool{false, true} {
		for _, after := range []time.Duration{100, 300, 600, 700, 800} { // milliseconds
			t.Run(fmt.Sprint(int(after), silent), func(t *testing.T) {
				t.Parallel()
				p := newPath(t, "UDP", serverAddr, pubkey)
				tunnel := p.newTunnel(t)
				opened, calls := make(chan net.PacketConn, 100), atomic.Int32{}
				tunnel.Resolver = client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
					if calls.Add(1) == 3 && silent {
						return silentConn{ctx: ctx}, nil
					}
					conn, err := p.resolver.PacketConn(ctx)
					if err == nil {
						opened <- conn
					}
					return conn, err
				}}
				conn := mustDial(t, tunnel)
				echoWithin(t, conn, 20*time.Second)
				<-opened
				began := time.Now()
				tunnel.Reset()
				second := <-opened
				echoWithin(t, conn, 5*time.Second)
				time.Sleep(time.Until(began.Add(after * time.Millisecond)))
				second.Close()
				// After one second, the client is sure, and the session ends with the connection.
				if d := time.Since(began); d > 850*time.Millisecond {
					t.Skipf("closed only after %v", d)
				}
				// On a slow machine, the wait for the silent one is longer. Otherwise, the session
				// would be lost after 15 seconds.
				echoWithin(t, conn, 20*time.Second)
			})
		}
	}
}

// silentConn takes all queries and never answers, until ctx is done.
type silentConn struct {
	net.PacketConn
	ctx context.Context
}

func (c silentConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
func (c silentConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.ctx.Done()
	return 0, nil, net.ErrClosed
}
func (c silentConn) Close() error { return nil }

// Reset has an effect as well if it is called when the session has just been made.
func TestResetWhenReady(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newServer(t, echoServer)
	p := newPath(t, "UDP", serverAddr, pubkey)
	tunnel := p.newTunnel(t)
	var opened atomic.Int32
	tunnel.Resolver = client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
		opened.Add(1)
		return p.resolver.PacketConn(ctx)
	}}
	tunnel.Logger = slog.New(slog.NewTextHandler(closingWriter{func() { tunnel.Reset() }}, nil))
	echoWithin(t, mustDial(t, tunnel), 20*time.Second)
	waitFor(t, "a new connection", func() bool { return opened.Load() == 2 })
}

// The network changes twice before there is a session. The second call of Reset comes soon
// after the first one, but it is not lost.
func TestResetTwiceWithoutSession(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newServer(t, echoServer)
	tunnel := newPath(t, "TCP", serverAddr, pubkey).newTunnel(t)
	var works atomic.Bool
	hanging := make(chan struct{}, 10)
	tunnel.Resolver.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if !works.Load() {
			hanging <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	states := recordStates(tunnel)
	go tunnel.Serve(t.Context(), newMemoryListener())
	<-hanging
	tunnel.Reset() // there is no other network yet
	<-hanging
	works.Store(true)
	begin := time.Now()
	tunnel.Reset()
	waitFor(t, "a session", func() bool { return states.count(client.StateConnected) == 1 })
	if d := time.Since(begin); d > 15*time.Second { // without the second one, 30 s
		t.Errorf("that took %v", d)
	}
}

// Reset does nothing to the session of the old steps.
func TestResetWithOldSteps(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newServer(t, echoServer)
	tunnel, network := newPath(t, "TCP", serverAddr, pubkey).newTunnel(t), newNetwork()
	tunnel.Resolver.DialContext = network.dial
	stream := connectTunnel(t, tunnel)
	echoWithin(t, stream, 20*time.Second)
	tunnel.Reset()
	time.Sleep(200 * time.Millisecond)
	echoWithin(t, stream, 20*time.Second)
	if n := network.opened.Load(); n != 1 {
		t.Errorf("%d connections to the resolver", n)
	}
}

// refusingResolver is a DoH resolver that can ask for a pause.
type refusingResolver struct {
	resolver client.Resolver
	refuse   atomic.Bool
	requests atomic.Int32
}

func newRefusingResolver(t *testing.T, serverAddr string, pause time.Duration) *refusingResolver {
	t.Helper()
	r, resolver := new(refusingResolver), &resolverServer{serverAddr: serverAddr}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.requests.Add(1)
		if r.refuse.Load() {
			w.Header().Set("Retry-After", fmt.Sprint(int(pause.Seconds())))
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		resolver.serveHTTP(w, req)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	r.resolver = client.Resolver{ResolverType: client.ResolverTypeDOH, ResolverAddr: srv.URL + "/dns-query"}
	return r
}

// beginPause waits until the resolver has asked for a pause and requests that were under way
// have ended. After that, it would answer again.
func (r *refusingResolver) beginPause(t *testing.T, use func()) (began time.Time) {
	t.Helper()
	r.requests.Store(0)
	r.refuse.Store(true)
	use()
	waitFor(t, "a request", func() bool { return r.requests.Load() > 0 })
	began = time.Now()
	time.Sleep(200 * time.Millisecond)
	r.refuse.Store(false)
	r.requests.Store(0)
	return began
}

// If a DoH resolver has asked for a pause, Reset is no way around it, with a session or
// without. Another resolver has nothing to do with it.
func TestResetKeepsPause(t *testing.T) {
	trustTestServers(t)
	const pause = 5 * time.Second
	serverAddr, pubkey := newServer(t, echoServer)
	keeps := func(t *testing.T, tunnel *client.Tunnel, r *refusingResolver, began time.Time) {
		t.Helper()
		for time.Since(began) < pause-500*time.Millisecond {
			tunnel.Reset()
			time.Sleep(100 * time.Millisecond)
			if n := r.requests.Load(); n > 0 && time.Since(began) < pause-500*time.Millisecond {
				t.Fatalf("%d requests %v after the beginning of the pause", n, time.Since(began))
			}
		}
	}
	t.Run("session", func(t *testing.T) {
		t.Parallel()
		r := newRefusingResolver(t, serverAddr, pause)
		tunnel := (&path{pubkey: pubkey, resolver: r.resolver}).newTunnel(t)
		states := recordStates(tunnel)
		conn := mustDial(t, tunnel)
		echoWithin(t, conn, 20*time.Second)
		keeps(t, tunnel, r, r.beginPause(t, func() { conn.Write([]byte("x")) }))
		conn.SetReadDeadline(time.Now().Add(20 * time.Second))
		if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
			t.Errorf("after the pause: %v", err)
		}
		onlyFirstSession(t, states)
	})
	t.Run("no session", func(t *testing.T) {
		t.Parallel()
		r := newRefusingResolver(t, serverAddr, pause)
		tunnel := (&path{pubkey: pubkey, resolver: r.resolver}).newTunnel(t)
		tunnel.HandshakeTimeout = time.Second
		states := recordStates(tunnel)
		began := r.beginPause(t, func() { go tunnel.Serve(t.Context(), newMemoryListener()) })
		keeps(t, tunnel, r, began)
		waitFor(t, "a session", func() bool { return states.count(client.StateConnected) == 1 })
	})
	t.Run("another resolver", func(t *testing.T) {
		t.Parallel()
		first, second := newRefusingResolver(t, serverAddr, 30*time.Second), newRefusingResolver(t, serverAddr, 0)
		var current atomic.Pointer[refusingResolver]
		current.Store(first)
		tunnel := (&path{pubkey: pubkey}).newTunnel(t)
		tunnel.Resolver = client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
			return current.Load().resolver.PacketConn(ctx)
		}}
		conn := mustDial(t, tunnel)
		echoWithin(t, conn, 20*time.Second)
		first.beginPause(t, func() { conn.Write([]byte("x")) })
		current.Store(second)
		tunnel.Reset()
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
			t.Errorf("with another resolver: %v", err)
		}
	})
}

// With Resolver.Open, the program opens the new connection. The context of the old one lasts
// until that is closed.
func TestResetWithOpen(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newServer(t, echoServer)
	p := newPath(t, "UDP", serverAddr, pubkey)
	inner := p.resolver
	type opened struct {
		ctx    context.Context
		closed chan struct{}
		early  bool // whether ctx had ended before
	}
	var mu sync.Mutex
	var all []*opened
	for _, name := range []string{"Connect", "NewUDPPacketConn"} {
		t.Run(name, func(t *testing.T) {
			all = nil
			tunnel := p.newTunnel(t)
			tunnel.Resolver = client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
				if name == "NewUDPPacketConn" {
					addr, err := net.ResolveUDPAddr("udp", inner.ResolverAddr)
					if err != nil {
						return nil, err
					}
					conn, _, err := client.NewUDPPacketConn(addr, nil, 10, time.Second, true, 100, "")
					return conn, err
				}
				conn, err := inner.PacketConn(ctx)
				if err != nil {
					return nil, err
				}
				o := &opened{ctx: ctx, closed: make(chan struct{})}
				mu.Lock()
				all = append(all, o)
				mu.Unlock()
				return noticingConn{conn, sync.OnceFunc(func() {
					o.early = ctx.Err() != nil
					close(o.closed)
				})}, nil
			}}
			states := recordStates(tunnel)
			conn := mustDial(t, tunnel)
			echoWithin(t, conn, 20*time.Second)
			tunnel.Reset()
			echoWithin(t, conn, 20*time.Second)
			if name == "Connect" {
				mu.Lock()
				first := all[0]
				mu.Unlock()
				select {
				case <-first.closed:
					t.Error("the old connection is closed at once: late answers are lost")
				case <-time.After(time.Second):
				}
				select {
				case <-first.closed:
					if first.early {
						t.Error("the context ended before the connection")
					}
					select {
					case <-first.ctx.Done():
					case <-time.After(20 * time.Second):
						t.Error("the context goes on without its connection")
					}
				case <-time.After(20 * time.Second):
					t.Error("the old connection stays open")
				}
				echoWithin(t, conn, 20*time.Second)
				mu.Lock()
				if len(all) != 2 || all[1].ctx.Err() != nil {
					t.Errorf("Open was called %d times", len(all))
				}
				mu.Unlock()
			}
			onlyFirstSession(t, states)
		})
	}
}

// A session goes on while the program opens the next connection, even if the old one has
// failed for good, some attempts fail and others hang.
func TestResetWithTroubledOpen(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newServer(t, echoServer)
	p := newPath(t, "UDP", serverAddr, pubkey)
	inner := p.resolver
	var calls, hanging atomic.Int32
	var mode atomic.Pointer[string]
	set := func(m string) { mode.Store(&m) }
	set("works")
	broken := make(chan struct{})
	tunnel := p.newTunnel(t)
	tunnel.Resolver = client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
		n := calls.Add(1)
		switch *mode.Load() {
		case "fails":
			return nil, errors.New("not yet")
		case "hangs":
			hanging.Add(1)
			defer hanging.Add(-1)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		conn, err := inner.PacketConn(ctx)
		if err == nil && n == 1 {
			conn = breakableConn{conn, broken}
		}
		return conn, err
	}}
	states := recordStates(tunnel)
	conn := mustDial(t, tunnel)
	echoWithin(t, conn, 20*time.Second)

	set("fails")
	tunnel.Reset()
	waitFor(t, "Open", func() bool { return calls.Load() > 1 })
	close(broken)
	waitFor(t, "more attempts", func() bool { return calls.Load() > 3 })
	set("works")
	echoWithin(t, conn, 20*time.Second)

	time.Sleep(time.Second)
	set("hangs")
	for begin := time.Now(); time.Since(begin) < 8*time.Second; time.Sleep(50 * time.Millisecond) {
		tunnel.Reset()
		if hanging.Load() > 3 { // the oldest one is about to end
			time.Sleep(500 * time.Millisecond)
			if n := hanging.Load(); n > 3 {
				t.Fatalf("%d attempts at the same time", n)
			}
		}
	}
	echoWithin(t, conn, 20*time.Second) // still over the connection from before
	set("works")
	tunnel.Reset()
	waitFor(t, "the end of the old attempts", func() bool { return hanging.Load() == 0 })
	echoWithin(t, conn, 20*time.Second)
	onlyFirstSession(t, states)
}

// The answers to the last Reset say nothing about the next one: neither do they end its attempts,
// nor has the server forgotten the session because they are not for it.
func TestResetTwice(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newServer(t, echoServer)
	p := newPath(t, "UDP", serverAddr, pubkey)
	inner := p.resolver
	var calls atomic.Int32
	tunnel := p.newTunnel(t)
	tunnel.Resolver = client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
		if calls.Add(1) == 3 {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return inner.PacketConn(ctx)
	}}
	states := recordStates(tunnel)
	echoWithin(t, mustDial(t, tunnel), 20*time.Second)
	p.delay.Store(int64(1200 * time.Millisecond)) // the answer comes after the second call
	tunnel.Reset()
	waitFor(t, "the first replacement", func() bool { return calls.Load() == 2 })
	tunnel.Reset()
	waitFor(t, "the second one, which hangs", func() bool { return calls.Load() == 3 })
	for begin := time.Now(); calls.Load() == 3; time.Sleep(10 * time.Millisecond) {
		if time.Since(begin) > 10*time.Second {
			t.Fatal("no further attempt")
		}
	}
	onlyFirstSession(t, states)
}

// breakableConn fails for good when broken is closed.
type breakableConn struct {
	net.PacketConn
	broken chan struct{}
}

func (c breakableConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	select {
	case <-c.broken:
		return 0, nil, errors.New("broken")
	default:
		return n, addr, err
	}
}

func (c breakableConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-c.broken:
		return 0, errors.New("broken")
	default:
		return c.PacketConn.WriteTo(p, addr)
	}
}

// A session that would end soon gets some time for the new connection.
func TestResetGivesTime(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newServer(t, echoServer)
	p := newPath(t, "UDP", serverAddr, pubkey)
	tunnel := p.newTunnel(t)
	tunnel.IdleTimeout = 4 * time.Second // so it ends after 6 s
	states := recordStates(tunnel)
	conn := mustDial(t, tunnel)
	echoWithin(t, conn, 20*time.Second)
	p.silent.Store(true)
	time.Sleep(4500 * time.Millisecond)
	tunnel.Reset()
	time.Sleep(3 * time.Second)
	p.silent.Store(false)
	echoWithin(t, conn, 20*time.Second)
	onlyFirstSession(t, states)
}

// What was sent while the connection was dead goes on at once after Reset. KCP alone would
// wait longer after each attempt.
func TestResetSendsAgain(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newServer(t, echoServer)
	var quick atomic.Int32
	var tunnels sync.WaitGroup
	for range 3 {
		tunnel, network := newPath(t, "TCP", serverAddr, pubkey).newTunnel(t), newNetwork()
		tunnel.Resolver.DialContext = network.dial
		tunnel.KeepAlive = 8 * time.Second // its packets would help
		conn := mustDial(t, tunnel)
		echoWithin(t, conn, 20*time.Second)
		tunnels.Go(func() {
			network.change()
			conn.Write([]byte("x"))
			time.Sleep(3 * time.Second) // KCP tries again 0.6 seconds after that
			begin := time.Now()
			tunnel.Reset()
			if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
				t.Error(err)
			}
			t.Logf("after %v", time.Since(begin))
			if time.Since(begin) < 150*time.Millisecond {
				quick.Add(1)
			}
		})
	}
	tunnels.Wait()
	if n := quick.Load(); n < 2 {
		t.Errorf("only %d of 3 were quick", n)
	}
}

// After Reset, a UDPPacketConn of the program still ignores forged answers.
func TestResetWithForgedAnswers(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newServer(t, echoServer)
	resolver, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resolver.Close() })
	go func() {
		for {
			query := make([]byte, 4096)
			n, addr, err := resolver.ReadFrom(query)
			if err != nil {
				return
			}
			go func() {
				forged := bytes.Clone(query[:n])
				forged[2] |= 0x80 // an answer without a record
				resolver.WriteTo(forged, addr)
				server, err := net.Dial("udp", serverAddr)
				if err != nil {
					return
				}
				defer server.Close()
				server.Write(query[:n])
				server.SetReadDeadline(time.Now().Add(5 * time.Second))
				answer := make([]byte, 4096)
				if n, err := server.Read(answer); err == nil {
					resolver.WriteTo(answer[:n], addr)
				}
			}()
		}
	}()
	tunnel := (&path{pubkey: pubkey}).newTunnel(t)
	tunnel.Resolver = client.Resolver{Open: func(context.Context) (net.PacketConn, error) {
		conn, _, err := client.NewUDPPacketConn(resolver.LocalAddr(), nil, 10, time.Second, true, 100, "")
		return conn, err
	}}
	conn := mustDial(t, tunnel)
	echoWithin(t, conn, 20*time.Second)
	tunnel.Reset()
	time.Sleep(3500 * time.Millisecond) // until the old connection is closed
	echoWithin(t, conn, 5*time.Second)
}

type noticingConn struct {
	net.PacketConn
	closed func()
}

func (c noticingConn) Close() error { c.closed(); return c.PacketConn.Close() }

// Serve and ListenAndServe know Reset as well.
func TestResetServe(t *testing.T) {
	trustTestServers(t)
	serverAddr, pubkey := newServer(t, echoServer)
	for _, name := range []string{"Serve", "ListenAndServe"} {
		t.Run(name, func(t *testing.T) {
			tunnel, network := newPath(t, "DoT", serverAddr, pubkey).newTunnel(t), newNetwork()
			tunnel.Resolver.DialContext = network.dial
			addr := freeAddr(t)
			if name == "Serve" {
				ln, err := net.Listen("tcp", addr)
				if err != nil {
					t.Fatal(err)
				}
				go tunnel.Serve(context.Background(), ln)
			} else {
				go tunnel.ListenAndServe(addr)
			}
			conn := dialLocal(t, "tcp", addr)
			echoWithin(t, conn, 20*time.Second)
			network.change()
			tunnel.Reset()
			echoWithin(t, conn, 4*time.Second)
		})
	}
}
