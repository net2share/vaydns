package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

// These tests are about outages that are longer than the time after which a session ends otherwise.

// patientPath returns a path to a server that gives up a session after 2 seconds, or after 12 with an open stream, and a tunnel with
// the same times.
func patientPath(t *testing.T, kind string) (p *path, tunnel *client.Tunnel, serverAddr string) {
	t.Helper()
	serverAddr, pubkey := newServerWithTimeout(t, time.Second, echoServer)
	p = newPath(t, kind, serverAddr, pubkey)
	tunnel = p.newTunnel(t)
	quickOutages(tunnel)
	return p, tunnel, serverAddr
}

// An open connection goes on after a long outage. Meanwhile, the program learns again and again that the tunnel does not work, as if
// attempts to connect failed, and in the end that it works.
func TestLongOutage(t *testing.T) {
	trustTestServers(t)
	for _, kind := range []string{"UDP", "TCP", "DoT", "DoH"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel() // most of the time, it waits
			p, tunnel, _ := patientPath(t, kind)
			s := recordStates(tunnel)
			conn := mustDial(t, tunnel)
			echoWorks(t, conn)
			began := time.Now()
			p.silent.Store(true)
			time.Sleep(6 * time.Second)
			got := s.all()
			for _, state := range got[1:] {
				var silent *client.SilentError
				var failed *client.ConnectError
				if !errors.As(state.err, &silent) || !errors.As(state.err, &failed) || !errors.Is(state.err, os.ErrDeadlineExceeded) {
					t.Fatalf("the error is %v", state.err)
				}
				// The last answer came when the silence began, and the session ends 12 seconds later.
				if silent.Since.Sub(began).Abs() > time.Second || silent.Until.Sub(began.Add(12*time.Second)).Abs() > 1500*time.Millisecond {
					t.Errorf("silent since %v, until %v, but it began at %v", silent.Since, silent.Until, began)
				}
				if failed.Answers != 0 || failed.Acknowledged {
					t.Errorf("answers from before the silence are in the error: %+v", failed)
				}
			}
			if len(got) < 3 || len(got) > 7 || got[0].state != client.StateConnected ||
				slices.ContainsFunc(got[1:], func(s state) bool { return s.state != client.StateDisconnected || s.err == nil }) {
				t.Errorf("states in the outage: %v", got)
			}
			p.silent.Store(false)
			echoWithin(t, conn, 10*time.Second)
			waitFor(t, "the end of the outage", func() bool { return s.count(client.StateConnected) == 2 })
			if last := s.all()[len(s.all())-1]; last.state != client.StateConnected || last.err != nil {
				t.Errorf("the last state is %v", last)
			}
		})
	}
}

// A program that takes another resolver after errors can do so during an outage, and its connections go on there.
func TestOtherResolverInOutage(t *testing.T) {
	t.Parallel()
	first, tunnel, serverAddr := patientPath(t, "UDP")
	second := &path{}
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	go second.relay(conn, serverAddr)
	resolvers := []client.Resolver{first.resolver, {ResolverType: client.ResolverTypeUDP, ResolverAddr: conn.LocalAddr().String(), UDPWorkers: 20}}
	var current atomic.Int64
	tunnel.Resolver = client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
		return resolvers[current.Load()].PacketConn(ctx)
	}}
	tunnel.OnState = func(_ client.State, err error) {
		if err != nil {
			current.Store(1)
		}
	}
	stream := mustDial(t, tunnel)
	echoWorks(t, stream)
	if second.queries.Load() > 0 {
		t.Error("the second resolver is in use from the start")
	}
	first.silent.Store(true) // for ever
	echoWithin(t, stream, 11*time.Second)
	if second.queries.Load() == 0 {
		t.Error("the second resolver is not in use")
	}
}

// Without an open connection, the server ends a session as soon as before. One that a program opens in the outage is not tied to the
// lost session: it waits for the next one.
func TestNewConnectionInOutage(t *testing.T) {
	t.Parallel()
	p, tunnel, _ := patientPath(t, "UDP")
	s := recordStates(tunnel)
	addr := serveLocal(t, tunnel)
	waitFor(t, "a session", func() bool { return s.count(client.StateConnected) == 1 })
	p.silent.Store(true)
	waitFor(t, "the silence", func() bool { return s.count(client.StateDisconnected) > 0 }) // the server has ended the session, too
	time.Sleep(time.Second)
	conn := dialLocal(t, "tcp", addr)
	if _, err := conn.Write([]byte("early")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	p.silent.Store(false)
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	got := make([]byte, len("early"))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "early" {
		t.Errorf("got %q, %v", got, err)
	}
}

// While somebody browses, connections open and close all the time. If none is open on the server when the outage begins, but one was a moment
// before, the session goes on, and so does a connection that has just been opened, and that the server does not know yet.
func TestConnectionAtStartOfOutage(t *testing.T) {
	t.Parallel()
	p, tunnel, _ := patientPath(t, "UDP")
	s := recordStates(tunnel)
	first := mustDial(t, tunnel)
	echoWorks(t, first)
	first.Close()
	time.Sleep(500 * time.Millisecond) // until the server knows
	p.silent.Store(true)
	second := mustDial(t, tunnel)
	time.Sleep(6 * time.Second) // without the first one, the server would end the session after 2
	p.silent.Store(false)
	echoWithin(t, second, 10*time.Second)
	for _, state := range s.all() {
		var silent *client.SilentError
		if state.state == client.StateDisconnected && !errors.As(state.err, &silent) {
			t.Errorf("the session has ended: %v", state.err)
		}
	}
}

// When the server was started again, or has given up the session, it says so. Then the client does not wait any longer, also after an
// outage.
func TestRestartInOutage(t *testing.T) {
	t.Parallel()
	p, tunnel, _ := patientPath(t, "UDP")
	conn := mustDial(t, tunnel)
	echoWorks(t, conn)
	p.silent.Store(true)
	time.Sleep(3 * time.Second)
	other, _ := newServerWithTimeout(t, time.Second, echoServer) // it has another key, which does not matter for this
	p.other.Store(&other)
	start := time.Now()
	p.silent.Store(false)
	conn.SetReadDeadline(start.Add(20 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Error("the connection goes on with another server")
	}
	if d := time.Since(start); d > 6*time.Second {
		t.Errorf("the client noticed it only after %v", d)
	}
}

// Dial waits for a sign of life, but not longer than OpenStreamTimeout, so that a program can try another way.
func TestDialInOutage(t *testing.T) {
	t.Parallel()
	p, tunnel, _ := patientPath(t, "UDP")
	tunnel.OpenStreamTimeout = 2 * time.Second
	open := mustDial(t, tunnel)
	echoWorks(t, open)
	p.silent.Store(true)
	time.Sleep(1500 * time.Millisecond) // longer than it is usual
	start := time.Now()
	if _, err := tunnel.Dial(t.Context()); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the error is %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("only after %v", d)
	}
	p.silent.Store(false)
	echoWithin(t, open, 10*time.Second) // the session is still there
}

// In an outage, the connections of programs wait until it is over, also longer than OpenStreamTimeout. If a program gives up before it has
// sent a request, here after the greeting of SOCKS 5, its connection does not reach the server.
func TestLocalConnectionInOutage(t *testing.T) {
	t.Parallel()
	const greeting = "\x05\x01\x00"
	var useless atomic.Bool
	serverAddr, pubkey := newServerWithTimeout(t, time.Second, func(conn net.Conn) {
		buf := make([]byte, 100)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			if string(buf[:n]) == greeting {
				useless.Store(true)
			}
			conn.Write(buf[:n])
		}
	})
	p := newPath(t, "UDP", serverAddr, pubkey)
	tunnel := p.newTunnel(t)
	quickOutages(tunnel)
	tunnel.IdleTimeout, tunnel.OpenStreamTimeout = 2*time.Second, 2*time.Second // it reports the silence after 4 seconds
	// About single connections: with many programs, there would be hundreds in an outage.
	var warnings atomic.Int64
	tunnel.Logger = slog.New(slog.NewTextHandler(writerFunc(func(p []byte) (int, error) {
		if bytes.Contains(p, []byte("cannot forward")) {
			warnings.Add(1)
		}
		return len(p), nil
	}), nil))
	addr := serveLocal(t, tunnel)
	write := func(text string) net.Conn {
		conn := dialLocal(t, "tcp", addr)
		if _, err := conn.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	open := dialLocal(t, "tcp", addr)
	echoWorks(t, open)
	p.silent.Store(true)
	time.Sleep(1500 * time.Millisecond) // the client only suspects something
	waiting := map[string]net.Conn{"early": write("early")}
	time.Sleep(3 * time.Second)
	waiting["late"] = write("late")
	givenUp := write(greeting)
	time.Sleep(200 * time.Millisecond)
	givenUp.Close()
	time.Sleep(2500 * time.Millisecond)
	p.silent.Store(false)
	for text, conn := range waiting {
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		got := make([]byte, len(text))
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != text {
			t.Errorf("got %q instead of %q, %v", got, text, err)
		}
		echoWithin(t, conn, 10*time.Second)
	}
	echoWithin(t, open, 10*time.Second) // the session is still there
	if useless.Load() {
		t.Error("the server gets what a program has given up")
	}
	if n := warnings.Load(); n > 0 {
		t.Errorf("%d warnings about connections that only wait", n)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// A program can also give the tunnel other resolvers during an outage. Its connections go on there.
func TestSetResolversInOutage(t *testing.T) {
	t.Parallel()
	first, tunnel, serverAddr := patientPath(t, "UDP")
	second := newPath(t, "UDP", serverAddr, first.pubkey)
	s := recordStates(tunnel)
	stream := mustDial(t, tunnel)
	echoWorks(t, stream)
	first.silent.Store(true) // for ever
	waitFor(t, "the silence", func() bool { return s.count(client.StateDisconnected) > 0 })
	start := time.Now()
	if err := tunnel.SetResolvers([]client.Resolver{second.resolver}); err != nil {
		t.Fatal(err)
	}
	echoWithin(t, stream, 8*time.Second)
	t.Logf("the connection goes on after %v", time.Since(start))
	if s.failures() > 0 {
		t.Errorf("the session is lost: %v", s.all())
	}
}

// If the server was started again in an outage, the client connects again by itself after Reset, also if the outage goes on for so long
// that it connects to the resolver because of that. Without Reset, the next call of Dial does that.
func TestResetBeforeSilence(t *testing.T) {
	for _, reset := range []bool{true, false} {
		t.Run(strconv.FormatBool(reset), func(t *testing.T) {
			t.Parallel()
			privkey, pubkey := newKey(t)
			p := newPath(t, "UDP", startServerWith(t, privkey, time.Second, echoServer), pubkey)
			tunnel := p.newTunnel(t)
			quickOutages(tunnel)
			s := recordStates(tunnel)
			echoWorks(t, mustDial(t, tunnel))
			p.silent.Store(true)
			time.Sleep(time.Second)
			if reset {
				tunnel.Reset()
			}
			waitFor(t, "the silence", func() bool { return s.count(client.StateDisconnected) > 0 })
			other := startServerWith(t, privkey, time.Second, echoServer)
			p.other.Store(&other)
			p.silent.Store(false)
			waitFor(t, "the end of the session", func() bool { return s.failures() > 0 })
			if reset {
				waitFor(t, "a new session", func() bool { return s.count(client.StateConnected) == 2 })
			} else if time.Sleep(time.Second); s.count(client.StateConnected) > 1 {
				t.Error("the client has connected again although nobody uses the tunnel")
			}
		})
	}
}

// When Serve ends in an outage, there is no session any more, and nothing waits.
func TestServeEndsInOutage(t *testing.T) {
	t.Parallel()
	p, tunnel, _ := patientPath(t, "UDP")
	s := recordStates(tunnel)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ended := make(chan error, 1)
	go func() { ended <- tunnel.Serve(ctx, ln) }()
	waitFor(t, "a session", func() bool { return s.count(client.StateConnected) == 1 })
	p.silent.Store(true)
	waitFor(t, "the silence", func() bool { return s.count(client.StateDisconnected) > 0 })
	cancel()
	<-ended
	time.Sleep(100 * time.Millisecond) // OnState has a goroutine of its own
	got := s.all()
	if last := got[len(got)-1]; last.state != client.StateDisconnected || !errors.Is(last.err, context.Canceled) || s.failures() != 1 {
		t.Errorf("the states are %v", got)
	}
}

// Reset works in an outage as at any other time: at once, and calls within a second count as one. The connections that the client
// opens by itself in a silence do not count.
func TestResetInOutage(t *testing.T) {
	t.Parallel()
	first, tunnel, serverAddr := patientPath(t, "UDP")
	second := &path{}
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	go second.relay(conn, serverAddr)
	resolvers := []client.Resolver{first.resolver, {ResolverType: client.ResolverTypeUDP, ResolverAddr: conn.LocalAddr().String(), UDPWorkers: 20}}
	var current, opened atomic.Int64
	tunnel.Resolver = client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
		opened.Add(1)
		return resolvers[current.Load()].PacketConn(ctx)
	}}
	s := recordStates(tunnel)
	stream := mustDial(t, tunnel)
	echoWorks(t, stream)
	tunnel.Reset() // so that there is a time from which on the next call counts
	waitFor(t, "a connection because of Reset", func() bool { return opened.Load() == 2 })
	echoWorks(t, stream)
	first.silent.Store(true) // for ever
	waitFor(t, "the silence", func() bool { return s.count(client.StateDisconnected) > 0 })
	waitFor(t, "a connection because of it", func() bool { return opened.Load() == 3 })
	for range 5 {
		tunnel.Reset()
	}
	time.Sleep(500 * time.Millisecond)
	if n := opened.Load(); n != 4 {
		t.Errorf("%d new connections to the resolver after 5 calls of Reset at once, expected 1", n-3)
	}
	current.Store(1)
	start := time.Now()
	tunnel.Reset()
	echoWithin(t, stream, 5*time.Second)
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("the connection goes on over the other resolver only after %v", d)
	}
}

// Of two tunnels, one can be silent, and both stay on the server.
func TestTwoTunnelsOneSilent(t *testing.T) {
	t.Parallel()
	silent, first, serverAddr := patientPath(t, "UDP")
	p := newPath(t, "UDP", serverAddr, silent.pubkey)
	second := p.newTunnel(t)
	quickOutages(second)
	a, b := mustDial(t, first), mustDial(t, second)
	echoWorks(t, a)
	silent.silent.Store(true)
	for start := time.Now(); time.Since(start) < 6*time.Second; time.Sleep(100 * time.Millisecond) {
		echoWithin(t, b, 10*time.Second)
	}
	silent.silent.Store(false)
	echoWithin(t, a, 10*time.Second)
	echoWithin(t, b, 10*time.Second)
}

// Reset, and a silence, make the client ask for its session. When the server has answered, that ends: a tunnel that nobody uses sends
// as little as before.
func TestQuestionsEnd(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newEchoServer(t)
	var paths [2]*path
	for i := range paths {
		paths[i] = newPath(t, "UDP", serverAddr, pubkey)
		tunnel := paths[i].newTunnel(t)
		echoWorks(t, mustDial(t, tunnel))
		if i == 1 {
			tunnel.Reset()
		}
	}
	time.Sleep(5 * time.Second)
	usual, before := paths[0].queries.Load(), paths[1].queries.Load()
	time.Sleep(16 * time.Second) // it would ask 8 times
	usual, after := paths[0].queries.Load()-usual, paths[1].queries.Load()-before
	if after > usual+4 {
		t.Errorf("%d queries after Reset, and %d without it", after, usual)
	}
}

// With -max-silent-memory none, or when the server has used up its memory, it ends a session with an open connection as soon as any other, and
// says so when the client is back.
func TestNoSilentMemory(t *testing.T) {
	for _, test := range []struct {
		name, flag string
		env        []string
	}{{"none", "none", nil}, {"little memory", "auto", []string{"GOMEMLIMIT=1MiB"}}} {
		t.Run(test.name, func(t *testing.T) { noSilentMemory(t, test.flag, test.env) })
	}
}

func noSilentMemory(t *testing.T, flag string, env []string) {
	t.Parallel()
	upstream, upstreamAddr := listenUpstream(t)
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			go echoServer(conn)
		}
	}()
	privkey, pubkey := newKey(t)
	serverAddr := "127.0.0.1:" + freePort(t)
	cmd := exec.Command(os.Args[0], "-udp", serverAddr, "-tcp", "none", "-domain", "t.example.com", "-privkey", hex.EncodeToString(privkey),
		"-upstream", upstreamAddr, "-idle-timeout", "1s", "-keepalive", "200ms", "-max-silent-memory", flag)
	cmd.Env = append(append(os.Environ(), runServer+"=1"), env...)
	cmd.Stderr = &testOutput{w: t.Output()}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	p := newPath(t, "UDP", serverAddr, pubkey)
	tunnel := p.newTunnel(t)
	quickOutages(tunnel)
	conn := mustDial(t, tunnel)
	echoWorks(t, conn)
	p.silent.Store(true)
	time.Sleep(4 * time.Second)
	p.silent.Store(false)
	if err := echo(conn); err == nil {
		t.Error("the connection goes on")
	}
}

// The server keeps what waits for a client in an outage for as long as its session, and no longer.
func TestServerQueuesInOutage(t *testing.T) {
	for _, waits := range []bool{true, false} {
		t.Run(fmt.Sprintf("session waits %v", waits), func(t *testing.T) {
			t.Parallel()
			upstream, upstreamAddr := listenUpstream(t)
			go func() {
				if c, err := upstream.Accept(); err == nil {
					defer c.Close()
					c.Read(make([]byte, 1)) // or Windows throws the data away when this closes
					c.Write(make([]byte, 20_000_000))
					<-t.Context().Done()
				}
			}()
			privkey, pubkey := newKey(t)
			dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			table := make(chan *sessionTable, 1)
			goRun(t, dnsConn, func() {
				run(privkey, oneDomain(mustParseNames(t, "t.example.com")[0]), upstreamAddr, dnsConn, nil, nil, time.Second, 200*time.Millisecond, 512, 256, "", turbotunnel.WireConfig{}, func(s *sessionTable) {
					if !waits {
						s.maxSilentMemory = 0
					}
					table <- s
				})
			})
			sessions := <-table
			p := newPath(t, "UDP", dnsConn.LocalAddr().String(), pubkey)
			conn := mustDial(t, p.newTunnel(t))
			conn.Write([]byte("x"))
			if _, err := io.ReadFull(conn, make([]byte, 100_000)); err != nil {
				t.Fatal(err)
			}
			var id turbotunnel.ClientID
			sessions.mu.Lock()
			for id = range sessions.established {
			}
			sessions.mu.Unlock()
			p.silent.Store(true)
			if waits {
				time.Sleep(8 * time.Second) // of 12
			} else { // what waits is gone at once, because sessions also end when the memory is needed
				waitFor(t, "the end of the session", func() bool {
					sessions.mu.Lock()
					defer sessions.mu.Unlock()
					return sessions.established[id] == nil
				})
				time.Sleep(200 * time.Millisecond)
			}
			if n := sessions.queued(id); n > 0 != waits {
				t.Errorf("%d packets wait for the client", n)
			}
		})
	}
}

// An unused queue goes after twice the idle timeout. In an outage, the server asks for the one of a client that has not got all data more often
// than that, for as long as the session waits, and not for those of others.
func TestQueueOfSilentSession(t *testing.T) {
	const outage = 2 * time.Minute // for which the session waits with each of these idle timeouts
	for _, test := range []struct {
		name          string
		hasData, back bool
		others        int           // sessions
		idleTimeout   time.Duration // after twice that, it asks for the first time
		to            time.Duration // the last time
	}{
		{"with data", true, false, maxKept - 1, 10 * time.Second, outage},
		{"without data", false, false, 0, 10 * time.Second, 20 * time.Second}, // it looks how much memory the session holds
		{"client comes back", true, true, 0, 10 * time.Second, outage / 2},
		{"too many sessions", true, false, maxKept, 10 * time.Second, 20 * time.Second},
		{"with a longer idle timeout", true, false, 0, 25 * time.Second, outage},
	} {
		t.Run(test.name, func(t *testing.T) {
			addr := sessionAddr{"client", 7}
			conn := newTestSession(t, addr)
			synctest.Test(t, func(t *testing.T) {
				c := sessionPacketConn{turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, ""), newSessionTable(test.idleTimeout)}
				defer c.Close()
				var start, ended time.Time
				var asked []time.Duration
				c.sessions.queued = func(turbotunnel.ClientID) int {
					asked = append(asked, time.Since(start))
					return 0
				}
				c.sessions.add(conn)
				if err := c.sessions.accept(conn); err != nil {
					t.Fatal(err)
				}
				c.sessions.serve(conn, closing{openStreams(1), func() { c.sessions.remove(conn); ended = time.Now() }})
				c.sessions.establish(conn)
				p := kcpSegment(7, kcp.IKCP_CMD_PUSH, 0, 0, 100)
				c.WriteTo(p, addr)
				c.sessions.leaves(p, addr.clientID, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1)})
				if !test.hasData {
					c.QueueIncoming(kcpSegment(7, kcp.IKCP_CMD_ACK, 0, 1, 0), addr)
					c.ReadFrom(make([]byte, 1000))
				}
				for i := range test.others {
					c.sessions.open[sessionAddr{"other", uint32(i)}] = nil
				}
				start = time.Now()
				c.sessions.wait(conn, true)
				if test.back {
					time.Sleep(outage/2 + time.Second)
					c.sessions.wait(conn, false) // data has arrived
				}
				time.Sleep(outage + time.Second)
				synctest.Wait()
				if !test.back && ended.Sub(start) != outage {
					t.Errorf("the session ends after %v", ended.Sub(start))
				}
				if len(asked) == 0 || asked[0] != 2*test.idleTimeout || asked[len(asked)-1] > test.to || test.to-asked[len(asked)-1] >= 2*test.idleTimeout {
					t.Fatalf("the server has asked at %v, expected from %v to %v", asked, 2*test.idleTimeout, test.to)
				}
				for i := range asked[1:] {
					if asked[i+1]-asked[i] >= 2*test.idleTimeout {
						t.Errorf("the server has asked at %v", asked)
					}
				}
			})
		})
	}
}

// Many other clients can push out the queues of silent ones. Then what KCP repeats in the outage waits for them again, and a download goes on
// as soon as its client is back.
func TestPushedOutInOutage(t *testing.T) {
	t.Parallel()
	upstream, upstreamAddr := listenUpstream(t)
	go func() {
		for {
			c, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.Read(make([]byte, 1)) // or Windows throws the data away when this closes
				c.Write(make([]byte, 20_000_000))
				<-t.Context().Done()
			}()
		}
	}()
	privkey, pubkey := newKey(t)
	dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	table := make(chan *sessionTable, 1)
	goRun(t, dnsConn, func() {
		run(privkey, oneDomain(mustParseNames(t, "t.example.com")[0]), upstreamAddr, dnsConn, nil, nil, 3*time.Second, 600*time.Millisecond, 512, 256, "", turbotunnel.WireConfig{}, func(s *sessionTable) { table <- s })
	})
	sessions := <-table
	p := newPath(t, "UDP", dnsConn.LocalAddr().String(), pubkey)
	conns := make([]net.Conn, 8) // not each of them has a packet before its queue
	for i := range conns {
		conns[i] = mustDial(t, p.newTunnel(t))
		conns[i].Write([]byte("x"))
		if _, err := io.ReadFull(conns[i], make([]byte, 50_000)); err != nil {
			t.Fatal(err)
		}
	}
	p.silent.Store(true)
	time.Sleep(time.Second) // until what was on its way counts as lost
	sessions.mu.Lock()
	ids := slices.Collect(maps.Keys(sessions.established))
	sessions.mu.Unlock()
	for i := range 3 * 4096 { // KCP uses some of the queues meanwhile
		sessions.queued(turbotunnel.ClientID(strconv.Itoa(i)))
	}
	empty := 0
	for start := time.Now(); time.Since(start) < 15*time.Second; time.Sleep(50 * time.Millisecond) { // the sessions wait for 36
		empty = 0
		for _, id := range ids {
			if sessions.queued(id) == 0 {
				empty++
			}
		}
		if empty == 0 {
			break
		}
	}
	if len(ids) != len(conns) || empty > 0 {
		t.Fatalf("of %d sessions, %d are left, and nothing waits for %d clients", len(conns), len(ids), empty)
	}
	p.silent.Store(false)
	for _, conn := range conns {
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		if _, err := io.ReadFull(conn, make([]byte, 1_000_000)); err != nil {
			t.Error(err)
		}
	}
}

// In a long silence, a client sends only a few queries: when the server is away, all its clients are silent at the same time. Then an
// upload goes on.
func TestQueriesInSilence(t *testing.T) {
	t.Parallel()
	var uploaded atomic.Int64
	serverAddr, pubkey := newServerWithTimeout(t, time.Second, func(conn net.Conn) {
		for data := make([]byte, 4096); ; {
			n, err := conn.Read(data)
			if uploaded.Add(int64(n)); err != nil {
				return
			}
		}
	})
	p := newPath(t, "UDP", serverAddr, pubkey)
	p.resolver.UDPWorkers = client.DefaultUDPWorkers
	tunnel := p.newTunnel(t)
	quickOutages(tunnel)
	conn := mustDial(t, tunnel)
	go func() {
		for {
			if _, err := conn.Write(make([]byte, 4096)); err != nil {
				return
			}
		}
	}()
	waitFor(t, "the upload", func() bool { return uploaded.Load() > 50_000 })
	p.silent.Store(true)
	time.Sleep(4 * time.Second) // after 2, the silence is a long one, and up to one later, few queries leave
	before := p.queries.Load()
	time.Sleep(3 * time.Second)
	n := p.queries.Load() - before
	if n < 6 || n > 60 { // up to 10 questions a second, and some empty ones with them: about 40; without holding back, it is 400
		t.Errorf("%d queries in 3 seconds without answers", n)
	}
	before = p.queries.Load()
	for start := time.Now(); time.Since(start) < 3*time.Second; time.Sleep(20 * time.Millisecond) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		tunnel.Dial(ctx)
		cancel()
	}
	if n := p.queries.Load() - before; n > 60 {
		t.Errorf("%d queries in 3 seconds in which programs open connections all the time", n)
	}
	arrived := uploaded.Load()
	p.silent.Store(false)
	waitFor(t, "the upload to go on", func() bool { return uploaded.Load() > arrived+50_000 })
}

// After a long silence that the session has survived, opening and closing connections does not wait for anything, and neither does a small
// request, also while an upload goes on.
func TestRequestsAfterSilence(t *testing.T) {
	t.Parallel()
	for _, upload := range []bool{false, true} {
		t.Run(fmt.Sprintf("upload %v", upload), func(t *testing.T) {
			t.Parallel()
			var uploads atomic.Int64
			serverAddr, pubkey := newServer(t, func(conn net.Conn) {
				first := make([]byte, 1)
				if _, err := io.ReadFull(conn, first); err != nil {
					return
				}
				if first[0] == 'u' {
					for data := make([]byte, 4096); ; {
						n, err := conn.Read(data)
						if uploads.Add(int64(n)); err != nil {
							return
						}
					}
				}
				conn.Write(first)
				io.Copy(conn, conn)
			})
			p := newPath(t, "UDP", serverAddr, pubkey)
			p.resolver.UDPWorkers = client.DefaultUDPWorkers
			tunnel := p.newTunnel(t)
			quickOutages(tunnel)
			s := recordStates(tunnel)
			request := func() time.Duration {
				start := time.Now()
				for range 3 {
					conn := mustDial(t, tunnel)
					echoWithin(t, conn, 20*time.Second)
					conn.Close()
				}
				return time.Since(start)
			}
			if upload {
				conn := mustDial(t, tunnel)
				go func() {
					for data := bytes.Repeat([]byte("u"), 4096); ; {
						if _, err := conn.Write(data); err != nil {
							return
						}
					}
				}()
				waitFor(t, "the upload", func() bool { return uploads.Load() > 50_000 })
			}
			before := request()
			p.silent.Store(true)
			time.Sleep(3 * time.Second) // after 2, the silence is a long one
			p.silent.Store(false)
			if after := request(); after > before+time.Second {
				t.Errorf("three requests took %v before the silence, and %v after it", before, after)
			}
			if n := s.failures(); n > 0 {
				t.Errorf("the session was lost %d times", n)
			}
		})
	}
}

// Clients see in the buffer whether the server is older than v0.3.0, see liveness.isNewServer there.
func TestStreamBuffer(t *testing.T) {
	for window, expected := range map[int]int{1: 256 << 10, 256: 256 << 10, 1000: 300_000, 3495: 1_048_500, 3496: 1 << 20, 100_000: 1 << 20} {
		if got := streamBuffer(window); got != expected {
			t.Errorf("window %d: %d, expected %d", window, got, expected)
		}
	}
}

// Few queries in a silence are only for a session with a server that is v0.3.0 or later for sure. Each new session has to find that out
// itself, because there can be another server now. Reset and other resolvers do not change the session.
func TestFewQueriesOnlyWithNewServer(t *testing.T) {
	const old, new = 3496, 100 // windows: a server with the first one announces as large a buffer as an old one
	discard := func(conn net.Conn) { io.Copy(io.Discard, conn) }
	for name, test := range map[string]struct {
		window int
		change func(*testing.T, *path, *client.Tunnel) // before the silence
		few    bool
	}{
		"old":        {window: old},
		"new":        {window: new, few: true},
		"new, Reset": {window: new, few: true, change: func(_ *testing.T, _ *path, tunnel *client.Tunnel) { tunnel.Reset() }},
		"new, other resolver": {window: new, few: true, change: func(t *testing.T, p *path, tunnel *client.Tunnel) {
			next := newPath(t, "UDP", p.serverAddr, p.pubkey)
			next.silent.Store(true)
			if err := tunnel.SetResolvers([]client.Resolver{p.resolver, next.resolver}); err != nil {
				t.Error(err)
			}
		}},
		"new, then old": {window: new, change: func(t *testing.T, p *path, _ *client.Tunnel) {
			other := startServerWithWindow(t, p.privkey, time.Second, old, discard)
			p.other.Store(&other)
		}},
		"old, then new": {window: old, few: true, change: func(t *testing.T, p *path, _ *client.Tunnel) {
			other := startServerWithWindow(t, p.privkey, time.Second, new, discard)
			p.other.Store(&other)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			privkey, pubkey := newKey(t)
			serverAddr := startServerWithWindow(t, privkey, time.Second, test.window, discard)
			p := newPath(t, "UDP", serverAddr, pubkey)
			p.privkey, p.serverAddr = privkey, serverAddr
			p.resolver.UDPWorkers = client.DefaultUDPWorkers
			tunnel := p.newTunnel(t)
			quickOutages(tunnel)
			s := recordStates(tunnel)
			upload := func() {
				conn := mustDial(t, tunnel)
				go func() {
					for data := make([]byte, 4096); ; {
						if _, err := conn.Write(data); err != nil {
							return
						}
					}
				}()
			}
			upload()
			time.Sleep(2 * time.Second)
			if test.change != nil {
				test.change(t, p, tunnel)
				if p.other.Load() != nil {
					waitFor(t, "a new session", func() bool { return s.failures() > 0 })
					upload()
				}
				time.Sleep(3 * time.Second)
			}
			p.silent.Store(true)
			time.Sleep(4 * time.Second) // after 2, the silence is a long one, and up to one later, few queries leave
			before := p.queries.Load()
			time.Sleep(3 * time.Second)
			if n := p.queries.Load() - before; (n <= 60) != test.few { // as in TestQueriesInSilence
				t.Errorf("%d queries in 3 seconds without answers", n)
			}
		})
	}
}

// One answer in the middle of a silence does not mean that it is over: the client has to ask again after it.
func TestAnswerInSilence(t *testing.T) {
	t.Parallel()
	serverAddr, pubkey := newServerWithTimeout(t, time.Second, func(conn net.Conn) {
		for {
			if _, err := conn.Write(make([]byte, 4096)); err != nil {
				return
			}
		}
	})
	p := newPath(t, "UDP", serverAddr, pubkey)
	p.resolver.UDPWorkers = client.DefaultUDPWorkers
	tunnel := p.newTunnel(t)
	quickOutages(tunnel)
	s := recordStates(tunnel)
	conn := mustDial(t, tunnel)
	conn.Write([]byte("x"))
	var got atomic.Int64
	go func() {
		for data := make([]byte, 65536); ; {
			n, err := conn.Read(data)
			if got.Add(int64(n)); err != nil {
				return
			}
		}
	}()
	waitFor(t, "the download", func() bool { return got.Load() > 500_000 })
	p.silent.Store(true)
	time.Sleep(3 * time.Second) // after 2, the silence is a long one
	p.answers.Store(1)
	waitFor(t, "an answer", func() bool { return p.answers.Load() <= 0 })
	time.Sleep(3 * time.Second)
	before := p.queries.Load()
	time.Sleep(2 * time.Second)
	if n := p.queries.Load() - before; n < 4 || n > 28 { // as in TestQueriesInSilence
		t.Errorf("%d queries in 2 seconds after one answer", n)
	}
	arrived := got.Load()
	p.silent.Store(false)
	waitFor(t, "the download to go on", func() bool { return got.Load() > arrived+200_000 })
	if n := s.failures(); n > 0 {
		t.Errorf("the session was lost %d times", n)
	}
}

// Whatever ends a session in a long silence, the next one begins as soon as the server can be reached. It does not wait until the silence
// of the old one is over, or until its first attempt has failed.
func TestNewSessionAfterSilence(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		silence func(*path, bool)                       // begins and ends it
		change  func(*testing.T, *path, *client.Tunnel) // at the end of it
	}{
		"forgotten": {},
		"restarted": {change: func(t *testing.T, p *path, _ *client.Tunnel) {
			other := startServerWith(t, p.privkey, time.Second, echoServer)
			p.other.Store(&other)
		}},
		"Reset":   {change: func(_ *testing.T, _ *path, tunnel *client.Tunnel) { tunnel.Reset() }},
		"REFUSED": {silence: func(p *path, is bool) { p.refuses.Store(is) }},
		"SetResolvers": {change: func(t *testing.T, p *path, tunnel *client.Tunnel) {
			next := newPath(t, "UDP", p.serverAddr, p.pubkey)
			if err := tunnel.SetResolvers([]client.Resolver{next.resolver}); err != nil {
				t.Error(err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			privkey, pubkey := newKey(t)
			noMemory := func(s *sessionTable) { s.maxSilentMemory = 0 }
			serverAddr := startServerWithWindow(t, privkey, time.Second, 100, echoServer, noMemory) // it gives up the session after 2 seconds
			p := newPath(t, "UDP", serverAddr, pubkey)
			p.privkey, p.serverAddr = privkey, serverAddr
			tunnel := p.newTunnel(t)
			quickOutages(tunnel)
			tunnel.HandshakeTimeout = 10 * time.Second
			s := recordStates(tunnel)
			echoWorks(t, mustDial(t, tunnel)) // so the client knows what the server can do
			silence := func(is bool) { p.silent.Store(is) }
			if test.silence != nil {
				silence = func(is bool) { test.silence(p, is) }
			}
			silence(true)
			time.Sleep(3 * time.Second) // after 2, the silence is a long one
			conn := make(chan net.Conn, 1)
			go func() {
				c, err := tunnel.Dial(within(t))
				if err != nil {
					t.Error(err)
				}
				conn <- c
			}()
			time.Sleep(200 * time.Millisecond)
			if test.change != nil {
				test.change(t, p, tunnel)
			}
			start := time.Now()
			silence(false)
			c := <-conn
			if c == nil {
				return
			}
			defer c.Close()
			echoWithin(t, c, 10*time.Second)
			if d := time.Since(start); d > 4*time.Second {
				t.Errorf("the first answer came after %v", d)
			}
			if s.failures() == 0 {
				t.Error("the old session has not ended")
			}
		})
	}
}

// serveLocal lets programs connect to the tunnel, and returns where. The port is never free in between, so that no other test can take it.
func serveLocal(t *testing.T, tunnel *client.Tunnel) (addr string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go tunnel.Serve(t.Context(), ln)
	return ln.Addr().String()
}
