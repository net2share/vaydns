package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

// newEchoServer starts a server for t.example.com, with an upstream that sends
// back what it receives. A client can use the server as its resolver.
func newEchoServer(t *testing.T) (resolverAddr, pubkey string) {
	return newServer(t, func(conn net.Conn) { io.Copy(conn, conn) })
}

// newServer is like newEchoServer, with an upstream that handles each connection
// with serve.
func newServer(t *testing.T, serve func(net.Conn)) (resolverAddr, pubkey string) {
	privkey, err := noise.GeneratePrivkey()
	if err != nil {
		t.Fatal(err)
	}
	return newServerWithKey(t, privkey, serve), hex.EncodeToString(noise.PubkeyFromPrivkey(privkey))
}

func newServerWithTimeout(t *testing.T, idleTimeout time.Duration, serve func(net.Conn)) (resolverAddr, pubkey string) {
	privkey, err := noise.GeneratePrivkey()
	if err != nil {
		t.Fatal(err)
	}
	return startServerWith(t, privkey, idleTimeout, serve), hex.EncodeToString(noise.PubkeyFromPrivkey(privkey))
}

func newServerWithKey(t *testing.T, privkey []byte, serve func(net.Conn)) (resolverAddr string) {
	return startServerWith(t, privkey, defaultIdleTimeout, serve)
}

// goRun starts a server that ends when conn is closed. The test ends only after it, because the
// next one may set recordType.
func goRun(t *testing.T, conn io.Closer, run func()) {
	ended := make(chan struct{})
	t.Cleanup(func() { conn.Close(); <-ended })
	go func() {
		defer close(ended)
		run()
	}()
}

func startServerWith(t *testing.T, privkey []byte, idleTimeout time.Duration, serve func(net.Conn)) (resolverAddr string) {
	return startServerWithWindow(t, privkey, idleTimeout, 100, serve)
}

func startServerWithWindow(t *testing.T, privkey []byte, idleTimeout time.Duration, window int, serve func(net.Conn), configure ...func(*sessionTable)) (resolverAddr string) {
	upstream, upstreamAddr := listenUpstream(t)
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				serve(conn)
			}()
		}
	}()
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	goRun(t, dnsConn, func() {
		run(privkey, oneDomain(domain), upstreamAddr, dnsConn, nil, nil, idleTimeout, min(defaultKeepAlive, idleTimeout/5),
			window, window, turbotunnel.QueueOverflowDrop, turbotunnel.WireConfig{}, configure...)
	})
	return dnsConn.LocalAddr().String()
}

func newClient(t *testing.T, resolverAddr, pubkey string) *client.Tunnel {
	resolver, err := client.NewResolver(client.ResolverTypeUDP, resolverAddr)
	if err != nil {
		t.Fatal(err)
	}
	server, err := client.NewTunnelServer("t.example.com", pubkey)
	if err != nil {
		t.Fatal(err)
	}
	tunnel, err := client.NewTunnel(resolver, server)
	if err != nil {
		t.Fatal(err)
	}
	return tunnel
}

// echo sends a message over conn and waits until it comes back.
func echo(conn net.Conn) error {
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := conn.Write([]byte("message")); err != nil {
		return err
	}
	_, err := io.ReadFull(conn, make([]byte, len("message")))
	return err
}

// Close and the end of the context must stop a client that has connections, and
// the client can start again.
func TestStopClient(t *testing.T) {
	resolverAddr, pubkey := newEchoServer(t)
	tunnel := newClient(t, resolverAddr, pubkey)
	tunnel.SessionCheckInterval = time.Hour
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	errStop := errors.New("stop")
	for i := 0; i < 4; i++ {
		ctx, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		stop, expected := func() { tunnel.Close() }, net.ErrClosed
		serve := func() error { return tunnel.ListenAndServe(addr) }
		if i%2 == 1 {
			// Close is final for Serve.
			tunnel = newClient(t, resolverAddr, pubkey)
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			stop, expected = func() { cancel(errStop) }, errStop
			serve = func() error { return tunnel.Serve(ctx, ln) }
		}
		done := make(chan error, 1)
		go func() { done <- serve() }()
		var conns []net.Conn
		for start := time.Now(); len(conns) < 3; {
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				if time.Since(start) > 20*time.Second {
					t.Fatal(err)
				}
				time.Sleep(10 * time.Millisecond)
				continue
			}
			defer conn.Close()
			if err := echo(conn); err != nil {
				t.Fatal(err)
			}
			conns = append(conns, conn)
		}
		stop()
		select {
		case err := <-done:
			if !errors.Is(err, expected) {
				t.Errorf("returned %v, expected %v", err, expected)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("still running after 20 seconds")
		}
		for _, conn := range conns {
			if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("a connection is still open: %v", err)
			}
		}
	}
}

// blockedWrites returns how many connections of local programs the client cannot
// write to at the moment.
func blockedWrites() (n int) {
	buf := make([]byte, 1<<22)
	for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
		if strings.Contains(g, "client.forward.") && (strings.Contains(g, "waitWrite(") ||
			strings.Contains(g, "poll.(*FD).Write(") && strings.Contains(g, "waitIO(")) { // on Windows
			n++
		}
	}
	return n
}

// Close must also close the connection of a program that has stopped reading, such as
// a paused download.
func TestClosePausedDownload(t *testing.T) {
	resolverAddr, pubkey := newServer(t, func(conn net.Conn) {
		for err := error(nil); err == nil; {
			_, err = conn.Write(make([]byte, 1<<16))
		}
	})
	tunnel := newClient(t, resolverAddr, pubkey)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	done := make(chan error, 1)
	go func() { done <- tunnel.ListenAndServe(addr) }()
	var conn net.Conn
	waitFor(t, "the client", func() bool {
		conn, err = net.Dial("tcp", addr)
		return err == nil
	})
	defer conn.Close()
	waitFor(t, "the download to stand still", func() bool { return blockedWrites() == 1 })
	tunnel.Close()
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Errorf("returned %v", err)
	}
	waitFor(t, "the connection to be closed", func() bool { return blockedWrites() == 0 })
}

// goroutines returns how many goroutines are in a call of the function.
func goroutines(function string) (n int) {
	buf := make([]byte, 1<<22)
	for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
		if strings.Contains(g, function+"(") {
			n++
		}
	}
	return n
}

// The settings count that the tunnel has when it connects, also a limit for the MTU.
func TestSettingsWhenConnecting(t *testing.T) {
	resolverAddr, pubkey := newEchoServer(t)
	other := newClient(t, resolverAddr, strings.Repeat("01", 32))
	other.TunnelServer.PubKey = pubkey
	testSettings(t, other)
	// A program may clear the key after NewTunnelServer has read it.
	cleared := newClient(t, resolverAddr, pubkey)
	cleared.TunnelServer.PubKey = ""
	testSettings(t, cleared)
}

func testSettings(t *testing.T, tunnel *client.Tunnel) {
	t.Helper()
	defer tunnel.Close()
	tunnel.TunnelServer.MTU = 30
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
	if mtu := tunnel.TunnelServer.MTU; mtu != 30 {
		t.Errorf("MTU %d", mtu)
	}
	stream, err := tunnel.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := echo(stream); err != nil {
		t.Error(err)
	}
}

// A program can connect again by calling the steps again, from any of the first three
// on. Each step closes the layer that it replaces, and those above.
func TestStepsAgain(t *testing.T) {
	resolverAddr, pubkey := newEchoServer(t)
	tunnel := newClient(t, resolverAddr, pubkey)
	tunnel.Resolver.UDPWorkers = 5
	tunnel.IdleTimeout = time.Minute // so that nothing else ends an old session
	defer tunnel.Close()
	loops := map[string]int{ // of one session
		"client.(*UDPPacketConn).sendLoop": 5,
		"client.(*DNSPacketConn).sendLoop": 1,
		"client.(*DNSPacketConn).recvLoop": 1,
		"client.livePacketConn.ReadFrom":   1, // KCP
		"client.liveChannel.Read":          1, // smux
	}
	before := make(map[string]int)
	for loop := range loops {
		before[loop] = goroutines(loop)
	}
	expect := func(sessions int) {
		t.Helper()
		for loop, n := range loops {
			waitFor(t, "the end of old calls of "+loop, func() bool { return goroutines(loop) <= before[loop]+n*sessions })
		}
	}

	initiateKCP := func(mtu int) func() error { return func() error { return tunnel.InitiateKCPConn(mtu) } }
	steps := []func() error{
		tunnel.InitiateResolverConnection,
		func() error { return tunnel.InitiateDNSPacketConn(tunnel.TunnelServer.Addr) },
		initiateKCP(0),
		tunnel.InitiateNoiseChannel,
		tunnel.InitiateSmuxSession,
	}
	const all, handshake = 5, 3
	var stream net.Conn
	for i, round := range []struct {
		first, end int
		timeout    time.Duration // of a handshake that fails
	}{
		{0, all, 0}, {0, all, 0}, {1, all, 0}, {2, all, 0},
		{2, handshake + 1, 0}, {2, all, 0}, // the old Noise channel has no session
		{2, handshake + 1, 50 * time.Millisecond}, {2, all, 0}, // the old KCP connection has no Noise channel
		{0, all, 0},
	} {
		tunnel.HandshakeTimeout, tunnel.TunnelServer.PubKey = round.timeout, pubkey
		if round.timeout > 0 {
			tunnel.TunnelServer.PubKey = strings.Repeat("01", 32) // so the server does not answer
		}
		for j, step := range steps[round.first:round.end] {
			if err := step(); (err != nil) != (round.timeout > 0 && round.first+j == handshake) {
				t.Fatalf("round %d, step %d: %v", i, round.first+j, err)
			}
		}
		if stream != nil {
			if _, err := stream.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("round %d: the old stream is still open: %v", i, err)
			}
			stream = nil
		}
		if round.end < all {
			continue
		}
		var err error
		if stream, err = tunnel.OpenStream(); err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
		if err := echo(stream); err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
		expect(1)
	}

	// A step that fails replaces nothing.
	tunnel.Resolver.ResolverAddr = "invalid"
	for i, step := range []func() error{steps[0], initiateKCP(1), tunnel.InitiateNoiseChannel, tunnel.InitiateSmuxSession} {
		if err := step(); err == nil {
			t.Errorf("no error from failing step %d", i)
		}
	}
	if err := echo(stream); err != nil {
		t.Errorf("after steps that failed: %v", err)
	}
	tunnel.Close()
	expect(0)
}

// newCorruptingRelay passes on queries to a server and its answers, but changes
// the encrypted data of every session after the handshake. It counts them.
func newCorruptingRelay(t *testing.T, server string) (addr string, sessions *sync.Map) {
	sessions = new(sync.Map)
	return newRelay(t, server, func(p []byte) []byte {
		resp, err := dns.MessageFromWireFormat(p)
		if err != nil || len(resp.Answer) != 1 {
			return p
		}
		payload, err := dns.DecodeRDataTXT(resp.Answer[0].Data)
		if err != nil {
			return p
		}
		for rest := payload; len(rest) > 2; {
			n := 2 + int(binary.BigEndian.Uint16(rest))
			packet := rest[2:n]
			rest = rest[n:]
			for len(packet) >= kcp.IKCP_OVERHEAD {
				end := kcp.IKCP_OVERHEAD + int(binary.LittleEndian.Uint32(packet[20:]))
				// The first two data segments hold the answer to the handshake.
				if packet[4] == kcp.IKCP_CMD_PUSH && binary.LittleEndian.Uint32(packet[12:]) > 1 {
					packet[end-1] ^= 1
					sessions.Store(binary.LittleEndian.Uint32(packet), nil)
				}
				packet = packet[end:]
			}
		}
		resp.Answer[0].Data = dns.EncodeRDataTXT(payload)
		p, err = resp.WireFormat()
		if err != nil {
			t.Error(err)
		}
		return p
	}), sessions
}

// newRelay passes on queries to a server and what change makes of its answers.
func newRelay(t *testing.T, server string, change func([]byte) []byte) (addr string) {
	return newRouter(t, func() string { return server }, change)
}

// newRouter is like newRelay, but server chooses the server for each query.
func newRouter(t *testing.T, server func() string, change func([]byte) []byte) (addr string) {
	return newRelayBothWays(t, server, unchanged, change)
}

// newRelayBothWays is like newRouter, but also changes the queries.
func newRelayBothWays(t *testing.T, server func() string, changeQuery, change func([]byte) []byte) (addr string) {
	relay, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// Nothing goes on after the test: when the server has stopped, a new socket may get its port, and
	// would take its own query for the answer.
	var wg sync.WaitGroup
	t.Cleanup(func() {
		relay.Close()
		wg.Wait()
	})
	wg.Go(func() {
		for {
			query := make([]byte, 4096)
			n, addr, err := relay.ReadFrom(query)
			if err != nil {
				return
			}
			// A late answer to a socket that is closed can come to this port: it is no query.
			if n > 2 && query[2]&0x80 != 0 {
				continue
			}
			wg.Go(func() {
				conn, err := net.Dial("udp", server())
				if err != nil {
					return
				}
				defer conn.Close()
				defer context.AfterFunc(t.Context(), func() { conn.Close() })()
				sent := changeQuery(query[:n])
				conn.Write(sent)
				conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				answer := make([]byte, 4096)
				for {
					n, err := conn.Read(answer)
					if err != nil {
						return
					}
					// The socket may have the port of an earlier query, also of another test,
					// whose answer comes only now.
					if isAnswerTo(answer[:n], sent) {
						if answer = change(answer[:n]); answer != nil {
							relay.WriteTo(answer, addr)
						}
						return
					}
				}
			})
		}
	})
	return relay.LocalAddr().String()
}

// If every session breaks right after the handshake, the client notices at once,
// but does not reconnect without a pause.
func TestReconnectPause(t *testing.T) {
	const minDelay = 500 * time.Millisecond
	serverAddr, pubkey := newEchoServer(t)
	relayAddr, sessions := newCorruptingRelay(t, serverAddr)
	tunnel := newClient(t, relayAddr, pubkey)
	tunnel.ReconnectMinDelay = minDelay
	tunnel.SessionCheckInterval = 10 * time.Millisecond
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- tunnel.ListenAndServe(addr) }()
	defer func() { tunnel.Close(); <-done }()

	const broken = 4
	for n := 0; n < broken; time.Sleep(time.Millisecond) {
		if time.Since(start) > 20*time.Second {
			t.Fatalf("only %d sessions", n)
		}
		if conn, err := net.Dial("tcp", addr); err == nil {
			if err := echo(conn); err == nil {
				t.Error("the data is not corrupted")
			}
			conn.Close()
		}
		n = 0
		sessions.Range(func(_, _ any) bool { n++; return true })
	}
	if d := time.Since(start); d < (broken-1)*minDelay {
		t.Errorf("%d sessions in %v", broken, d)
	}
}

// Connections that programs open during an outage are served after it, except for
// those that are of no use any more.
func TestOutage(t *testing.T) {
	received := make(chan string, 100)
	serverAddr, pubkey := newServer(t, func(conn net.Conn) {
		data := make([]byte, 100)
		n, _ := conn.Read(data)
		received <- string(data[:n])
		conn.Write(data[:n])
		io.Copy(conn, conn)
	})
	var outage atomic.Bool
	outage.Store(true)
	tunnel := newClient(t, newRelay(t, serverAddr, func(p []byte) []byte {
		if outage.Load() {
			return nil
		}
		return p
	}), pubkey)
	tunnel.HandshakeTimeout = 300 * time.Millisecond
	tunnel.ReconnectMinDelay = 10 * time.Millisecond
	tunnel.ReconnectMaxDelay = 20 * time.Millisecond
	tunnel.IdleTimeout = time.Second
	tunnel.KeepAlive = 200 * time.Millisecond
	tunnel.SessionCheckInterval = time.Hour // it must notice the end of a session without that
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	done := make(chan struct{})
	go func() { defer close(done); tunnel.ListenAndServe(addr) }()
	defer func() { tunnel.Close(); <-done }()

	program := func(data string) net.Conn {
		t.Helper()
		var conn net.Conn
		var err error
		for start := time.Now(); time.Since(start) < 20*time.Second; time.Sleep(time.Millisecond) {
			if conn, err = net.Dial("tcp", addr); err == nil {
				break
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		conn.Write([]byte(data))
		return conn
	}
	for range 10 {
		program("").Close()
		program("\x05\x01\x00").Close()
	}
	program("last words").Close()
	waiting := program("")
	time.Sleep(time.Second)
	outage.Store(false)
	if err := echo(waiting); err != nil {
		t.Error(err)
	}
	got := []string{<-received, <-received}
	slices.Sort(got)
	if !slices.Equal(got, []string{"last words", "message"}) || len(received) > 0 {
		t.Errorf("the upstream got %q and %d more", got, len(received))
	}

	// The session ends. A program that connects before the client looks at it
	// again waits for the next one.
	endSession := func() {
		t.Helper()
		outage.Store(true)
		waiting.SetDeadline(time.Now().Add(20 * time.Second))
		if _, err := io.Copy(io.Discard, waiting); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("the session does not end, or not with an error: %v", err)
		}
	}
	endSession()
	waiting = program("")
	time.Sleep(time.Second)
	outage.Store(false)
	if err := echo(waiting); err != nil {
		t.Error(err)
	}

	// When the client ends, it does not leave a waiting program alone.
	endSession()
	waiting = program("")
	time.Sleep(100 * time.Millisecond)
	tunnel.Close()
	<-done
	waiting.SetDeadline(time.Now().Add(time.Second))
	if _, err := waiting.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("reading after the end of the client: %v", err)
	}
}

// twoServers returns the address of a resolver for two echo servers with the same key.
// The second one gets those queries for which toSecond returns true.
// change makes its answers of theirs.
func twoServers(t *testing.T, toSecond func() bool, change func([]byte) []byte) (resolverAddr, pubkey string) {
	privkey, err := noise.GeneratePrivkey()
	if err != nil {
		t.Fatal(err)
	}
	echo := func(conn net.Conn) { io.Copy(conn, conn) }
	first, second := newServerWithKey(t, privkey, echo), newServerWithKey(t, privkey, echo)
	return newRouter(t, func() string {
		if toSecond() {
			return second
		}
		return first
	}, change), hex.EncodeToString(noise.PubkeyFromPrivkey(privkey))
}

func unchanged(p []byte) []byte { return p }

// listen starts a client that would wait for its server for an hour. dial opens a
// connection through it that works.
func listen(t *testing.T, resolverAddr, pubkey string, keepAlive time.Duration) (dial func() net.Conn) {
	tunnel := newClient(t, resolverAddr, pubkey)
	tunnel.IdleTimeout, tunnel.KeepAlive = time.Hour, keepAlive
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	done := make(chan error, 1)
	go func() { done <- tunnel.ListenAndServe(addr) }()
	t.Cleanup(func() { tunnel.Close(); <-done })
	return func() (conn net.Conn) {
		waitFor(t, "a connection", func() bool {
			if conn, err = net.Dial("tcp", addr); err != nil {
				return false
			}
			if err = echo(conn); err != nil {
				conn.Close()
			}
			return err == nil
		})
		t.Cleanup(func() { conn.Close() })
		return conn
	}
}

// When a server is started again, its clients connect again at once.
func TestServerStartedAgain(t *testing.T) {
	var again atomic.Bool
	resolverAddr, pubkey := twoServers(t, again.Load, unchanged)
	dial := listen(t, resolverAddr, pubkey, 0)
	conn := dial()
	again.Store(true)
	conn.SetDeadline(time.Now().Add(time.Minute))
	if _, err := conn.Read(make([]byte, 1)); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("the connection is still open")
	}
	dial()
}

// When a tunnel moves to another server, a resolver may ask both for some time. Those
// queries are lost, but the session stays.
func TestSomeQueriesToAnotherServer(t *testing.T) {
	var connected atomic.Bool
	var queries, strayed atomic.Int32
	resolverAddr, pubkey := twoServers(t, func() bool {
		stray := queries.Add(1)%10 == 0 && connected.Load()
		if stray {
			strayed.Add(1)
		}
		return stray
	}, unchanged)
	conn := listen(t, resolverAddr, pubkey, 0)()
	connected.Store(true)
	for start := time.Now(); time.Since(start) < 5*time.Second || strayed.Load() < 20; {
		if err := echo(conn); err != nil {
			t.Fatalf("after %v, %d queries to the other server: %v", time.Since(start), strayed.Load(), err)
		}
	}
}

// A quiet session gets nothing else for some time after such a query. It stays too.
func TestQuietSessionAndAnotherServer(t *testing.T) {
	const strays = 1500 * time.Millisecond // so long after the first answer of the other server
	var connected atomic.Bool
	var answered atomic.Pointer[time.Time]
	resolverAddr, pubkey := twoServers(t, func() bool {
		at := answered.Load()
		return connected.Load() && (at == nil || time.Since(*at) < strays)
	}, func(p []byte) []byte {
		if resp, err := dns.MessageFromWireFormat(p); err == nil && len(resp.Answer) == 1 {
			payload, err := dns.DecodeRDataTXT(resp.Answer[0].Data)
			if now := time.Now(); err == nil && len(payload) >= 2+4 && payload[0] == 0 && payload[1] == 4 { // the number of a session, maybe twice
				answered.CompareAndSwap(nil, &now)
			}
		}
		return p
	})
	// Then the right server has something to say soon after that.
	conn := listen(t, resolverAddr, pubkey, 500*time.Millisecond)()
	connected.Store(true)
	waitFor(t, "the other server", func() bool { return answered.Load() != nil })
	time.Sleep(strays + 500*time.Millisecond)
	if err := echo(conn); err != nil {
		t.Fatal(err)
	}
}

// isAnswerTo reports whether response has the ID and the question of query. If one of
// them cannot be parsed, as a test may want, it counts as an answer.
func isAnswerTo(response, query []byte) bool {
	r, err := dns.MessageFromWireFormat(response)
	q, errQuery := dns.MessageFromWireFormat(query)
	return err != nil || errQuery != nil || r.ID == q.ID && slices.EqualFunc(r.Question, q.Question,
		func(a, b dns.Question) bool { return a.Name.String() == b.Name.String() })
}

// The answer to another query does not go through a relay, and an answer that comes to
// it is no query, so that no test takes the message of another one for its own.
func TestRelayLeavesOtherAnswers(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	message := func(id uint16, name string) []byte {
		n, err := dns.ParseName(name)
		if err != nil {
			t.Fatal(err)
		}
		m := dns.Message{ID: id, Question: []dns.Question{{Name: n, Type: dns.RRTypeTXT, Class: dns.ClassIN}}}
		p, err := m.WireFormat()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	go func() {
		p := make([]byte, 4096)
		n, addr, err := server.ReadFrom(p)
		if err != nil {
			return
		}
		server.WriteTo(message(2, "a.t.example.com"), addr) // another ID
		server.WriteTo(message(1, "b.t.example.com"), addr) // another name
		server.WriteTo(p[:n], addr)
	}()
	queries := make(chan []byte, 2)
	conn, err := net.Dial("udp", newRelayBothWays(t, func() string { return server.LocalAddr().String() },
		func(p []byte) []byte { queries <- bytes.Clone(p); return p }, func(p []byte) []byte { return p }))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	query := message(1, "a.t.example.com")
	conn.SetDeadline(time.Now().Add(time.Minute))
	response := message(3, "c.t.example.com")
	response[2] |= 0x80
	if _, err := conn.Write(response); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(query); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4096)
	n, err := conn.Read(got)
	if err != nil || !bytes.Equal(got[:n], query) {
		t.Errorf("got %x, %v; expected %x", got[:n], err, query)
	}
	if first := <-queries; !bytes.Equal(first, query) || len(queries) > 0 {
		t.Error("the relay has taken an answer for a query")
	}
}
