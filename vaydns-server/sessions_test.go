package main

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"io"
	"maps"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/net2share/vaydns/internal/smux"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

const testMTU = 200

type testServer struct {
	ttConn   *turbotunnel.QueuePacketConn
	sessions *sessionTable
	pubkey   []byte
}

// newTestServer runs the server from its KCP listener down, with an echo
// service as the upstream.
func newTestServer(t *testing.T, idleTimeout time.Duration) *testServer {
	t.Helper()
	level := log.GetLevel()
	log.SetLevel(log.ErrorLevel)
	t.Cleanup(func() { log.SetLevel(level) })
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	privkey, err := noise.GeneratePrivkey()
	if err != nil {
		t.Fatal(err)
	}
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 20*time.Second, 0, "")
	sessions := newSessionTable(idleTimeout)
	ln, err := kcp.ServeConn(nil, 0, 0, sessionPacketConn{ttConn, sessions})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close(); ttConn.Close() })
	go acceptSessions(ln, sessions, privkey, testMTU, echo.Addr().String(), idleTimeout/5, 64)
	return &testServer{ttConn, sessions, noise.PubkeyFromPrivkey(privkey)}
}

// clientConn carries a client's KCP packets as its DNS queries would. While
// deaf is set, the server's answers are lost, and while gone is set, the packets
// of the client as well.
type clientConn struct {
	srv    *testServer
	id     turbotunnel.ClientID
	deaf   atomic.Bool
	gone   atomic.Bool
	closed chan struct{}
	clock  time.Duration // how much earlier than the test its program was started

	// Clients with the same ClientID read from one queue, so chance decides which of
	// them gets a packet. The server asks an older one only maxAsked times. If older is
	// set, that client also gets the questions that this one reads, through asked.
	older *clientConn
	asked chan []byte
}

func (c *clientConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if !c.gone.Load() {
		for rest := p; c.clock > 0 && len(rest) >= kcp.IKCP_OVERHEAD; {
			if rest[4] == kcp.IKCP_CMD_PUSH {
				binary.LittleEndian.PutUint32(rest[8:], binary.LittleEndian.Uint32(rest[8:])+uint32(c.clock.Milliseconds()))
			}
			rest = rest[kcp.IKCP_OVERHEAD+int(binary.LittleEndian.Uint32(rest[20:])):]
		}
		queueKCP(c.srv.ttConn, p, c.id)
	}
	return len(p), nil
}

func (c *clientConn) ReadFrom(p []byte) (int, net.Addr, error) {
	conn := sessionPacketConn{c.srv.ttConn, c.srv.sessions}
	for {
		// As in sendLoop: what goes first, then the rest, and the server hears that it has left.
		var queue <-chan []byte = c.srv.sessions.lostOnes(c.id)
		if len(queue) == 0 {
			queue = c.srv.ttConn.OutgoingQueue(c.id)
		}
		select {
		case <-c.closed:
			return 0, nil, net.ErrClosed
		case b := <-c.asked:
			return copy(p, b), turbotunnel.DummyAddr{}, nil
		case <-time.After(5 * time.Millisecond): // look into the other queue again
		case b := <-queue:
			conn.left(b, c.id, turbotunnel.DummyAddr{})
			if c.older != nil && len(b) == len(question(0, 0)) && b[4] == kcp.IKCP_CMD_PUSH {
				select {
				case c.older.asked <- b:
				default:
				}
			}
			if !c.deaf.Load() {
				return copy(p, b), turbotunnel.DummyAddr{}, nil
			}
		}
	}
}

func (c *clientConn) Close() error                     { close(c.closed); return nil }
func (c *clientConn) LocalAddr() net.Addr              { return c.id }
func (c *clientConn) SetDeadline(time.Time) error      { return nil }
func (c *clientConn) SetReadDeadline(time.Time) error  { return nil }
func (c *clientConn) SetWriteDeadline(time.Time) error { return nil }

func newClientConn(t *testing.T, srv *testServer, id string) *clientConn {
	c := &clientConn{srv: srv, id: turbotunnel.ClientID(id), closed: make(chan struct{})}
	t.Cleanup(func() { c.Close() })
	return c
}

// handshake starts a session with a new conversation number, as a client does
// for every attempt.
func handshake(t *testing.T, c *clientConn, timeout time.Duration) (io.ReadWriteCloser, error) {
	t.Helper()
	conn, err := kcp.NewConn2(turbotunnel.DummyAddr{}, nil, 0, 0, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetStreamMode(true)
	conn.SetNoDelay(0, 0, 0, 1)
	conn.SetWindowSize(64, 64)
	conn.SetMtu(testMTU)
	conn.SetDeadline(time.Now().Add(timeout))
	rw, err := noise.NewClient(conn, c.srv.pubkey)
	if err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	return rw, nil
}

func connect(t *testing.T, c *clientConn, timeout time.Duration) (*smux.Session, error) {
	t.Helper()
	rw, err := handshake(t, c, timeout)
	if err != nil {
		return nil, err
	}
	return session(t, rw), nil
}

func session(t *testing.T, rw io.ReadWriteCloser) *smux.Session {
	t.Helper()
	cfg := smux.DefaultConfig()
	cfg.Version, cfg.KeepAliveInterval, cfg.KeepAliveTimeout = 2, 2*time.Second, 10*time.Second
	sess, err := smux.Client(rw, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sess.Close() })
	return sess
}

func mustConnect(t *testing.T, c *clientConn) *smux.Session {
	t.Helper()
	sess, err := connect(t, c, defaultHandshakeTimeout)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	return sess
}

func echoes(stream *smux.Stream, timeout time.Duration) error {
	stream.SetDeadline(time.Now().Add(timeout))
	msg := bytes.Repeat([]byte("tunnel "), 200)
	if _, err := stream.Write(msg); err != nil {
		return err
	}
	_, err := io.ReadFull(stream, make([]byte, len(msg)))
	return err
}

func mustEcho(t *testing.T, sess *smux.Session) *smux.Stream {
	t.Helper()
	stream, err := sess.OpenStream()
	if err == nil {
		err = echoes(stream, 20*time.Second)
	}
	if err != nil {
		t.Fatalf("echo: %v", err)
	}
	return stream
}

// firstPacket is a KCP packet that starts a conversation.
func firstPacket(conv uint32) []byte {
	p := make([]byte, kcp.IKCP_OVERHEAD+1)
	binary.LittleEndian.PutUint32(p, conv)
	p[4] = kcp.IKCP_CMD_PUSH
	binary.LittleEndian.PutUint16(p[6:], 64)
	binary.LittleEndian.PutUint32(p[20:], 1)
	return p
}

// A session stays up when its ClientID starts other conversations that never
// finish a handshake.
func TestSessionSurvivesUnfinishedOnes(t *testing.T) {
	srv := newTestServer(t, 10*time.Second)
	c := newClientConn(t, srv, "ab")
	stream := mustEcho(t, mustConnect(t, c))
	for conv := range uint32(20) {
		queueKCP(srv.ttConn, firstPacket(conv+1), c.id)
	}
	time.Sleep(200 * time.Millisecond)
	if err := echoes(stream, 5*time.Second); err != nil {
		t.Errorf("the session ended: %v", err)
	}
}

// A client whose first attempt failed tries again with the same ClientID,
// while the server believes that the first attempt worked.
func TestRetryAfterLostAnswer(t *testing.T) {
	srv := newTestServer(t, 10*time.Second)
	c := newClientConn(t, srv, "ab")
	c.deaf.Store(true)
	if _, err := connect(t, c, time.Second); err == nil {
		t.Fatal("connected without hearing the server")
	}
	c.deaf.Store(false)
	start := time.Now()
	mustEcho(t, mustConnect(t, c))
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("the second attempt took %v", d)
	}
}

// A client that starts over with the same ClientID while its old session is
// still open gets a new session at once, and the old one is closed.
func TestReconnectReplacesSession(t *testing.T) {
	srv := newTestServer(t, 10*time.Second)
	c := newClientConn(t, srv, "ab")
	old := mustEcho(t, mustConnect(t, c))
	start := time.Now()
	stream := mustEcho(t, mustConnect(t, c))
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("reconnecting took %v", d)
	}
	if err := echoes(old, time.Second); err == nil {
		t.Error("the old session is still open")
	}
	if err := echoes(stream, 5*time.Second); err != nil {
		t.Errorf("the new session ended: %v", err)
	}
}

// Many unfinished sessions neither end the ones in use nor keep a new client
// out afterwards.
func TestManyUnfinishedSessions(t *testing.T) {
	srv := newTestServer(t, 10*time.Second)
	stream := mustEcho(t, mustConnect(t, newClientConn(t, srv, "ab")))
	for i := range uint32(4 * maxPendingSessions) {
		id := binary.BigEndian.AppendUint32(nil, i)
		queueKCP(srv.ttConn, firstPacket(i+1), turbotunnel.ClientID(id))
		if i%20 == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	if err := echoes(stream, 20*time.Second); err != nil {
		t.Errorf("the session ended: %v", err)
	}
	mustEcho(t, mustConnect(t, newClientConn(t, srv, "cd")))
}

// A handshake alone does not end the session before it, only data does.
func TestHandshakeKeepsSession(t *testing.T) {
	srv := newTestServer(t, 10*time.Second)
	c := newClientConn(t, srv, "ab")
	old := mustEcho(t, mustConnect(t, c))
	rw, err := handshake(t, c, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(srv.sessions.repeats(c.id, 1000)) == 0 {
		t.Error("the answers to the handshake are not repeated")
	}
	time.Sleep(200 * time.Millisecond)
	if err := echoes(old, 10*time.Second); err != nil {
		t.Fatalf("the old session ended: %v", err)
	}
	mustEcho(t, session(t, rw))
	if err := echoes(old, time.Second); err == nil {
		t.Error("the old session is still open")
	}
}

// Two clients have the same ClientID. The first is silent until the second uses
// its session, and must not end that then.
func TestSilentSessionDoesNotTakeOver(t *testing.T) {
	srv := newTestServer(t, 10*time.Second)
	c := newClientConn(t, srv, "ab")
	silent, err := handshake(t, c, defaultHandshakeTimeout)
	if err != nil {
		t.Fatal(err)
	}
	stream := mustEcho(t, mustConnect(t, c))
	if first, err := session(t, silent).OpenStream(); err == nil {
		first.Write([]byte("x"))
	}
	time.Sleep(300 * time.Millisecond)
	if err := echoes(stream, 20*time.Second); err != nil {
		t.Errorf("the session in use ended: %v", err)
	}
}

// Nothing is left of sessions that ended.
func TestEndedSessionsAreForgotten(t *testing.T) {
	srv := newTestServer(t, 500*time.Millisecond)
	sess := mustConnect(t, newClientConn(t, srv, "ab"))
	mustEcho(t, sess)
	count := func() int {
		srv.sessions.mu.Lock()
		defer srv.sessions.mu.Unlock()
		return len(srv.sessions.pending) + len(srv.sessions.accepted) + len(srv.sessions.established) + len(srv.sessions.handovers) + len(srv.sessions.timers) + len(srv.sessions.silent)
	}
	if n := count(); n != 2 { // the session and its timer
		t.Fatalf("%d sessions, want 1 with a timer", n)
	}
	// The client is gone without a word: the server notices after 6 seconds, because a stream is open.
	sess.Close()
	for range 150 {
		if count() == 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Errorf("%d sessions left", count())
}

// staysOpen calls send often, for three times maxSilence, and checks that conn
// stays open.
func staysOpen(t *testing.T, conn *kcp.UDPSession, maxSilence time.Duration, send func()) {
	t.Helper()
	var longest time.Duration // between two calls
	last := time.Now()
	for start := last; last.Sub(start) < 3*maxSilence; time.Sleep(maxSilence / 50) {
		send()
		now := time.Now()
		longest = max(longest, now.Sub(last))
		last = now
		if isClosed(conn) {
			if longest > maxSilence/2 {
				t.Skipf("this machine is too slow: %v between two packets", longest)
			}
			t.Fatalf("closed after %v although packets arrive", now.Sub(start))
		}
	}
}

// mustEnd checks that conn is closed when maxSilence has passed since start. It
// returns how much later that was, except for delays of this machine.
func mustEnd(t *testing.T, conn *kcp.UDPSession, start time.Time, maxSilence time.Duration, meanwhile func()) time.Duration {
	t.Helper()
	var longest time.Duration // between two calls
	for last := time.Now(); !isClosed(conn); {
		if time.Since(start) > maxSilence+20*time.Second {
			t.Fatal("still open")
		}
		meanwhile()
		time.Sleep(time.Millisecond)
		now := time.Now()
		longest = max(longest, now.Sub(last))
		last = now
	}
	d := time.Since(start)
	if d < maxSilence {
		if longest > 200*time.Millisecond {
			t.Skipf("this machine is too slow: %v between two packets", longest)
		}
		t.Errorf("closed after only %v", d)
	}
	return d - maxSilence - 4*longest
}

// writeFrame writes the header of an smux frame of stream 3, and the beginning
// of its data.
func writeFrame(t *testing.T, w io.Writer, cmd byte, size int, data []byte) {
	t.Helper()
	p := binary.LittleEndian.AppendUint16([]byte{2, cmd}, uint16(size))
	p = binary.LittleEndian.AppendUint32(p, 3)
	if _, err := w.Write(append(p, data...)); err != nil {
		t.Fatal(err)
	}
}

// On a slow or lossy path, a frame may take much longer than the idle timeout.
// The session goes on as long as packets of it arrive.
func TestSlowClient(t *testing.T) {
	const idleTimeout = 500 * time.Millisecond
	srv := newTestServer(t, idleTimeout)
	c := newClientConn(t, srv, "ab")
	rw, err := handshake(t, c, defaultHandshakeTimeout)
	if err != nil {
		t.Fatal(err)
	}
	writeFrame(t, rw, 0, 0, nil) // opens the stream
	writeFrame(t, rw, 2, 60_000, nil)
	var conn *kcp.UDPSession
	for start := time.Now(); conn == nil; time.Sleep(time.Millisecond) {
		if time.Since(start) > 20*time.Second {
			t.Fatal("no session")
		}
		srv.sessions.mu.Lock()
		conn = srv.sessions.established[c.id]
		srv.sessions.mu.Unlock()
	}
	p := firstPacket(conn.GetConv())
	p[4] = kcp.IKCP_CMD_WINS // it does not even carry data
	staysOpen(t, conn, 2*idleTimeout, func() { queueKCP(srv.ttConn, p, c.id) })
	c.gone.Store(true)
	mustEnd(t, conn, time.Now(), 0, func() {})
}

// Clients end a session when no frame begins for some time, so the server must not
// send large ones.
func TestServerFrameSize(t *testing.T) {
	srv := newTestServer(t, 10*time.Second)
	rw, err := handshake(t, newClientConn(t, srv, "ab"), defaultHandshakeTimeout)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(20*time.Second, func() { rw.Close() })
	const total, size = 100_000, 20_000
	writeFrame(t, rw, 0, 0, nil)
	go func() { // the upstream sends it back
		for range total / size {
			writeFrame(t, rw, 2, size, make([]byte, size))
		}
	}()
	largest := 0
	for received := 0; received < total; {
		var header [8]byte
		if _, err := io.ReadFull(rw, header[:]); err != nil {
			t.Fatal(err)
		}
		n := int(binary.LittleEndian.Uint16(header[2:]))
		if _, err := io.CopyN(io.Discard, rw, int64(n)); err != nil {
			t.Fatal(err)
		}
		if header[1] == 2 { // data
			largest = max(largest, n)
			received += n
		}
	}
	// Larger frames would also need a second Noise message each.
	if largest > 4096-8 {
		t.Errorf("largest frame: %d bytes", largest)
	}
}

// Only packets of a session itself keep it, and not for ever without more data. That is also so for an
// accepted one, which waits for its first data.
func TestSilence(t *testing.T) {
	const maxSilence = 500 * time.Millisecond
	table := newSessionTable(maxSilence / 2)
	var start time.Time
	for _, test := range []struct {
		addr sessionAddr // from which packets arrive
		ends time.Duration
	}{{sessionAddr{"ab", 1}, table.stallTime()}, {sessionAddr{"ab", 9}, maxSilence}} {
		accepted := newTestSession(t, sessionAddr{"ab", 1})
		table.add(accepted)
		start = time.Now()
		if err := table.accept(accepted); err != nil {
			t.Fatal(err)
		}
		if late := mustEnd(t, accepted, start, test.ends, func() { table.seen(test.addr) }); late > maxSilence/2 {
			t.Errorf("packets of %v keep an accepted session %v longer", test.addr, late)
		}
		table.remove(accepted)
	}

	establish := func(addr sessionAddr) (conn *kcp.UDPSession, client io.Writer, rw io.Reader) {
		t.Helper()
		conn = newTestSession(t, addr)
		table.add(conn)
		if err := table.accept(conn); err != nil {
			t.Fatal(err)
		}
		client, server := net.Pipe()
		t.Cleanup(func() { server.Close() })
		rw = &smuxConn{ReadWriteCloser: server, conn: conn, sessions: table}
		go client.Write([]byte("x"))
		if _, err := rw.Read(make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		return conn, client, rw
	}
	conn, _, rw := establish(sessionAddr{"ab", 2})
	// It stays while smux does not read, even if a packet arrives.
	table.seen(sessionAddr{"ab", 2})
	time.Sleep(2 * maxSilence)
	if isClosed(conn) {
		t.Error("closed although smux does not wait for data")
	}
	start = time.Now()
	go rw.Read(make([]byte, 1))
	mustEnd(t, conn, start, maxSilence, func() {})
	table.remove(conn)

	conn, client, rw := establish(sessionAddr{"ab", 3})
	other, _, otherRW := establish(sessionAddr{"cd", 4})
	go io.Copy(io.Discard, rw)
	go io.Copy(io.Discard, otherRW)
	seen := func() {
		table.seen(sessionAddr{"ab", 3})
		table.seen(sessionAddr{"cd", 5})
	}
	staysOpen(t, conn, maxSilence, seen)
	if !isClosed(other) {
		t.Error("packets of another session keep it open")
	}
	start = time.Now()
	client.Write([]byte("x")) // now the time that packets count starts again
	if late := mustEnd(t, conn, start, table.stallTime(), seen); late > maxSilence/2 {
		t.Errorf("packets keep a session %v longer", late)
	}
	table.remove(conn)
	table.remove(other)
	if len(table.timers) != 0 {
		t.Error("a timer is left")
	}
}

// openStreams stands for an smux session with so many streams.
type openStreams int

func (openStreams) Close() error      { return nil }
func (n openStreams) NumStreams() int { return int(n) }
func (openStreams) Unread() int       { return 0 }

// A session with an open stream waits for its client longer than others, for up to 2 minutes, but only if no packet arrives. If too many
// do that, the most silent one ends. The time of a silence does not count for data that arrives in parts.
func TestPatienceForStreams(t *testing.T) {
	var conns [4]*kcp.UDPSession // KCP has goroutines outside of the bubble
	for conv := range conns {
		conns[conv] = newTestSession(t, sessionAddr{turbotunnel.ClientID(binary.BigEndian.AppendUint32(nil, uint32(conv))), uint32(conv)})
	}
	synctest.Test(t, func(t *testing.T) {
		table := newSessionTable(10 * time.Second)
		table.maxSilentMemory = 5 * (sessionMemory + streamMemory) / 2 // for two sessions
		downloads := make(map[turbotunnel.ClientID]bool)               // so many packets wait for them that one is as much as two others
		table.queued = func(id turbotunnel.ClientID) int {
			if downloads[id] {
				return (sessionMemory + streamMemory) / packetMemory
			}
			return 0
		}
		start, ended := time.Now(), make(map[uint32]time.Duration)
		var mu sync.Mutex
		add := func(conv uint32, streams int) sessionAddr {
			conn := conns[conv]
			table.add(conn)
			if err := table.accept(conn); err != nil {
				t.Fatal(err)
			}
			table.serve(conn, closing{openStreams(streams), func() {
				mu.Lock()
				defer mu.Unlock()
				ended[conv] = time.Since(start).Round(time.Second)
				table.remove(conn)
			}})
			table.establish(conn)
			table.wait(conn, true)
			return conn.RemoteAddr().(sessionAddr)
		}
		expect := func(what string, expected map[uint32]time.Duration) {
			t.Helper()
			synctest.Wait()
			mu.Lock()
			defer mu.Unlock()
			if !maps.Equal(ended, expected) {
				t.Errorf("%s: sessions have ended after %v, expected %v", what, ended, expected)
			}
			table.mu.Lock()
			defer table.mu.Unlock()
			if len(table.silent)+len(table.timers) != 0 {
				t.Errorf("%s: %d silent sessions and %d timers are left", what, len(table.silent), len(table.timers))
			}
			if table.silentMemory != 0 {
				t.Errorf("%s: %d bytes are left", what, table.silentMemory)
			}
			clear(ended)
			start = time.Now()
		}
		const second = time.Second
		add(1, 1)
		add(2, 0)
		time.Sleep(3 * time.Minute)
		expect("one of them has a stream", map[uint32]time.Duration{1: 120 * second, 2: 20 * second})

		for conv, pause := range map[uint32]time.Duration{1: recentUse - second, 2: recentUse + second} { // since the last stream
			addr := add(conv, 0)
			table.streamClosed(conns[conv])
			for range pause / second {
				time.Sleep(second)
				table.wait(conns[conv], true) // data, like a keepalive
				table.seen(addr)
			}
			time.Sleep(3 * time.Minute)
			expect("the last stream has closed "+pause.String()+" before", map[uint32]time.Duration{conv: pause + map[uint32]time.Duration{1: 120 * second, 2: 20 * second}[conv]})
		}

		for conv := range uint32(4) {
			add(conv, 1)
			time.Sleep(second)
		}
		time.Sleep(3 * time.Minute)
		expect("too many", map[uint32]time.Duration{0: 22 * second, 1: 23 * second, 2: 122 * second, 3: 123 * second})

		for conv := range uint32(3) { // the last one takes the place of both others
			if conv == 2 {
				downloads[conns[conv].RemoteAddr().(sessionAddr).clientID] = true
			}
			add(conv, 1)
			time.Sleep(second)
		}
		time.Sleep(3 * time.Minute)
		expect("a download", map[uint32]time.Duration{0: 22 * second, 1: 22 * second, 2: 122 * second})

		table.maxSilentMemory = 0
		add(1, 1)
		time.Sleep(3 * time.Minute)
		expect("without memory", map[uint32]time.Duration{1: 20 * second})
		table.maxSilentMemory = 1 << 20

		addr := add(1, 1)
		for range 3 { // it comes back each time
			time.Sleep(100 * second)
			table.seen(addr)
			table.mu.Lock()
			if len(table.silent) != 0 {
				t.Error("a client that is back counts as silent")
			}
			table.mu.Unlock()
		}
		time.Sleep(3 * time.Minute)
		expect("packets after silences", map[uint32]time.Duration{1: 420 * second})

		addr = add(1, 1)
		for range 300 { // packets, but no data gets complete
			time.Sleep(second)
			table.seen(addr)
		}
		expect("only packets", map[uint32]time.Duration{1: 2 * time.Minute})

		addr = add(1, 1)
		time.Sleep(90 * second) // they do not count
		for range 300 {
			table.seen(addr)
			time.Sleep(second)
		}
		expect("only packets after a silence", map[uint32]time.Duration{1: 210 * second})

		// Behind a slow resolver, the client's data may not get complete between several outages. Only the time between them counts.
		addr = add(1, 1)
		for range 5 {
			time.Sleep(30 * second)
			for range 8 {
				table.seen(addr)
				time.Sleep(second)
			}
		}
		time.Sleep(3 * time.Minute)
		expect("several outages, and then one without an end", map[uint32]time.Duration{1: (5*38 - 1 + 120) * second})
	})
}

// On a path with heavy losses and few queries, a single record can take minutes, also the first one. The session stays as long as more of it
// arrives, and ends when packets arrive, but no more data. For the first one, there is also a time for all of it.
func TestSlowRecord(t *testing.T) {
	const min, pause = time.Minute, 15 * time.Second
	inOrder := func(n uint32) (sn, una uint32) { return n, n + 1 }
	t.Run("the first one", func(t *testing.T) {
		testSlowRecord(t, slowRecord{confirm: inOrder, pause: pause, more: 5 * min, ends: 7 * min})
	})
	t.Run("the first one, without an end", func(t *testing.T) {
		testSlowRecord(t, slowRecord{confirm: inOrder, pause: pause, more: 20 * min, ends: firstDataTime})
	})
	t.Run("the first one, nothing new, long idle timeout", func(t *testing.T) {
		testSlowRecord(t, slowRecord{idleTimeout: 2 * min, confirm: inOrder, pause: pause, ends: 4 * min})
	})
	t.Run("the first one, without an end, longer idle timeout", func(t *testing.T) {
		testSlowRecord(t, slowRecord{idleTimeout: 7 * min, confirm: inOrder, pause: pause, more: 20 * min, ends: 14 * min})
	})
	t.Run("a later one", func(t *testing.T) {
		testSlowRecord(t, slowRecord{established: true, confirm: inOrder, pause: pause, more: 20 * min, ends: 22 * min})
	})
	t.Run("few packets", func(t *testing.T) { // the last one is always old when the time is over, but the session is not silent
		testSlowRecord(t, slowRecord{established: true, confirm: inOrder, pause: 18 * time.Second, more: 20 * min, ends: 22 * min})
	})
	t.Run("one is missing", func(t *testing.T) {
		testSlowRecord(t, slowRecord{established: true, confirm: func(n uint32) (sn, una uint32) { return 1 + n, 0 }, pause: pause, more: 20 * min, ends: 22 * min})
	})
	t.Run("gaps before the last one", func(t *testing.T) {
		testSlowRecord(t, slowRecord{established: true, confirm: func(n uint32) (sn, una uint32) { return 255 - n, 0 }, pause: pause, more: 20 * min, ends: 22 * min})
	})
}

type slowRecord struct {
	idleTimeout time.Duration                   // or 0 for the default
	established bool                            // else it is the first one
	confirm     func(n uint32) (sn, una uint32) // what KCP says about the nth segment
	pause       time.Duration                   // between two packets
	more        time.Duration                   // for how long there is more data now and then, before only the last segment comes again
	ends        time.Duration                   // when the session has to end
}

// testSlowRecord lets one segment arrive shortly before each time that the session would end.
func testSlowRecord(t *testing.T, test slowRecord) {
	const slow = 105 * time.Second
	addr := sessionAddr{"ab", 1}
	conn := newTestSession(t, addr) // KCP has goroutines outside of the bubble
	synctest.Test(t, func(t *testing.T) {
		table := newSessionTable(cmp.Or(test.idleTimeout, defaultIdleTimeout))
		toClient := sessionPacketConn{turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 512, ""), table}
		defer toClient.Close()
		var hasEnded atomic.Bool
		table.add(conn)
		if err := table.accept(conn); err != nil {
			t.Fatal(err)
		}
		streams := 0
		if test.established {
			streams = 1
			table.establish(conn)
		}
		table.serve(conn, closing{openStreams(streams), func() { hasEnded.Store(true) }})
		table.wait(conn, true)
		start := time.Now()
		for time.Since(start) < time.Hour && !hasEnded.Load() {
			table.seen(addr)
			sn, una := test.confirm(uint32(min(time.Since(start), test.more) / slow))
			toClient.WriteTo(kcpSegment(1, kcp.IKCP_CMD_ACK, sn, una, 0), addr)
			time.Sleep(test.pause)
		}
		earliest := test.ends
		if test.more > 0 && test.more < test.ends {
			earliest -= slow // the last segment arrives up to slow before the end of more
		}
		if d := time.Since(start); d < earliest || d > test.ends+test.pause {
			t.Errorf("the session ended after %v, expected %v", d, test.ends)
		}
	})
}

// While the streams of a session do not take their data, smux does not wait for more. Then something new does not shorten the time that the
// session has.
func TestNewDataWhileStalled(t *testing.T) {
	addr := sessionAddr{"ab", 1}
	conn := newTestSession(t, addr)
	synctest.Test(t, func(t *testing.T) {
		table := newSessionTable(defaultIdleTimeout)
		toClient := sessionPacketConn{turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 512, ""), table}
		defer toClient.Close()
		table.add(conn)
		if err := table.accept(conn); err != nil {
			t.Fatal(err)
		}
		table.establish(conn)
		start := time.Now()
		var ended time.Duration
		table.serve(conn, closing{openStreams(1), func() { ended = time.Since(start) }})
		table.wait(conn, true)
		table.wait(conn, false)
		table.seen(addr)
		toClient.WriteTo(kcpSegment(1, kcp.IKCP_CMD_ACK, 0, 1, 0), addr)
		time.Sleep(time.Hour)
		synctest.Wait()
		if ended != table.maxStalledSilence {
			t.Errorf("the session ended after %v, expected %v", ended, table.maxStalledSilence)
		}
	})
}

// A silent session counts once, also if smux begins to wait for its data again meanwhile.
func TestSilentCountsOnce(t *testing.T) {
	conn := newTestSession(t, sessionAddr{"ab", 1})
	synctest.Test(t, func(t *testing.T) {
		table := newSessionTable(10 * time.Second)
		table.add(conn)
		if err := table.accept(conn); err != nil {
			t.Fatal(err)
		}
		table.serve(conn, openStreams(1))
		table.establish(conn)
		expect := func(what string, sessions int) {
			t.Helper()
			table.mu.Lock()
			defer table.mu.Unlock()
			if len(table.silent) != sessions || table.silentMemory != int64(sessions*(sessionMemory+streamMemory)) {
				t.Errorf("%s: %d silent sessions with %d bytes, expected %d", what, len(table.silent), table.silentMemory, sessions)
			}
		}
		for range 2 {
			table.wait(conn, true)
			expect("smux waits for data", 0)
			time.Sleep(21 * time.Second)
			expect("silent", 1)
		}
		table.remove(conn)
		expect("ended", 0)
	})
}

// After 20 seconds of silence, the client connects to its resolver again, and the timer of the server runs out. If a packet comes just before
// the server looks, the session goes on.
func TestBackWhenTimeIsOver(t *testing.T) {
	addr := sessionAddr{"ab", 1}
	conn := newTestSession(t, addr)
	for name, isBack := range map[string]func(*sessionTable){
		"packet":             func(table *sessionTable) { table.seen(addr) },
		"data":               func(table *sessionTable) { table.wait(conn, false) },
		"smux waits":         func(table *sessionTable) { table.wait(conn, true) },
		"data, and no more":  func(table *sessionTable) { table.wait(conn, false); table.wait(conn, true) },
		"packets, many more": func(table *sessionTable) { table.seen(addr); table.seen(addr) },
	} {
		synctest.Test(t, func(t *testing.T) {
			table := newSessionTable(10 * time.Second)
			table.add(conn)
			if err := table.accept(conn); err != nil {
				t.Fatal(err)
			}
			table.serve(conn, openStreams(0)) // without a stream, no session waits for longer
			table.establish(conn)
			table.wait(conn, true)
			table.seen(addr)
			timer := table.timers[conn]
			timer.Stop()
			timer.Timer = time.AfterFunc(20*time.Second, func() {}) // it runs out, but timeOver comes later
			time.Sleep(20*time.Second + 1)                          // in the same moment, either could be first
			isBack(table)
			table.timeOver(conn)
			if table.open[addr] == nil {
				t.Errorf("%s: the session has ended", name)
			}
			table.wait(conn, true)
			time.Sleep(21 * time.Second)
			table.timeOver(conn)
			if table.open[addr] != nil {
				t.Errorf("%s: the session goes on without its client", name)
			}
		})
	}
}

// On a very slow computer, the timer can run out twice before the server looks for the first time. Each time, the client was there.
func TestBackTwice(t *testing.T) {
	addr := sessionAddr{"ab", 1}
	conn := newTestSession(t, addr)
	synctest.Test(t, func(t *testing.T) {
		table := newSessionTable(10 * time.Second)
		table.add(conn)
		if err := table.accept(conn); err != nil {
			t.Fatal(err)
		}
		table.serve(conn, openStreams(1))
		table.establish(conn)
		table.wait(conn, true)
		for range 2 {
			timer := table.timers[conn]
			timer.Stop()
			timer.Timer = time.AfterFunc(20*time.Second, func() {}) // as above
			time.Sleep(20 * time.Second)
			table.seen(addr)
		}
		for range 2 {
			table.timeOver(conn)
		}
		if table.open[addr] == nil {
			t.Error("the session has ended")
		}
		table.remove(conn)
	})
}

// What waits for a client goes with its last session, but not while it has another one.
func TestQueueOfLastSession(t *testing.T) {
	table, dropped := newSessionTable(time.Minute), 0
	table.dropQueued = func(id turbotunnel.ClientID) {
		if id != "ab" {
			t.Errorf("drops what waits for %v", id)
		}
		dropped++
	}
	add := func(conv uint32) *kcp.UDPSession {
		conn := newTestSession(t, sessionAddr{"ab", conv})
		table.add(conn)
		return conn
	}
	first, second, third := add(1), add(2), add(3)
	if err := errors.Join(table.accept(first), table.accept(second)); err != nil {
		t.Fatal(err)
	}
	table.establish(second) // it replaces the first one, and the third one is in its handshake
	for i, conn := range []*kcp.UDPSession{first, third, second} {
		if dropped > 0 {
			t.Errorf("dropped with %d sessions left", 3-i)
		}
		table.remove(conn)
	}
	if dropped != 1 {
		t.Errorf("dropped %d times", dropped)
	}
}

// closing calls the function at the end of the smux session.
type closing struct {
	openStreams
	call func()
}

func (c closing) Close() error { c.call(); return nil }

func newTestSession(t *testing.T, addr net.Addr) *kcp.UDPSession {
	t.Helper()
	packets := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 1, "")
	conn, err := kcp.NewConn3(1, addr, nil, 0, 0, packets)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close(); packets.Close() }) // KCP reads from them, and on a server it does not
	return conn
}

// When there are too many sessions without their first data, the one makes room that has waited for something new the longest, and not one that
// gets it slowly. But one that came a moment ago stays: nothing of its client can be there yet.
func TestWhoMakesRoom(t *testing.T) {
	var conns []*kcp.UDPSession // KCP has goroutines outside of the bubble
	for i := range uint32(maxAcceptedSessions + 3) {
		conns = append(conns, newTestSession(t, sessionAddr{turbotunnel.ClientID(binary.BigEndian.AppendUint32(nil, i)), 1}))
	}
	synctest.Test(t, func(t *testing.T) {
		table := newSessionTable(defaultIdleTimeout)
		toClient := sessionPacketConn{turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 512, ""), table}
		defer toClient.Close()
		var added int
		add := func() {
			time.Sleep(time.Millisecond)
			table.add(conns[added])
			if err := table.accept(conns[added]); err != nil {
				t.Fatal(err)
			}
			added++
		}
		arrive := func(segments uint32, except int) { // for the clients of the beginning
			for i, conn := range conns[:maxAcceptedSessions] {
				if i != except {
					time.Sleep(time.Millisecond)
					toClient.WriteTo(kcpSegment(1, kcp.IKCP_CMD_ACK, 0, segments, 0), conn.RemoteAddr())
				}
			}
		}
		gone := make(map[int]bool)
		expect := func(what string, number int) {
			t.Helper()
			gone[number] = true
			for i, conn := range conns[:added] {
				if isOpen := table.open[conn.RemoteAddr().(sessionAddr)] != nil; isOpen == gone[i] {
					t.Errorf("%s: session %d is open: %v", what, i, isOpen)
				}
			}
		}
		for range maxAcceptedSessions {
			add()
		}
		arrive(1, 7)
		add()
		expect("all came a moment ago, so the oldest", 0)
		time.Sleep(table.maxSilence * 3 / 4)
		for _, conn := range conns {
			table.seen(conn.RemoteAddr().(sessionAddr))
		}
		time.Sleep(table.maxSilence / 2)
		add()
		expect("the one without anything new", 7)
		arrive(2, 1)
		add()
		expect("not the new one, although it is the only one without anything new since it came", 1)
	})
}

func isClosed(conn *kcp.UDPSession) bool {
	_, err := conn.WriteBuffers(nil)
	return err != nil
}

func TestSessionLimits(t *testing.T) {
	table := newSessionTable(time.Minute)
	var conns []*kcp.UDPSession
	add := func() *kcp.UDPSession {
		i := uint32(len(conns))
		conn := newTestSession(t, sessionAddr{turbotunnel.ClientID(binary.BigEndian.AppendUint32(nil, i)), i})
		conns = append(conns, conn)
		table.add(conn)
		return conn
	}
	for range maxPendingSessions + 2 {
		add()
	}
	if n := len(table.pending); n != maxPendingSessions {
		t.Errorf("%d pending, want %d", n, maxPendingSessions)
	}
	for i, conn := range conns {
		if err := table.accept(conn); (err != nil) != (i < 2) {
			t.Errorf("accept session %d: %v", i, err)
		}
	}
	if !isClosed(conns[1]) || isClosed(conns[2]) {
		t.Error("want the two oldest pending sessions closed, and no other")
	}
	// Accepted ones have a limit of their own.
	for len(conns) < maxAcceptedSessions+3 {
		if err := table.accept(add()); err != nil {
			t.Fatal(err)
		}
	}
	if len(table.pending) != 0 || len(table.accepted) != maxAcceptedSessions {
		t.Errorf("%d pending and %d accepted, want 0 and %d", len(table.pending), len(table.accepted), maxAcceptedSessions)
	}
	if !isClosed(conns[2]) || isClosed(conns[3]) {
		t.Error("want the oldest accepted session closed, and no other")
	}
	if table.remove(conns[2]) || !table.remove(conns[3]) {
		t.Error("remove does not tell a session that made room from one that ended")
	}
}

// Two clients have the same ClientID. Until the newer one has sent data, every
// other response repeats the answers to its handshake.
func TestHandover(t *testing.T) {
	table := newSessionTable(time.Minute)
	const id = turbotunnel.ClientID("ab")
	older, newer := newTestSession(t, sessionAddr{id, 1}), newTestSession(t, sessionAddr{id, 2})
	repeats := func(limit int) (got string) {
		for range 2 {
			for _, p := range table.repeats(id, limit) {
				got += string(p) + " "
			}
			got += "| "
		}
		return got
	}
	expect := func(step, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: repeats %q, want %q", step, got, want)
		}
	}
	table.add(older)
	if err := table.accept(older); err != nil {
		t.Fatal(err)
	}
	table.keep([]byte("a"), sessionAddr{id, 1})
	expect("no older session", repeats(100), "| | ")
	table.establish(older)

	table.add(newer)
	table.keep([]byte("a"), sessionAddr{id, 2})
	expect("handshake not checked", repeats(100), "| | ")
	if err := table.accept(newer); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"p0", "p1", "p2", "p3", "p4"} {
		b := []byte(p)
		table.keep(b, sessionAddr{id, 2})
		clear(b) // KCP uses its buffers again
		table.keep([]byte("older"), sessionAddr{id, 1})
	}
	expect("handshake done", repeats(100), "p1 p2 p3 p4 | | ")
	expect("little room", repeats(9), "p3 p4 | | ")
	expect("no room", repeats(3), "| | ")
	if got := table.repeats("cd", 100); got != nil {
		t.Errorf("another ClientID got %q", got)
	}

	table.establish(newer)
	expect("established", repeats(100), "| | ")
	if !isClosed(older) || isClosed(newer) {
		t.Error("want the older session closed and the newer one open")
	}
	table.remove(older)
	if table.established[id] != newer {
		t.Error("the end of the older session removed the newer one")
	}

	// Of two sessions without data, only the newer one's answers are repeated,
	// also once the older one is established. Its own data ends the older.
	const id2 = turbotunnel.ClientID("ef")
	first, second := newTestSession(t, sessionAddr{id2, 1}), newTestSession(t, sessionAddr{id2, 2})
	for _, conn := range []*kcp.UDPSession{first, second} {
		table.add(conn)
		if err := table.accept(conn); err != nil {
			t.Fatal(err)
		}
		table.keep([]byte{'0' + byte(conn.RemoteAddr().(sessionAddr).conv)}, conn.RemoteAddr().(sessionAddr))
	}
	table.establish(first)
	if got := table.repeats(id2, 100); len(got) != 1 || string(got[0]) != "2" {
		t.Errorf("two new sessions: repeats %q", got)
	}
	if isClosed(second) {
		t.Error("the older session's data closed the newer one")
	}
	third := newTestSession(t, sessionAddr{id2, 3})
	table.add(third)
	if err := table.accept(third); err != nil {
		t.Fatal(err)
	}
	table.establish(third)
	if !isClosed(first) || !isClosed(second) || isClosed(third) || len(table.accepted) != 0 {
		t.Error("want only the newest session left")
	}
	table.establish(second)
	if table.established[id2] != third {
		t.Error("an older session replaced a newer one")
	}

	// A session that ended before its first data arrived replaces nothing.
	late := newTestSession(t, sessionAddr{id, 3})
	table.add(late)
	if err := table.accept(late); err != nil {
		t.Fatal(err)
	}
	table.keep([]byte("p"), sessionAddr{id, 3})
	table.remove(late)
	table.establish(late)
	expect("ended", repeats(100), "| | ")
	if table.established[id] != newer || isClosed(newer) {
		t.Error("a session that had ended replaced one in use")
	}

	// The repeats stop by themselves.
	slow := newTestSession(t, sessionAddr{id, 4})
	table.add(slow)
	if err := table.accept(slow); err != nil {
		t.Fatal(err)
	}
	table.keep([]byte("p"), sessionAddr{id, 4})
	table.handovers[id].until = time.Now().Add(-time.Second)
	expect("too late", repeats(100), "| | ")
}

// A session that ends without any data does not count as used.
func TestFailedReadDoesNotEstablish(t *testing.T) {
	table := newSessionTable(time.Minute)
	conn := newTestSession(t, sessionAddr{"ab", 1})
	table.add(conn)
	if err := table.accept(conn); err != nil {
		t.Fatal(err)
	}
	defer table.remove(conn)
	client, server := net.Pipe()
	client.Close()
	rw := &smuxConn{ReadWriteCloser: server, conn: conn, sessions: table}
	if _, err := rw.Read(make([]byte, 1)); err == nil {
		t.Error("read from a closed pipe")
	}
	if len(table.established) != 0 {
		t.Error("established without data")
	}
}

func TestQueueKCP(t *testing.T) {
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
	defer ttConn.Close()
	short, other := firstPacket(7)[:kcp.IKCP_OVERHEAD-1], firstPacket(7)
	other[4], other[5] = 0xf1, 0x00 // kcp-go's error correction
	ack := firstPacket(8)[:kcp.IKCP_OVERHEAD]
	ack[4] = kcp.IKCP_CMD_ACK
	binary.LittleEndian.PutUint32(ack[20:], 0) // no data
	for _, p := range [][]byte{short, other, firstPacket(7), ack} {
		queueKCP(ttConn, p, "ab")
	}
	time.AfterFunc(time.Second, func() { ttConn.Close() })
	for conv := range uint32(2) {
		if _, addr, err := ttConn.ReadFrom(make([]byte, 100)); err != nil || addr != net.Addr(sessionAddr{"ab", 7 + conv}) {
			t.Errorf("got %v, %v", addr, err)
		}
	}
	if _, addr, err := ttConn.ReadFrom(make([]byte, 100)); err == nil {
		t.Errorf("a packet that is not KCP was queued, from %v", addr)
	}
}

// Only the first packets of a session may open one.
func TestLeftoverPackets(t *testing.T) {
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 64, "")
	defer ttConn.Close()
	table := newSessionTable(time.Minute)
	conn := sessionPacketConn{ttConn, table}
	packet := func(conv uint32, cmd byte, sn uint32) []byte {
		p := firstPacket(conv)
		p[4] = cmd
		binary.LittleEndian.PutUint32(p[kcp.IKCP_SN_OFFSET:], sn)
		return p
	}
	// passes returns whether KCP gets p.
	passes := func(p []byte) bool {
		t.Helper()
		queueKCP(ttConn, p, "ab")
		queueKCP(ttConn, packet(99, kcp.IKCP_CMD_PUSH, 0), "ab") // passes always
		buf := make([]byte, 100)
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		if binary.LittleEndian.Uint32(buf) == 99 {
			return false
		}
		if _, _, err := conn.ReadFrom(buf[n:]); err != nil {
			t.Fatal(err)
		}
		return true
	}

	later := []struct {
		name string
		p    []byte
	}{
		{"data 16", packet(1, kcp.IKCP_CMD_PUSH, maxFirstSN)},
		{"data 1000", packet(1, kcp.IKCP_CMD_PUSH, 1000)},
		{"acknowledgement", packet(1, kcp.IKCP_CMD_ACK, 0)},
		{"window probe", packet(1, kcp.IKCP_CMD_WASK, 0)},
		{"window size", packet(1, kcp.IKCP_CMD_WINS, 0)},
	}
	expect := func(when string, want bool) {
		t.Helper()
		for _, test := range later {
			if got := passes(test.p); got != want {
				t.Errorf("%s, %s: passed %v, expected %v", when, test.name, got, want)
			}
		}
		for _, sn := range []uint32{0, 1, maxFirstSN - 1} {
			if !passes(packet(1, kcp.IKCP_CMD_PUSH, sn)) {
				t.Errorf("%s: data %d did not pass", when, sn)
			}
		}
	}

	expect("without a session", false)
	old := newTestSession(t, sessionAddr{"ab", 1})
	table.add(old)
	expect("with a new session", true)
	if passes(packet(2, kcp.IKCP_CMD_ACK, 0)) {
		t.Error("passed for another conversation")
	}
	if err := table.accept(old); err != nil {
		t.Fatal(err)
	}
	expect("with an accepted session", true)
	table.establish(old)
	expect("with an established session", true)
	// Its end must not be that of a newer one with the same address.
	newer := newTestSession(t, sessionAddr{"ab", 1})
	table.add(newer)
	table.remove(old)
	expect("with a newer session", true)
	table.remove(newer)
	expect("after the session", false)
}

// A client that has got data in a session that is not open any more is told so. Its
// packets do not open another one.
func TestSayLost(t *testing.T) {
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 64, "")
	defer ttConn.Close()
	table := newSessionTable(time.Minute)
	conn := sessionPacketConn{ttConn, table}
	const conv = 0x01020304
	queue := ttConn.OutgoingQueue(turbotunnel.ClientID("ab"))
	// send returns whether KCP gets p, and the answer.
	send := func(p []byte) (passes bool, answer string) {
		t.Helper()
		queueKCP(ttConn, p, "ab")
		queueKCP(ttConn, firstPacket(99), "cd") // passes always
		buf := make([]byte, 100)
		if _, _, err := conn.ReadFrom(buf); err != nil {
			t.Fatal(err)
		}
		if passes = binary.LittleEndian.Uint32(buf) == conv; passes {
			conn.ReadFrom(buf)
		}
		select {
		case p := <-queue:
			answer = string(p)
		default:
		}
		return passes, answer
	}
	const push, ack, ask = kcp.IKCP_CMD_PUSH, kcp.IKCP_CMD_ACK, kcp.IKCP_CMD_WASK
	const lost = "\x04\x03\x02\x01"
	data := kcpSegment(conv, push, 1000, 7, 10)
	for _, test := range []struct {
		name   string
		p      []byte
		passes bool
		answer string
	}{
		{"data", data, false, lost},
		{"early data", kcpSegment(conv, push, 1, 7, 10), false, lost},
		{"data after 2^31 segments", kcpSegment(conv, push, 1000, 1<<31, 10), false, lost},
		{"window probe", kcpSegment(conv, ask, 0, 7, 0), false, lost},
		{"acknowledgement", kcpSegment(conv, ack, 6, 7, 0), false, lost},
		{"acknowledgement and data", append(kcpSegment(conv, ack, 6, 7, 0), data...), false, lost},
		// The client has got nothing, so there may never have been a session.
		{"data, nothing confirmed", kcpSegment(conv, push, 1000, 0, 10), false, ""},
		{"acknowledgement, nothing confirmed", kcpSegment(conv, ack, 0, 0, 0), false, ""},
		{"first data", kcpSegment(conv, push, 0, 0, 10), true, ""},
	} {
		if passes, answer := send(test.p); passes != test.passes || answer != test.answer {
			t.Errorf("%s: %v, %x", test.name, passes, answer)
		}
	}

	ttConn.WriteTo([]byte("of a newer session"), turbotunnel.ClientID("ab"))
	if _, answer := send(data); answer != "of a newer session" || len(queue) != 0 {
		t.Errorf("got %q and %d more", answer, len(queue))
	}
	table.add(newTestSession(t, sessionAddr{"ab", conv}))
	if passes, answer := send(data); !passes || answer != "" {
		t.Errorf("open session: %v, %x", passes, answer)
	}
}

// A client that goes on after the server has ended its session does not get
// another one.
func TestNoSessionForLeftoverPackets(t *testing.T) {
	srv := newTestServer(t, time.Minute)
	c := newClientConn(t, srv, "ab")
	stream := mustEcho(t, mustConnect(t, c))
	for range maxFirstSN { // more packets than may open a session
		if err := echoes(stream, 5*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	// sessions returns how many sessions the server has open.
	sessions := func() int {
		srv.sessions.mu.Lock()
		defer srv.sessions.mu.Unlock()
		return len(srv.sessions.open)
	}
	srv.sessions.mu.Lock()
	conn := srv.sessions.established[c.id]
	srv.sessions.mu.Unlock()
	srv.sessions.end(conn) // no longer open when it returns
	// The client does not know, so it goes on sending.
	stream.SetDeadline(time.Now().Add(time.Second))
	stream.Write(bytes.Repeat([]byte("tunnel "), 200))
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if n := sessions(); n != 0 {
			t.Fatalf("%d new sessions", n)
		}
	}
}

// A session that the server ends counts as open no longer, already before it is
// removed, so that a packet that is on its way does not open it again.
func TestEndedSessionIsNotOpen(t *testing.T) {
	table := newSessionTable(time.Minute)
	add := func(clientID string, conv uint32) (*kcp.UDPSession, sessionAddr) {
		t.Helper()
		addr := sessionAddr{turbotunnel.ClientID(clientID), conv}
		conn := newTestSession(t, addr)
		table.add(conn)
		return conn, addr
	}
	accept := func(conn *kcp.UDPSession) {
		t.Helper()
		if err := table.accept(conn); err != nil {
			t.Fatal(err)
		}
	}

	conn, addr := add("ab", 1)
	table.end(conn)
	if table.seen(addr) {
		t.Error("open after its end")
	}

	older, addr := add("cd", 1)
	accept(older)
	newer, newerAddr := add("cd", 2)
	accept(newer)
	table.establish(newer)
	if table.seen(addr) || !table.seen(newerAddr) {
		t.Error("open after a newer session took over")
	}

	_, addr = add("ef", 1) // the oldest pending one
	for i := range uint32(maxPendingSessions) {
		add("gh", i)
	}
	if table.seen(addr) {
		t.Error("open after it made room for pending sessions")
	}

	first, addr := add("ij", 1)
	accept(first)
	table.mu.Lock()
	table.accepted = table.accepted[len(table.accepted)-1:] // only this one
	table.mu.Unlock()
	for i := range uint32(maxAcceptedSessions) {
		conn, _ := add("kl", i)
		accept(conn)
	}
	if table.seen(addr) {
		t.Error("open after it made room for accepted sessions")
	}
}

// A segment that says it is longer than its packet does not get to KCP, neither
// for a new session nor for an open one.
func TestSegmentLengths(t *testing.T) {
	srv := newTestServer(t, 10*time.Second)
	c := newClientConn(t, srv, "ab")
	kcpConn, err := kcp.NewConn2(turbotunnel.DummyAddr{}, nil, 0, 0, c)
	if err != nil {
		t.Fatal(err)
	}
	defer kcpConn.Close()
	kcpConn.SetStreamMode(true)
	kcpConn.SetMtu(testMTU)
	kcpConn.SetDeadline(time.Now().Add(20 * time.Second))
	rw, err := noise.NewClient(kcpConn, srv.pubkey)
	if err != nil {
		t.Fatal(err)
	}
	stream := mustEcho(t, session(t, rw))

	for _, conv := range []uint32{kcpConn.GetConv(), kcpConn.GetConv() + 1} {
		for _, length := range []uint32{2, math.MaxInt32, math.MaxInt32 + 1, math.MaxUint32} {
			p := firstPacket(conv)
			binary.LittleEndian.PutUint32(p[20:], length)
			queueKCP(srv.ttConn, p, c.id)
			queueKCP(srv.ttConn, append(firstPacket(conv), p...), c.id)
		}
	}
	if err := echoes(stream, 20*time.Second); err != nil {
		t.Errorf("the session does not work: %v", err)
	}
	srv.sessions.mu.Lock()
	defer srv.sessions.mu.Unlock()
	if n := len(srv.sessions.open); n != 1 {
		t.Errorf("%d sessions, expected 1", n)
	}
}
