package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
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
	sessions := newSessionTable()
	ln, err := kcp.ServeConn(nil, 0, 0, sessionPacketConn{ttConn, sessions})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close(); ttConn.Close() })
	go acceptSessions(ln, sessions, privkey, testMTU, echo.Addr().String(), idleTimeout, idleTimeout/5, 64)
	return &testServer{ttConn, sessions, noise.PubkeyFromPrivkey(privkey)}
}

// clientConn carries a client's KCP packets as its DNS queries would. While
// deaf is set, the server's answers are lost.
type clientConn struct {
	srv    *testServer
	id     turbotunnel.ClientID
	deaf   atomic.Bool
	closed chan struct{}
}

func (c *clientConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	queueKCP(c.srv.ttConn, p, c.id)
	return len(p), nil
}

func (c *clientConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		select {
		case <-c.closed:
			return 0, nil, net.ErrClosed
		case b := <-c.srv.ttConn.OutgoingQueue(c.id):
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
	srv := newTestServer(t, 2*time.Second)
	sess := mustConnect(t, newClientConn(t, srv, "ab"))
	mustEcho(t, sess)
	count := func() int {
		srv.sessions.mu.Lock()
		defer srv.sessions.mu.Unlock()
		return len(srv.sessions.pending) + len(srv.sessions.accepted) + len(srv.sessions.established) + len(srv.sessions.handovers)
	}
	if n := count(); n != 1 {
		t.Fatalf("%d sessions, want 1", n)
	}
	// The client is gone without a word: the server notices when it is idle.
	sess.Close()
	for range 150 {
		if count() == 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Errorf("%d sessions left", count())
}

func newTestSession(t *testing.T, addr net.Addr) *kcp.UDPSession {
	t.Helper()
	conn, err := kcp.NewConn3(1, addr, nil, 0, 0, turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 1, ""))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func isClosed(conn *kcp.UDPSession) bool {
	_, err := conn.Write([]byte("x"))
	return err != nil
}

func TestSessionLimits(t *testing.T) {
	table := newSessionTable()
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
	table := newSessionTable()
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
func TestSessionConnFailedRead(t *testing.T) {
	client, server := net.Pipe()
	client.Close()
	conn := &sessionConn{ReadWriteCloser: server, onRead: func() { t.Error("onRead after a failed read") }}
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Error("read from a closed pipe")
	}
}

func TestQueueKCP(t *testing.T) {
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
	defer ttConn.Close()
	short, other := firstPacket(7)[:kcp.IKCP_OVERHEAD-1], firstPacket(7)
	other[4], other[5] = 0xf1, 0x00 // kcp-go's error correction
	ack := firstPacket(8)[:kcp.IKCP_OVERHEAD]
	ack[4] = kcp.IKCP_CMD_ACK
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
