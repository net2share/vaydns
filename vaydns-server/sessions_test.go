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
	ttConn *turbotunnel.QueuePacketConn
	pubkey []byte
}

// newTestServer runs the server from its KCP listener down, with an echo
// service as the upstream.
func newTestServer(t *testing.T) *testServer {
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
	ln, err := kcp.ServeConn(nil, 0, 0, sessionPacketConn{ttConn})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close(); ttConn.Close() })
	go acceptSessions(ln, privkey, testMTU, echo.Addr().String(), 10*time.Second, 2*time.Second, 64)
	return &testServer{ttConn, noise.PubkeyFromPrivkey(privkey)}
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

// connect starts a session with a new conversation number, as a client does
// for every attempt.
func connect(t *testing.T, c *clientConn, timeout time.Duration) (*smux.Session, error) {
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
	cfg := smux.DefaultConfig()
	cfg.Version, cfg.KeepAliveInterval, cfg.KeepAliveTimeout = 2, 2*time.Second, 10*time.Second
	sess, err := smux.Client(rw, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sess.Close() })
	return sess, nil
}

func mustConnect(t *testing.T, c *clientConn) *smux.Session {
	t.Helper()
	sess, err := connect(t, c, 5*time.Second)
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
		err = echoes(stream, 5*time.Second)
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
	srv := newTestServer(t)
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
	srv := newTestServer(t)
	c := newClientConn(t, srv, "ab")
	c.deaf.Store(true)
	if _, err := connect(t, c, time.Second); err == nil {
		t.Fatal("connected without hearing the server")
	}
	c.deaf.Store(false)
	start := time.Now()
	mustEcho(t, mustConnect(t, c))
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("the second attempt took %v", d)
	}
}

// A client that starts over with the same ClientID while its old session is
// still open gets a new session at once, and the old one is closed.
func TestReconnectReplacesSession(t *testing.T) {
	srv := newTestServer(t)
	c := newClientConn(t, srv, "ab")
	old := mustEcho(t, mustConnect(t, c))
	start := time.Now()
	stream := mustEcho(t, mustConnect(t, c))
	if d := time.Since(start); d > 3*time.Second {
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
	srv := newTestServer(t)
	stream := mustEcho(t, mustConnect(t, newClientConn(t, srv, "ab")))
	for i := range uint32(4 * maxPendingSessions) {
		id := binary.BigEndian.AppendUint32(nil, i)
		queueKCP(srv.ttConn, firstPacket(i+1), turbotunnel.ClientID(id))
		if i%20 == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	if err := echoes(stream, 5*time.Second); err != nil {
		t.Errorf("the session ended: %v", err)
	}
	mustEcho(t, mustConnect(t, newClientConn(t, srv, "cd")))
}

func TestPendingLimit(t *testing.T) {
	table := newSessionTable()
	var conns []*kcp.UDPSession
	for i := range uint32(maxPendingSessions + 2) {
		conn, err := kcp.NewConn3(i, turbotunnel.DummyAddr{}, nil, 0, 0, turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 1, ""))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		conns = append(conns, conn)
		table.addPending(conn)
	}
	if n := len(table.pending); n != maxPendingSessions {
		t.Errorf("%d pending, want %d", n, maxPendingSessions)
	}
	for i, conn := range conns {
		if got, want := table.removePending(conn), i >= 2; got != want {
			t.Errorf("session %d still pending = %v, want %v", i, got, want)
		}
	}
	if _, err := conns[0].Write([]byte("x")); err == nil {
		t.Error("the oldest session was not closed")
	}
}
