package main

import (
	"context"
	"io"
	"maps"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/net2share/vaydns/internal/smux"
	log "github.com/sirupsen/logrus"
	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
)

const testFastMTU = 1200

// startServer runs the server from its KCP listener down, with its own upstream.
// serve handles each upstream connection.
func startServer(t *testing.T, idleTimeout time.Duration, sessions *sessionTable, serve func(socketConn)) *testServer {
	t.Helper()
	level := log.GetLevel()
	log.SetLevel(log.ErrorLevel)
	t.Cleanup(func() { log.SetLevel(level) })
	upstream, upstreamAddr := listenUpstream(t)
	go func() {
		for {
			c, err := upstream.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
			go serve(c.(socketConn))
		}
	}()
	privkey, err := noise.GeneratePrivkey()
	if err != nil {
		t.Fatal(err)
	}
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 20*time.Second, 0, "")
	ln, err := kcp.ServeConn(nil, 0, 0, sessionPacketConn{ttConn, sessions})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close(); ttConn.Close() })
	go acceptSessions(ln, sessions, privkey, testFastMTU, upstreamAddr, idleTimeout/5, 256)
	return &testServer{ttConn, sessions, noise.PubkeyFromPrivkey(privkey)}
}

// fastSession is like connect, with a KCP connection fast enough to fill the
// buffers of the server.
func fastSession(t *testing.T, c *clientConn) *smux.Session {
	t.Helper()
	conn, err := kcp.NewConn2(turbotunnel.DummyAddr{}, nil, 0, 0, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetStreamMode(true)
	conn.SetNoDelay(1, 10, 2, 1)
	conn.SetWindowSize(256, 256)
	conn.SetMtu(testFastMTU)
	rw, err := noise.NewClient(conn, c.srv.pubkey)
	if err != nil {
		t.Fatal(err)
	}
	return session(t, rw)
}

// countHandlers returns a function that counts the running calls of handleStream, without
// those from before, which earlier tests may have left.
func countHandlers() func() int {
	running := func() map[string]bool {
		buf := make([]byte, 1<<22)
		goroutines := make(map[string]bool)
		for stack := range strings.SplitSeq(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
			if strings.Contains(stack, "vaydns-server.handleStream(") {
				goroutine, _, _ := strings.Cut(stack, " [")
				goroutines[goroutine] = true
			}
		}
		return goroutines
	}
	before := running()
	return func() int {
		now := running()
		maps.DeleteFunc(now, func(goroutine string, _ bool) bool { return before[goroutine] })
		return len(now)
	}
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute) // for a very busy machine
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("still waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// forgotten reports whether the table has no session left.
func forgotten(t *sessionTable) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.pending)+len(t.accepted)+len(t.established)+len(t.timers) == 0
}

func open(t *testing.T, sess *smux.Session) *smux.Stream {
	t.Helper()
	stream, err := sess.OpenStream()
	if err == nil {
		_, err = stream.Write([]byte("request"))
	}
	if err != nil {
		t.Fatal(err)
	}
	return stream
}

// An upstream that says nothing and does not close is let go once the session
// has ended.
func TestUpstreamClosedWithSession(t *testing.T) { overEachNetwork(t, testUpstreamClosedWithSession) }

func testUpstreamClosedWithSession(t *testing.T) {
	handlers := countHandlers()
	sessions := newSessionTable(time.Second)
	sessions.sessionEndTimeout = 100 * time.Millisecond
	srv := startServer(t, time.Second, sessions, func(socketConn) {})
	c := newClientConn(t, srv, "gone")
	sess := fastSession(t, c)
	open(t, sess)
	waitFor(t, "the stream", func() bool { return handlers() == 1 })

	c.gone.Store(true)
	waitFor(t, "the handler to end", func() bool { return handlers() == 0 })
	waitFor(t, "the session to be forgotten", func() bool { return forgotten(sessions) })
}

// With used-up receive buffers, smux does not read. The session stays as long
// as its client sends packets, and ends when it stops.
func TestSessionWithStalledUploads(t *testing.T) {
	handlers := countHandlers()
	const streams = 40
	sessions := newSessionTable(time.Second)
	sessions.maxStalledSilence = 3 * time.Second
	sessions.sessionEndTimeout = 100 * time.Millisecond
	srv := startServer(t, time.Second, sessions, func(c socketConn) { c.SetReadBuffer(4096) })
	c := newClientConn(t, srv, "gone")
	sess := fastSession(t, c)
	sent := make(chan int, 1024)
	// All of them first: on Windows, where the system keeps less of an upload, some of
	// them are enough to block the session, and then no other can be opened.
	uploads := make([]*smux.Stream, streams)
	for i := range uploads {
		uploads[i] = open(t, sess)
	}
	for _, stream := range uploads {
		go func() {
			chunk := make([]byte, 32*1024)
			for {
				n, err := stream.Write(chunk)
				if err != nil {
					return
				}
				sent <- n
			}
		}()
	}
	reading := func() bool { // whether smux waits for data
		sessions.mu.Lock()
		defer sessions.mu.Unlock()
		for _, timer := range sessions.timers {
			if timer.waiting {
				return true
			}
		}
		return false
	}
	// Wait until the uploads stand still.
	deadline := time.After(3 * time.Minute) // for a very busy machine
	for total, still := 0, false; !still || total < 4<<20; {
		select {
		case n := <-sent:
			total += n
			still = false
		case <-time.After(time.Second):
			still = !reading()
		case <-deadline:
			t.Fatalf("%d bytes sent, too few or not standing still", total)
		}
	}

	time.Sleep(2 * sessions.maxStalledSilence)
	if n := handlers(); n != streams {
		t.Fatalf("%d of %d streams are left for a live client", n, streams)
	}

	c.gone.Store(true)
	waitFor(t, "the handlers to end", func() bool { return handlers() == 0 })
	waitFor(t, "the session to be forgotten", func() bool { return forgotten(sessions) })
}

// Uploads that their upstreams do not take must not block new connections.
func TestStalledUploads(t *testing.T) { overEachNetwork(t, testStalledUploads) }

func testStalledUploads(t *testing.T) {
	const stalled = 15
	const upload = 6 << 20 // more than the system and smux keep for a stalled one
	srv := startServer(t, 10*time.Second, newSessionTable(10*time.Second), func(c socketConn) {
		kind := make([]byte, 1)
		if io.ReadFull(c, kind); kind[0] == 'n' {
			io.CopyN(io.Discard, c, upload)
			c.Write(kind)
		}
	})
	sess := fastSession(t, newClientConn(t, srv, "up"))
	send := func(kind string) *smux.Stream {
		stream, err := sess.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		stream.SetDeadline(time.Now().Add(2 * time.Minute)) // for a very busy machine
		go stream.Write([]byte(kind + strings.Repeat("x", upload)))
		return stream
	}
	for range stalled {
		send("stalled")
	}
	// The streams take turns, so the others are stalled before this one is done.
	if _, err := send("n").Read(make([]byte, 1)); err != nil {
		t.Fatalf("no answer to a new connection beside %d stalled uploads: %v", stalled, err)
	}
}

// closeRecorder reports that it was closed.
type closeRecorder chan struct{}

func (c closeRecorder) Close() error { close(c); return nil }

// establishedSession adds a session to the table that has delivered data, so
// that it does not wait for more. A closeRecorder stands for its smux session.
func establishedSession(t *testing.T, table *sessionTable, conv uint32) closeRecorder {
	t.Helper()
	conn := newTestSession(t, sessionAddr{"ab", conv})
	table.add(conn)
	if err := table.accept(conn); err != nil {
		t.Fatal(err)
	}
	closed := make(closeRecorder)
	table.serve(conn, closed)
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })
	rw := &smuxConn{ReadWriteCloser: server, conn: conn, sessions: table}
	go client.Write([]byte("x"))
	if _, err := rw.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { table.remove(conn) })
	return closed
}

// While smux does not read, the session has the longer time, which every packet
// starts again, and then smux is closed.
func TestStalledSilence(t *testing.T) {
	table := newSessionTable(250 * time.Millisecond)
	table.maxStalledSilence = 2 * time.Second
	closed := establishedSession(t, table, 1)
	stillOpen := func(why string) {
		t.Helper()
		select {
		case <-closed:
			t.Fatal(why)
		default:
		}
	}

	// Longer than maxSilence, without a packet so far.
	time.Sleep(time.Second)
	stillOpen("closed too early")
	for start := time.Now(); time.Since(start) < 3*time.Second; time.Sleep(100 * time.Millisecond) {
		table.seen(sessionAddr{"ab", 1})
	}
	stillOpen("closed although packets arrive")
	// Longer than maxSilence, and not yet maxStalledSilence.
	time.Sleep(time.Second)
	stillOpen("closed too early")
	select {
	case <-closed:
	case <-time.After(20 * time.Second):
		t.Fatal("not closed")
	}
}

// A stalled session that another one replaces is closed at once.
func TestReplacedStalledSession(t *testing.T) {
	table := newSessionTable(time.Minute)
	first := establishedSession(t, table, 1)
	establishedSession(t, table, 2)
	select {
	case <-first:
	default:
		t.Error("the replaced session is not closed")
	}
}

func TestMaxStalledSilence(t *testing.T) {
	if d := newSessionTable(time.Second).maxStalledSilence; d != stalledSilence {
		t.Errorf("got %v", d)
	}
	if d := newSessionTable(10 * time.Minute).maxStalledSilence; d != 20*time.Minute {
		t.Errorf("got %v", d)
	}
}

// Once the client has closed a stream, an upstream that keeps the connection
// open is let go. The session goes on.
func TestFinishedStreamClosed(t *testing.T) { overEachNetwork(t, testFinishedStreamClosed) }

func testFinishedStreamClosed(t *testing.T) {
	handlers := countHandlers()
	sessions := newSessionTable(10 * time.Second)
	sessions.finishedTimeout = 500 * time.Millisecond
	upload := make(chan int64, 1)
	srv := startServer(t, 10*time.Second, sessions, func(c socketConn) {
		// Read late: the time starts when the upload is written.
		time.Sleep(time.Second)
		n, _ := io.Copy(io.Discard, c)
		upload <- n
	})
	sess := fastSession(t, newClientConn(t, srv, "done"))
	stream := open(t, sess)
	stream.Close()

	select {
	case n := <-upload:
		if n != int64(len("request")) {
			t.Errorf("upstream got %d bytes", n)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("no upload")
	}
	waitFor(t, "the handler to end", func() bool { return handlers() == 0 })
	if sess.IsClosed() {
		t.Error("the session ended")
	}
}

// While the stream is open, a slow upstream has all the time to answer.
func TestSlowAnswer(t *testing.T) {
	sessions := newSessionTable(10 * time.Second)
	sessions.finishedTimeout = 100 * time.Millisecond
	srv := startServer(t, 10*time.Second, sessions, func(c socketConn) {
		io.ReadFull(c, make([]byte, len("request")))
		time.Sleep(time.Second)
		c.Write([]byte("answer"))
	})
	stream := open(t, fastSession(t, newClientConn(t, srv, "slow")))
	stream.SetReadDeadline(time.Now().Add(20 * time.Second))
	if _, err := io.ReadFull(stream, make([]byte, len("answer"))); err != nil {
		t.Fatal(err)
	}
}

// No dial starts once the session has ended.
func TestDialEndsWithSession(t *testing.T) { overEachNetwork(t, testDialEndsWithSession) }

func testDialEndsWithSession(t *testing.T) {
	_, upstream := listenUpstream(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// Without a dial, the stream is never used.
	if err := handleStream(ctx, newSessionTable(time.Second), nil, upstream, 1); err != nil {
		t.Fatal(err)
	}
}
