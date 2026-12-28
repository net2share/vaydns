package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/internal/cut"
	"github.com/net2share/vaydns/internal/smux"
	"github.com/net2share/vaydns/turbotunnel"
)

// echoSession returns a session without a tunnel. Its server sends back what it gets, and
// closes the stream after a message that ends with "." or when the client has.
func echoSession(t *testing.T) (s *session, streams func() []string) {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	settings := &Tunnel{KeepAlive: time.Second, IdleTimeout: time.Minute}
	server, err := smux.Server(serverConn, settings.smuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	sess, err := smux.Client(clientConn, settings.smuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var got []string
	go func() {
		for {
			stream, err := server.AcceptStream()
			if err != nil {
				return
			}
			go func() {
				defer stream.Close()
				var data []byte
				defer func() {
					mu.Lock()
					defer mu.Unlock()
					got = append(got, string(data))
				}()
				for buf := make([]byte, 1000); !bytes.HasSuffix(data, []byte(".")); {
					n, err := stream.Read(buf)
					if err != nil {
						return
					}
					data = append(data, buf[:n]...)
					stream.Write(buf[:n])
				}
			}()
		}
	}()
	conn, err := kcp.NewConn2(turbotunnel.DummyAddr{}, nil, 0, 0, turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, ""))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sess.Close(); server.Close(); conn.Close() })
	return &session{Session: sess, conn: conn, live: newLiveness(), began: time.Now()}, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

// begin gives the link a session.
func (l *link) begin(s *session) { l.finish(newAttempt(), s, nil, 0) }

// newTestForwarder starts a forwarder. Its link does not connect by itself.
func newTestForwarder(t *testing.T, maxWaiting int) (*forwarder, *link) {
	l := newServingLink(t, withSettings(new(Tunnel)))
	ln := mustListen(t)
	f := &forwarder{link: l, ln: ln, close: func() { ln.Close() }, log: logrusLogger, maxWaiting: maxWaiting}
	done := make(chan error, 1)
	go func() { done <- f.serve(context.Background()) }()
	t.Cleanup(func() {
		l.cancel(errClosed)
		mustEndWith(t, done, net.ErrClosed)
	})
	return f, l
}

// program connects to ln and sends data.
func program(t *testing.T, ln net.Listener, data string) *net.TCPConn {
	t.Helper()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := conn.Write([]byte(data)); err != nil {
		t.Fatal(err)
	}
	return conn.(*net.TCPConn)
}

func (l *link) waitingConns() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.waiting
}

// A pause is short only when a program is waiting that has not given up.
func TestPauseWhileProgramWaits(t *testing.T) {
	const short, long = 200 * time.Millisecond, 2 * time.Second
	f, l := newTestForwarder(t, 0)
	l.mu.Lock()
	l.shortDelay = short
	l.mu.Unlock()
	check := func(name string, waiting int, d, expected time.Duration) {
		t.Helper()
		if waiting >= 0 {
			eventually(t, fmt.Sprintf("%s: not %d waiting", name, waiting), func() bool { return l.waitingConns() == waiting })
		}
		start := time.Now()
		l.finish(newAttempt(), nil, errors.New("failed"), d)
		if l.next() == nil {
			t.Fatal("the link has ended")
		}
		if took := time.Since(start); took < expected || expected < long && took >= long {
			t.Errorf("%s: %v, expected %v", name, took, expected)
		}
	}
	check("nobody", 0, long, long)
	first, second := program(t, f.ln, ""), program(t, f.ln, "second.")
	check("two programs", 2, long, short)
	check("still two programs", 2, long, short)
	check("a short pause", 2, short/4, short/4)
	first.Close()
	program(t, f.ln, "third.").Close()
	check("one program is left", 1, long, short)
	second.CloseWrite()
	check("all have given up", 0, long, long)
	time.AfterFunc(3*short, func() { program(t, f.ln, "late.") })
	check("a new program", -1, long, 3*short)

	s, streams := echoSession(t)
	l.begin(s)
	eventually(t, "the connections are not forwarded", func() bool { return len(streams()) == 3 })
	got := strings.Join(streams(), " ")
	for _, expected := range []string{"second.", "third.", "late."} {
		if !strings.Contains(got, expected) {
			t.Errorf("%q is missing in %q", expected, got)
		}
	}
}

// A program that gives up a moment after it has connected must not keep the next one
// from being noticed.
func TestPauseAfterProgramHasGivenUp(t *testing.T) {
	const long = 10 * time.Second
	for i := range 20 {
		t.Run(fmt.Sprintf("after %d ms", 5*i), func(t *testing.T) {
			t.Parallel()
			f, l := newTestForwarder(t, 0)
			l.mu.Lock()
			l.shortDelay = 50 * time.Millisecond
			l.mu.Unlock()
			first := program(t, f.ln, "")
			start := time.Now()
			time.AfterFunc(time.Duration(5*i)*time.Millisecond, func() { first.Close() })
			time.AfterFunc(300*time.Millisecond, func() {
				if next, err := net.Dial("tcp", f.ln.Addr().String()); err == nil {
					defer next.Close()
					time.Sleep(long)
				}
			})
			l.finish(newAttempt(), nil, errors.New("failed"), long)
			if l.next() == nil {
				t.Fatal("the link has ended")
			}
			if d := time.Since(start); d >= long {
				t.Errorf("a pause of %v", d)
			}
		})
	}
}

func TestShortestPause(t *testing.T) {
	for minDelay, expected := range map[time.Duration]time.Duration{
		time.Millisecond: 5 * time.Second,
		time.Minute:      time.Minute,
	} {
		tunnel := withSettings(new(Tunnel))
		tunnel.ReconnectMinDelay = minDelay
		if d := newServingLink(t, tunnel).shortDelay; d != expected {
			t.Errorf("with a minimum of %v: %v, expected %v", minDelay, d, expected)
		}
	}
}

// While there is no session, only a limited number of connections is accepted. Those that
// are of no use any more make room, also at the beginning of a session.
func TestWaitingConnections(t *testing.T) {
	const limit, more = 10, 5
	f, l := newTestForwarder(t, limit)
	useless := func() {
		program(t, f.ln, "").Close()
		program(t, f.ln, "\x05\x01\x00").Close()
	}
	for i := range limit {
		useless()
		program(t, f.ln, fmt.Sprintf("message %3d.", i))
	}
	eventually(t, "the connections are not accepted", func() bool { return l.waitingConns() == limit+1 }) // and serve itself
	for i := range more {
		useless()
		program(t, f.ln, fmt.Sprintf("message %3d.", limit+i))
	}
	if n := f.open.Load(); n > limit {
		t.Errorf("%d connections are accepted, expected at most %d", n, limit)
	}
	// Those that have given up make room for others.
	eventually(t, "there is still room", func() bool { return f.open.Load() == limit && l.waitingConns() == limit+1 })
	s, streams := echoSession(t)
	l.begin(s)
	eventually(t, "the connections are not forwarded", func() bool { return len(streams()) >= limit+more })
	eventually(t, "connections are left", func() bool { return f.open.Load() == 0 })
	// On a busy machine, the end of a useless one may be noticed too late.
	if n := len(streams()); n > limit+more+more {
		t.Errorf("%d streams, expected about %d: %q", n, limit+more, streams())
	}

	// Once the queue is empty, connections are not looked at any more: a program may well
	// close its side before it has sent anything.
	before := len(streams())
	eventually(t, "the queue is not empty", func() bool {
		time.Sleep(waitedTime + 50*time.Millisecond)
		program(t, f.ln, "").Close()
		return len(streams()) > before
	})
}

// After an error of the listener, programs may have given up as well.
func TestConnectionsAfterAcceptError(t *testing.T) {
	l := newServingLink(t, withSettings(new(Tunnel)))
	l.settings.SessionCheckInterval = 100 * time.Millisecond
	s, streams := echoSession(t)
	l.begin(s)
	ln := &failingListener{Listener: mustListen(t), failed: make(chan struct{})}
	f := &forwarder{link: l, ln: ln, close: func() { ln.Close() }, log: logrusLogger}
	done := make(chan error, 1)
	go func() { done <- f.serve(context.Background()) }()
	<-ln.failed
	for range 5 {
		program(t, ln, "").Close()
	}
	program(t, ln, "message.")
	eventually(t, "the connection is not forwarded", func() bool { return len(streams()) > 0 })
	if got := streams(); len(got) != 1 || got[0] != "message." {
		t.Errorf("forwarded %q", got)
	}
	l.cancel(errClosed)
	mustEndWith(t, done, net.ErrClosed)
}

// failingListener has a temporary error first.
type failingListener struct {
	net.Listener
	once   sync.Once
	failed chan struct{}
}

func (l *failingListener) Accept() (conn net.Conn, err error) {
	l.once.Do(func() { close(l.failed); err = &net.OpError{Op: "accept", Err: syscall.EMFILE} })
	if err != nil {
		return nil, err
	}
	return l.Listener.Accept()
}

// Connections that come just when a session has ended wait for the next one.
func TestConnectionsBetweenSessions(t *testing.T) {
	f, l := newTestForwarder(t, 0)
	first, _ := echoSession(t)
	l.begin(first)
	first.Close() // run has not noticed it yet
	conn := program(t, f.ln, "message.")
	eventually(t, "the connection does not wait", func() bool { return l.waitingConns() == 1 })
	second, _ := echoSession(t)
	l.begin(second)
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if data, err := io.ReadAll(conn); err != nil || string(data) != "message." {
		t.Errorf("got %q and %v", data, err)
	}
}

// An earlyReader notices when a program gives up, and does not lose what it has sent.
func TestEarlyReader(t *testing.T) {
	large := string(bytes.Repeat([]byte("large"), 2000))
	for _, test := range []struct {
		name, data   string
		end          func(*net.TCPConn)
		open, useful bool
	}{
		{"open", "", func(*net.TCPConn) {}, true, true},
		{"open with data", "data", func(*net.TCPConn) {}, true, true},
		{"open with a greeting", "\x05\x01\x00", func(*net.TCPConn) {}, true, true},
		{"closed", "", func(c *net.TCPConn) { c.Close() }, false, false},
		{"reset", "", func(c *net.TCPConn) { c.SetLinger(0); c.Close() }, false, false},
		{"closed after data", "data", func(c *net.TCPConn) { c.Close() }, false, true},
		{"half closed", "data", func(c *net.TCPConn) { c.CloseWrite() }, false, true},
		{"closed after a greeting", "\x05\x02\x00\x02", func(c *net.TCPConn) { c.Close() }, false, false},
		{"closed after a request", "\x05\x01\x00\x05\x01\x00\x01\x01\x02\x03\x04\x00\x50", func(c *net.TCPConn) { c.Close() }, false, true},
		{"closed after half a greeting", "\x05\x02\x00", func(c *net.TCPConn) { c.Close() }, false, true},
		{"closed after one byte", "\x05", func(c *net.TCPConn) { c.Close() }, false, true},
		{"closed after much data", large, func(c *net.TCPConn) { c.Close() }, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ln := mustListen(t)
			conn := program(t, ln, test.data)
			local, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer local.Close()
			r := newEarlyReader(local)
			test.end(conn)
			if !test.open || test.data == large {
				select {
				case <-r.ended:
				case <-time.After(20 * time.Second):
					t.Fatal("it does not notice the end")
				}
			} else {
				eventually(t, "the data does not arrive", func() bool { r.mu.Lock(); defer r.mu.Unlock(); return string(r.data) == test.data })
			}
			if open, useful := r.state(); open != test.open || useful != test.useful {
				t.Errorf("open %v, useful %v", open, useful)
			}
			if test.name == "reset" {
				return
			}
			go func() {
				if test.open { // it goes on when somebody reads
					conn.Write([]byte(" and more"))
				}
				conn.CloseWrite()
			}()
			expected := test.data
			if test.open && test.data != large {
				expected += " and more"
			}
			if data, err := io.ReadAll(r); err != nil || string(data) != expected {
				t.Errorf("got %d bytes and %v, expected %d", len(data), err, len(expected))
			}
		})
	}
}

// Only the loss of the session is an error for a local program, also while it sends something:
// then both directions fail, in any order. It gets what has arrived before.
func TestForwardLostSession(t *testing.T) {
	const size = 100_000
	for i := range 60 {
		lose := i%3 != 0
		s, _ := echoSession(t)
		stream, err := s.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		ln := mustListen(t)
		program := program(t, ln, "")
		local, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		guard := cut.NewGuard(local)
		done := make(chan struct{})
		go func() {
			defer close(done)
			forward(t.Context(), local, guard, local, stream, t.Logf)
			guard.Close()
		}()
		program.SetDeadline(time.Now().Add(20 * time.Second))
		program.Write(make([]byte, size))
		if lose {
			got := 0
			for buf := make([]byte, 1000); got < size/2; {
				n, err := program.Read(buf)
				if err != nil {
					t.Fatal(err)
				}
				got += n
			}
			time.Sleep(time.Duration(i) * 20 * time.Microsecond)
			s.Close()
		} else {
			program.Write([]byte(".")) // the server ends the connection
		}
		if _, err := io.Copy(io.Discard, program); (err != nil) != lose || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("the session is lost: %v, but the program sees %v", lose, err)
		}
		<-done
	}
}

// It is no regular end either if an upload stands still at that moment: the program has not
// ended it.
func TestForwardLostSessionDuringUpload(t *testing.T) {
	for range 30 { // both directions fail at the same time
		loseUpload(t)
	}
}

func loseUpload(t *testing.T) {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	settings := &Tunnel{KeepAlive: time.Second, IdleTimeout: time.Minute}
	server, err := smux.Server(serverConn, settings.smuxConfig()) // it reads nothing
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	sess, err := smux.Client(clientConn, settings.smuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	stream, err := sess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	ln := mustListen(t)
	program := program(t, ln, "")
	local, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	guard := cut.NewGuard(local)
	go func() { forward(t.Context(), local, guard, local, stream, t.Logf); guard.Close() }()
	program.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := program.Write(make([]byte, 400_000)); err != nil { // more than a stream takes
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	sess.Close()
	if _, err := io.Copy(io.Discard, program); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the program sees %v", err)
	}
}
