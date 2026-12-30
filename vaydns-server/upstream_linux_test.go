package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"golang.org/x/sys/unix"
)

// fullSocket returns the path of a socket whose queue is full, and its listener.
func fullSocket(t *testing.T) (path string, ln int) {
	t.Helper()
	path = socketPath(t)
	ln, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(ln) })
	if err := unix.Bind(ln, &unix.SockaddrUnix{Name: path}); err != nil {
		t.Fatal(err)
	}
	if err := unix.Listen(ln, 1); err != nil {
		t.Fatal(err)
	}
	for range 10 {
		conn, err := net.Dial("unix", path)
		if errors.Is(err, syscall.EAGAIN) {
			return path, ln
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
	}
	t.Fatal("the socket does not get full")
	return "", 0
}

// When too many connections wait for the program behind a socket, the next ones wait as well, like
// over TCP. They end with the session.
func TestFullSocket(t *testing.T) {
	handlers := countHandlers()
	path, ln := fullSocket(t)
	tunnel := newTunnelTo(t, "unix:"+path, 100, "")
	const n = 5
	var conns []net.Conn
	for range n {
		conns = append(conns, mustDial(t, tunnel))
	}
	for start := time.Now(); handlers() != n; time.Sleep(10 * time.Millisecond) {
		if time.Since(start) > 20*time.Second {
			t.Fatalf("%d streams wait, expected %d", handlers(), n)
		}
	}
	time.Sleep(100 * time.Millisecond) // it tries more than once
	if got := handlers(); got != n {
		t.Fatalf("after a moment, %d streams wait, expected %d", got, n)
	}
	go func() {
		for {
			fd, _, err := unix.Accept(ln)
			if err != nil {
				return
			}
			go func() {
				defer unix.Close(fd)
				buf := make([]byte, 100)
				for {
					n, err := unix.Read(fd, buf)
					if n <= 0 || err != nil {
						return
					}
					unix.Write(fd, buf[:n])
				}
			}()
		}
	}()
	for i, conn := range conns {
		if err := echo(conn); err != nil {
			t.Errorf("connection %d: %v", i, err)
		}
	}

	path, _ = fullSocket(t)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	if _, err := dialUpstream(ctx, "unix:"+path); err != errFull {
		t.Errorf("after the time for it, the reason is %v", err)
	}
	cancel()
	ctx, cancel = context.WithCancel(t.Context())
	ended := make(chan error, 1)
	go func() { ended <- handleStream(ctx, newSessionTable(time.Second), nil, "unix:"+path, 1) }()
	select {
	case err := <-ended:
		t.Errorf("it does not wait: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-ended:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(20 * time.Second):
		t.Error("it goes on after the end of the session")
	}
}

// A program can close its reading side of a Unix socket and still send. The rest of an upload is dropped
// then, so that it does not block the session, and the stream ends like any other. That is so too if the
// socket is full at that moment, and the server waits for room in it.
func TestProgramReadsNoMore(t *testing.T) {
	for _, isFull := range []bool{false, true} {
		t.Run(fmt.Sprintf("full %v", isFull), func(t *testing.T) { testProgramReadsNoMore(t, isFull) })
	}
}

func testProgramReadsNoMore(t *testing.T, isFull bool) {
	const limit = time.Minute // for a very busy machine
	defer func(saved string) { upstreamNetwork = saved }(upstreamNetwork)
	upstreamNetwork = "unix"
	handlers := countHandlers()
	sessions := newSessionTable(10 * time.Second)
	sessions.finishedTimeout = 300 * time.Millisecond
	answer := make(chan struct{})
	srv := startServer(t, 10*time.Second, sessions, func(c socketConn) {
		kind := make([]byte, 4)
		if _, err := io.ReadFull(c, kind); err != nil {
			return
		}
		if string(kind) == "echo" {
			io.Copy(c, c)
			return
		}
		if isFull {
			waitUntilFull(t, c.(*net.UnixConn))
		}
		c.CloseRead()
		<-answer
		c.Write([]byte("answer"))
	})
	sess := fastSession(t, newClientConn(t, srv, "stop"))
	stream, err := sess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	stream.SetDeadline(time.Now().Add(limit))
	if _, err := stream.Write(append([]byte("stop"), make([]byte, 10_000_000)...)); err != nil { // a session keeps 4 MB
		t.Fatalf("the upload: %v", err)
	}
	other, err := sess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	other.SetDeadline(time.Now().Add(limit))
	if _, err := other.Write([]byte("echodata")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(other, make([]byte, 4)); err != nil {
		t.Fatalf("another stream: %v", err)
	}
	other.Close()
	close(answer)
	if _, err := io.ReadFull(stream, make([]byte, len("answer"))); err != nil {
		t.Errorf("the answer: %v", err)
	}
	stream.Close()
	for start := time.Now(); handlers() != 0; time.Sleep(10 * time.Millisecond) {
		if time.Since(start) > limit {
			t.Fatalf("%d streams stay", handlers())
		}
	}
}

// waitUntilFull waits until nothing more comes in, although the other side wants to send.
func waitUntilFull(t *testing.T, c *net.UnixConn) {
	raw, err := c.SyscallConn()
	if err != nil {
		t.Error(err)
		return
	}
	for last, same := 0, 0; same < 20; time.Sleep(20 * time.Millisecond) {
		n := 0
		raw.Control(func(fd uintptr) { n, _ = unix.IoctlGetInt(int(fd), unix.TIOCINQ) })
		if n != last || n < 50_000 {
			last, same = n, 0
		} else {
			same++
		}
	}
}

// At the end of an upload, the program can ask the system whether it is complete: without POLLHUP from
// poll, it is. With POLLHUP, something can be missing. That is so for a slow program too, also if it is
// busy for some time before it reads the end, and if it is sending at the same time. A complete upload
// never ends with an error.
func TestSocketEnds(t *testing.T) {
	const size = 300_000 // more than the system keeps
	type end struct {
		n      int
		err    error
		hungUp bool
	}
	const busy = 2 * time.Second
	for _, test := range []struct {
		name     string
		sends    bool
		complete bool
		busy     time.Duration // between the last bytes and the end
		finishes bool          // whether it finishes sending before it reads the end
	}{
		{"complete", false, true, 0, false},
		{"complete, busy", false, true, busy, false},
		{"complete, beside an answer", true, true, 0, false},
		{"complete, beside an answer, busy", true, true, busy, false},
		{"complete, after an answer, busy", true, true, busy, true},
		{"cut", false, false, 0, false},
		{"cut, busy", false, false, busy, false},
		{"cut, beside an answer", true, false, 0, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			defer func(saved string) { upstreamNetwork = saved }(upstreamNetwork)
			upstreamNetwork = "unix"
			sessions := newSessionTable(10 * time.Second)
			ends := make(chan end, 1)
			all := make(chan struct{})
			srv := startServer(t, 10*time.Second, sessions, func(c socketConn) {
				if test.sends && !test.finishes {
					go chat(c)
				}
				n, buf := 0, make([]byte, 16*1024)
				for {
					m, err := c.Read(buf)
					if n += m; m > 0 && n == size {
						close(all)
						if test.finishes {
							c.Write(make([]byte, 100_000)) // the client takes nothing any more
							c.CloseWrite()
						}
						time.Sleep(test.busy)
					}
					if err != nil {
						raw, rawErr := c.(*net.UnixConn).SyscallConn()
						if rawErr != nil {
							t.Error(rawErr)
							return
						}
						e := end{n: n, err: err}
						raw.Control(func(fd uintptr) {
							fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
							unix.Poll(fds, 0)
							e.hungUp = fds[0].Revents&unix.POLLHUP != 0
						})
						ends <- e
						return
					}
					if n < size { // the end has a limit
						time.Sleep(time.Millisecond)
					}
				}
			})
			sess := fastSession(t, newClientConn(t, srv, "ends"))
			stream, err := sess.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			go io.Copy(io.Discard, stream)
			if _, err := stream.Write(make([]byte, size)); err != nil {
				t.Fatal(err)
			}
			if test.complete {
				stream.Close()
			} else {
				<-all
				sessions.mu.Lock()
				var conn *kcp.UDPSession
				for _, c := range sessions.established {
					conn = c
				}
				sessions.mu.Unlock()
				sessions.end(conn)
			}
			select {
			case e := <-ends:
				if e.n != size || e.hungUp == test.complete && !test.finishes { // after its own end, it cannot tell
					t.Errorf("%d of %d bytes, %v, POLLHUP %v", e.n, size, e.err, e.hungUp)
				}
				if e.err != io.EOF && !(test.sends && !test.complete && errors.Is(e.err, syscall.ECONNRESET)) {
					t.Errorf("the end is %v", e.err)
				}
			case <-time.After(40 * time.Second):
				t.Error("the upload does not end")
			}
		})
	}
}
