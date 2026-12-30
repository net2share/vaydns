package cut

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	endTime = time.Second
	os.Exit(m.Run())
}

// connect returns both ends of a connection.
func connect(t *testing.T, network string) (ours, program net.Conn) {
	t.Helper()
	addr := "127.0.0.1:0"
	if network == "unix" {
		addr = filepath.Join(shortTempDir(t), "s")
	}
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if program, err = net.Dial(network, ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if ours, err = ln.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ours.Close(); program.Close() })
	program.SetDeadline(time.Now().Add(20 * time.Second))
	return ours, program
}

// shortTempDir returns a directory whose name is short enough for a Unix socket.
func shortTempDir(t *testing.T) string {
	dir, err := os.MkdirTemp("", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// readAll returns how much there was and how it ended.
func readAll(conn net.Conn) (int64, error) {
	n, err := io.Copy(io.Discard, conn)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return n, errors.New("nothing ends the connection")
	}
	return n, err
}

// Without Finished, the program sees an error, over TCP and over TLS.
func TestGuard(t *testing.T) {
	certificates := httptest.NewUnstartedServer(nil)
	certificates.StartTLS()
	defer certificates.Close()
	for _, network := range []string{"tcp", "tls", "unix"} {
		if network == "unix" && runtime.GOOS == "windows" {
			continue // there, the other side does not always learn of the end
		}
		for _, finished := range []bool{false, true} {
			var ours, program net.Conn
			if network == "tls" {
				ours, program = connect(t, "tcp")
				ours, program = tls.Server(ours, certificates.TLS), tls.Client(program, &tls.Config{InsecureSkipVerify: true})
			} else {
				ours, program = connect(t, network)
			}
			g := NewGuard(ours)
			go func() {
				ours.Write([]byte("data"))
				if finished {
					g.Finished()
				}
				g.WaitDelivered(context.Background())
				g.Close()
			}()
			n, err := readAll(program)
			if n != 4 && runtime.GOOS != "windows" {
				t.Errorf("%s: %d bytes", network, n)
			}
			if regular := finished || network == "unix"; (err == nil) != regular {
				t.Errorf("%s, finished %v: %v", network, finished, err)
			}
		}
	}
}

// A program that is slow or pauses gets everything before the reset.
func TestWaitDelivered(t *testing.T) {
	if _, ok := undelivered(new(net.TCPConn)); !ok {
		t.Skip("the system does not say how much is delivered")
	}
	const size = 3 << 20 // more than the systems on both sides keep
	ours, program := connect(t, "tcp")
	g := NewGuard(ours)
	written := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		ours.Write(make([]byte, size))
		close(written)
		g.WaitDelivered(context.Background())
		g.Close()
	}()
	select {
	case <-done:
		t.Fatal("it does not wait")
	case <-time.After(300 * time.Millisecond):
	}
	if n, err := readAll(program); n != size || err == nil {
		t.Errorf("got %d of %d bytes and %v", n, size, err)
	}
	<-written

	// It ends with the context, and when the program is gone.
	for name, end := range map[string]func(net.Conn, context.CancelFunc){
		"context": func(_ net.Conn, cancel context.CancelFunc) { cancel() },
		"program": func(program net.Conn, _ context.CancelFunc) { program.Close() },
	} {
		ours, program := connect(t, "tcp")
		ours.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
		ours.Write(make([]byte, 100<<20)) // more than fits
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		go func() { NewGuard(ours).WaitDelivered(ctx); close(done) }()
		time.AfterFunc(50*time.Millisecond, func() { end(program, cancel) })
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Errorf("%s: still waiting", name)
		}
	}
}

// With a Unix socket, the end of a finished connection waits until the program has read everything,
// and has had time to see that the connection is closed in one direction only.
func TestWaitForEnd(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the system does not say how much the program has read")
	}
	ours, program := connect(t, "unix")
	g := NewGuard(ours)
	ours.Write(make([]byte, 1000))
	g.WaitDelivered(context.Background()) // not finished: there is nothing to wait for
	g.Finished()
	ours.(*net.UnixConn).CloseWrite()
	done := make(chan struct{})
	go func() {
		g.WaitDelivered(context.Background())
		g.Close()
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("it does not wait")
	case <-time.After(endTime * 3 / 2):
	}
	start := time.Now()
	if n, err := readAll(program); n != 1000 || err != nil {
		t.Errorf("got %d bytes and %v", n, err)
	}
	if _, err := program.Write([]byte("x")); err != nil {
		t.Errorf("the connection is closed: %v", err)
	}
	select {
	case <-done:
		if d := time.Since(start); d < endTime {
			t.Errorf("the program had only %v to see the end", d)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("still waiting")
	}
}

// The wait ends as soon as the program has finished sending, and the program sees a regular end, not a
// reset, although nobody has read what it has sent.
func TestProgramFinishesFirst(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the system does not say whether the program has finished")
	}
	defer func(saved time.Duration) { endTime = saved }(endTime)
	endTime = time.Hour
	ours, program := connect(t, "unix")
	g := NewGuard(ours)
	ours.Write([]byte("data"))
	g.Finished()
	ours.(*net.UnixConn).CloseWrite()
	program.Write([]byte("an answer that nobody takes"))
	program.(*net.UnixConn).CloseWrite()
	done := make(chan struct{})
	go func() {
		g.WaitDelivered(context.Background())
		g.Close()
		close(done)
	}()
	if _, err := io.ReadFull(program, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("still waiting")
	}
	if n, err := readAll(program); n != 0 || err != nil {
		t.Errorf("at the end: %d bytes and %v", n, err)
	}
}

// fakeStream has some messages, and then an error. An error can also come with a message, as
// from smux when the session has ended.
type fakeStream struct {
	messages []string
	end      error
}

var errSession = errors.New("the session has ended")

func (s *fakeStream) WriteTo(w io.Writer) (int64, error) {
	n, err := s.Read(make([]byte, 100))
	if n > 0 {
		w.Write(make([]byte, n))
	}
	return int64(n), err
}

func (s *fakeStream) Read(p []byte) (int, error) {
	if len(s.messages) == 0 {
		return 0, s.end
	}
	n := copy(p, s.messages[0])
	s.messages = s.messages[1:]
	return n, errSession
}

func TestCopy(t *testing.T) {
	for _, end := range []error{io.EOF, errSession} {
		var n writeCounter
		dstErr, srcErr := Copy(&n, &fakeStream{[]string{"one", "two", "three"}, end})
		if n != 11 || dstErr != nil || (srcErr == nil) != (end == io.EOF) || srcErr != nil && srcErr != end {
			t.Errorf("%v: %d bytes, %v, %v", end, n, dstErr, srcErr)
		}
	}
	ours, _ := connect(t, "tcp")
	ours.Close()
	if dstErr, srcErr := Copy(ours, &fakeStream{[]string{"one", "two"}, errSession}); !errors.Is(dstErr, net.ErrClosed) || srcErr != nil {
		t.Errorf("a closed connection: %v, %v", dstErr, srcErr)
	}
}

type writeCounter int

func (n *writeCounter) Write(p []byte) (int, error) { *n += writeCounter(len(p)); return len(p), nil }

// When the process ends, for whatever reason, that is no regular end either. Windows resets
// all connections that a process leaves open, also finished ones.
func TestProcessEnds(t *testing.T) {
	const env = "VAYDNS_TEST_CUT"
	if addr := os.Getenv(env); addr != "" {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			os.Exit(1)
		}
		guard := NewGuard(conn)
		conn.Write([]byte("data"))
		io.ReadFull(conn, make([]byte, 1)) // until the test has accepted the connection
		if os.Getenv(env+"_FINISHED") == "true" {
			guard.Finished()
		}
		os.Exit(0)
	}
	for _, finished := range []bool{false, true} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		cmd := exec.Command(os.Args[0], "-test.run=^TestProcessEnds$")
		cmd.Env = append(os.Environ(), env+"="+ln.Addr().String(), fmt.Sprintf("%s_FINISHED=%v", env, finished))
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		// Not after the end of the process, because Windows forgets connections that have
		// been reset before.
		ln.(*net.TCPListener).SetDeadline(time.Now().Add(20 * time.Second))
		conn, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		conn.Write([]byte("x"))
		if err := cmd.Wait(); err != nil {
			t.Fatal(err)
		}
		if _, err := readAll(conn); (err == nil) != (finished && runtime.GOOS != "windows") {
			t.Errorf("finished %v: %v", finished, err)
		}
		conn.Close()
	}
}
