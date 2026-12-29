package client

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/net2share/vaydns/internal/smux"
	"golang.org/x/net/nettest"
)

// TestMain leaves out a part of nettest.TestConn, which has no way to do that. RacyWrite
// changes the data after a Write has timed out, but smux may still send it then, which the
// race detector reports.
func TestMain(m *testing.M) {
	flag.Parse()
	skip := flag.Lookup("test.skip").Value
	skip.Set(strings.TrimPrefix(skip.String()+"|TestStreamConn/RacyWrite", "|"))
	// The tests that run at the same time mostly wait, so there can be more than processors.
	if parallel := flag.Lookup("test.parallel").Value; parallel.String() == strconv.Itoa(runtime.GOMAXPROCS(0)) {
		parallel.Set(strconv.Itoa(max(runtime.GOMAXPROCS(0), 12)))
	}
	// A panic in the receiving loop has to end the test, not only an answer.
	original := logAnswerPanic
	logAnswerPanic = func(l logger, v any) {
		if !panicExpected.Load() {
			panic(v)
		}
		original(l, v)
	}
	os.Exit(m.Run())
}

// panicExpected is for tests that cause panics.
var panicExpected atomic.Bool

func TestStreamConn(t *testing.T) {
	nettest.TestConn(t, func() (c1, c2 net.Conn, stop func(), err error) {
		stream, server, _ := newStream(t)
		return stream, server, func() { stream.Close(); server.Close() }, nil
	})
}

// newStream returns a stream of a tunnel, the server's side of it, and the tunnel's
// side of the connection below.
func newStream(t *testing.T) (net.Conn, *smux.Stream, net.Conn) {
	clientConn, serverConn := net.Pipe()
	tunnel := &Tunnel{noiseChannel: clientConn, live: newLiveness(), KeepAlive: time.Second, IdleTimeout: time.Minute}
	server, err := smux.Server(serverConn, tunnel.smuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := tunnel.InitiateSmuxSession(); err != nil {
		t.Fatal(err)
	}
	stream, err := tunnel.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := server.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	// This also keeps accepted: smux closes a stream that nobody uses any more.
	t.Cleanup(func() { tunnel.Close(); accepted.Close(); server.Close() })
	return stream, accepted, clientConn
}

func TestStreamAddr(t *testing.T) {
	stream, _, _ := newStream(t)
	for _, addr := range []net.Addr{stream.LocalAddr(), stream.RemoteAddr()} {
		// golang.org/x/crypto/ssh/knownhosts does this, for example.
		if _, _, err := net.SplitHostPort(addr.String()); err != nil {
			t.Error(err)
		}
	}
}

// writerFunc is a function as an io.Writer.
type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestStreamErrors(t *testing.T) {
	mustBe := func(t *testing.T, what string, err, expected error) {
		t.Helper()
		if !errors.Is(err, expected) {
			t.Errorf("%s: %v, expected %v", what, err, expected)
		}
		if shouldLogCopyError(err) { // in Handle
			t.Errorf("%s: %v would be logged", what, err)
		}
	}
	past := time.Now().Add(-time.Minute)

	t.Run("deadline", func(t *testing.T) {
		stream, _, _ := newStream(t)
		stream.SetReadDeadline(past)
		_, err := stream.Read(make([]byte, 1))
		mustBe(t, "Read", err, os.ErrDeadlineExceeded)
		_, err = io.Copy(io.Discard, stream)
		mustBe(t, "Copy", err, os.ErrDeadlineExceeded)
		stream.SetWriteDeadline(time.Now().Add(10 * time.Millisecond))
		_, err = stream.Write(make([]byte, 1<<20)) // more than smux sends if nobody reads
		mustBe(t, "Write", err, os.ErrDeadlineExceeded)
	})

	t.Run("closed", func(t *testing.T) {
		stream, _, _ := newStream(t)
		if err := stream.Close(); err != nil {
			t.Fatal(err)
		}
		_, readErr := stream.Read(make([]byte, 1))
		_, copyErr := io.Copy(io.Discard, stream)
		_, writeErr := stream.Write(make([]byte, 1))
		for what, err := range map[string]error{"Read": readErr, "Copy": copyErr, "Write": writeErr, "Close": stream.Close()} {
			mustBe(t, what, err, net.ErrClosed)
			mustBe(t, what, err, io.ErrClosedPipe) // as in v0.2.9
		}
	})

	// io.Copy returns nil when all is copied, and the errors of the writer as they are.
	t.Run("copy", func(t *testing.T) {
		stream, server, _ := newStream(t)
		server.Write([]byte("ab"))
		fail := writerFunc(func([]byte) (int, error) { return 0, io.EOF })
		if _, err := io.Copy(fail, stream); err != io.EOF {
			t.Errorf("returned %v, expected the error of the writer", err)
		}
		server.Write([]byte("cd"))
		server.Close()
		if n, err := io.Copy(io.Discard, stream); n != 2 || err != nil {
			t.Errorf("copied %d bytes, %v", n, err)
		}
	})
}

// When the session ends, a download that the server has finished can still be read to
// its end. Of another one, the program must not take what has arrived for all of it.
func TestReadAfterSession(t *testing.T) {
	read := func(r io.Reader) (int64, error) {
		return io.Copy(io.Discard, struct{ io.Reader }{r}) // hides WriteTo
	}
	copyAll := func(r io.Reader) (int64, error) { return io.Copy(io.Discard, r) }
	check := func(t *testing.T, size int64, finished bool, read func(io.Reader) (int64, error)) {
		stream, server, conn := newStream(t)
		server.Write([]byte("x"))
		stream.Read(make([]byte, 1)) // from here on, the server may send 1 MB ahead
		server.Write(make([]byte, size))
		if finished {
			server.Close()
		}
		conn.Close()
		<-stream.(interface{ GetDieCh() <-chan struct{} }).GetDieCh()
		n, err := read(stream)
		if finished && (n != size || err != nil) || !finished && !errors.Is(err, net.ErrClosed) {
			t.Errorf("%d of %d bytes, %v", n, size, err)
		}
	}
	for _, size := range []int64{100, 600_000} { // the second needs a window update
		for name, finished := range map[string]bool{"finished": true, "not finished": false} {
			t.Run(fmt.Sprintf("%s/%d", name, size), func(t *testing.T) {
				for range 20 { // smux may choose at random
					check(t, size, finished, read)
					check(t, size, finished, copyAll)
				}
			})
		}
	}
}
