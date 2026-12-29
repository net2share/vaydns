package client

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode"

	utls "github.com/refraction-networking/utls"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"

	"github.com/net2share/vaydns/turbotunnel"
)

// answerOf returns a DNS response of n bytes. Only its header means something.
func answerOf(n int) []byte {
	p := bytes.Repeat([]byte{'x'}, n)
	copy(p, []byte{0, 0, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0})
	return p
}

// nextAnswer returns the next answer that conn has queued.
func nextAnswer(t *testing.T, conn net.PacketConn) []byte {
	t.Helper()
	result := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 65535)
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			n = 0
		}
		result <- buf[:n]
	}()
	select {
	case p := <-result:
		return p
	case <-time.After(20 * time.Second):
		t.Fatal("no answer")
		return nil
	}
}

// Over DoH, an answer of more than maxAnswerSize is dropped, however the resolver sends
// it, and the next one arrives.
func TestDoHAnswerSize(t *testing.T) {
	const marker = 100 // the length of the good answer that follows each case
	cases := map[string]struct {
		send   func(w http.ResponseWriter)
		queued int // the length of the answer, or 0 if it is dropped
		long   bool
	}{
		"below the limit": {func(w http.ResponseWriter) { w.Write(answerOf(maxAnswerSize - 1)) }, maxAnswerSize - 1, false},
		"at the limit":    {func(w http.ResponseWriter) { w.Write(answerOf(maxAnswerSize)) }, maxAnswerSize, false},
		"above the limit": {func(w http.ResponseWriter) { w.Write(answerOf(maxAnswerSize + 1)) }, 0, true},
		"far above":       {func(w http.ResponseWriter) { w.Write(answerOf(1 << 20)) }, 0, true},
		"in pieces": {func(w http.ResponseWriter) {
			for p := answerOf(maxAnswerSize); len(p) > 0; p = p[min(100, len(p)):] {
				w.Write(p[:min(100, len(p))])
				w.(http.Flusher).Flush()
			}
		}, maxAnswerSize, false},
		"shorter than announced": {func(w http.ResponseWriter) {
			w.Header().Set("Content-Length", "1000")
			w.Write(answerOf(500))
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}, 0, false},
		"without an end": {func(w http.ResponseWriter) {
			for p := answerOf(4096); ; {
				if _, err := w.Write(p); err != nil {
					return
				}
			}
		}, 0, true},
		"large after decompression": {func(w http.ResponseWriter) {
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			z.Write(make([]byte, 10<<20))
			z.Close()
		}, 0, true},
		"compressed at the limit": {func(w http.ResponseWriter) {
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			z.Write(answerOf(maxAnswerSize))
			z.Close()
		}, maxAnswerSize, false},
	}
	for _, c := range connections {
		name := c.proto
		if c.fingerprint != nil {
			name += " with uTLS"
		}
		t.Run(name, func(t *testing.T) {
			var next atomic.Pointer[func(w http.ResponseWriter)]
			srv := newDoHServer(t, c.proto, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/dns-message")
				(*next.Load())(w)
			})
			conn := connect(t, dohTunnel(t, srv.URL, c.fingerprint))
			defer conn.Close()
			good := func(w http.ResponseWriter) { w.Write(answerOf(marker)) }
			for name, test := range cases {
				next.Store(&test.send)
				_, err := conn.send(conn.conns[0], []byte("query"))
				if errors.Is(err, errAnswerTooLong) != test.long {
					t.Errorf("%s: got error %v", name, err)
				}
				if test.queued > 0 {
					if got := nextAnswer(t, conn); !bytes.Equal(got, answerOf(test.queued)) {
						t.Errorf("%s: got %d bytes, expected %d", name, len(got), test.queued)
					}
				}
				next.Store(&good)
				if _, err := conn.send(conn.conns[0], []byte("query")); err != nil {
					t.Fatalf("%s: then %v", name, err)
				}
				if got := nextAnswer(t, conn); len(got) != marker {
					t.Fatalf("%s: then got %d bytes", name, len(got))
				}
			}
		})
	}
}

// A response with a header of more than maxHeaderBytes is an error, and the next one is
// read again.
func TestDoHHeaderSize(t *testing.T) {
	for _, c := range connections {
		name := c.proto
		if c.fingerprint != nil {
			name += " with uTLS"
		}
		t.Run(name, func(t *testing.T) {
			var length atomic.Int32
			srv := newDoHServer(t, c.proto, func(w http.ResponseWriter, _ *http.Request) {
				for i, left := 0, int(length.Load()); left > 0; i, left = i+1, left-8192 {
					w.Header().Set(fmt.Sprintf("X-Fill-%d", i), strings.Repeat("x", min(left, 8192)))
				}
				answer(w)
			})
			conn := connect(t, dohTunnel(t, srv.URL, c.fingerprint))
			defer conn.Close()
			for _, test := range []struct {
				length int
				ok     bool
			}{{maxHeaderBytes - 8192, true}, {maxHeaderBytes + 32*1024, false}, {0, true}, {4 << 20, false}, {0, true}} {
				length.Store(int32(test.length))
				_, err := conn.send(conn.conns[0], []byte("query"))
				if (err == nil) != test.ok {
					t.Fatalf("a header of %d bytes: got error %.300v", test.length, err)
				}
				if test.ok {
					nextAnswer(t, conn)
				}
			}
		})
	}
}

// A program may have replaced http.DefaultTransport. The limit of a connection with a TLS
// fingerprint over HTTP/1.1 is the same then.
func TestDoHHeaderSizeWithTransportOfProgram(t *testing.T) {
	var length atomic.Int32
	srv := newDoHServer(t, "HTTP/1.1", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Fill", strings.Repeat("x", int(length.Load())))
		answer(w)
	})
	old := http.DefaultTransport
	http.DefaultTransport = struct{ http.RoundTripper }{old}
	t.Cleanup(func() { http.DefaultTransport = old })
	conn := connect(t, dohTunnel(t, srv.URL, &utls.HelloFirefox_120))
	defer conn.Close()
	for _, size := range []int{0, maxHeaderBytes + 32*1024, 0} {
		length.Store(int32(size))
		_, err := conn.send(conn.conns[0], []byte("query"))
		if (err == nil) != (size == 0) {
			t.Fatalf("a header of %d bytes: got error %.300v", size, err)
		}
		if err == nil {
			nextAnswer(t, conn)
		}
	}
}

// A redirect or a Content-Type can be very long as well.
func TestDoHLongValues(t *testing.T) {
	long := strings.Repeat("a", 5000)
	for name, handler := range map[string]http.HandlerFunc{
		"redirect": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "http://"+long+"/dns-query")
			w.WriteHeader(http.StatusTemporaryRedirect)
		},
		// A resolver keeps the path, which some use to tell their users apart.
		"redirect with the path": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "http://other.example"+r.URL.Path)
			w.WriteHeader(http.StatusTemporaryRedirect)
		},
		"Content-Type": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/"+long)
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := newDoHServer(t, "HTTP/1.1", handler)
			conn := connect(t, dohTunnel(t, srv.URL+"/secret-of-the-user", nil))
			defer conn.Close()
			_, err := conn.send(conn.conns[0], []byte("query"))
			recorded := conn.stats.pathStats().err.Load()
			if err == nil || recorded == nil {
				t.Fatal("no error")
			}
			for _, err := range []error{err, *recorded} {
				if text := err.Error(); len(text) > 1000 || strings.Contains(text, "secret") {
					t.Errorf("got %d bytes: %.300q", len(text), text)
				}
			}
		})
	}
}

// numbered returns an answer of n bytes to query.
func numbered(query []byte, n int) []byte {
	p := answerOf(n)
	copy(p, query[:2])
	return p
}

// Over TCP and DoT, an answer of more than maxAnswerSize is dropped, and the connection
// goes on.
func TestStreamAnswerSize(t *testing.T) {
	sizes := []int{maxAnswerSize - 1, maxAnswerSize, maxAnswerSize + 1, 65535, maxAnswerSize + 1, 100}
	const inPieces = 200
	addr := dotServer(t, func(n int, conn *net.TCPConn) {
		if n > 1 {
			t.Error("the client has opened another connection")
		}
		p, err := readMessage(conn)
		if err != nil {
			return
		}
		for _, size := range sizes {
			writeMessage(conn, numbered(p, size))
		}
		message := numbered(p, maxAnswerSize)
		message = append([]byte{byte(len(message) >> 8), byte(len(message))}, message...)
		for len(message) > 0 {
			n := min(inPieces, len(message))
			conn.Write(message[:n])
			message = message[n:]
		}
		echo(conn)
	})
	hook := logtest.NewGlobal()
	conn := newDoTConn(t, addr, dialTCP)
	conn.WriteTo(query("first"), turbotunnel.DummyAddr{})
	for _, size := range []int{maxAnswerSize - 1, maxAnswerSize, 100, maxAnswerSize} {
		if got := nextAnswer(t, conn); len(got) != size {
			t.Fatalf("got %d bytes, expected %d", len(got), size)
		}
	}
	mustEcho(t, conn, "next")
	// The dropped ones count as answers too: the resolver has answered.
	conn.connMu.Lock()
	answers := conn.conns[0].answers
	conn.connMu.Unlock()
	if expected := len(sizes) + 2; answers != expected {
		t.Errorf("%d answers on the connection, expected %d", answers, expected)
	}
	if n := logLines(hook, "dropped an answer of"); n != 1 {
		t.Errorf("%d warnings, expected 1", n)
	}
}

// An answer that never gets as long as it has announced does not stop the tunnel.
func TestStreamAnswerWithoutEnd(t *testing.T) {
	for name, after := range map[string]func(*net.TCPConn){
		"ends": func(*net.TCPConn) {},
		"goes on byte by byte": func(conn *net.TCPConn) {
			for {
				if _, err := conn.Write([]byte{0}); err != nil {
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			setAnswerTimeout(t, 100*time.Millisecond)
			addr := dotServer(t, func(n int, conn *net.TCPConn) {
				if n > 1 {
					echo(conn)
					return
				}
				p, err := readMessage(conn)
				if err != nil {
					return
				}
				conn.Write(append([]byte{0xff, 0xff}, numbered(p, 1000)...))
				after(conn)
			})
			conn := newDoTConn(t, addr, dialTCP)
			done := make(chan struct{})
			var sending sync.WaitGroup
			sending.Add(1)
			go func() {
				defer sending.Done()
				for {
					conn.WriteTo(query("message"), turbotunnel.DummyAddr{})
					select {
					case <-done:
						return
					case <-time.After(10 * time.Millisecond):
					}
				}
			}()
			if got := nextAnswer(t, conn); textOf(got) != "message" {
				t.Errorf("got %q", textOf(got))
			}
			close(done)
			sending.Wait()
		})
	}
}

// Connect names the reason why the answers of a TCP resolver are of no use.
func TestConnectAnswerTooLong(t *testing.T) {
	addr := dotServer(t, func(_ int, conn *net.TCPConn) {
		for {
			p, err := readMessage(conn)
			if err != nil || writeMessage(conn, numbered(p, maxAnswerSize+1)) != nil {
				return
			}
		}
	})
	resolver, err := NewResolver(ResolverTypeTCP, addr)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewTunnelServer("t.example.com", strings.Repeat("01", 32))
	if err != nil {
		t.Fatal(err)
	}
	tunnel, err := NewTunnel(resolver, server)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tunnel.Logger = slog.New(slog.NewTextHandler(writerFunc(func(p []byte) (int, error) {
		if bytes.Contains(p, []byte("dropped an answer of")) {
			cancel()
		}
		return len(p), nil
	}), nil))
	done := make(chan error, 1)
	go func() { done <- tunnel.Connect(ctx) }()
	select {
	case err := <-done:
		if !errors.Is(err, errAnswerTooLong) {
			t.Errorf("got error %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("no dropped answer")
	}
}

// A limit for headers that the program has set in http.DefaultTransport stays.
func TestDoHHeaderLimitOfProgram(t *testing.T) {
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	for _, set := range []int64{0, 1000, 10 << 20} {
		program := old.(*http.Transport).Clone()
		program.MaxResponseHeaderBytes = set
		http.DefaultTransport = program
		expected := set
		if set == 0 {
			expected = maxHeaderBytes
		}
		if got := newDoHTransport(nil).(*http.Transport).MaxResponseHeaderBytes; got != expected {
			t.Errorf("with %d: a limit of %d, expected %d", set, got, expected)
		}
	}
}

func TestKindLimit(t *testing.T) {
	var limit kindLimit
	now := time.Now()
	count := func(kind func(i int) int) (n int) {
		for i := range 1000 {
			if limit.ok(kind(i), now) {
				n++
			}
		}
		return n
	}
	if n := count(func(int) int { return 429 }); n != 1 {
		t.Errorf("%d lines for one kind", n)
	}
	if !limit.ok(503, now) {
		t.Error("a new kind is not logged")
	}
	if n := count(func(i int) int { return 1000 + i }); n != maxWarnKinds-2 {
		t.Errorf("%d more lines for 1000 kinds, expected %d", n, maxWarnKinds-2)
	}
	if limit.ok(429, now.Add(errorLogInterval-time.Millisecond)) {
		t.Error("logged again too early")
	}
	now = now.Add(errorLogInterval)
	if n := count(func(i int) int { return i }); n != maxWarnKinds {
		t.Errorf("%d lines after the interval, expected %d", n, maxWarnKinds)
	}
}

// rawResolver is a resolver over HTTP/1.1 that answers each request with what response
// returns, which net/http's server could not send.
func rawResolver(t *testing.T, response func(n int) string) string {
	var n atomic.Int32
	addr := dotServer(t, func(_ int, conn *net.TCPConn) {
		buf := make([]byte, 4096)
		for {
			// The requests are small and come one after another.
			var request []byte
			for !bytes.HasSuffix(request, []byte("query")) {
				k, err := conn.Read(buf)
				if err != nil {
					return
				}
				request = append(request, buf[:k]...)
			}
			if _, err := io.WriteString(conn, response(int(n.Add(1)))); err != nil {
				return
			}
		}
	})
	return "http://" + addr + "/dns-query"
}

// Many responses without a DNS message do not fill the log, however their texts change,
// and a new status code is still logged. No line is long or has control characters.
func TestDoHWarnings(t *testing.T) {
	var status atomic.Int32
	var retryAfter atomic.Pointer[string]
	url := rawResolver(t, func(n int) string {
		return fmt.Sprintf("HTTP/1.1 %d number %d \x1b[31m\rtime=fake %s\r\nRetry-After: %s\r\nContent-Length: 0\r\n\r\n",
			status.Load(), n, strings.Repeat("y", 3000), *retryAfter.Load())
	})
	hook := logtest.NewGlobal()
	tunnel := dohTunnel(t, url, nil)
	conn := connect(t, tunnel)
	defer conn.Close()
	start := time.Now()
	send := func(code int, value string, times int) {
		t.Helper()
		status.Store(int32(code))
		retryAfter.Store(&value)
		for range times {
			if _, err := conn.send(conn.conns[0], []byte("query")); err != nil {
				t.Fatal(err)
			}
		}
	}
	warnings := func(text string) (n int) {
		for _, entry := range hook.AllEntries() {
			if entry.Level <= log.WarnLevel && strings.Contains(entry.Message, text) {
				n++
			}
		}
		return n
	}
	// A new interval may begin, but only so many.
	atMost := func(what, text string, each int) {
		t.Helper()
		most := each * (1 + int(time.Since(start)/errorLogInterval))
		if n := warnings(text); n < 1 || n > most {
			t.Errorf("%s: %d warnings, expected 1 to %d", what, n, most)
		}
	}
	send(429, "0", 1000)
	atMost("the same status 1000 times", "number", 1)
	send(503, "0", 1)
	if warnings(`got "503 number`) != 1 {
		t.Error("a new status code is not logged")
	}
	for i := range 1000 {
		send(500+i%100, "nonsense"+strings.Repeat("z", 3000), 1)
	}
	for i := range 100 { // no pause, so each of these has a line to log
		send(500+i, "0", 1)
	}
	atMost("1000 others", "", maxWarnKinds)
	for _, entry := range hook.AllEntries() {
		if len(entry.Message) > 1000 || strings.ContainsFunc(entry.Message, func(r rune) bool { return !unicode.IsPrint(r) }) {
			t.Fatalf("logged %d bytes: %.300q", len(entry.Message), entry.Message)
		}
	}
	// The same text ends up in the error of an attempt to connect.
	last := conn.stats.pathStats().err.Load()
	if last == nil {
		t.Fatal("the error is not recorded")
	}
	text := (*last).Error()
	if !strings.HasPrefix(text, "HTTP status 599 number") || len(text) > 1000 || strings.ContainsAny(text, "\x1b\r\n") {
		t.Errorf("got %d bytes: %.300q", len(text), text)
	}
}

// Errors of net/http repeat what the resolver has sent.
func TestDoHLongError(t *testing.T) {
	url := rawResolver(t, func(int) string {
		return "HTTP/1.1 200 OK\r\n\x1b[31mno colon " + strings.Repeat("y", 100000) + "\r\n\r\n"
	})
	conn := connect(t, dohTunnel(t, url, nil))
	defer conn.Close()
	_, err := conn.send(conn.conns[0], []byte("query"))
	if err == nil {
		t.Fatal("no error")
	}
	text := err.Error()
	if len(text) > 1000 || !strings.Contains(text, "malformed MIME header") || strings.ContainsAny(text, "\x1b\r\n") {
		t.Errorf("got %d bytes: %.300q", len(text), text)
	}
}

func TestReadableError(t *testing.T) {
	// The end of an error often says what is wrong.
	certificate := "x509: certificate is valid for " + strings.Repeat("host.example.net, ", 20) + "not dns.example"
	if err := readable(errors.New(certificate)); err.Error() != certificate {
		t.Errorf("got %q", err)
	}
	for text, expected := range map[string]string{
		"HTTP status 429 Too Many Requests": "HTTP status 429 Too Many Requests",
		`a "quoted" \ text, ö`:              `a "quoted" \ text, ö`,
		"a\nb\r\x1b\x00":                    `a\nb\r\x1b\x00`,
		"\x9b31m":                           `\x9b31m`,
		strings.Repeat("a", maxErrorText):   strings.Repeat("a", maxErrorText),
		strings.Repeat("a", maxErrorText+1): strings.Repeat("a", maxErrorText) + "...",
		// Cut in the middle of a letter, the others stay readable.
		"x" + strings.Repeat("я", maxErrorText/2): "x" + strings.Repeat("я", maxErrorText/2-1) + `\xd1...`,
	} {
		original := errors.New(text)
		err := readable(original)
		if err.Error() != expected || !errors.Is(err, original) {
			t.Errorf("%+q: got %+q", text, err.Error())
		}
	}
}
