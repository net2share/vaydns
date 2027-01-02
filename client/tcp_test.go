package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// The tests in dot_test.go use TCP without TLS as well: how a connection ends, when the
// next one comes, and what Close does.

func setAnswerTimeout(t *testing.T, d time.Duration) {
	old := answerTimeout.Swap(int64(d))
	t.Cleanup(func() { answerTimeout.Store(old) })
}

// A resolver for TCP gets the messages with their length, and nothing else.
func TestTCPResolver(t *testing.T) {
	addr := dotServer(t, func(_ int, conn *net.TCPConn) {
		for {
			query, err := readMessage(conn)
			if err != nil || writeMessage(conn, txtAnswer(query)) != nil {
				return
			}
		}
	})
	conn := mustConnect(t, Resolver{ResolverType: ResolverTypeTCP, ResolverAddr: addr})
	for id := range uint16(3) {
		mustWriteTo(t, conn, testQuery(t, id, dns.RRTypeTXT))
		if got := readID(t, conn); got != id {
			t.Errorf("got answer %d to query %d", got, id)
		}
	}
}

// The error names the address, and the likely reason if there is no connection.
func TestTCPRefused(t *testing.T) {
	const hint = "does the resolver offer DNS over TCP?"
	addr := freeAddr(t)
	_, err := Resolver{ResolverType: ResolverTypeTCP, ResolverAddr: addr}.PacketConn(context.Background())
	if err == nil || !strings.Contains(err.Error(), hint) || !strings.Contains(err.Error(), addr) {
		t.Errorf("got error %v", err)
	}
	for expected, hinted := range map[error]bool{
		context.DeadlineExceeded:       true, // the packets are dropped
		&net.DNSError{IsTimeout: true}: false,
		syscall.ENETUNREACH:            false,
		context.Canceled:               false,
	} {
		_, err := Resolver{ResolverType: ResolverTypeTCP, ResolverAddr: addr, DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: expected}
		}}.PacketConn(context.Background())
		if !errors.Is(err, expected) || strings.Contains(err.Error(), hint) != hinted {
			t.Errorf("got error %v, expected %v with the hint: %v", err, expected, hinted)
		}
	}
}

// waitForEnd waits until the client knows that its connection has ended. A message that it
// sends just before that is lost.
func waitForEnd(t *testing.T, conn *TLSPacketConn) {
	t.Helper()
	eventually(t, "the client does not notice the end of the connection", func() bool {
		conn.connMu.Lock()
		defer conn.connMu.Unlock()
		return len(conn.conns) == 0
	})
}

// A connection is replaced if there is no answer to a query, whether there was one before
// or not.
func TestConnectionWithoutAnswers(t *testing.T) {
	setAnswerTimeout(t, 50*time.Millisecond)
	silent := make(chan int, 10) // connections with a query that gets no answer
	ended := make(chan int, 10)
	addr := dotServer(t, func(n int, conn *net.TCPConn) {
		for {
			p, err := readMessage(conn)
			if err != nil {
				ended <- n
				return
			}
			switch textOf(p) {
			case "slow":
				time.Sleep(1200 * time.Millisecond) // twice the pause between two checks
				fallthrough
			case "message":
				writeAnswer(conn, p)
			default:
				silent <- n
			}
		}
	})
	expect := func(ch chan int, n int) {
		t.Helper()
		select {
		case got := <-ch:
			if got != n {
				t.Fatalf("connection %d, expected %d", got, n)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("connection %d is still in use", n)
		}
	}
	conn := newDoTConn(t, addr, dialTCP)
	conn.WriteTo(query("lost"), turbotunnel.DummyAddr{})
	expect(silent, 1)
	expect(ended, 1)
	waitForEnd(t, conn)

	setAnswerTimeout(t, 5*time.Second) // enough for an answer on a slow machine
	mustEcho(t, conn, "message")
	setWaiting := func(since time.Time) (before time.Time) {
		conn.connMu.Lock()
		defer conn.connMu.Unlock()
		before, conn.conns[0].waiting = conn.conns[0].waiting, since
		return before
	}
	if !setWaiting(time.Time{}).IsZero() {
		t.Error("the client still waits after the answer")
	}
	conn.WriteTo(query("lost"), turbotunnel.DummyAddr{})
	expect(silent, 2)
	setWaiting(time.Now().Add(-time.Hour))
	expect(ended, 2)
	waitForEnd(t, conn)
	mustEcho(t, conn, "slow") // The next one begins anew.
}

// The log says why connections end, if that is not normal. While all of them do, there is
// one warning, and the others are for debugging.
func TestConnectionWarnings(t *testing.T) {
	const noAnswer = "has ended the connection without an answer"
	reset := func(conn *net.TCPConn) { conn.SetLinger(0) }
	for _, test := range []struct {
		name     string
		handle   func(conn *net.TCPConn)
		expected []string
	}{
		{"ended", func(conn *net.TCPConn) { readMessage(conn) }, []string{noAnswer}},
		{"reset", func(conn *net.TCPConn) { readMessage(conn); reset(conn) }, []string{noAnswer}},
		{"no DNS", func(conn *net.TCPConn) {
			readMessage(conn)
			io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\n\r\n")
			io.Copy(io.Discard, conn) // Closing it at once can discard the text.
		}, []string{"no answer to a query"}},
		{"wrong ID", func(conn *net.TCPConn) {
			p, err := readMessage(conn)
			if err != nil {
				return
			}
			p[0]++
			writeAnswer(conn, p)
			conn.CloseWrite()
			io.Copy(io.Discard, conn)
		}, []string{noAnswer}},
		{"silent", func(conn *net.TCPConn) { io.Copy(io.Discard, conn) }, []string{"no answer from the resolver", "for 100ms"}},
		{"reset after an answer", func(conn *net.TCPConn) {
			p, _ := readMessage(conn)
			writeAnswer(conn, p)
			readMessage(conn)
			reset(conn)
		}, []string{"connection to the resolver"}},
		{"ended after an answer", func(conn *net.TCPConn) {
			p, _ := readMessage(conn)
			writeAnswer(conn, p)
			conn.CloseWrite()
			io.Copy(io.Discard, conn)
		}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			setAnswerTimeout(t, time.Hour)
			if test.name == "silent" {
				setAnswerTimeout(t, 100*time.Millisecond)
			}
			hook := logtest.NewGlobal()
			level := log.GetLevel()
			defer log.SetLevel(level)
			log.SetLevel(log.DebugLevel)
			start := time.Now()
			var connections atomic.Int32
			addr := dotServer(t, func(_ int, conn *net.TCPConn) {
				connections.Add(1)
				test.handle(conn)
			})
			conn := newDoTConn(t, addr, dialTCP)
			keepSending(conn)
			go io.Copy(io.Discard, connReader{conn})
			// Close may come before the messages about the last two.
			waitUntil(t, "6 connections", func() bool { return connections.Load() >= 6 })
			conn.Close()
			waitUntil(t, "the end of all goroutines", noDoTGoroutines)
			allowed := 1 + int(time.Since(start)/networkErrorWarnInterval) // on a very slow machine
			warnings, others := 0, 0
			for _, entry := range hook.AllEntries() {
				if !strings.Contains(entry.Message, addr) {
					continue
				}
				for _, text := range test.expected {
					if !strings.Contains(entry.Message, text) {
						t.Errorf("logged %q, expected %q", entry.Message, text)
					}
				}
				if entry.Level <= log.WarnLevel {
					warnings++
				} else {
					others++
				}
			}
			if test.expected == nil && warnings+others > 0 ||
				test.expected != nil && (warnings < 1 || warnings > allowed || warnings+others < 4) {
				t.Errorf("%d warnings and %d other messages for %d connections", warnings, others, connections.Load())
			}
		})
	}
}

// The limit is above the time after which BIND answers that it has got no answer itself, and
// a session outlives a connection that is replaced after it.
func TestAnswerTimeout(t *testing.T) {
	const bind, check, reconnect = 10 * time.Second, 10, 2 * time.Second
	limit := time.Duration(answerTimeout.Load())
	if end := DefaultIdleTimeout * 3 / 2; limit <= bind || limit+limit/check+reconnect > end {
		t.Errorf("the limit is %v, that of BIND %v, and a session ends after %v", limit, bind, end)
	}
}

// After the program was stopped for some time, a connection is not silent at once, but soon.
func TestSilentAfterStop(t *testing.T) {
	const limit = 11 * time.Second
	conn := newTCPConn(nil)
	now := time.Now()
	if conn.isSilent(now, limit, time.Minute) || conn.isSilent(now, limit, 0) {
		t.Error("silent without a message under way")
	}
	conn.waiting = now.Add(-time.Minute)
	if conn.isSilent(now, limit, time.Minute) {
		t.Error("silent before the answers could be read")
	}
	if left := limit - conn.silentFor(now); left != resumeTime || conn.isSilent(now, limit, 0) {
		t.Errorf("%v left, expected %v", left, resumeTime)
	}
	conn.waiting = now.Add(-time.Minute)
	if !conn.isSilent(now, limit, 100*time.Millisecond) {
		t.Error("not silent although the program was running")
	}
}

// What follows on a connection is read from the wrong place on after something else than an
// answer. So it is of no use any more, whatever comes.
func TestLostPlace(t *testing.T) {
	formErr := func(id byte) []byte { return []byte{id, 1, 0x80, 1, 0, 0, 0, 0, 0, 0, 0, 0} }
	withQuestion := query("FORMERR")
	withQuestion[2], withQuestion[3] = 0x80, 1
	for name, test := range map[string]struct {
		garbage []byte
		replace bool
	}{
		// BIND 9.11 answers like this when it has read our queries from a wrong place on.
		"FORMERR without a question":  {formErr(1), true},
		"FORMERR with a question":     {withQuestion, false},
		"the middle of an answer":     {[]byte("example\x03com\x00\x00\x10\x00\x01"), true},
		"shorter than a header":       {[]byte{0, 1, 0x81, 0x80, 0, 1, 0, 1}, true},
		"empty":                       {nil, true},
		"a query":                     {query("query"), true},
		"an answer to a notification": {[]byte{0, 1, 0xa0, 0, 0, 1, 0, 0, 0, 0, 0, 0}, true},
		"two questions":               {[]byte{0, 1, 0x80, 0, 0, 2, 0, 0, 0, 0, 0, 0}, true},
		"SERVFAIL without a question": {[]byte{0, 1, 0x80, 2, 0, 0, 0, 0, 0, 0, 0, 0}, false},
	} {
		t.Run(name, func(t *testing.T) {
			setAnswerTimeout(t, time.Hour)
			addr := dotServer(t, func(n int, conn *net.TCPConn) {
				p, err := readMessage(conn)
				if err == nil && n == 1 {
					writeMessage(conn, test.garbage)
				} else if err == nil {
					writeAnswer(conn, p)
				}
				echo(conn)
			})
			conn := newDoTConn(t, addr, dialTCP)
			conn.WriteTo(query("lost"), turbotunnel.DummyAddr{})
			if !test.replace {
				if n, _, err := conn.ReadFrom(make([]byte, 100)); err != nil || n != len(test.garbage) {
					t.Errorf("read %d bytes, %v", n, err)
				}
				mustEcho(t, conn, "message")
				return
			}
			waitForEnd(t, conn)
			mustEcho(t, conn, "message")
		})
	}
}

// Something on the way may answer with the wrong ID, or send the question back. Such a message is no answer
// of the resolver, so there is a pause before the next connection, which gets the same query.
func TestPauseAfterWrongAnswers(t *testing.T) {
	wrongID := func(conn net.Conn, p []byte) {
		p = bytes.Clone(p)
		p[0]++
		writeAnswer(conn, p)
	}
	for name, bad := range map[string]func(conn net.Conn, p []byte){
		"wrong ID":                   wrongID,
		"the question":               func(conn net.Conn, p []byte) { writeMessage(conn, p) },
		"wrong ID, and the question": func(conn net.Conn, p []byte) { wrongID(conn, p); writeMessage(conn, p) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var connections atomic.Int32
			addr := dotServer(t, func(_ int, conn *net.TCPConn) {
				connections.Add(1)
				p, err := readMessage(conn)
				if err == nil {
					bad(conn, p)
				}
			})
			conn, err := Resolver{ResolverType: ResolverTypeTCP, ResolverAddr: addr}.PacketConn(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			go io.Copy(io.Discard, connReader{conn})
			start := time.Now()
			mustWriteTo(t, conn, query("message"))
			time.Sleep(time.Second)
			// The second one comes at once, and the next ones after 100, 200 and 400 ms.
			n := int(connections.Load())
			if most := 4 + int(time.Since(start)/maxReconnectDelay); n < 2 || n > most {
				t.Errorf("%d connections in %v, expected 2 to %d", n, time.Since(start), most)
			}
		})
	}
}

// A query that no connection has an answer to is given up at some time. The next one is not.
func TestQueryGivenUp(t *testing.T) {
	c := &TLSPacketConn{limit: newTCPLimit(maxTCPConns, true)}
	p := query("message")
	c.toRepeat = []sentMessage{{p: p}}
	fail := func(answered bool) {
		conn := newTCPConn(nil)
		conn.answered, conn.underWay = answered, c.toRepeat
		c.toRepeat = nil
		c.sendAgain(conn)
	}
	for range 3 * maxFailed { // These work, and end after some answers.
		fail(true)
	}
	for i := range maxFailed {
		if len(c.toRepeat) != 1 {
			t.Fatalf("given up after %d connections", i)
		}
		fail(false)
	}
	if len(c.toRepeat) != 0 {
		t.Errorf("not given up after %d connections", maxFailed)
	}
}

// connReader reads the messages of a net.PacketConn.
type connReader struct{ net.PacketConn }

func (r connReader) Read(p []byte) (int, error) {
	n, _, err := r.ReadFrom(p)
	return n, err
}

// The end of the tunnel is no failure of the resolver.
func TestNoWarningAfterClose(t *testing.T) {
	hook := logtest.NewGlobal()
	read := make(chan struct{})
	addr := dotServer(t, func(_ int, conn *net.TCPConn) {
		readMessage(conn)
		close(read)
		io.Copy(io.Discard, conn)
	})
	conn := newDoTConn(t, addr, dialTCP)
	conn.WriteTo(query("message"), turbotunnel.DummyAddr{})
	<-read
	conn.Close()
	waitUntil(t, "the end of all goroutines", noDoTGoroutines)
	for _, entry := range hook.AllEntries() {
		if strings.Contains(entry.Message, addr) || strings.Contains(entry.Message, "closed network connection") {
			t.Errorf("logged %q", entry.Message)
		}
	}
}
