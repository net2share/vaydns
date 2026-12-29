package client

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/net2share/vaydns/turbotunnel"
)

// These tests run TLSPacketConn over plain TCP. It gets a dial function anyway,
// and only the messages on the connection matter here.

func readMessage(conn net.Conn) ([]byte, error) {
	var length uint16
	if err := binary.Read(conn, binary.BigEndian, &length); err != nil {
		return nil, err
	}
	p := make([]byte, length)
	_, err := io.ReadFull(conn, p)
	return p, err
}

func writeMessage(conn net.Conn, p []byte) error {
	_, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(p))), p...))
	return err
}

var lastID atomic.Uint32

// query returns text behind the header of a DNS query. Only that matters to TLSPacketConn.
func query(text string) []byte {
	header := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(header, uint16(lastID.Add(1)))
	return append(header, text...)
}

// textOf returns the text of a query or its answer.
func textOf(message []byte) string { return string(message[min(12, len(message)):]) }

// writeAnswer sends query back as an answer.
func writeAnswer(conn net.Conn, query []byte) error {
	if len(query) < 12 {
		return io.ErrUnexpectedEOF
	}
	query[2] |= 0x80 // QR
	return writeMessage(conn, query)
}

// dotServer accepts connections and calls handle for the nth one, from 1.
func dotServer(t *testing.T, handle func(n int, conn *net.TCPConn)) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for n := 1; ; n++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				handle(n, conn.(*net.TCPConn))
			}()
		}
	}()
	return ln.Addr().String()
}

// end ends conn as resolvers do that keep reading and drop what they read. It
// returns when the client has closed the connection, too, and reports what the
// client has still sent.
func end(conn *net.TCPConn) error {
	conn.CloseWrite()
	conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	if p, err := readMessage(conn); err == nil {
		return fmt.Errorf("%q was sent after the end of the connection", textOf(p))
	} else if err != io.EOF {
		return fmt.Errorf("the client has not closed the connection: %v", err)
	}
	return nil
}

func echo(conn net.Conn) {
	for {
		p, err := readMessage(conn)
		if err != nil || writeAnswer(conn, p) != nil {
			return
		}
	}
}

func dialTCP(ctx context.Context, network, addr string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, addr)
}

func newDoTConn(t *testing.T, addr string, dial func(ctx context.Context, network, addr string) (net.Conn, error)) *TLSPacketConn {
	t.Helper()
	conn, err := NewTLSPacketConn(addr, dial, 100, turbotunnel.QueueOverflowDrop)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		conn.Close()
		waitUntil(t, "the end of all goroutines", noDoTGoroutines)
	})
	return conn
}

// keepSending sends messages until conn is closed.
func keepSending(conn *TLSPacketConn) {
	go func() {
		for {
			if _, err := conn.WriteTo(query("message"), turbotunnel.DummyAddr{}); err != nil {
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
}

// noDoTGoroutines reports whether every TLSPacketConn has ended completely.
func noDoTGoroutines() bool {
	buf := make([]byte, 1<<20)
	return !strings.Contains(string(buf[:runtime.Stack(buf, true)]), "TLSPacketConn")
}

// mustEcho sends message and fails the test if it does not come back.
func mustEcho(t *testing.T, conn *TLSPacketConn, message string) {
	t.Helper()
	mustReceive(t, conn, message, message)
}

// mustReceive sends message and fails the test if the answer is another one than
// expected.
func mustReceive(t *testing.T, conn *TLSPacketConn, message, expected string) {
	t.Helper()
	if _, err := conn.WriteTo(query(message), turbotunnel.DummyAddr{}); err != nil {
		t.Fatal(err)
	}
	result := make(chan string, 1)
	go func() {
		var buf [100]byte
		n, _, err := conn.ReadFrom(buf[:])
		if err != nil {
			result <- err.Error()
			return
		}
		result <- textOf(buf[:n])
	}()
	select {
	case got := <-result:
		if got != expected {
			t.Fatalf("got %q, expected %q", got, expected)
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("no answer to %q", message)
	}
}

func waitUntil(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; !f(); i++ {
		if i == 4000 {
			t.Fatalf("waited 20 seconds for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// When the resolver has ended a connection, the client must send nothing more over
// it. It must open the next one when there is something to send, and not before.
func TestDoTConnectionEndedByResolver(t *testing.T) {
	var connections atomic.Int32
	ended := make(chan error, 10)
	addr := dotServer(t, func(_ int, conn *net.TCPConn) {
		connections.Add(1)
		p, err := readMessage(conn)
		if err != nil || writeAnswer(conn, p) != nil {
			return
		}
		ended <- end(conn)
	})
	conn := newDoTConn(t, addr, dialTCP)
	for i, message := range []string{"one", "two", "three"} {
		mustEcho(t, conn, message)
		if err := <-ended; err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
		if n := connections.Load(); n != int32(i+1) {
			t.Fatalf("%d connections for %d messages", n, i+1)
		}
	}
}

func TestDoTFailedRedials(t *testing.T) {
	var dials atomic.Int32
	ended := make(chan error, 1)
	addr := dotServer(t, func(n int, conn *net.TCPConn) {
		if n == 1 {
			ended <- end(conn)
			return
		}
		echo(conn)
	})
	conn := newDoTConn(t, addr, func(ctx context.Context, network, addr string) (net.Conn, error) {
		if n := dials.Add(1); 2 <= n && n <= 4 {
			return nil, errors.New("resolver not reachable")
		}
		return dialTCP(ctx, network, addr)
	})
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	mustEcho(t, conn, "message")
	if n := dials.Load(); n != 5 {
		t.Errorf("%d dials, expected 5", n)
	}
}

func TestDoTFirstDialFails(t *testing.T) {
	expected := errors.New("resolver not reachable")
	conn, err := NewTLSPacketConn("127.0.0.1:1", func(context.Context, string, string) (net.Conn, error) {
		return nil, expected
	}, 100, turbotunnel.QueueOverflowDrop)
	if err != expected {
		t.Errorf("got %v, %v", conn, err)
	}
}

// Some resolvers end every connection after a number of answers. The next one must
// come at once, however often this happens.
func TestDoTNoPauseAfterAnswer(t *testing.T) {
	const n = 40
	ended := make(chan error, n)
	addr := dotServer(t, func(_ int, conn *net.TCPConn) {
		p, err := readMessage(conn)
		if err != nil || writeAnswer(conn, p) != nil {
			return
		}
		ended <- end(conn)
	})
	conn := newDoTConn(t, addr, dialTCP)
	start := time.Now()
	for i := 1; i <= n; i++ {
		mustEcho(t, conn, "message")
		if err := <-ended; err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d > n*minRedialDelay*3/4 {
			t.Fatalf("%d connections took %v", i, d)
		}
	}
}

// The pause begins when a connection has ended. A message that comes later than
// that must not wait.
func TestDoTNoPauseAfterIdleTime(t *testing.T) {
	ended := make(chan error, 10)
	addr := dotServer(t, func(_ int, conn *net.TCPConn) {
		for {
			p, err := readMessage(conn)
			if err != nil {
				return
			}
			if textOf(p) == "end" {
				ended <- end(conn)
				return
			}
			writeAnswer(conn, p)
		}
	})
	conn := newDoTConn(t, addr, dialTCP)
	shortest := time.Hour
	for i := 0; i < 4; i++ {
		// The second of these connections ends without any answer.
		for j := 0; j < 2; j++ {
			conn.WriteTo(query("end"), turbotunnel.DummyAddr{})
			if err := <-ended; err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(2 * minRedialDelay)
		start := time.Now()
		mustEcho(t, conn, "message")
		shortest = min(shortest, time.Since(start))
	}
	if shortest >= minRedialDelay {
		t.Errorf("the answer never came before %v", shortest)
	}
}

func TestNextRedialDelay(t *testing.T) {
	var delay time.Duration
	for i, expected := range []time.Duration{100, 200, 400, 800, 1600, 3200, 5000, 5000} {
		expected *= time.Millisecond
		if delay = nextRedialDelay(delay); delay != expected {
			t.Errorf("delay %d: got %v, expected %v", i, delay, expected)
		}
	}
}

// A resolver that ends every connection without an answer must not make the
// client open connections as fast as it can.
func TestDoTRedialsSlowDown(t *testing.T) {
	var dials atomic.Int32
	addr := dotServer(t, func(int, *net.TCPConn) {})
	start := time.Now()
	conn := newDoTConn(t, addr, func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		return dialTCP(ctx, network, addr)
	})
	keepSending(conn)
	// The second dial comes at once, the next ones after 100, 200 and 4 times
	// 400 ms. The pause does not grow more, because the resolver can be reached.
	waitUntil(t, "8 connections", func() bool { return dials.Load() >= 8 })
	if d := time.Since(start); d < 1900*time.Millisecond || d > 5*time.Second {
		t.Errorf("8 connections in %v", d)
	}
}

func TestDoTCloseDuringPause(t *testing.T) {
	addr := dotServer(t, func(int, *net.TCPConn) {})
	var dials atomic.Int32
	conn := newDoTConn(t, addr, func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dials.Add(1) == 1 {
			return dialTCP(ctx, network, addr)
		}
		return nil, errors.New("no connection")
	})
	keepSending(conn)
	// The dials come at once and after 100, 200, 400 and 800 ms. The next
	// pause takes 1.6 s, and Close must end it.
	waitUntil(t, "6 dials", func() bool { return dials.Load() >= 6 })
	time.Sleep(100 * time.Millisecond)
	conn.Close()
	start := time.Now()
	waitUntil(t, "the end of all goroutines", noDoTGoroutines)
	if d := time.Since(start); d > time.Second {
		t.Errorf("Close took %v to end everything", d)
	}
	if n := dials.Load(); n != 6 {
		t.Errorf("%d dials, expected 6", n)
	}
}

// Close ends the connection. The client must not take that for a lost connection
// and open a new one.
func TestDoTNoDialAfterClose(t *testing.T) {
	addr := dotServer(t, func(_ int, conn *net.TCPConn) { echo(conn) })
	for i := 0; i < 20; i++ {
		var dials atomic.Int32
		conn := newDoTConn(t, addr, func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			return dialTCP(ctx, network, addr)
		})
		mustEcho(t, conn, "message")
		for j := 0; j < 50; j++ {
			conn.WriteTo(query("message"), turbotunnel.DummyAddr{})
		}
		conn.Close()
		waitUntil(t, "the end of all goroutines", noDoTGoroutines)
		if n := dials.Load(); n != 1 {
			t.Fatalf("%d dials, expected 1", n)
		}
	}
}

func TestDoTCloseDuringDial(t *testing.T) {
	t.Run("ends the dial", func(t *testing.T) {
		addr := dotServer(t, func(int, *net.TCPConn) {})
		var dials atomic.Int32
		dialing := make(chan struct{})
		conn := newDoTConn(t, addr, func(ctx context.Context, network, addr string) (net.Conn, error) {
			if dials.Add(1) == 1 {
				return dialTCP(ctx, network, addr)
			}
			close(dialing)
			<-ctx.Done()
			return nil, ctx.Err()
		})
		keepSending(conn)
		<-dialing
		start := time.Now()
		conn.Close()
		waitUntil(t, "the end of all goroutines", noDoTGoroutines)
		if d := time.Since(start); d > dialTimeout/2 {
			t.Errorf("the dial has ended only after %v", d)
		}
	})
	// The dial may be done just before Close ends it. Nothing may be sent then.
	t.Run("closes the new connection", func(t *testing.T) {
		addr := dotServer(t, func(int, *net.TCPConn) {})
		for i := 0; i < 20; i++ {
			resolver, client := net.Pipe()
			var dials atomic.Int32
			dialing, closed := make(chan struct{}), make(chan struct{})
			conn := newDoTConn(t, addr, func(ctx context.Context, network, addr string) (net.Conn, error) {
				if dials.Add(1) == 1 {
					return dialTCP(ctx, network, addr)
				}
				close(dialing)
				<-closed
				return client, nil
			})
			keepSending(conn)
			<-dialing
			conn.Close()
			close(closed)
			resolver.SetReadDeadline(time.Now().Add(20 * time.Second))
			n, err := resolver.Read(make([]byte, 100))
			resolver.Close()
			if err != io.EOF {
				t.Fatalf("read %d bytes and error %v from a connection opened after Close", n, err)
			}
		}
	})
}

// waitingConn is a connection whose other end does not read.
type waitingConn struct {
	net.Conn
	writing chan struct{}
}

func (c waitingConn) Write(p []byte) (int, error) {
	close(c.writing)
	return c.Conn.Write(p)
}

// Close must end a write that waits, on the first connection and on later ones.
func TestDoTCloseDuringWrite(t *testing.T) {
	for _, ended := range []int32{0, 1} {
		var dials atomic.Int32
		writing := make(chan struct{})
		conn := newDoTConn(t, "", func(context.Context, string, string) (net.Conn, error) {
			resolver, client := net.Pipe()
			if dials.Add(1) <= ended {
				resolver.Close()
				return client, nil
			}
			return waitingConn{client, writing}, nil
		})
		keepSending(conn)
		<-writing
		conn.Close()
		waitUntil(t, "the end of all goroutines", noDoTGoroutines)
	}
}

// endedConn is a connection that the resolver ends, without having read anything,
// when the client begins to write.
type endedConn struct {
	net.Conn
	writing chan struct{}
}

func (c endedConn) Write(p []byte) (int, error) {
	close(c.writing)
	return c.Conn.Write(p)
}

func (c endedConn) Read([]byte) (int, error) {
	<-c.writing
	return 0, io.EOF
}

func TestDoTConnectionEndedDuringWrite(t *testing.T) {
	addr := dotServer(t, func(_ int, conn *net.TCPConn) { echo(conn) })
	var dials atomic.Int32
	conn := newDoTConn(t, addr, func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dials.Add(1) == 1 {
			conn, _ := net.Pipe() // writes wait forever
			return endedConn{conn, make(chan struct{})}, nil
		}
		return dialTCP(ctx, network, addr)
	})
	if _, err := conn.WriteTo(query("lost"), turbotunnel.DummyAddr{}); err != nil {
		t.Fatal(err)
	}
	mustEcho(t, conn, "message")
}

// failingWriteConn is a connection whose writes fail.
type failingWriteConn struct {
	net.Conn
	failed chan struct{}
}

func (c failingWriteConn) Write([]byte) (int, error) {
	close(c.failed)
	return 0, errors.New("broken pipe")
}

// When a write fails, there may still be answers to read. But the client must not
// wait for them forever.
func TestDoTAnswerAfterFailedWrite(t *testing.T) {
	addr := dotServer(t, func(_ int, conn *net.TCPConn) { echo(conn) })
	var dials atomic.Int32
	resolver, client := net.Pipe()
	defer resolver.Close()
	failed := make(chan struct{})
	conn := newDoTConn(t, addr, func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dials.Add(1) == 1 {
			return failingWriteConn{client, failed}, nil
		}
		return dialTCP(ctx, network, addr)
	})
	go func() {
		<-failed
		time.Sleep(50 * time.Millisecond)
		writeAnswer(resolver, query("answer"))
	}()
	mustReceive(t, conn, "query", "answer")
	mustEcho(t, conn, "message")
}

// When a connection has ended, nothing more may be written to it, even if there
// are messages to send.
func TestDoTNothingSentAfterEnd(t *testing.T) {
	c := &TLSPacketConn{QueuePacketConn: turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 100, turbotunnel.QueueOverflowDrop)}
	defer c.QueuePacketConn.Close()
	pipe, _ := net.Pipe()
	defer pipe.Close()
	recvDone := make(chan struct{})
	close(recvDone)
	conn := newTCPConn(failingWriteConn{pipe, make(chan struct{})})
	for range 50 {
		conn.queue <- query("message")
		if err := c.write(conn, recvDone); err != nil {
			t.Fatal("a message was written")
		}
	}
	// They go over the next connection, even if messages that were sent do not go again.
	c.limit = newTCPLimit(1, false)
	conn.underWay = make([]sentMessage, 60)
	for i := range conn.underWay {
		conn.underWay[i].n = i
	}
	if c.sendAgain(conn); len(c.toRepeat) != 50 || c.toRepeat[0].n != 10 {
		t.Errorf("%d messages go again", len(c.toRepeat))
	}
}
