package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func newTestListener(t *testing.T, shortPause time.Duration) *localListener {
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	l := &localListener{TCPListener: ln, accept: ln.Accept, shortPause: shortPause, maxWaiting: maxWaiting}
	t.Cleanup(func() { ln.Close(); l.closeWaiting() })
	return l
}

// program connects to l and sends data.
func program(t *testing.T, l net.Listener, data string) *net.TCPConn {
	t.Helper()
	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := conn.Write([]byte(data)); err != nil {
		t.Fatal(err)
	}
	return conn.(*net.TCPConn)
}

// A pause is short only when a program is waiting that has not given up.
func TestPauseWhileProgramWaits(t *testing.T) {
	const short, long = 200 * time.Millisecond, 2 * time.Second
	l := newTestListener(t, short)
	check := func(name string, d, expected time.Duration) {
		t.Helper()
		start := time.Now()
		l.pause(context.Background(), d)
		if took := time.Since(start); took < expected || expected < long && took >= long {
			t.Errorf("%s: %v, expected %v", name, took, expected)
		}
	}
	check("nobody", long, long)
	first, second := program(t, l, ""), program(t, l, "second")
	check("two programs", long, short)
	check("still two programs", long, short)
	check("a short pause", short/4, short/4)
	first.Close()
	program(t, l, "third").Close()
	check("one program is left", long, short)
	second.CloseWrite()
	check("all have given up", long, long)
	time.AfterFunc(3*short, func() { program(t, l, "late") })
	check("a new program", long, 3*short)

	for _, expected := range []string{"second", "third", "late"} {
		local, _, err := l.next(20 * time.Second)
		if err != nil {
			t.Fatal(err)
		}
		data := make([]byte, len(expected))
		if _, err := io.ReadFull(local.r, data); err != nil || string(data) != expected {
			t.Errorf("got %q and %v, expected %q", data, err, expected)
		}
		local.Close()
	}

	ctx, cancel := context.WithCancel(context.Background())
	context.AfterFunc(ctx, func() { l.Close() })
	time.AfterFunc(short, cancel)
	start := time.Now()
	l.pause(ctx, time.Minute)
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("%v after the end of the context", d)
	}
}

// A program that gives up a moment after it has connected must not keep the next one
// from being noticed.
func TestPauseAfterProgramHasGivenUp(t *testing.T) {
	const long = 10 * time.Second
	for i := range 20 {
		t.Run(fmt.Sprintf("after %d ms", 5*i), func(t *testing.T) {
			t.Parallel()
			l := newTestListener(t, 50*time.Millisecond)
			first := program(t, l, "")
			start := time.Now()
			time.AfterFunc(time.Duration(5*i)*time.Millisecond, func() { first.Close() })
			time.AfterFunc(300*time.Millisecond, func() {
				if next, err := net.Dial("tcp", l.Addr().String()); err == nil {
					defer next.Close()
					time.Sleep(long)
				}
			})
			l.pause(context.Background(), long)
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
		l := newLocalListener(nil, nil, minDelay)
		if l.shortPause != expected {
			t.Errorf("with a minimum of %v: %v, expected %v", minDelay, l.shortPause, expected)
		}
		if l.maxWaiting != maxWaiting {
			t.Errorf("room for %d connections", l.maxWaiting)
		}
	}
}

// Connections that are of no use any more are not kept, and only a limited number of
// the others.
func TestWaitingConnections(t *testing.T) {
	const limit, more = 10, 5
	l := newTestListener(t, 50*time.Millisecond)
	l.maxWaiting = limit
	for i := range limit + more {
		program(t, l, "").Close()
		program(t, l, "\x05\x01\x00").Close()
		program(t, l, fmt.Sprintf("message %3d", i)).Close()
	}
	program(t, l, "waiting")
	// When the limit is reached, nobody knows whether a program waits behind them.
	start := time.Now()
	l.pause(context.Background(), time.Minute)
	if d := time.Since(start); d > 50*time.Second {
		t.Errorf("a pause of %v", d)
	}
	if len(l.waiting) != limit {
		t.Errorf("%d connections, expected %d", len(l.waiting), limit)
	}
	for i := range limit {
		local, _, err := l.next(20 * time.Second)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(local.r)
		if expected := fmt.Sprintf("message %3d", i); err != nil || string(data) != expected {
			t.Fatalf("got %q and %v, expected %q", data, err, expected)
		}
		local.Close()
	}
	l.pause(context.Background(), time.Minute)
	if n := len(l.waiting); n != more+1 { // the last of them is still open
		t.Errorf("%d connections, expected %d", n, more+1)
	}
}

// At the beginning of a session, the listener looks often until all connections that
// have waited for it are accepted, and then no more. One that comes back is the next.
func TestBeginSession(t *testing.T) {
	const long = time.Second
	l := newTestListener(t, time.Second)
	for _, data := range []string{"conn 1", "conn 2", "conn 3"} {
		program(t, l, data)
	}
	l.beginSession()
	next := func() *localConn {
		t.Helper()
		local, waited, err := l.next(20 * time.Second)
		if err != nil || !waited {
			t.Fatalf("waited %v, %v", waited, err)
		}
		return local
	}
	first := next()
	l.waiting = append(l.waiting, next())
	l.putBack(first)
	for _, expected := range []string{"conn 1", "conn 2", "conn 3"} {
		local := next()
		local.SetReadDeadline(time.Now().Add(20 * time.Second))
		data := make([]byte, len(expected))
		if _, err := io.ReadFull(local.r, data); err != nil || string(data) != expected {
			t.Errorf("got %q and %v, expected %q", data, err, expected)
		}
		local.Close()
	}
	start := time.Now()
	if _, _, err := l.next(time.Minute); !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) > 50*time.Second {
		t.Errorf("%v after %v", err, time.Since(start))
	}
	start = time.Now()
	if _, _, err := l.next(long); !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) < long {
		t.Errorf("%v after only %v", err, time.Since(start))
	}
	program(t, l, "third")
	local, waited, err := l.next(20 * time.Second)
	if err != nil || waited {
		t.Fatalf("waited %v, %v", waited, err)
	}
	local.Close()

	// A client that always gets new connections stops as well.
	l.began = time.Now().Add(-waitedLimit)
	program(t, l, "fourth")
	if local, waited, err = l.next(20 * time.Second); err != nil || waited {
		t.Fatalf("waited %v, %v", waited, err)
	}
	local.Close()
}

func TestLocalConnState(t *testing.T) {
	l := newTestListener(t, time.Second)
	large := bytes.Repeat([]byte("large"), 2000)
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
		{"closed after much data", string(large), func(c *net.TCPConn) { c.Close() }, true, true},
	} {
		conn := program(t, l, test.data)
		local, _, err := l.next(20 * time.Second)
		if err != nil {
			t.Fatal(err)
		}
		test.end(conn)
		time.Sleep(20 * time.Millisecond)
		for range 2 { // the second time after the data was read
			if open, useful := local.state(); open != test.open || useful != test.useful {
				t.Errorf("%s: open %v, useful %v", test.name, open, useful)
			}
		}
		conn.CloseWrite()
		if test.name != "reset" {
			if data, err := io.ReadAll(local.r); err != nil || string(data) != test.data {
				t.Errorf("%s: got %d bytes and %v, expected %d", test.name, len(data), err, len(test.data))
			}
		}
		local.Close()
	}
}
