package client

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/net2share/vaydns/turbotunnel"
)

// sendAgain empties the queue of a connection while that still takes messages out of it. If it
// waited for one that is gone, it would hold connMu for ever, and the tunnel would stand still.
func TestSendAgainWhileWriting(t *testing.T) {
	t.Parallel()
	c := &TLSPacketConn{limit: newTCPLimit(maxTCPConns, true)}
	conn := newTCPConn(nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 50000 {
			for range cap(conn.queue) {
				conn.queue <- nil
			}
			var start, taken sync.WaitGroup
			start.Add(1)
			taken.Go(func() { // as in write
				start.Wait()
				for {
					select {
					case <-conn.queue:
					default:
						return
					}
				}
			})
			start.Done()
			c.sendAgain(conn)
			taken.Wait()
		}
	}()
	select {
	case <-done:
	case <-time.After(time.Minute):
		t.Error("sendAgain waits for a message that is gone")
	}
}

// unlocked fails the test if connMu is held.
func unlocked(t *testing.T, c *TLSPacketConn, what string) {
	t.Helper()
	if !c.connMu.TryLock() {
		t.Errorf("%s while connMu is held", what)
		return
	}
	c.connMu.Unlock()
}

// foreignConn is a connection of the program.
type foreignConn struct {
	net.Conn
	close func()
}

func (c foreignConn) Close() error {
	c.close()
	return nil
}

// foreignError is an error of such a connection.
type foreignError struct{ text func() string }

func (e foreignError) Error() string { return e.text() }

func (e foreignError) Is(error) bool {
	e.text()
	return false
}

// The code of the program may call Close of the tunnel, which needs connMu, or take long.
func TestForeignCodeWithoutLock(t *testing.T) {
	t.Parallel()
	c := &TLSPacketConn{
		QueuePacketConn: turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 1, turbotunnel.QueueOverflowDrop),
		limit:           newTCPLimit(maxTCPConns, true),
		cancel:          func() {},
	}
	calls := 0
	conn := newTCPConn(nil)
	c.conns = []*tcpConn{conn}
	c.ended(conn, foreignError{func() string {
		calls++
		unlocked(t, c, "ended reads the error")
		return "broken"
	}}, false)
	if calls == 0 || len(c.conns) > 0 {
		t.Errorf("the error was read %d times, there are %d connections", calls, len(c.conns))
	}
	c.Close()
	calls = 0
	c.add(foreignConn{close: func() {
		calls++
		unlocked(t, c, "add closes a late connection")
	}}, time.Now(), asAnother)
	if calls != 1 {
		t.Errorf("a late connection was closed %d times", calls)
	}
}

// Each connection counts from the decision to open it on. If it did not for a moment, another one
// could be opened in its place, and there would be more than the maximum.
func TestEachConnectionCounts(t *testing.T) {
	t.Parallel()
	dial := func(context.Context, bool) (net.Conn, time.Duration, error) {
		conn, other := net.Pipe()
		t.Cleanup(func() { other.Close() })
		return conn, 0, nil
	}
	limit := newTCPLimit(maxTCPConns, true)
	limit.conns, limit.until = 1000, time.Now().Add(time.Hour) // So watch closes none of them.
	c := &TLSPacketConn{
		QueuePacketConn: turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 1, turbotunnel.QueueOverflowDrop),
		limit:           limit,
		dial:            dial,
		more:            dial,
		ctx:             t.Context(),
		cancel:          func() {},
		dialing:         true,
	}
	t.Cleanup(func() {
		c.retire()
		c.Close()
	})
	count := func() (open, all int) {
		c.connMu.Lock()
		defer c.connMu.Unlock()
		open, all = len(c.conns), len(c.conns)+c.dialingMore
		if c.dialing {
			all++
		}
		return open, all
	}
	for i := 1; i <= 300; i++ {
		if i == 1 {
			go c.open()
		} else {
			c.connMu.Lock()
			c.dialingMore++
			c.connMu.Unlock()
			go c.openMore(time.Now(), asAnother)
		}
		for {
			open, all := count()
			if all != i {
				t.Fatalf("%d connections count, expected %d", all, i)
			}
			if open == i {
				break
			}
		}
	}
}
