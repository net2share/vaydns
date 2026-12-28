package client

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"time"
)

const (
	// shortReconnectDelay is the longest pause before the next attempt to
	// connect while a local program is waiting.
	shortReconnectDelay = 5 * time.Second

	// maxWaiting is how many connections a localListener keeps while there is no
	// session. All others stay in the queue of the operating system.
	maxWaiting = 100

	// waitedTime is after how long without a new connection at the beginning of a
	// session all those that had waited for it are accepted. It is long enough for a
	// busy machine. waitedLimit is for a client that always gets new ones.
	waitedTime  = 200 * time.Millisecond
	waitedLimit = 10 * time.Second
)

// A localListener accepts the connections of local programs. While there is no
// session, they wait for the next one.
type localListener struct {
	*net.TCPListener
	accept     func() (net.Conn, error) // from the TCPListener
	shortPause time.Duration            // the longest while a program is waiting
	maxWaiting int
	waiting    []*localConn // oldest first; only the last may be open
	began      time.Time    // when the session began; zero when all that had waited are accepted
}

func newLocalListener(ln *net.TCPListener, accept func() (net.Conn, error), reconnectMinDelay time.Duration) *localListener {
	return &localListener{TCPListener: ln, accept: accept, shortPause: max(reconnectMinDelay, shortReconnectDelay), maxWaiting: maxWaiting}
}

// beginSession is to be called when a session begins.
func (l *localListener) beginSession() { l.began = time.Now() }

// next returns the oldest connection. It waits for one, but not longer than for about
// the time d. waited reports whether the connection may have waited for the session.
func (l *localListener) next(d time.Duration) (local *localConn, waited bool, err error) {
	waited = time.Since(l.began) < waitedLimit
	if len(l.waiting) > 0 {
		local = l.waiting[0]
		l.waiting = l.waiting[1:]
		return local, waited, nil
	}
	if waited {
		d = min(d, waitedTime)
	}
	l.SetDeadline(time.Now().Add(d))
	conn, err := l.accept()
	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			l.began = time.Time{}
		}
		return nil, false, err
	}
	return &localConn{TCPConn: conn.(*net.TCPConn), r: conn}, waited, nil
}

// putBack keeps a connection of next for the next session.
func (l *localListener) putBack(local *localConn) {
	l.waiting = slices.Insert(l.waiting, 0, local)
}

// pause waits for the time d before the next attempt to connect, but not longer
// than l.shortPause when a program is waiting, or when l.waiting is full, because then
// it cannot know.
func (l *localListener) pause(ctx context.Context, d time.Duration) {
	start := time.Now()
	if d > l.shortPause {
		l.SetDeadline(start.Add(d))
		wanted := l.wanted()
		for !wanted && len(l.waiting) < l.maxWaiting {
			conn, err := l.accept()
			if err != nil {
				break
			}
			l.waiting = append(l.waiting, &localConn{TCPConn: conn.(*net.TCPConn), r: conn})
			wanted = l.wanted()
		}
		// Not l.wanted() again: if the program has gone in the meantime, nobody would
		// notice the next one during a long pause.
		if wanted || len(l.waiting) >= l.maxWaiting {
			d = l.shortPause
		}
	}
	pause(ctx, time.Until(start.Add(d)))
}

// wanted reports whether the program of the last connection in l.waiting is
// still there. It closes this connection if it is of no use any more.
func (l *localListener) wanted() bool {
	last := len(l.waiting) - 1
	if last < 0 {
		return false
	}
	open, useful := l.waiting[last].state()
	if !useful {
		l.waiting[last].Close()
		l.waiting = l.waiting[:last]
	}
	return open
}

// closeWaiting closes the connections that nobody will serve.
func (l *localListener) closeWaiting() {
	for _, local := range l.waiting {
		local.Close()
	}
	l.waiting = nil
}

// A localConn is the connection of a local program.
type localConn struct {
	*net.TCPConn
	r io.Reader // for reading from TCPConn
}

// state reports whether the program is still there (or has sent more than r can hold, so
// that the end cannot be seen yet), and whether there is a reason
// to forward the connection. There is none when the program has closed it (or its
// sending side, which the tunnel cannot tell the server) and has sent nothing
// before, or only the greeting of SOCKS 5, which is useless without the rest.
func (c *localConn) state() (open, useful bool) {
	r, ok := c.r.(*bufio.Reader)
	if !ok {
		r = bufio.NewReader(c.TCPConn)
		c.r = r
	}
	// Enough for what has arrived. The clock of Windows can be 16 ms behind.
	c.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	data, err := r.Peek(r.Size())
	c.SetReadDeadline(time.Time{})
	if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		return true, true
	}
	greeting := len(data) > 1 && data[0] == 5 && len(data) == 2+int(data[1])
	return false, len(data) > 0 && !greeting
}
