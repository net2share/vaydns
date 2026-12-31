package client

import (
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/net2share/vaydns/internal/datagram"
)

const (
	// keepSocket as perSocket: a worker keeps its socket until the socket fails,
	// and does not pause after a query without answer.
	keepSocket = -1
	// silentQueries is after how many queries without any answer a worker
	// leaves its socket, because the port may be blocked. It is high enough
	// that a resolver that loses half of the queries seldom causes it.
	silentQueries = 6
	// keptTime is for how long a worker sends from a socket, if it may send at most
	// timedQueries from it. After 2 seconds, Linux takes a flow for a connection and remembers
	// it for 2 minutes instead of 30 seconds, so with few queries, a port that is used longer
	// saves nothing. An idle tunnel also has few sockets open then, and none that belongs to
	// an old network.
	keptTime = 1500 * time.Millisecond
	// timedQueries is up to how many queries from a socket keptTime applies. With many more,
	// such as 50, fewer ports save more than the shorter memory of the router.
	timedQueries = 10
	// keptQueries is for how many unanswered queries a socket remembers.
	keptQueries = 16
)

// keptSocket is a socket that a worker sends several queries from. A goroutine
// reads it all the time, because an answer may arrive when the worker has
// nothing to send.
type keptSocket struct {
	conn   net.PacketConn
	sent   int // queries; this and the next two are only used by the worker
	opened time.Time
	last   time.Time     // the last query
	silent atomic.Int32  // queries since the last answer
	failed chan struct{} // closed after err is set
	err    error

	mu      sync.Mutex
	waiting []keptQuery // the unanswered queries, the oldest first
	left    bool        // the worker sends no more queries
}

type keptQuery struct {
	id       uint16
	until    time.Time // for how long the worker waits
	answered *atomic.Bool
	forged   bool       // whether done has got errForged
	done     chan error // gets nil when the answer arrives, and maybe errForged before
}

// sendKept sends a query from the socket of the worker, which it opens if there
// is none, and waits for the answer with the ID of the query. It leaves the
// socket after perSocket queries, if nothing answers on it, or after keptTime
// if timed says so, unless perSocket is keepSocket. Returns an error if the
// query could not be sent or the socket failed, and errForged.
func (c *UDPPacketConn) sendKept(kept **keptSocket, p []byte, answered *atomic.Bool) error {
	s := *kept
	*kept = nil
	if s != nil && !c.takeKept(s) {
		s = nil // closeLate has closed it
	}
	if s != nil {
		select {
		case <-s.failed: // while the worker had nothing to send
			c.forgedStats.logger().Debugf("udp worker: %v", s.err)
			c.closeKept(s)
			s = nil
		default:
		}
	}
	var id uint16
	if len(p) >= 2 {
		id = uint16(p[0])<<8 | uint16(p[1])
	}
	if s != nil && s.isWaiting(id) {
		// With several resolvers, the client repeats a query with the same ID. From the same port, the
		// resolver may take it for a duplicate and drop it.
		c.leave(s, s.last.Add(lateAnswerTime))
		s = nil
	}
	if s == nil {
		conn, err := c.listen()
		if err != nil {
			return err
		}
		c.sockets.Add(1)
		s = &keptSocket{conn: conn, opened: time.Now(), failed: make(chan struct{})}
		go c.recvKept(s)
	}

	query := keptQuery{id: id, until: time.Now().Add(c.responseTimeout), answered: answered, done: make(chan error, 2)}
	s.mu.Lock()
	if len(s.waiting) == keptQueries {
		s.waiting = append(s.waiting[:0], s.waiting[1:]...)
	}
	s.waiting = append(s.waiting, query)
	s.mu.Unlock()
	s.sent++
	s.silent.Add(1)

	s.last = time.Now()
	if _, err := s.conn.WriteTo(p, c.remoteAddr); err != nil {
		c.closeKept(s)
		c.warn(err)
		return err
	}
	timeout := time.NewTimer(c.responseTimeout)
	defer timeout.Stop()
	var forged error
	select {
	case forged = <-query.done:
	case <-timeout.C:
	case <-c.Closed():
		c.closeKept(s)
		return nil
	case <-s.failed:
		c.closeKept(s)
		c.warn(s.err)
		return s.err
	}
	if c.perSocket != keepSocket && (s.sent >= c.perSocket || s.silent.Load() >= silentQueries ||
		c.timed() && time.Since(s.opened) >= c.keptTime) {
		c.leave(s, s.last.Add(lateAnswerTime))
		return forged
	}
	c.closing.Lock()
	c.idle[s] = true
	c.closing.Unlock()
	*kept = s
	return forged
}

// timed returns whether a socket is left after keptTime.
func (c *UDPPacketConn) timed() bool {
	return c.perSocket != keepSocket && c.perSocket <= timedQueries
}

// isWaiting returns whether a query with this ID has no answer yet.
func (s *keptSocket) isWaiting(id uint16) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(s.waiting, func(query keptQuery) bool { return query.id == id })
}

// takeKept takes the socket of a worker for its next query. It returns false if
// closeLate has closed it, to make room for others.
func (c *UDPPacketConn) takeKept(s *keptSocket) bool {
	c.closing.Lock()
	defer c.closing.Unlock()
	ok := c.idle[s]
	delete(c.idle, s)
	return ok
}

// closeKept closes a socket that a worker has kept.
func (c *UDPPacketConn) closeKept(s *keptSocket) {
	s.conn.Close()
	c.sockets.Add(-1)
}

// leave closes a socket that gets no more queries. If some are unanswered, their
// answers are still accepted until the deadline.
func (c *UDPPacketConn) leave(s *keptSocket, deadline time.Time) {
	c.sockets.Add(-1)
	s.mu.Lock()
	s.left = true
	done := len(s.waiting) == 0
	s.mu.Unlock()
	select {
	case <-s.failed: // nobody reads it any more
		done = true
	default:
	}
	if done {
		s.conn.Close()
		return
	}
	if conn, ok := s.conn.(*dialedConn); ok {
		conn.closeAt(deadline)
	} else {
		s.conn.SetReadDeadline(deadline)
	}
	c.addLate(s.conn)
}

// recvKept reads a kept socket until it is closed or fails. Every answer is
// queued for the upper layer, whatever its ID: an answer to an earlier query, or
// a second one, carries data as well. Error responses are handled as in recv.
func (c *UDPPacketConn) recvKept(s *keptSocket) {
	var buf [4096]byte
	for {
		n, _, err := datagram.ReadFrom(s.conn, buf[:])
		if err != nil {
			s.err = err
			close(s.failed)
			s.mu.Lock()
			if s.left {
				s.conn.Close()
			}
			s.mu.Unlock()
			return
		}

		id, ok := c.usable(buf[:n])
		hasData := ok && !c.isTruncated(buf[:n])
		if hasData {
			c.earn()
		}
		if ok {
			s.silent.Store(0)
			c.QueueIncoming(buf[:n], c.remoteAddr)
		}
		if !hasData && !isForged(buf[:n]) {
			continue
		}

		s.mu.Lock()
		if i := slices.IndexFunc(s.waiting, func(query keptQuery) bool { return query.id == id }); i >= 0 {
			query := &s.waiting[i]
			if hasData {
				query.answered.Store(true)
				query.done <- nil
				s.waiting = slices.Delete(s.waiting, i, i+1)
			} else if !query.forged && time.Now().Before(query.until) && c.mayGoOn() {
				query.forged = true
				query.done <- errForged
			}
		}
		if s.left && len(s.waiting) == 0 {
			s.conn.Close() // the next read ends the loop
		}
		s.mu.Unlock()
	}
}
