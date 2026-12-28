package client

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/net2share/vaydns/dns"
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
	// keptQueries is for how many unanswered queries a socket remembers.
	keptQueries = 16
)

// keptSocket is a socket that a worker sends several queries from. A goroutine
// reads it all the time, because an answer may arrive when the worker has
// nothing to send.
type keptSocket struct {
	conn   net.PacketConn
	sent   int           // queries, only used by the worker
	silent atomic.Int32  // queries since the last answer
	failed chan struct{} // closed after err is set
	err    error

	mu      sync.Mutex
	waiting []keptQuery // the unanswered queries, the oldest first
	left    bool        // the worker sends no more queries
}

type keptQuery struct {
	id       uint16
	answered *atomic.Bool
	done     chan struct{} // closed when the answer arrives
}

// sendKept sends a query from the socket of the worker, which it opens if there
// is none, and waits for the answer with the ID of the query. It leaves the
// socket after perSocket queries, or if nothing answers on it, unless perSocket
// is keepSocket. Returns an error if the query could not be sent or the socket failed.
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
	if s == nil {
		conn, err := c.listen()
		if err != nil {
			return err
		}
		c.sockets.Add(1)
		s = &keptSocket{conn: conn, failed: make(chan struct{})}
		go c.recvKept(s)
	}

	query := keptQuery{answered: answered, done: make(chan struct{})}
	if len(p) >= 2 {
		query.id = uint16(p[0])<<8 | uint16(p[1])
	}
	s.mu.Lock()
	if len(s.waiting) == keptQueries {
		s.waiting = append(s.waiting[:0], s.waiting[1:]...)
	}
	s.waiting = append(s.waiting, query)
	s.mu.Unlock()
	s.sent++
	s.silent.Add(1)

	sent := time.Now()
	if _, err := s.conn.WriteTo(p, c.remoteAddr); err != nil {
		c.closeKept(s)
		c.warn(err)
		return err
	}
	timeout := time.NewTimer(c.responseTimeout)
	defer timeout.Stop()
	select {
	case <-query.done:
	case <-timeout.C:
	case <-c.Closed():
		c.closeKept(s)
		return nil
	case <-s.failed:
		c.closeKept(s)
		c.warn(s.err)
		return s.err
	}
	if c.perSocket != keepSocket && (s.sent >= c.perSocket || s.silent.Load() >= silentQueries) {
		c.leave(s, sent.Add(lateAnswerTime))
		return nil
	}
	c.closing.Lock()
	c.idle[s] = true
	c.closing.Unlock()
	*kept = s
	return nil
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

		resp, err := dns.MessageFromWireFormat(buf[:n])
		if err != nil {
			c.forgedStats.logger().Debugf("udp worker: MessageFromWireFormat: %v", err)
			continue
		}
		if rcode := resp.Flags & 0x000f; rcode != dns.RcodeNoError {
			if c.ignoreErrors {
				c.forgedStats.Record(rcode)
				continue
			}
			c.forgedStats.logger().Debugf("udp worker: passing through error response (rcode=%d)", rcode)
		} else if isAnswer := c.isAnswer.Load(); c.ignoreErrors && isAnswer != nil && !(*isAnswer)(&resp) {
			c.forgedStats.Record(dns.RcodeNoError)
			continue
		}
		s.silent.Store(0)
		c.QueueIncoming(buf[:n], c.remoteAddr)

		s.mu.Lock()
		for i, query := range s.waiting {
			if query.id == resp.ID {
				query.answered.Store(true)
				close(query.done)
				s.waiting = append(s.waiting[:i], s.waiting[i+1:]...)
				break
			}
		}
		if s.left && len(s.waiting) == 0 {
			s.conn.Close() // the next read ends the loop
		}
		s.mu.Unlock()
	}
}
