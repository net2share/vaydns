package client

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/datagram"
	"github.com/net2share/vaydns/turbotunnel"
)

// UDPPacketConn implements net.PacketConn using per-query UDP sockets. Each
// outgoing DNS query is sent from a fresh socket with a random source port,
// making the tunnel harder to fingerprint and more resilient to censorship
// injection attacks that target a single source port.
//
// A pool of worker goroutines dequeues packets from the embedded
// QueuePacketConn, sends each as a DNS query on a new socket, and reads the
// response back into the incoming queue. When ignoreErrors is true (default),
// workers skip non-NOERROR responses, and those that are not from the tunnel
// server, and keep reading until a valid response arrives or the per-query
// timeout expires — this defeats forged responses injected by censors.
//
// The socket of a query that timed out stays open for a while, because a late
// answer carries data as well. The server alone may take a second to answer.
type UDPPacketConn struct {
	remoteAddr      net.Addr
	dialerControl   func(network, address string, c syscall.RawConn) error
	responseTimeout time.Duration
	ignoreErrors    bool
	forgedStats     *ForgedStats
	numWorkers      int
	isAnswer        func(*dns.Message) bool // for responses without an error, nil means all; set before the first WriteTo
	sockets         atomic.Int32            // in use by the workers
	late            chan net.PacketConn     // left to recvLate, the oldest first
	closing         sync.Mutex              // held by closeLate
	warning         sync.Mutex              // protects lastWarning
	lastWarning     time.Time               // about a network error
	*turbotunnel.QueuePacketConn
}

// lateAnswerTime is how long after a query its answer is still accepted.
const lateAnswerTime = 5 * time.Second

// NewUDPPacketConn creates a UDPPacketConn with numWorkers goroutines that
// each send one query at a time on a fresh UDP socket. The returned
// ForgedStats pointer is shared with the caller so DNSPacketConn can
// include per-query forged counts in its reporting.
func NewUDPPacketConn(remoteAddr net.Addr, dialerControl func(network, address string, c syscall.RawConn) error, numWorkers int, responseTimeout time.Duration, ignoreErrors bool, queueSize int, overflowMode turbotunnel.QueueOverflowMode) (*UDPPacketConn, *ForgedStats, error) {
	stats := &ForgedStats{}
	pconn := &UDPPacketConn{
		remoteAddr:      remoteAddr,
		dialerControl:   dialerControl,
		responseTimeout: responseTimeout,
		ignoreErrors:    ignoreErrors,
		forgedStats:     stats,
		numWorkers:      numWorkers,
		late:            make(chan net.PacketConn, 2*max(numWorkers, 0)),
		QueuePacketConn: turbotunnel.NewQueuePacketConn(remoteAddr, 0, queueSize, overflowMode),
	}
	for i := 0; i < numWorkers; i++ {
		go pconn.sendLoop()
	}
	return pconn, stats, nil
}

// sendLoop is the per-worker loop. It dequeues one packet at a time from the
// outgoing queue, sends it on a fresh UDP socket, reads the response, and
// queues valid responses for the upper layer. On consecutive failures, it backs
// off exponentially to avoid CPU spinning when queries cannot be sent, and to
// send less when the resolver drops queries because there are too many.
func (c *UDPPacketConn) sendLoop() {
	const (
		initBackoff = 100 * time.Millisecond
		maxBackoff  = 5 * time.Second
	)
	backoff := initBackoff
	outgoing := c.OutgoingQueue(c.remoteAddr)
	closed := c.Closed()
	answered := new(atomic.Bool) // whether the latest query was, maybe late
	inTime := false              // whether it was within the timeout

	for {
		var p []byte
		select {
		case <-closed:
			return
		case p = <-outgoing:
		}
		previous, previousInTime := answered, inTime
		answered = new(atomic.Bool)
		err := c.sendRecv(p, answered)
		inTime = answered.Load()
		// If the previous answer was late, this one may be, too.
		if err != nil || !inTime && (previousInTime || !previous.Load()) {
			timer := time.NewTimer(backoff)
			select {
			case <-closed:
				timer.Stop()
				return
			case <-timer.C:
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		} else {
			backoff = initBackoff
		}
	}
}

// warn logs a network error, but not more often than networkErrorWarnInterval
// for all workers together.
func (c *UDPPacketConn) warn(err error) {
	c.warning.Lock()
	defer c.warning.Unlock()
	if time.Since(c.lastWarning) >= networkErrorWarnInterval {
		log.Warnf("udp worker: %v", err)
		c.lastWarning = time.Now()
	}
}

// sendRecv sends a single DNS query on a fresh UDP socket and waits for the
// response. When the timeout expires, it leaves the socket to recvLate. Returns
// an error if the query could not be sent or the socket failed.
func (c *UDPPacketConn) sendRecv(p []byte, answered *atomic.Bool) error {
	lc := net.ListenConfig{
		Control: c.dialerControl,
	}
	conn, err := lc.ListenPacket(context.Background(), "udp", "")
	if err != nil { // there may be too many open files
		c.closeLate()
		conn, err = lc.ListenPacket(context.Background(), "udp", "")
	}
	if err != nil {
		c.warn(err)
		return err
	}
	c.sockets.Add(1)
	defer c.sockets.Add(-1)

	_, err = conn.WriteTo(p, c.remoteAddr)
	if err != nil {
		conn.Close()
		c.warn(err)
		return err
	}

	err = c.recv(conn, c.responseTimeout, answered)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		c.recvLate(conn, answered)
		return nil
	}
	conn.Close()
	return err
}

// recvLate waits in the background for a response that did not arrive in time. If
// too many sockets are waiting, the oldest one makes room.
func (c *UDPPacketConn) recvLate(conn net.PacketConn, answered *atomic.Bool) {
	go func() {
		c.recv(conn, lateAnswerTime-c.responseTimeout, answered)
		conn.Close()
	}()
	for {
		select {
		case c.late <- conn:
			select {
			case <-c.Closed():
				c.closeLate()
			default:
			}
			return
		default:
		}
		select {
		case oldest := <-c.late:
			oldest.Close()
		default:
		}
	}
}

// closeLate closes the sockets of recvLate.
func (c *UDPPacketConn) closeLate() {
	c.closing.Lock() // when it returns, the ones of a parallel call are closed too
	defer c.closing.Unlock()
	for {
		select {
		case conn := <-c.late:
			conn.Close()
		default:
			return
		}
	}
}

// Close stops the workers and closes the sockets that wait for a late answer.
func (c *UDPPacketConn) Close() error {
	err := c.QueuePacketConn.Close()
	c.closeLate()
	return err
}

// recv reads the response to a query, sets answered and queues the response for
// the upper layer. If ignoreErrors is set, it keeps reading past non-NOERROR
// responses, and those that are not from the tunnel server, until a valid one
// arrives or the timeout expires.
func (c *UDPPacketConn) recv(conn net.PacketConn, timeout time.Duration, answered *atomic.Bool) error {
	conn.SetReadDeadline(time.Now().Add(timeout))

	var buf [4096]byte
	for {
		n, _, err := datagram.ReadFrom(conn, buf[:])
		if err != nil {
			// Timeout or other read error — give up on this query.
			return err
		}

		resp, err := dns.MessageFromWireFormat(buf[:n])
		if err != nil {
			log.Debugf("udp worker: MessageFromWireFormat: %v", err)
			continue
		}

		// Check RCODE. Non-NOERROR usually means a forged/injected response.
		if resp.Flags&0x000f != dns.RcodeNoError {
			rcode := resp.Flags & 0x000f
			if c.ignoreErrors {
				c.forgedStats.Record(rcode)
				continue
			}
			// Pass it through — dns.go recvLoop will drop it as a safety net.
			log.Debugf("udp worker: passing through error response (rcode=%d)", rcode)
		} else if c.ignoreErrors && c.isAnswer != nil && !c.isAnswer(&resp) {
			c.forgedStats.Record(dns.RcodeNoError)
			continue
		}

		// Queue the raw wire-format response for the upper layer (dns.go recvLoop).
		answered.Store(true)
		c.QueueIncoming(buf[:n], c.remoteAddr)
		return nil
	}
}

// reopeningConn is a UDP socket that is replaced when sending fails, at most once
// a second. It is used for a shared socket with a DialerControl, which may have
// bound the socket to a device that is gone by now, and may choose another one
// for the new socket.
type reopeningConn struct {
	open   func() (net.PacketConn, error)
	opened time.Time // only used by WriteTo, which has a single caller

	lock           sync.Mutex
	net.PacketConn // the current socket
	closed         bool
}

func (c *reopeningConn) current() net.PacketConn {
	c.lock.Lock()
	defer c.lock.Unlock()
	return c.PacketConn
}

func (c *reopeningConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		conn := c.current()
		n, addr, err := conn.ReadFrom(p)
		if err == nil || conn == c.current() {
			return n, addr, err
		}
		// The socket was replaced, so go on with the new one.
	}
}

func (c *reopeningConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.current().WriteTo(p, addr)
	if err != nil && time.Since(c.opened) >= time.Second && c.reopen() {
		return c.current().WriteTo(p, addr)
	}
	return n, err
}

// reopen replaces the socket and reports whether that worked.
func (c *reopeningConn) reopen() bool {
	c.opened = time.Now()
	conn, err := c.open()
	if err != nil {
		return false
	}
	c.lock.Lock()
	defer c.lock.Unlock()
	if c.closed {
		conn.Close()
		return false
	}
	c.PacketConn.Close()
	c.PacketConn = conn
	return true
}

func (c *reopeningConn) Close() error {
	c.lock.Lock()
	defer c.lock.Unlock()
	c.closed = true
	return c.PacketConn.Close()
}
