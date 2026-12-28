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

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/datagram"
	"github.com/net2share/vaydns/turbotunnel"
)

// UDPPacketConn implements net.PacketConn using per-query UDP sockets. Each
// outgoing DNS query is sent from a fresh socket with a random source port,
// making the tunnel harder to fingerprint and more resilient to censorship
// injection attacks that target a single source port. With
// Resolver.UDPQueriesPerSocket, a worker sends several queries from one socket
// instead, see udp_kept.go.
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
	open            func(ctx context.Context) (net.PacketConn, error) // a socket
	dials           bool                                              // whether open calls Resolver.DialContext
	ctx             context.Context                                   // for open, ends with Close
	cancel          context.CancelFunc
	responseTimeout time.Duration
	ignoreErrors    bool
	forgedStats     *ForgedStats
	numWorkers      int
	isAnswer        *answerFilter
	perSocket       int                  // queries from one socket, set before the first WriteTo
	sockets         atomic.Int32         // that the workers have open
	late            chan net.PacketConn  // left to recvLate, the oldest first
	closing         sync.Mutex           // held by closeLate, and protects idle
	idle            map[*keptSocket]bool // of workers that have nothing to send
	warning         sync.Mutex           // protects lastWarning
	lastWarning     time.Time            // about a network error
	*turbotunnel.QueuePacketConn
}

// answerFilter tells which responses without an error are answers. nil means all. All
// connections that a Tunnel has with Resolver.PacketConn share the one of the Tunnel.
type answerFilter = atomic.Pointer[func(*dns.Message) bool]

// lateAnswerTime is how long after a query its answer is still accepted.
const lateAnswerTime = 5 * time.Second

// NewUDPPacketConn creates a UDPPacketConn with numWorkers goroutines that
// each send one query at a time on a fresh UDP socket. The returned
// ForgedStats pointer is shared with the caller so DNSPacketConn can
// include per-query forged counts in its reporting.
func NewUDPPacketConn(remoteAddr net.Addr, dialerControl func(network, address string, c syscall.RawConn) error, numWorkers int, responseTimeout time.Duration, ignoreErrors bool, queueSize int, overflowMode turbotunnel.QueueOverflowMode) (*UDPPacketConn, *ForgedStats, error) {
	stats := &ForgedStats{}
	return newUDPPacketConn(context.Background(), remoteAddr, packetListener(dialerControl), false, numWorkers, responseTimeout, ignoreErrors,
		connectOptions{queueSize: queueSize, overflowMode: overflowMode, forgedStats: stats}), stats, nil
}

// newUDPPacketConn is like NewUDPPacketConn, with sockets from open. dials tells whether
// that calls Resolver.DialContext. The values of ctx are passed on to it.
func newUDPPacketConn(ctx context.Context, remoteAddr net.Addr, open func(context.Context) (net.PacketConn, error), dials bool, numWorkers int, responseTimeout time.Duration, ignoreErrors bool, o connectOptions) *UDPPacketConn {
	if o.forgedStats == nil {
		o.forgedStats = &ForgedStats{}
	}
	if o.isAnswer == nil {
		o.isAnswer = new(answerFilter)
	}
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	pconn := &UDPPacketConn{
		remoteAddr:      remoteAddr,
		open:            open,
		dials:           dials,
		ctx:             ctx,
		cancel:          cancel,
		responseTimeout: responseTimeout,
		ignoreErrors:    ignoreErrors,
		forgedStats:     o.forgedStats,
		isAnswer:        o.isAnswer,
		numWorkers:      numWorkers,
		idle:            make(map[*keptSocket]bool),
		late:            make(chan net.PacketConn, 2*max(numWorkers, 0)),
		QueuePacketConn: turbotunnel.NewQueuePacketConn(remoteAddr, 0, o.queueSize, o.overflowMode),
	}
	for i := 0; i < numWorkers; i++ {
		go pconn.sendLoop()
	}
	return pconn
}

// sendLoop is the per-worker loop. It dequeues one packet at a time from the
// outgoing queue, sends it on a fresh UDP socket, reads the response, and
// queues valid responses for the upper layer. On consecutive failures, it backs
// off exponentially to avoid CPU spinning when queries cannot be sent, and to
// send less when the resolver drops queries because there are too many (not if
// perSocket is keepSocket).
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
	var kept *keptSocket         // for sendKept
	defer func() {
		if kept != nil && c.takeKept(kept) {
			c.closeKept(kept)
		}
	}()

	for {
		var p []byte
		select {
		case <-closed:
			return
		case p = <-outgoing:
		}
		previous, previousInTime := answered, inTime
		answered = new(atomic.Bool)
		var err error
		if c.perSocket > 1 || c.perSocket == keepSocket || c.dials {
			// sendRecv needs deadlines, which a connection from DialContext may
			// not support.
			err = c.sendKept(&kept, p, answered)
		} else {
			err = c.sendRecv(p, answered)
		}
		inTime = answered.Load()
		// If the previous answer was late, this one may be, too. With a socket
		// that is kept for a local resolver, only an error is a reason to pause:
		// such a resolver may drop queries without being overloaded.
		if err != nil || c.perSocket != keepSocket && !inTime && (previousInTime || !previous.Load()) {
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
	c.forgedStats.pathStats().failed(err)
	c.warning.Lock()
	defer c.warning.Unlock()
	if time.Since(c.lastWarning) >= networkErrorWarnInterval {
		c.forgedStats.logger().Warnf("udp worker: %v", err)
		c.lastWarning = time.Now()
	}
}

// sendRecv sends a single DNS query on a fresh UDP socket and waits for the
// response. When the timeout expires, it leaves the socket to recvLate. Returns
// an error if the query could not be sent or the socket failed.
func (c *UDPPacketConn) sendRecv(p []byte, answered *atomic.Bool) error {
	conn, err := c.listen()
	if err != nil {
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

// listen opens a socket for queries.
func (c *UDPPacketConn) listen() (net.PacketConn, error) {
	conn, err := c.open(c.ctx)
	// There may be too many open files. A dial can fail for many other reasons, and
	// take long.
	if err != nil && (!c.dials || errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE)) {
		c.closeLate()
		conn, err = c.open(c.ctx)
	}
	if err != nil && c.ctx.Err() == nil {
		c.warn(err)
	}
	return conn, err
}

// recvLate waits in the background for a response that did not arrive in time. If
// too many sockets are waiting, the oldest one makes room.
func (c *UDPPacketConn) recvLate(conn net.PacketConn, answered *atomic.Bool) {
	go func() {
		c.recv(conn, lateAnswerTime-c.responseTimeout, answered)
		conn.Close()
	}()
	c.addLate(conn)
}

// addLate adds a socket that waits for late answers to the limited number of them.
func (c *UDPPacketConn) addLate(conn net.PacketConn) {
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

// closeLate closes the sockets that only wait for a late answer, and those that idle
// workers keep.
func (c *UDPPacketConn) closeLate() {
	c.closing.Lock() // when it returns, the ones of a parallel call are closed too
	defer c.closing.Unlock()
	for s := range c.idle {
		delete(c.idle, s)
		c.closeKept(s)
	}
	for {
		select {
		case conn := <-c.late:
			conn.Close()
		default:
			return
		}
	}
}

// Close stops the workers, also those that are opening a socket, and closes the sockets
// that wait for a late answer, and those of idle workers.
func (c *UDPPacketConn) Close() error {
	err := c.QueuePacketConn.Close()
	c.cancel()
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

		if _, ok := c.usable(buf[:n]); ok {
			// Queue the raw wire-format response for the upper layer (dns.go recvLoop).
			answered.Store(true)
			c.QueueIncoming(buf[:n], c.remoteAddr)
			return nil
		}
	}
}

// usable returns whether to pass a response on, and its ID.
func (c *UDPPacketConn) usable(p []byte) (id uint16, ok bool) {
	defer func() {
		if v := recover(); v != nil { // see package survive
			logAnswerPanic(c.forgedStats.logger(), v)
			ok = false
		}
	}()
	resp, err := dns.MessageFromWireFormat(p)
	if err != nil {
		c.forgedStats.logger().Debugf("udp worker: MessageFromWireFormat: %v", err)
		return 0, false
	}
	// Check RCODE. Non-NOERROR usually means a forged/injected response.
	if rcode := resp.Flags & 0x000f; rcode != dns.RcodeNoError {
		if c.ignoreErrors {
			c.forgedStats.Record(rcode)
			return resp.ID, false
		}
		// Pass it through — dns.go recvLoop will drop it as a safety net.
		c.forgedStats.logger().Debugf("udp worker: passing through error response (rcode=%d)", rcode)
	} else if isAnswer := c.isAnswer.Load(); c.ignoreErrors && isAnswer != nil && !(*isAnswer)(&resp) {
		c.forgedStats.Record(dns.RcodeNoError)
		return resp.ID, false
	}
	return resp.ID, true
}

// reopeningConn is a UDP socket that is replaced when sending fails, at most once
// a second. It is used for a shared socket with a DialerControl, which may have
// bound the socket to a device that is gone by now, and may choose another one
// for the new socket.
type reopeningConn struct {
	open func(ctx context.Context) (net.PacketConn, error)

	lock           sync.Mutex
	opened         time.Time // when open was called last
	net.PacketConn           // the current socket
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
	if err != nil && c.reopen() {
		return c.current().WriteTo(p, addr)
	}
	return n, err
}

// reopen replaces the socket, unless that was tried less than a second ago, and
// reports whether it did.
func (c *reopeningConn) reopen() bool {
	c.lock.Lock()
	tooEarly := time.Since(c.opened) < time.Second
	if !tooEarly {
		c.opened = time.Now()
	}
	c.lock.Unlock()
	if tooEarly {
		return false
	}
	conn, err := c.open(context.Background())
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
