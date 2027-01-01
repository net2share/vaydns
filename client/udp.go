package client

import (
	"context"
	"errors"
	"math/rand/v2"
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

// UDPPacketConn implements net.PacketConn using many UDP sockets with random
// source ports, which change often. That makes the tunnel harder to fingerprint
// and more resilient to censorship injection attacks that target a single source
// port. A Tunnel has a worker send Resolver.UDPQueriesPerSocket queries from one
// socket, see udp_kept.go. Without that, as with NewUDPPacketConn, each query has
// a socket of its own.
//
// A pool of worker goroutines dequeues packets from the embedded
// QueuePacketConn, sends each as a DNS query, and reads the
// response back into the incoming queue. When ignoreErrors is true (default),
// workers skip non-NOERROR responses, and in a Tunnel or with Resolver.PacketConn
// also those that are not from the tunnel server. They keep reading until a valid
// response arrives or the per-query timeout expires — this defeats forged
// responses injected by censors. After a
// response that was probably forged, the worker already goes on with the next
// query meanwhile, if there were enough real ones, see mayGoOn.
//
// The socket of a query that timed out stays open for a while, because a late
// answer carries data as well. The server alone may take a second to answer.
//
// Deprecated: Use Resolver.PacketConn, which returns a net.PacketConn. It goes away in v0.5.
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
	taken           chan struct{}        // for waitForRoom
	unusable        func(answer []byte)  // see connectOptions
	busyWorkers     atomic.Int32         // those that wait for an answer or pause
	perSocket       int                  // queries from one socket, set before the first WriteTo
	keptTime        time.Duration        // see the constant; the tests change it
	sockets         atomic.Int32         // that the workers have open
	late            chan net.PacketConn  // left to recvLate, the oldest first
	credit          atomic.Int32         // see mayGoOn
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

// errForged is the result of a query whose first answer was probably forged, when the worker
// may go on. The real one may follow.
var errForged = errors.New("forged answer")

// NewUDPPacketConn creates a UDPPacketConn with numWorkers goroutines that
// each send one query at a time on a fresh UDP socket. The returned
// ForgedStats pointer is shared with the caller so DNSPacketConn can
// include per-query forged counts in its reporting.
//
// With ignoreErrors, it skips only responses with an error. Resolver.PacketConn
// also skips forged ones without an error, such as empty ones.
//
// Deprecated: Use Resolver.PacketConn. It goes away in v0.5.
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
		unusable:        o.unusable,
		numWorkers:      numWorkers,
		idle:            make(map[*keptSocket]bool),
		taken:           make(chan struct{}, 1),
		keptTime:        keptTime,
		late:            make(chan net.PacketConn, 3*max(numWorkers, 0)),
		QueuePacketConn: turbotunnel.NewQueuePacketConn(remoteAddr, 0, o.queueSize, o.overflowMode),
	}
	pconn.credit.Store(pconn.maxCredit())
	for i := 0; i < numWorkers; i++ {
		go pconn.sendLoop()
	}
	return pconn
}

// sendLoop is the per-worker loop. It dequeues one packet at a time from the
// outgoing queue, sends it, reads the response, and
// queues valid responses for the upper layer. On consecutive failures, it backs
// off exponentially to avoid CPU spinning when queries cannot be sent, and to
// send less when the resolver drops queries because there are too many (not if
// perSocket is keepSocket). After errForged, the next packet follows at once.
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

	isBusy := false
	for {
		if isBusy {
			isBusy = false
			c.busyWorkers.Add(-1)
		}
		var p []byte
		var tooOld <-chan time.Time // for the socket that the worker has kept
		if kept != nil && c.timed() {
			tooOld = time.After(time.Until(kept.opened.Add(c.keptTime)))
		}
		select {
		case <-closed:
			return
		case <-tooOld:
			if c.takeKept(kept) {
				c.leave(kept, kept.last.Add(lateAnswerTime))
			}
			kept = nil
			continue
		case p = <-outgoing:
			noteTaken(c.taken)
		}
		isBusy = true
		c.busyWorkers.Add(1)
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
		if err == errForged {
			answered, inTime = previous, previousInTime
			continue
		}
		inTime = answered.Load()
		// If the previous answer was late, this one may be, too. With a socket
		// that is kept for a local resolver, only an error is a reason to pause:
		// such a resolver may drop queries without being overloaded.
		if err != nil || c.perSocket != keepSocket && !inTime && (previousInTime || !previous.Load()) {
			// When an outage begins, all workers fail at the same moment. With equal pauses, they would go on together, and send
			// nothing for seconds between, also after the end of the outage.
			timer := time.NewTimer(backoff/2 + rand.N(backoff))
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

// waitForRoom waits until no message waits for a worker, see DNSPacketConn.waitForRoom.
func (c *UDPPacketConn) waitForRoom(closed, replaced <-chan struct{}) {
	waitUntilTaken(c.OutgoingQueue(c.remoteAddr), c.taken, closed, replaced, c.Closed())
}

// busy returns how many queries wait for a worker or have one.
func (c *UDPPacketConn) busy() int {
	return int(c.busyWorkers.Load()) + len(c.OutgoingQueue(c.remoteAddr))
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
// an error if the query could not be sent or the socket failed, and errForged.
func (c *UDPPacketConn) sendRecv(p []byte, answered *atomic.Bool) error {
	conn, err := c.listen()
	if err != nil {
		return err
	}
	c.sockets.Add(1)
	defer c.sockets.Add(-1)

	sent := time.Now()
	_, err = conn.WriteTo(p, c.remoteAddr)
	if err != nil {
		conn.Close()
		c.warn(err)
		return err
	}

	err = c.recv(conn, sent.Add(c.responseTimeout), answered, true)
	late := sent.Add(max(lateAnswerTime, c.responseTimeout))
	switch {
	case err == errForged:
		c.recvLate(conn, late, answered)
	case errors.Is(err, os.ErrDeadlineExceeded):
		c.recvLate(conn, late, answered)
		err = nil
	default:
		conn.Close()
	}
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
	if c.isClosed() { // in the meantime
		if err == nil {
			conn.Close()
		}
		return nil, net.ErrClosed
	}
	if err != nil {
		c.warn(err)
	}
	return conn, err
}

// recvLate waits in the background until deadline for a response that did not arrive in
// time. If too many sockets are waiting, the oldest one makes room.
func (c *UDPPacketConn) recvLate(conn net.PacketConn, deadline time.Time, answered *atomic.Bool) {
	go func() {
		c.recv(conn, deadline, answered, false)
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

func (c *UDPPacketConn) isClosed() bool {
	select {
	case <-c.Closed():
		return true
	default:
		return false
	}
}

// recv reads the response to a query, sets answered and queues the response for
// the upper layer. If ignoreErrors is set, it keeps reading past non-NOERROR
// responses, and those that are not from the tunnel server, until a valid one
// arrives or the deadline has passed. With goOn, it returns errForged after one that
// was probably forged, if mayGoOn allows it.
func (c *UDPPacketConn) recv(conn net.PacketConn, deadline time.Time, answered *atomic.Bool, goOn bool) error {
	conn.SetReadDeadline(deadline)

	var buf [4096]byte
	for {
		n, _, err := datagram.ReadFrom(conn, buf[:])
		if err != nil {
			// Timeout or other read error — give up on this query.
			return err
		}

		_, ok := c.usable(buf[:n])
		hasData := ok && !c.isTruncated(buf[:n])
		if hasData {
			answered.Store(true)
			c.earn()
		}
		if ok {
			// Queue the raw wire-format response for the upper layer (dns.go recvLoop).
			c.QueueIncoming(buf[:n], c.remoteAddr)
		}
		if hasData {
			return nil
		}
		if goOn && isForged(buf[:n]) && c.mayGoOn() {
			return errForged
		}
	}
}

// isTruncated returns whether a usable response has no data, because the resolver wants to be
// asked over TCP. Some do that when there are too many queries. With a record, it has data.
func (c *UDPPacketConn) isTruncated(p []byte) bool {
	return c.ignoreErrors && p[2]&0x02 != 0 && p[6]|p[7] == 0
}

// isForged returns whether a response that has no data was probably forged. SERVFAIL and
// REFUSED may also mean that there are too many queries.
func isForged(p []byte) bool {
	return len(p) > 3 && (p[3]&0x0f == dns.RcodeNoError || p[3]&0x0f == dns.RcodeNameError)
}

// mayGoOn returns whether a worker may go on at once after a forged answer. Each real answer
// allows it once. When there are hardly any, more queries do not help: then everything is
// forged, or the resolver has a limit and answers like that above it. Without this, there
// could be ten times as many queries.
func (c *UDPPacketConn) mayGoOn() bool {
	if c.credit.Add(-1) < 0 {
		c.credit.Add(1)
		return false
	}
	return true
}

// earn is called for each real answer.
func (c *UDPPacketConn) earn() {
	if c.credit.Add(1) > c.maxCredit() {
		c.credit.Add(-1)
	}
}

func (c *UDPPacketConn) maxCredit() int32 { return int32(c.numWorkers+1) / 2 }

// usable returns whether to pass a response on, and its ID.
func (c *UDPPacketConn) usable(p []byte) (id uint16, ok bool) {
	defer func() {
		if !ok && c.unusable != nil {
			c.unusable(p)
		}
	}()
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
