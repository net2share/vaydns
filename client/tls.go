package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// dialTimeout limits one attempt to connect to a TCP or DoT resolver, or to a DoH one
// with uTLS.
const dialTimeout = 30 * time.Second

// tlsHandshakeTimeout limits the TLS handshake with a DoT or DoH resolver. Some
// networks let the TCP connection through but then nothing else, and without a
// limit the client would wait forever. http.DefaultTransport has the same limit.
//
// It is a variable only so that tests can change it, and atomic because dials of
// an earlier test may still run then.
var tlsHandshakeTimeout atomic.Int64

// answerTimeout limits how long a TCP or DoT connection is used without any answer. Some
// networks let a connection through but no messages, or drop it later without a word. The
// limit is longer than the 10 seconds after which BIND gives up a query, and shorter than
// the time after which a session ends by default, so that the session can go on. It is
// variable like tlsHandshakeTimeout.
var answerTimeout atomic.Int64

func init() {
	tlsHandshakeTimeout.Store(int64(10 * time.Second))
	answerTimeout.Store(int64(11 * time.Second))
}

// handshakeTLS calls handshake with a context that ends after
// tlsHandshakeTimeout, and adds addr to the error.
func handshakeTLS(ctx context.Context, addr string, handshake func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(tlsHandshakeTimeout.Load()))
	defer cancel()
	if err := handshake(ctx); err != nil {
		return &handshakeError{addr, err}
	}
	return nil
}

// handshakeError is an error of a TLS handshake, unlike one of the TCP connection.
type handshakeError struct {
	addr string
	err  error
}

func (e *handshakeError) Error() string {
	return fmt.Sprintf("TLS handshake with %s: %v", e.addr, e.err)
}
func (e *handshakeError) Unwrap() error { return e.err }

// dialTLS connects to the given network address with dial, and completes a TLS
// handshake with crypto/tls. dialUTLS is the equivalent for uTLS.
func dialTLS(ctx context.Context, dial dialFunc, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	conn, err := dial(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(conn, &tls.Config{ServerName: host})
	if err := handshakeTLS(ctx, addr, tlsConn.HandshakeContext); err != nil {
		conn.Close()
		return nil, err
	}
	return tlsConn, nil
}

// TLSPacketConn is a TCP-based transport for DNS messages, used for DNS over TLS
// (DoT) and for plain DNS over TCP. Its WriteTo and ReadFrom methods exchange DNS
// messages over a connection, prefixing each message with a two-octet length
// field. It is the dial function that adds the TLS, or does not.
//
// TLSPacketConn deals only with already formatted DNS messages. It does not
// handle encoding information into the messages. That is rather the
// responsibility of DNSPacketConn.
//
// https://tools.ietf.org/html/rfc7766
// https://tools.ietf.org/html/rfc7858
//
// Deprecated: Use Resolver.PacketConn, which returns a net.PacketConn. It goes away in v0.5.
type TLSPacketConn struct {
	// QueuePacketConn is the direct receiver of ReadFrom and WriteTo calls.
	// sendLoop and recvLoop take the messages out of the outgoing queue and
	// put answers into the incoming one.
	*turbotunnel.QueuePacketConn
	addr   string          // of the resolver, for the log
	dial   openFunc        // for a connection when there is none
	more   openFunc        // for one beside others
	limit  *tcpLimit       // how many, and how much on each
	stats  *ForgedStats    // has the logger, and counts errors; may be nil
	ctx    context.Context // ends with Close
	cancel context.CancelFunc

	sizeWarning rarely // about answers above maxAnswerSize

	connMu      sync.Mutex
	conns       []*tcpConn    // the open ones, the oldest first
	dialing     bool          // whether dial is running
	dialingMore int           // how many calls of more are running
	comparing   bool          // whether one of them is toCompare
	compared    time.Time     // when one was last opened because no other gave answers
	compares    int           // how many since such a one has shown which are broken
	delay       time.Duration // before the next call of dial
	notBefore   time.Time     // of the next call of dial
	unsent      []sentMessage // messages that no connection has got, the next one first
	toRepeat    []sentMessage // those of connections without answers; they go before unsent
	blocked     bool          // whether sendLoop waits because pass has not passed one
	lastWarning time.Time     // about the end of a connection
	retired     bool          // see retire
	resting     bool          // see rest

	// what has happened on all connections since second, see tcpLimit.second
	second    time.Time
	good, all int // answers without an error, and all
	much      int // answers while there was much to do
	full      int // answers while a message waited because each connection had enough
	waited    int // answers without an error that took longer, see tcpLimit.answered
	sent, got int // the bytes of the messages that had an answer, and of these

	changed chan struct{} // gets a value when pass may have another result
	passed  chan struct{} // gets a value when pass has passed a message
}

// tcpConn is a connection to a TCP or DoT resolver.
type tcpConn struct {
	net.Conn
	queue  chan []byte // messages to send
	beside bool        // whether there were others when it was opened
	why    purpose     // if beside is set
	slow   bool        // whether it took so long to open it that the network was away
	begun  time.Time   // when the attempt to open it began

	// These are protected by TLSPacketConn.connMu.
	underWay  []sentMessage // those without an answer, the oldest first
	waiting   time.Time     // when the first message after the last answer was sent, or zero
	used      time.Time     // when it was opened or got its last message
	answers   int
	answered  bool      // whether one of them was to one of its messages; others may be forged
	passed    int       // how many messages it has got, for its life
	notSent   int       // how many of them are not in queue any more, but were not sent either
	ending    bool      // whether it has soon got all of them
	tried     bool      // whether it has got more messages at the same time than others may have
	stuck     int       // how many were under way when it became suspect
	suspect   bool      // whether it has given no answer for so long that it is most likely broken
	asked     time.Time // when it got the first of the questions that others have answers to
	questions int       // how many of them
	stopped   bool      // whether it is closed because of that
	bucket    bucket    // how many messages may be sent, if there is a rate

	good, refused          int           // answers without an error, and refused messages, in the current second
	slowest, slowestBefore time.Duration // the longest time to an answer in this second and the last one
}

type sentMessage struct {
	p       []byte
	time    time.Time
	n       int  // with this one, so many were under way
	again   bool // whether it was sent before
	failed  int  // on how many connections that have answered none of their messages
	refused int  // how often the resolver has refused it
}

const (
	// How often to send a message again that the resolver has refused.
	maxRefused = 3

	// So many messages of connections without answers go again at most.
	maxToRepeat = 64

	// After so many connections without an answer, a message does not go again. It may be the reason for that.
	maxFailed = 10

	// So many refused messages of a second go again, even if there are hardly any answers.
	maxInVain = 10

	// How many questions a silent connection gets that others have an answer to, as some may get
	// lost. If it answers none, it is broken.
	maxQuestions = 4

	// It has at least so much time for that, because the program or the network may be busy.
	minQuestionTime = 200 * time.Millisecond

	// After so many answers, a new connection works, if it is not the one to compare with.
	provenAnswers = 10

	// If it takes so long to open a connection, the network was away. TCP tries again after a
	// second.
	slowOpening = 900 * time.Millisecond

	// How long to wait after a connection that was to show whether the others are broken, but
	// has given no answer either. It is longer each time.
	minComparePause = 500 * time.Millisecond
	maxComparePause = 10 * time.Second
)

func newTCPConn(conn net.Conn) *tcpConn {
	now := time.Now()
	return &tcpConn{Conn: conn, queue: make(chan []byte, 64), used: now, bucket: bucket{maxBurst, now}}
}

// isSilent returns whether there has been no answer for limit. late is by how much the call
// is too late. If it is much, the whole program was stopped for some time, for example by
// the system of a phone, and what has arrived since then is not read yet. Then the
// connection has resumeTime for that.
func (conn *tcpConn) isSilent(now time.Time, limit, late time.Duration) bool {
	if conn.silentFor(now) < limit {
		return false
	}
	if late > time.Second {
		conn.waiting = now.Add(resumeTime - limit)
		return false
	}
	return true
}

func isSuspect(conn *tcpConn) bool { return conn.suspect }

// silentFor returns how long the connection has been without an answer to a message.
func (conn *tcpConn) silentFor(now time.Time) time.Duration {
	if conn.waiting.IsZero() {
		return 0
	}
	return now.Sub(conn.waiting)
}

// worthRepeating returns whether a message that the resolver has refused can go to it again at once.
// If nearly all are refused, there is a limit, and until its rate is known, that would only make more
// of them.
func (conn *tcpConn) worthRepeating(limit *tcpLimit) bool {
	_, rate := limit.onEach(time.Now(), false, true)
	return limit.repeats() && (rate > 0 || conn.refused <= maxInVain || float64(conn.refused) <= limitShare*float64(conn.good+conn.refused))
}

// hasUnderWay returns whether a message with this ID is under way.
func (conn *tcpConn) hasUnderWay(id [2]byte) bool {
	return slices.ContainsFunc(conn.underWay, func(m sentMessage) bool { return bytes.HasPrefix(m.p, id[:]) })
}

// busyWith returns how many messages the resolver may still work on. The others have waited for much
// longer than its answers take at the moment, so they have most likely lost them. Their order says
// nothing: Cloudflare, for example, answers some at once while others wait for seconds.
func (conn *tcpConn) busyWith(now time.Time) int {
	slowest := max(conn.slowest, conn.slowestBefore)
	if slowest == 0 {
		return len(conn.underWay)
	}
	first, _ := slices.BinarySearchFunc(conn.underWay, now.Add(-2*slowest), func(m sentMessage, since time.Time) int { return m.time.Compare(since) })
	return len(conn.underWay) - first
}

// isAnswerTo returns whether answer belongs to query. The ID is not enough: it has only 16 bits, so
// another query may have the same one. An answer repeats the question, but some resolvers change
// upper and lower case, or leave it out.
func isAnswerTo(answer, query []byte) bool {
	const header = 12
	if len(answer) < header || len(query) < header || answer[0] != query[0] || answer[1] != query[1] {
		return false
	}
	if answer[4] == 0 && answer[5] == 0 {
		return true
	}
	end := header
	for end < len(query) && query[end] != 0 {
		end += 1 + int(query[end])
	}
	end = min(end+5, len(query)) // after the name, the type and the class
	return len(answer) >= end && bytes.EqualFold(answer[header:end], query[header:end])
}

// How long to wait before the next attempt to connect when the last one failed,
// or gave a connection that ended without any answer. The delay doubles with
// every such attempt.
const (
	minRedialDelay = 100 * time.Millisecond
	maxRedialDelay = 5 * time.Second
	// The limit while the resolver accepts connections. It may just end them
	// sooner than the tunnel server answers.
	maxReconnectDelay = 400 * time.Millisecond
)

func nextRedialDelay(delay time.Duration) time.Duration {
	return min(max(2*delay, minRedialDelay), maxRedialDelay)
}

// NewTLSPacketConn creates a new TLSPacketConn configured to use the TLS
// server at addr as a DNS over TLS resolver. It maintains a TLS connection to
// the resolver, reconnecting as necessary until it is closed. An error of the
// first attempt to connect is returned.
//
// Deprecated: Use Resolver.PacketConn. It goes away in v0.5.
func NewTLSPacketConn(addr string, dialTLSContext func(ctx context.Context, network, addr string) (net.Conn, error), queueSize int, overflowMode turbotunnel.QueueOverflowMode) (*TLSPacketConn, error) {
	return newTLSPacketConn(context.Background(), addr, dialTLSContext, nil, newTCPLimit(1, false), queueSize, overflowMode, nil)
}

// newTLSPacketConn is like NewTLSPacketConn, but the first attempt to connect also ends
// with connecting. Its values are passed on to dial, which adds TLS for DoT. If limit allows
// more than one connection, the others are from more.
func newTLSPacketConn(connecting context.Context, addr string, dial, more dialFunc, limit *tcpLimit, queueSize int, overflowMode turbotunnel.QueueOverflowMode, stats *ForgedStats) (*TLSPacketConn, error) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(connecting)) // until Close
	c := &TLSPacketConn{
		addr:    addr,
		dial:    dial.to(addr, limit),
		limit:   limit,
		stats:   stats,
		ctx:     ctx,
		cancel:  cancel,
		changed: make(chan struct{}, 1),
		passed:  make(chan struct{}, 1),
	}
	if more != nil {
		c.more = more.to(addr, limit)
	}
	// We do the first dial here, outside the goroutine, so that any
	// immediate and permanent connection errors are reported directly to the
	// caller of NewTLSPacketConn.
	start := time.Now()
	conn, took, err := c.dial(connecting, true)
	if err != nil {
		cancel()
		return nil, err
	}
	limit.newPath(took)
	c.QueuePacketConn = turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, queueSize, overflowMode)
	c.add(conn, start, asAnother)
	go c.sendLoop()
	return c, nil
}

// openFunc opens a connection to the resolver, and returns how long that took. With others, there may be
// other attempts beside one that hangs.
type openFunc func(ctx context.Context, others bool) (net.Conn, time.Duration, error)

// to returns a function that dials addr, for at most dialTimeout. An attempt can hang although another
// one would work at once: the network has changed since it began, or a filter drops the packets of this
// one connection. So there are others beside it after some time, and the first connection counts. An
// error counts only when no other attempt is left: a resolver may refuse the second one, while the first
// one only takes long.
func (dial dialFunc) to(addr string, limit *tcpLimit) openFunc {
	return func(ctx context.Context, others bool) (net.Conn, time.Duration, error) {
		ctx, cancel := context.WithTimeout(ctx, dialTimeout)
		defer cancel()
		type result struct {
			conn net.Conn
			took time.Duration
			err  error
		}
		results := make(chan result)
		try := func() {
			start := time.Now()
			conn, err := dial(ctx, "tcp", addr)
			results <- result{conn, time.Since(start), err}
		}
		go try()
		left, pause := 0, limit.dialPause() // left is how many there are beside the one waited for.
		var next <-chan time.Time
		if others {
			next = time.After(pause)
		}
		for {
			select {
			case r := <-results:
				if r.err != nil && left > 0 {
					left--
					continue
				}
				go func() {
					for range left {
						if late := <-results; late.err == nil {
							late.conn.Close()
						}
					}
				}()
				return r.conn, r.took, r.err
			case <-next:
				pause *= 2
				next = time.After(pause)
				if ctx.Err() == nil { // The program may not look at ctx.
					left++
					go try()
				}
			}
		}
	}
}

// sendLoop takes the messages out of the outgoing queue and passes them to the
// connections.
func (c *TLSPacketConn) sendLoop() {
	queue := c.OutgoingQueue(turbotunnel.DummyAddr{})
	for {
		passed, wait := c.pass()
		if passed {
			continue
		}
		outgoing := queue
		var timer <-chan time.Time
		c.connMu.Lock()
		if len(c.unsent) > 0 {
			outgoing = nil
		}
		if len(c.unsent)+len(c.toRepeat) > 0 {
			timer = time.After(wait)
		}
		c.connMu.Unlock()
		select {
		case <-c.Closed():
			return
		case <-c.changed:
		case <-timer:
		case p := <-outgoing:
			c.connMu.Lock()
			if !c.resting {
				c.unsent = append(c.unsent, sentMessage{p: p})
			}
			c.connMu.Unlock()
		}
	}
}

// waitForRoom waits until no messages wait for a connection, or closed or replaced is closed. So
// the caller decides as late as possible what to send. When there is not room for all, polls
// have to make way for data, and the newest data may make older ones unnecessary.
func (c *TLSPacketConn) waitForRoom(closed, replaced <-chan struct{}) {
	outgoing := c.OutgoingQueue(turbotunnel.DummyAddr{})
	for {
		c.connMu.Lock()
		waiting := len(c.unsent)
		c.connMu.Unlock()
		if waiting+len(outgoing) == 0 {
			return
		}
		select {
		case <-closed:
			return
		case <-replaced:
			return
		case <-c.Closed():
			return
		case <-c.passed:
		}
	}
}

// pass passes the first unsent message to one of the connections, and opens more if there may
// be more and there is enough to do for them.
//
// Whenever there is no connection, pass opens one, but only then, when there is something
// to send. Many resolvers soon end a connection that is idle. If the message cannot be
// passed, pass returns after which time to try again at the latest.
func (c *TLSPacketConn) pass() (passed bool, wait time.Duration) {
	now := time.Now()
	c.connMu.Lock()
	defer c.connMu.Unlock()
	if len(c.unsent)+len(c.toRepeat) == 0 {
		c.blocked = false
		return false, 0
	}
	defer func() { c.blocked = !passed }()
	if c.isClosed() { // so there are no connections any more
		return false, 0
	}
	if len(c.conns) == 0 {
		if c.retired {
			return false, time.Minute
		}
		if wait := c.notBefore.Sub(now); wait > 0 {
			return false, wait
		}
		if !c.dialing {
			c.dialing = true
			c.delay = nextRedialDelay(c.delay)
			go c.open()
		}
		return false, time.Second
	}

	for _, conn := range c.conns {
		if c.more != nil && !conn.suspect && conn.silentFor(now) >= c.limit.silence(len(conn.underWay)) {
			conn.suspect, conn.stuck = true, len(conn.underWay)
			c.limit.suspected(now, conn.tried)
		}
	}
	life := c.limit.lifeOfConns(now)
	for _, conn := range c.conns {
		conn.ending = conn.ending && life > 0
		// Opening the next one takes a few round trips, and as many times those under way are sent
		// in the meantime.
		if left := min(max(4*len(conn.underWay), 2), life/2); life > 0 && conn.passed >= life-left {
			conn.ending = true
		}
	}
	conns, use, trial := c.limit.useConns(now)
	next, working, wait := c.choose(now, conns, use, life, trial)
	if working == 0 && slices.ContainsFunc(c.conns, isSuspect) {
		// Another connection shows if they are broken or if there is no answer at all.
		pause := min(minComparePause<<min(c.compares, 5), maxComparePause)
		if !c.comparing && !c.retired && now.Sub(c.compared) >= pause {
			if len(c.conns) > 1 && len(c.conns)+c.dialingMore >= c.limit.maxConns {
				c.drop(c.conns[0]) // to make room
			}
			if c.mayOpen(now, toCompare) {
				c.compared = now
				c.compares++
				c.dialingMore++
				c.comparing = true
				go c.openMore(now, toCompare)
			}
		}
		// Until then, the last one gets a message from time to time, in case there are answers again.
		if last := c.conns[len(c.conns)-1]; now.Sub(last.used) >= c.limit.silence(1) && len(last.queue) < cap(last.queue) {
			next = last
		}
	}
	from := &c.toRepeat
	if len(c.toRepeat) == 0 {
		from = &c.unsent
	}
	if oldest := c.conns[0]; next == nil && c.working() == 0 && oldest.suspect && len(c.unsent) > 0 && len(oldest.queue) < cap(oldest.queue) {
		// As long as no other one has shown that it works, there may be answers again at any time. If
		// not, the next one gets the last messages as well, see sendAgain.
		next, from = oldest, &c.unsent
	}
	for ; working > 0 && working+c.dialingMore < conns && (trial || next == nil || c.underWay() >= muchToDo) && c.mayOpen(now, asAnother); c.dialingMore++ {
		go c.openMore(now, asAnother)
	}
	// Those at the end of their life are replaced a little before.
	if ending := c.ending(); ending > 0 && len(c.conns)-ending+c.dialingMore < min(conns, len(c.conns)) && c.mayOpen(now, asNext) {
		c.dialingMore++
		go c.openMore(now, asNext)
	}
	if next == nil {
		return false, wait
	}

	message := (*from)[0]
	*from = (*from)[1:]
	message.again = !message.time.IsZero()
	message.time, message.n = now, len(next.underWay)+1
	next.bucket.tokens = max(next.bucket.tokens-1, 0)
	next.queue <- message.p
	next.used = now
	next.passed++
	next.underWay = append(next.underWay, message)
	if window, _ := c.limit.onEach(now, false, true); window > 0 && message.n > window && !next.suspect {
		next.tried = true
	}
	if next.waiting.IsZero() {
		next.waiting = now
	}
	select {
	case c.passed <- struct{}{}:
	default:
	}
	return true, 0
}

// choose returns the connection for the next message: one of the oldest use that work, with the
// fewest messages under way. If none has room, next is nil, and wait is when to try again at
// the latest. working is how many work, at most conns. The caller holds connMu.
//
// While another one may be broken, a new connection gets only two messages at a time, because
// their number may be the reason, and only one if that did not help or there is a limit already.
// life is how many messages there may be on each, or 0.
func (c *TLSPacketConn) choose(now time.Time, conns, use, life int, trial bool) (next *tcpConn, working int, wait time.Duration) {
	wait = 100 * time.Millisecond
	comparing, others := slices.ContainsFunc(c.conns, isSuspect), c.working() > 1
	for _, conn := range c.conns {
		if conn.suspect || working == conns || life > 0 && conn.passed >= life {
			continue
		}
		if working++; working > use {
			continue
		}
		window, rate := c.limit.onEach(now, working == 1, others)
		most, underWay := c.limit.most(working), conn.busyWith(now)
		if window > 0 && window < noWindow || comparing {
			underWay = len(conn.underWay) // A device may count those as well that are lost.
		}
		switch {
		case comparing && conn.beside && (conn.why == toCompare || conn.answers < provenAnswers):
			most = fewMessages
			if c.compares > 1 || window > 0 {
				// Two did not help either, or may be too many as well: if two break each new connection,
				// none is left to show that.
				most = 1
			}
		case !trial && conn.beside && conn.answers == 0:
			most = maxWindow // These can go again if the resolver does not allow it.
		}
		if window == 0 || most > 0 && window > most {
			window = most
		}
		if len(conn.queue) == cap(conn.queue) {
			if conn.waiting.IsZero() {
				// The last answer has come since it was full. As it gets no more messages, nothing else
				// would notice that it has stopped.
				conn.waiting = now
			}
			continue
		}
		if window > 0 && underWay >= window {
			continue
		}
		if rate > 0 {
			// There may be some at once, as the bucket of the resolver fills in the meantime.
			if tokens := conn.bucket.fill(now, rate, min(max(rate/2, 2), maxBurst)); tokens < 1 {
				wait = min(wait, time.Duration((1-tokens)/rate*float64(time.Second))+time.Millisecond)
				continue
			}
		}
		if next == nil || len(conn.underWay) < len(next.underWay) {
			next = conn
		}
	}
	return next, working, wait
}

// ending returns how many connections have soon got all messages of their life. The caller holds
// connMu.
func (c *TLSPacketConn) ending() (n int) {
	for _, conn := range c.conns {
		if conn.ending {
			n++
		}
	}
	return n
}

// working returns how many connections have given answers and go on doing that. The caller holds
// connMu.
func (c *TLSPacketConn) working() (n int) {
	for _, conn := range c.conns {
		if conn.answers > 0 && !conn.suspect {
			n++
		}
	}
	return n
}

// mayOpen returns whether another connection may be opened, or one instead of another at the end
// of its life. The caller holds connMu.
func (c *TLSPacketConn) mayOpen(now time.Time, why purpose) bool {
	all := len(c.conns) + c.dialingMore
	if c.dialing {
		all++
	}
	return !c.retired && all < c.limit.maxConns && c.limit.mayOpen(now, why)
}

// underWay returns how many messages are under way. The caller holds connMu.
func (c *TLSPacketConn) underWay() (n int) {
	for _, conn := range c.conns {
		n += len(conn.underWay)
	}
	return n
}

// sendAgain lets the messages without an answer on conn go another way, before all others. KCP
// would do that as well, but later. If there are many, only the last ones go, because more would
// delay all others. The caller holds connMu.
func (c *TLSPacketConn) sendAgain(conn *tcpConn) {
	again := conn.underWay
	queued := conn.notSent
	for empty := false; !empty; {
		select { // without waiting: write may take the last one at the same time
		case <-conn.queue:
			queued++
		default:
			empty = true
		}
	}
	if c.limit.repeats() { // else only those that conn has not sent yet
		queued = max(queued, muchToDo)
	}
	again = again[max(len(again)-queued, 0):]
	if c.resting {
		again = nil
	}
	again = slices.Clone(again)
	if !conn.answered {
		for i := range again {
			again[i].failed++
		}
		again = slices.DeleteFunc(again, func(m sentMessage) bool { return m.failed >= maxFailed })
	}
	c.toRepeat = append(again, c.toRepeat...)
	c.toRepeat = c.toRepeat[:min(len(c.toRepeat), maxToRepeat)] // KCP repeats the older ones.
	conn.underWay = nil
}

// hasUnsent returns whether a message waits for a connection. passed gets a value when one has passed.
func (c *TLSPacketConn) hasUnsent() bool {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	return len(c.unsent)+len(c.OutgoingQueue(turbotunnel.DummyAddr{})) > 0
}

// rest drops all messages without an answer, and all that come until wake. It is for a tunnel with several
// resolvers, when another one has got them. Otherwise, c would connect again and again to send them to
// a resolver that ends each connection.
func (c *TLSPacketConn) rest() {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	c.unsent, c.toRepeat, c.resting = nil, nil, true
}

// wake ends rest.
func (c *TLSPacketConn) wake() {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	c.resting = false
}

// open opens a connection when there is none.
func (c *TLSPacketConn) open() {
	start := time.Now()
	conn, took, err := c.dial(c.ctx, true)
	now := time.Now()
	c.connMu.Lock()
	c.dialing = false
	delay, used := c.delay, false
	if err == nil {
		c.delay = min(delay, maxReconnectDelay)
		c.limit.newPath(took)
		used = c.use(conn, start, asNext) // There was none, so it is not one more, even if there is one now.
	} else {
		c.notBefore = now.Add(delay)
	}
	c.connMu.Unlock()
	if err == nil && !used {
		conn.Close()
	} else if err != nil && c.ctx.Err() == nil {
		c.stats.pathStats().failed(err)
		c.stats.logger().Errorf("cannot connect to the resolver: %v; retrying in %v", err, delay)
	}
	c.signal()
}

// openMore opens a connection beside others. begun is when that was decided.
func (c *TLSPacketConn) openMore(begun time.Time, why purpose) {
	conn, _, err := c.more(c.ctx, why == toCompare) // Else the others usually still work.
	c.connMu.Lock()
	c.dialingMore--
	c.comparing = c.comparing && why != toCompare
	used := err == nil && c.use(conn, begun, why)
	others := slices.ContainsFunc(c.conns, func(conn *tcpConn) bool { return !conn.suspect })
	working := c.working()
	c.connMu.Unlock()
	if err == nil && !used {
		conn.Close()
	} else if err != nil && c.ctx.Err() == nil {
		c.stats.logger().Debugf("cannot open another connection to the resolver: %v", err)
		if why == asNext {
			c.limit.nextRefused(time.Now())
		} else if others { // else the network may be gone
			c.limit.connRefused(time.Now(), begun, working)
		}
	}
	c.signal()
}

// signal makes sendLoop call pass again if it waits.
func (c *TLSPacketConn) signal() {
	select {
	case c.changed <- struct{}{}:
	default:
	}
}

// add begins to use a new connection, or closes it after Close.
func (c *TLSPacketConn) add(netConn net.Conn, begun time.Time, why purpose) {
	c.connMu.Lock()
	used := c.use(netConn, begun, why)
	c.connMu.Unlock()
	if !used {
		netConn.Close() // without the lock: it can take long, or be the code of a program
	}
}

// use begins to use a new connection, and returns whether c still needs it. If not, the caller
// closes it after unlocking connMu. The caller holds connMu since it has noted that the connection
// is not being opened any more. Otherwise it would not count for a moment, and pass could open one
// too many.
func (c *TLSPacketConn) use(netConn net.Conn, begun time.Time, why purpose) bool {
	if c.isClosed() || c.retired {
		return false
	}
	conn := newTCPConn(netConn)
	conn.beside, conn.begun, conn.why, conn.slow = len(c.conns) > 0, begun, why, conn.used.Sub(begun) >= slowOpening
	for _, other := range c.conns {
		if other.suspect {
			c.sendAgain(other)
		}
	}
	c.conns = append(c.conns, conn)
	go c.exchange(conn)
	return true
}

// remove ends the use of conn: it gets no more messages. The caller holds connMu.
func (c *TLSPacketConn) remove(conn *tcpConn) {
	if i := slices.Index(c.conns, conn); i >= 0 {
		c.conns = slices.Delete(c.conns, i, i+1)
	}
}

// exchange sends and receives messages over conn until the connection ends, and
// closes conn.
func (c *TLSPacketConn) exchange(conn *tcpConn) {
	var recvErr error
	var silent, idle bool
	recvDone, watchDone := make(chan struct{}), make(chan struct{})
	go func() {
		recvErr = c.recvLoop(conn)
		close(recvDone)
		conn.Close() // ends the sending, if it waits in a write
	}()
	go func() {
		defer close(watchDone)
		limit := time.Duration(answerTimeout.Load())
		tick := time.NewTicker(limit / 10)
		defer tick.Stop()
		for last := time.Now(); !silent && !idle; last = time.Now() {
			select {
			case <-recvDone:
				return
			case <-tick.C:
				silent, idle = c.watch(conn, limit, time.Since(last)-limit/10)
			}
		}
		conn.Close()
	}()
	sendErr := c.write(conn, recvDone)
	if sendErr != nil {
		// The resolver has probably ended the connection. Its last
		// answers may not have been read yet.
		timer := time.AfterFunc(time.Second, func() { conn.Close() })
		<-recvDone
		timer.Stop()
	}
	conn.Close() // ends recvLoop, if it has not ended yet
	<-recvDone
	<-watchDone
	var err error
	for _, e := range []error{sendErr, recvErr} { // Only one of them may know of a reset.
		if e != nil && !errors.Is(e, net.ErrClosed) {
			err = e
		}
	}
	if !c.isClosed() && !idle {
		c.ended(conn, err, silent)
	}
	c.signal()
}

// watch forgets messages that are too old to get an answer, and returns whether conn has
// given no answer for limit, or is not needed: because there may be only fewer, or because it
// has had nothing to do beside others for workingTime. Then it gets no more messages.
func (c *TLSPacketConn) watch(conn *tcpConn, limit, late time.Duration) (silent, idle bool) {
	now := time.Now()
	conns, _, _ := c.limit.useConns(now)
	c.connMu.Lock()
	defer c.connMu.Unlock()
	conn.underWay = slices.DeleteFunc(conn.underWay, func(m sentMessage) bool { return now.Sub(m.time) >= lateAnswerTime })
	silent = conn.isSilent(now, limit, late)
	life := c.limit.lifeOfConns(now)
	if i := slices.Index(c.conns, conn); len(conn.underWay) == 0 && i >= 0 && !c.conns[0].suspect {
		idle = life > 0 && conn.passed >= life ||
			i >= conns+c.ending() || i > 0 && now.Sub(conn.used) >= workingTime
	}
	if silent || idle {
		c.remove(conn)
	}
	return silent, idle
}

// ended notes that conn has ended, but not because it was not needed, and logs the reason. A
// resolver may end all connections, so there is only one warning in
// networkErrorWarnInterval.
func (c *TLSPacketConn) ended(conn *tcpConn, err error, silent bool) {
	// The error may come from the program. So its methods are not called while holding connMu.
	var formErr formError
	noAnswer, isFormErr := errors.Is(err, errNoAnswer), errors.As(err, &formErr)
	now := time.Now()
	c.connMu.Lock()
	if conn.stopped {
		c.connMu.Unlock()
		return
	}
	c.remove(conn)
	if c.retired { // That may be the reason, or nobody needs it any more.
		c.connMu.Unlock()
		return
	}
	unanswered := !conn.answered && (!conn.waiting.IsZero() || len(conn.underWay) > 0)
	switch {
	case silent: // That may have any reason, see gotAnswer.
	case conn.beside && conn.answers == 0 && conn.why == asNext:
		c.limit.nextRefused(now)
	case conn.beside && conn.answers == 0:
		c.limit.connRefused(now, conn.begun, c.working())
	case noAnswer:
		if isFormErr && conn.hasUnderWay(formErr.id) {
			break // Some resolvers without EDNS answer like that. BIND 9.11 has a wrong ID.
		}
		c.limit.mixedUp(now, conn.tried)
	case len(conn.underWay) > 0:
		c.limit.ended(now, conn.begun, conn.answers, conn.tried)
	}
	c.sendAgain(conn)
	others := len(c.conns) > 0
	if !others {
		if conn.answered { // Else the next one would get the same messages at once, and may end in the same way.
			c.delay = 0
		}
		c.notBefore = now.Add(c.delay)
	}

	warn := !others && now.Sub(c.lastWarning) >= networkErrorWarnInterval
	normal := err == nil && !silent && !unanswered // Many resolvers end a connection after some time.
	if warn && !normal {
		c.lastWarning = now
	}
	c.connMu.Unlock()
	if normal {
		return
	}

	var message string
	switch {
	case silent:
		message = fmt.Sprintf("no answer from the resolver at %s for %v, connecting again", c.addr, time.Duration(answerTimeout.Load()))
	case noAnswer:
		message = fmt.Sprintf("%v from the resolver at %s, connecting again", err, c.addr)
	case unanswered:
		message = fmt.Sprintf("the resolver at %s has ended the connection without an answer", c.addr)
		if err != nil {
			message += ": " + err.Error()
		}
	case err != nil:
		message = fmt.Sprintf("connection to the resolver at %s: %v", c.addr, err)
	}
	if err == nil {
		err = errors.New(strings.TrimSuffix(message, ", connecting again"))
	}
	if !others {
		c.stats.pathStats().failed(err)
	}
	// Not while holding connMu, because the logger of the program may close c.
	if warn && !c.isClosed() { // After Close, there are only messages at the level Debug.
		c.stats.logger().Warnf("%s", message)
	} else {
		c.stats.logger().Debugf("%s", message)
	}
}

func (c *TLSPacketConn) isClosed() bool {
	select {
	case <-c.Closed():
		return true
	default:
		return false
	}
}

// retire makes c read the answers that are still to come, but open no more connections.
func (c *TLSPacketConn) retire() {
	c.connMu.Lock()
	c.retired = true
	c.connMu.Unlock()
	c.cancel()
}

// Close tears down both the packet queue and all connections, and ends attempts to
// connect.
func (c *TLSPacketConn) Close() error {
	c.cancel()
	err := c.QueuePacketConn.Close() // from now on, add closes new connections
	c.connMu.Lock()
	conns := c.conns
	c.conns = nil
	c.connMu.Unlock()
	for _, conn := range conns {
		conn.Close()
	}
	return err
}

// recvLoop reads length-prefixed messages from conn and passes them to the
// incoming queue.
func (c *TLSPacketConn) recvLoop(conn *tcpConn) error {
	br := bufio.NewReader(conn)
	for {
		var length uint16
		err := binary.Read(br, binary.BigEndian, &length)
		if err != nil {
			if err == io.EOF {
				err = nil
			}
			return err
		}
		if err := checkAnswer(br, length); err != nil {
			return err
		}
		p := make([]byte, int(length))
		_, err = io.ReadFull(br, p)
		if err != nil {
			return err
		}
		c.gotAnswer(conn, p)
		if len(p) > maxAnswerSize {
			c.stats.pathStats().failed(errAnswerTooLong) // for Connect
			if c.sizeWarning.ok() {
				c.stats.logger().Warnf("dropped an answer of %d bytes from the resolver at %s, more than %d", len(p), c.addr, maxAnswerSize)
			}
			continue
		}
		c.QueuePacketConn.QueueIncoming(p, turbotunnel.DummyAddr{})
	}
}

// errNoAnswer means that something else than an answer to one of our queries has come.
var errNoAnswer = errors.New("got something that is no answer to a query")

// checkAnswer returns an error if the next message, of the given length, cannot be an
// answer to one of ours. When a forged answer has taken the place of a part of a real one,
// the client reads all that follows from the wrong place on. BIND 9.11 does the same with
// our queries when it gets too many of them, and answers with FORMERR and no question. The
// connection is of no use after that.
func checkAnswer(br *bufio.Reader, length uint16) error {
	const headerLen, formErr = 12, 1
	if length < headerLen {
		return errNoAnswer
	}
	header, err := br.Peek(6) // the ID, the flags and the number of questions
	if err != nil {
		return err
	}
	isResponse := header[2]&0xf8 == 0x80 // an answer to a normal query, by the flag QR and the opcode
	questions := binary.BigEndian.Uint16(header[4:])
	switch {
	case !isResponse || questions > 1:
		return errNoAnswer
	case questions == 0 && header[3]&0xf == formErr:
		return formError{id: [2]byte(header)}
	}
	return nil
}

// formError is the errNoAnswer for FORMERR without a question.
type formError struct{ id [2]byte }

func (formError) Error() string        { return errNoAnswer.Error() }
func (formError) Is(target error) bool { return target == errNoAnswer }

// gotAnswer notes an answer on conn, and finds out what it says about the others.
func (c *TLSPacketConn) gotAnswer(conn *tcpConn, answer []byte) {
	conns, reason, broken := 0, "", 0
	defer func() { // after connMu is unlocked
		if broken > 0 {
			c.stats.logger().Debugf("no answer from the resolver at %s on %d of the connections, using others", c.addr, broken)
		}
		c.logMore(conns, reason)
	}()
	now := time.Now()
	c.connMu.Lock()
	defer c.connMu.Unlock()
	var message sentMessage
	// Most likely, it is one of the newest. There may be many before them that have lost their answers.
	i := len(conn.underWay) - 1
	for i >= 0 && !isAnswerTo(answer, conn.underWay[i].p) {
		i--
	}
	if i >= 0 {
		message = conn.underWay[i]
		conn.underWay = slices.Delete(conn.underWay, i, i+1)
	}
	if conn.answers++; conn.answers == provenAnswers && conn.beside {
		c.limit.accepted(conn.begun)
	}
	conn.waiting = time.Time{}
	if conn.suspect {
		// There was no answer at all for some time, or conn was only slow. Either way, it says
		// nothing about the others that they have not answered in that time.
		for _, other := range c.conns {
			if other.suspect {
				other.suspect, other.asked, other.questions, other.waiting, other.underWay = false, time.Time{}, 0, time.Time{}, nil
			}
		}
	}
	if i >= 0 {
		conn.answered = true
		took := now.Sub(message.time)
		conn.slowest = max(conn.slowest, took)
		c.sent, c.got = c.sent+len(message.p), c.got+len(answer)
		switch rcode := answer[3] & 0xf; {
		case rcode == dns.RcodeRefused:
			conn.refused++
			if message.refused++; message.refused <= maxRefused && conn.worthRepeating(c.limit) {
				c.unsent = append(c.unsent, message)
			}
		case rcode == dns.RcodeNoError: // Another error has no reason that this client knows.
			// An answer without data may be forged, and then it comes sooner. The one to a message
			// that was sent again may come from the cache of the resolver.
			data := len(answer) > len(message.p)+16 && !message.again
			if c.limit.answered(now, took, message.n, conn.answers, data) {
				c.waited++
			}
			conn.good++
			c.good++
		}
		for _, other := range slices.Clone(c.conns) {
			// Now that there is an answer, other has to give it as well. If nothing had one for some
			// time, because of the network or the resolver, that alone would say nothing. message is
			// from later, so the server does not hold back the question any more.
			switch {
			case !other.suspect || !other.waiting.Before(message.time):
			case !other.asked.IsZero() && other.asked.Before(message.time) && now.Sub(other.asked) >= max(3*c.limit.fastestAnswer(took), minQuestionTime): // enough for all questions
				if n, why := c.stop(other, now, conn.slow); n > 0 {
					conns, reason = n, why
				}
				broken++
				c.compares, conn.why = 0, asAnother // It has shown what it was for.
			case other.questions < maxQuestions:
				if other.questions++; other.questions == 1 {
					other.asked = now
				}
				if !c.limit.repeats() {
					break // It has to answer its own messages in that time.
				}
				select {
				case other.queue <- message.p:
					other.passed++
				default: // It does not even take messages any more.
				}
			}
		}
		if conns == 0 {
			conns, reason = c.count(now)
		}
	}
	if life := c.limit.lifeOfConns(now); life > 0 && conn.passed >= life && len(conn.underWay) == 0 && len(c.conns) > 1 {
		c.drop(conn)
	}
	if c.blocked || len(c.unsent)+len(c.toRepeat) > 0 { // there may be room for a message
		c.signal()
	}
}

// logMore logs that there may be more connections, if conns > 0.
func (c *TLSPacketConn) logMore(conns int, reason string) {
	if conns > 0 {
		c.stats.logger().Infof("using up to %d connections to the resolver at %s, because %s", conns, c.addr, reason)
	}
}

// drop closes conn, and its messages go another way. The caller holds connMu.
func (c *TLSPacketConn) drop(conn *tcpConn) {
	conn.stopped = true
	c.remove(conn)
	c.sendAgain(conn)
	go conn.Close() // TLS may have to wait for it.
}

// stop closes conn, which gives no answers while others do, and returns what tcpLimit.stopped
// does. If the network was away for some time, that is the reason, and says nothing about a
// limit. The caller holds connMu.
func (c *TLSPacketConn) stop(conn *tcpConn, now time.Time, away bool) (conns int, reason string) {
	c.drop(conn)
	if away {
		return 0, ""
	}
	// With a window, two messages may have been too many.
	window, _ := c.limit.onEach(now, false, true)
	if conn.beside && conn.answers == 0 && conn.why != toCompare && (window == 0 || conn.stuck < fewMessages) {
		if conn.why == asNext {
			c.limit.nextRefused(now)
		} else {
			c.limit.connRefused(now, conn.begun, c.working())
		}
		return 0, ""
	}
	return c.limit.stopped(now, conn.answers, conn.stuck, conn.tried)
}

// count counts an answer. At the end of a second, it returns what tcpLimit.second does. The
// caller holds connMu.
func (c *TLSPacketConn) count(now time.Time) (conns int, reason string) {
	c.all++
	if c.blocked || c.underWay() >= muchToDo {
		c.much++
	}
	if c.blocked {
		c.full++
	}
	since := now.Sub(c.second)
	if since < time.Second {
		return 0, ""
	}
	s := aSecond{answers: float64(c.good) / since.Seconds(), much: 5*c.much >= 4*c.all, full: 5*c.full >= 4*c.all, waited: 2*c.waited >= c.good}
	s.upload = c.got < 2*c.sent // An answer repeats the query.
	good, refused := 0, 0       // on the connections where some were refused
	for _, conn := range c.conns {
		if conn.refused > 0 {
			good, refused = good+conn.good, refused+conn.refused
			s.most = max(s.most, float64(conn.good)/since.Seconds())
		}
		if conn.suspect {
			s.much = false // The messages may wait only because of that.
		} else if conn.answers > 0 {
			s.open++
		}
		conn.good, conn.refused = 0, 0
		conn.slowest, conn.slowestBefore = 0, conn.slowest
	}
	s.refused = float64(refused) / float64(max(good+refused, 1))
	c.second, c.good, c.all, c.much, c.full, c.waited, c.sent, c.got = now, 0, 0, 0, 0, 0, 0, 0
	if since >= 2*time.Second { // There was a time without answers.
		return 0, ""
	}
	return c.limit.second(now, s)
}

// write writes the messages for conn, length-prefixed, until it fails. It returns when
// recvDone is closed, because messages that are sent after the resolver has closed the
// connection are lost.
func (c *TLSPacketConn) write(conn *tcpConn, recvDone <-chan struct{}) error {
	bw := bufio.NewWriter(conn)
	for {
		var p []byte
		select {
		case <-c.Closed():
			return nil
		case <-recvDone:
			return nil
		case p = <-conn.queue:
		}
		if c.isClosed() {
			return nil
		}
		select { // It may have ended in the meantime. Then p goes another way, see sendAgain.
		case <-recvDone:
			c.connMu.Lock()
			conn.notSent++
			c.connMu.Unlock()
			return nil
		default:
		}
		if len(conn.queue) == cap(conn.queue)-1 {
			c.signal() // there is room again
		}
		length := uint16(len(p))
		if int(length) != len(p) {
			panic(len(p))
		}
		err := binary.Write(bw, binary.BigEndian, &length)
		if err != nil {
			return err
		}
		_, err = bw.Write(p)
		if err != nil {
			return err
		}
		err = bw.Flush()
		if err != nil {
			return err
		}
	}
}
