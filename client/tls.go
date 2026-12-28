package client

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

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
type TLSPacketConn struct {
	// QueuePacketConn is the direct receiver of ReadFrom and WriteTo calls.
	// recvLoop and sendLoop take the messages out of the receive and send
	// queues and actually put them on the network.
	*turbotunnel.QueuePacketConn
	addr        string // of the resolver, for the log
	connMu      sync.Mutex
	conn        net.Conn
	cancel      context.CancelFunc        // ends an attempt to connect, or the pause before it, and all later ones
	waiting     atomic.Pointer[time.Time] // when the first message after the last answer was sent
	retired     atomic.Bool               // see retire
	lastWarning time.Time                 // about the end of a connection
	stats       *ForgedStats              // has the logger, and counts errors; may be nil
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
func NewTLSPacketConn(addr string, dialTLSContext func(ctx context.Context, network, addr string) (net.Conn, error), queueSize int, overflowMode turbotunnel.QueueOverflowMode) (*TLSPacketConn, error) {
	return newTLSPacketConn(context.Background(), addr, dialTLSContext, queueSize, overflowMode, nil)
}

// newTLSPacketConn is like NewTLSPacketConn, but the first attempt to connect also ends
// with connecting. Its values are passed on to dialContext, which adds TLS for DoT.
func newTLSPacketConn(connecting context.Context, addr string, dialContext func(ctx context.Context, network, addr string) (net.Conn, error), queueSize int, overflowMode turbotunnel.QueueOverflowMode, stats *ForgedStats) (*TLSPacketConn, error) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(connecting)) // until Close
	dial := func(ctx context.Context) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, dialTimeout)
		defer cancel()
		return dialContext(ctx, "tcp", addr)
	}
	// We maintain one connection at a time, and redial it after it has
	// ended. We do the first dial here, outside the goroutine, so that any
	// immediate and permanent connection errors are reported directly to the
	// caller of NewTLSPacketConn.
	conn, err := dial(connecting)
	if err != nil {
		cancel()
		return nil, err
	}
	c := &TLSPacketConn{
		QueuePacketConn: turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, queueSize, overflowMode),
		addr:            addr,
		cancel:          cancel,
		stats:           stats,
	}
	c.setConn(conn)
	go func() {
		var first []byte        // the first message for the next connection
		var delay time.Duration // before the next attempt to connect
		for {
			if c.exchange(conn, first) {
				delay = 0
			}
			c.clearConn(conn)
			if ctx.Err() != nil { // also after retire
				return
			}

			// Whenever the connection dies, redial a new one, but only
			// when there is something to send. Many resolvers soon end a
			// connection that is idle.
			pause := time.After(delay)
			select {
			case <-ctx.Done():
			case first = <-c.OutgoingQueue(turbotunnel.DummyAddr{}):
			}
			for {
				select {
				case <-ctx.Done():
				case <-pause:
				}
				if ctx.Err() != nil {
					return
				}
				delay = nextRedialDelay(delay)
				conn, err = dial(ctx)
				if err == nil {
					delay = min(delay, maxReconnectDelay)
					break
				}
				if ctx.Err() == nil {
					c.stats.pathStats().failed(err)
					c.stats.logger().Errorf("cannot connect to the resolver: %v; retrying in %v", err, delay)
				}
				pause = time.After(delay)
			}
			c.setConn(conn)
		}
	}()
	return c, nil
}

// exchange sends and receives messages over conn until the connection ends, and
// closes conn. The message first, if it is not nil, is sent before those in the
// outgoing queue. exchange reports whether any message was received.
func (c *TLSPacketConn) exchange(conn net.Conn, first []byte) bool {
	c.waiting.Store(nil)
	received, silent := false, false
	var recvErr error
	recvDone, watchDone := make(chan struct{}), make(chan struct{})
	go func() {
		received, recvErr = c.recvLoop(conn)
		close(recvDone)
		conn.Close() // ends sendLoop, if it waits in a write
	}()
	go func() {
		defer close(watchDone)
		limit := time.Duration(answerTimeout.Load())
		tick := time.NewTicker(limit / 10)
		defer tick.Stop()
		for last := time.Now(); !silent; last = time.Now() {
			select {
			case <-recvDone:
				return
			case <-tick.C:
				silent = c.isSilent(limit, time.Since(last)-limit/10)
			}
		}
		conn.Close()
	}()
	sendErr := c.sendLoop(conn, first, recvDone)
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
	c.logEnd(err, silent, received)
	return received
}

// isSilent returns whether there has been no answer for limit. late is by how much the call
// is too late. If it is much, the whole program was stopped for some time, for example by
// the system of a phone, and what has arrived since then is not read yet. Then the
// connection has resumeTime for that.
func (c *TLSPacketConn) isSilent(limit, late time.Duration) bool {
	since := c.waiting.Load()
	if since == nil || time.Since(*since) < limit {
		return false
	}
	if late > time.Second {
		resumed := time.Now().Add(resumeTime - limit)
		c.waiting.CompareAndSwap(since, &resumed)
		return false
	}
	return true
}

// logEnd logs why a connection has ended. A resolver may end all of them, so there is only
// one warning in networkErrorWarnInterval.
func (c *TLSPacketConn) logEnd(err error, silent, received bool) {
	var message string
	switch {
	case c.isClosed(), c.retired.Load(): // that may be the reason, or nobody needs it any more
		return
	case silent:
		message = fmt.Sprintf("no answer from the resolver at %s for %v, connecting again", c.addr, time.Duration(answerTimeout.Load()))
	case errors.Is(err, errNoAnswer):
		message = fmt.Sprintf("%v from the resolver at %s, connecting again", err, c.addr)
	case !received && c.waiting.Load() != nil:
		message = fmt.Sprintf("the resolver at %s has ended the connection without an answer", c.addr)
		if err != nil {
			message += ": " + err.Error()
		}
	case err != nil:
		message = fmt.Sprintf("connection to the resolver at %s: %v", c.addr, err)
	default:
		return // Many resolvers end a connection after some time.
	}
	if err == nil {
		err = errors.New(strings.TrimSuffix(message, ", connecting again"))
	}
	c.stats.pathStats().failed(err)
	if time.Since(c.lastWarning) < networkErrorWarnInterval {
		c.stats.logger().Debugf("%s", message)
		return
	}
	c.stats.logger().Warnf("%s", message)
	c.lastWarning = time.Now()
}

func (c *TLSPacketConn) isClosed() bool {
	select {
	case <-c.Closed():
		return true
	default:
		return false
	}
}

// retire makes c read the answers that are still to come, but not connect again.
func (c *TLSPacketConn) retire() {
	c.retired.Store(true)
	c.cancel()
}

func (c *TLSPacketConn) setConn(conn net.Conn) {
	c.connMu.Lock()
	c.conn = conn
	c.connMu.Unlock()
}

func (c *TLSPacketConn) clearConn(conn net.Conn) {
	c.connMu.Lock()
	if c.conn == conn {
		c.conn = nil
	}
	c.connMu.Unlock()
}

func (c *TLSPacketConn) closeActiveConn() {
	c.connMu.Lock()
	conn := c.conn
	c.conn = nil
	c.connMu.Unlock()
	if conn != nil {
		conn.Close()
	}
}

// Close tears down both the packet queue and any active connection,
// ensuring the reconnect goroutine exits.
func (c *TLSPacketConn) Close() error {
	// This comes first, because the end of the connection makes the
	// reconnect goroutine open a new one.
	c.cancel()
	err := c.QueuePacketConn.Close()
	c.closeActiveConn()
	return err
}

// recvLoop reads length-prefixed messages from conn and passes them to the
// incoming queue. It reports whether there was at least one.
func (c *TLSPacketConn) recvLoop(conn net.Conn) (bool, error) {
	received := false
	br := bufio.NewReader(conn)
	for {
		var length uint16
		err := binary.Read(br, binary.BigEndian, &length)
		if err != nil {
			if err == io.EOF {
				err = nil
			}
			return received, err
		}
		if err := checkAnswer(br, length); err != nil {
			return received, err
		}
		p := make([]byte, int(length))
		_, err = io.ReadFull(br, p)
		if err != nil {
			return received, err
		}
		c.waiting.Store(nil)
		c.QueuePacketConn.QueueIncoming(p, turbotunnel.DummyAddr{})
		received = true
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
	if !isResponse || questions > 1 || questions == 0 && header[3]&0xf == formErr {
		return errNoAnswer
	}
	return nil
}

// sendLoop writes the message first, if it is not nil, and then those from the
// outgoing queue, length-prefixed, to conn. It returns when recvDone is closed,
// because messages that are sent after the resolver has closed the connection are
// lost.
func (c *TLSPacketConn) sendLoop(conn net.Conn, first []byte, recvDone <-chan struct{}) error {
	bw := bufio.NewWriter(conn)
	outgoing := c.QueuePacketConn.OutgoingQueue(turbotunnel.DummyAddr{})
	closed := c.QueuePacketConn.Closed()
	for p := first; ; p = nil {
		// This comes first, even if there are messages to send.
		select {
		case <-closed:
			return nil
		case <-recvDone:
			return nil
		default:
		}
		if p == nil {
			select {
			case <-closed:
				return nil
			case <-recvDone:
				return nil
			case p = <-outgoing:
			}
		}
		if c.waiting.Load() == nil {
			now := time.Now()
			c.waiting.Store(&now)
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
