package client

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	log "github.com/sirupsen/logrus"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/net2share/vaydns/turbotunnel"
)

// dialTimeout limits one attempt to connect to a DoT resolver, or to a DoH one with
// uTLS.
const dialTimeout = 30 * time.Second

// tlsHandshakeTimeout limits the TLS handshake with a DoT or DoH resolver. Some
// networks let the TCP connection through but then nothing else, and without a
// limit the client would wait forever. http.DefaultTransport has the same limit.
//
// It is a variable only so that tests can change it, and atomic because dials of
// an earlier test may still run then.
var tlsHandshakeTimeout atomic.Int64

func init() { tlsHandshakeTimeout.Store(int64(10 * time.Second)) }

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

func (e *handshakeError) Error() string { return fmt.Sprintf("TLS handshake with %s: %v", e.addr, e.err) }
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

// TLSPacketConn is a TLS- and TCP-based transport for DNS messages, used for
// DNS over TLS (DoT). Its WriteTo and ReadFrom methods exchange DNS messages
// over a TLS channel, prefixing each message with a two-octet length field as
// in DNS over TCP.
//
// TLSPacketConn deals only with already formatted DNS messages. It does not
// handle encoding information into the messages. That is rather the
// responsibility of DNSPacketConn.
//
// https://tools.ietf.org/html/rfc7858
type TLSPacketConn struct {
	// QueuePacketConn is the direct receiver of ReadFrom and WriteTo calls.
	// recvLoop and sendLoop take the messages out of the receive and send
	// queues and actually put them on the network.
	*turbotunnel.QueuePacketConn
	connMu sync.Mutex
	conn   net.Conn
	cancel context.CancelFunc // ends an attempt to connect, or the pause before it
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
	return newTLSPacketConn(context.Background(), addr, dialTLSContext, queueSize, overflowMode)
}

// newTLSPacketConn is like NewTLSPacketConn, but the first attempt to connect also ends
// with connecting. Its values are passed on to dialTLSContext.
func newTLSPacketConn(connecting context.Context, addr string, dialTLSContext func(ctx context.Context, network, addr string) (net.Conn, error), queueSize int, overflowMode turbotunnel.QueueOverflowMode) (*TLSPacketConn, error) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(connecting)) // until Close
	dial := func(ctx context.Context) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, dialTimeout)
		defer cancel()
		return dialTLSContext(ctx, "tcp", addr)
	}
	// We maintain one TLS connection at a time, and redial it after it has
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
		cancel:          cancel,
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

			// Whenever the TLS connection dies, redial a new one, but only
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
					log.Errorf("dial tls: %v; retrying in %v", err, delay)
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
	received := false
	recvDone := make(chan struct{})
	go func() {
		var err error
		received, err = c.recvLoop(conn)
		if err != nil {
			log.Errorf("recvLoop: %v", err)
		}
		close(recvDone)
		conn.Close() // ends sendLoop, if it waits in a write
	}()
	err := c.sendLoop(conn, first, recvDone)
	if err != nil {
		log.Errorf("sendLoop: %v", err)
		// The resolver has probably ended the connection. Its last
		// answers may not have been read yet.
		timer := time.AfterFunc(time.Second, func() { conn.Close() })
		<-recvDone
		timer.Stop()
	}
	conn.Close() // ends recvLoop, if it has not ended yet
	<-recvDone
	return received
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

// Close tears down both the packet queue and any active TLS connection,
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
		p := make([]byte, int(length))
		_, err = io.ReadFull(br, p)
		if err != nil {
			return received, err
		}
		c.QueuePacketConn.QueueIncoming(p, turbotunnel.DummyAddr{})
		received = true
	}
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
