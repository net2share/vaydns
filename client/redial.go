package client

import (
	"context"
	"net"
	"os"
	"sync"
	"time"

	"github.com/net2share/vaydns/turbotunnel"
)

// redialingConn is a UDP connection from Resolver.DialContext that all queries share. It
// is replaced when it fails, and when no answer has come for lateAnswerTime: a proxy, for
// example, may have forgotten it. DialContext can take long, and a program with several
// resolvers must not wait for one of them. So this happens in the background, and the
// messages in the meantime may get lost. With round trips above about 4.5 seconds, it
// would be replaced before the first answer arrives. Answers to single queries are also
// too late then.
type redialingConn struct {
	dial   func(ctx context.Context) (net.PacketConn, error)
	ctx    context.Context // for dial, ends with Close
	cancel context.CancelFunc
	stats  *ForgedStats // has the logger, and counts errors; may be nil

	mu          sync.Mutex
	conn        net.PacketConn // the current connection
	replaced    chan struct{}  // closed when conn is replaced
	failed      bool           // whether conn has returned an error
	waiting     time.Time      // when the first message after the last answer was sent, or zero
	dialing     bool
	dialed      time.Time // when dial was called last
	lastWarning time.Time // about an error
	retired     bool      // see retire
}

// newRedialingConn returns a redialingConn that begins with conn. The values of ctx are
// passed on to dial.
func newRedialingConn(ctx context.Context, conn net.PacketConn, dial func(context.Context) (net.PacketConn, error)) *redialingConn {
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	return &redialingConn{dial: dial, ctx: ctx, cancel: cancel, conn: conn, replaced: make(chan struct{}), dialed: time.Now()}
}

func (c *redialingConn) current() (conn net.PacketConn, replaced <-chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn, c.replaced
}

// ReadFrom returns an error only after Close.
func (c *redialingConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		conn, replaced := c.current()
		n, addr, err := conn.ReadFrom(p)
		c.done(conn, true, err)
		if err == nil {
			return n, addr, nil
		}
		select {
		case <-replaced:
		case <-c.ctx.Done():
			return 0, nil, net.ErrClosed
		}
	}
}

// WriteTo returns an error only after Close.
func (c *redialingConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	conn := c.conn
	if c.waiting.IsZero() { // not after sending, because the answer may be read before that
		c.waiting = time.Now()
	}
	c.mu.Unlock()
	_, err := conn.WriteTo(p, addr)
	c.done(conn, false, err)
	if c.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	return len(p), nil
}

// done notes the result of a call of ReadFrom or WriteTo of conn, and begins to replace
// it if necessary, but at most once a second.
func (c *redialingConn) done(conn net.PacketConn, read bool, err error) {
	c.mu.Lock()
	if conn != c.conn || c.ctx.Err() != nil {
		c.mu.Unlock()
		return
	}
	now := time.Now()
	switch {
	case err != nil:
		c.failed = true
	case read:
		c.waiting = time.Time{}
	}
	silent := !c.waiting.IsZero() && now.Sub(c.waiting) >= lateAnswerTime
	if (c.failed || silent) && !c.dialing && !c.retired && now.Sub(c.dialed) >= time.Second {
		c.dialing, c.dialed = true, now
		go c.redial()
	}
	c.mu.Unlock()
	if err != nil {
		c.warn(err)
	}
}

// redial replaces the connection. If that fails, one of the next messages leads to
// another attempt.
func (c *redialingConn) redial() {
	conn, err := c.dial(c.ctx)
	c.mu.Lock()
	c.dialing = false
	closed := c.ctx.Err() != nil
	if err == nil && !closed {
		conn, c.conn = c.conn, conn
		close(c.replaced)
		c.replaced, c.failed, c.waiting = make(chan struct{}), false, time.Time{}
	}
	c.mu.Unlock()
	if err == nil {
		conn.Close() // the old one, or the new one after Close
	} else if !closed {
		c.warn(err)
	}
}

// warn logs an error, but not more often than networkErrorWarnInterval. The caller must
// not hold c.mu, because a log hook of the program may close the tunnel.
func (c *redialingConn) warn(err error) {
	c.stats.pathStats().failed(err)
	c.mu.Lock()
	now := time.Now()
	early := now.Sub(c.lastWarning) < networkErrorWarnInterval
	if !early {
		c.lastWarning = now
	}
	c.mu.Unlock()
	if !early {
		c.stats.logger().Warnf("shared UDP connection: %v; connecting again", err)
	}
}

// retire makes c read the answers that are still to come, but not connect again.
func (c *redialingConn) retire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.retired = true
}

func (c *redialingConn) Close() error {
	c.cancel()
	conn, _ := c.current() // redial does not replace it any more
	return conn.Close()
}

func (c *redialingConn) LocalAddr() net.Addr              { return turbotunnel.DummyAddr{} }
func (c *redialingConn) SetDeadline(time.Time) error      { return os.ErrNoDeadline }
func (c *redialingConn) SetReadDeadline(time.Time) error  { return os.ErrNoDeadline }
func (c *redialingConn) SetWriteDeadline(time.Time) error { return os.ErrNoDeadline }
