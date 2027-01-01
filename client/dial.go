package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// dialFunc opens a connection, like net.Dialer.DialContext.
type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// directDial opens TCP connections without DialContext and DialerControl. It has a time
// limit because net/http lets a dial go on when the request that started it has ended.
var directDial dialFunc = (&net.Dialer{Timeout: dialTimeout}).DialContext

// udpDialTimeout limits one call of Resolver.DialContext for UDP. It is less than the
// time after which a session without answers ends, so that the workers can get over
// dials that hang.
const udpDialTimeout = 10 * time.Second

// checkConnection returns an error if the settings can never work. It must be called before
// the defaults are filled in, because checkFields looks for fields that are set.
func (r Resolver) checkConnection() error {
	if err := r.checkFields(); err != nil || r.Open != nil {
		return err
	}
	if _, err := NewResolver(r.ResolverType, r.ResolverAddr); err != nil {
		return fmt.Errorf("invalid ResolverType: %w", err)
	}
	if err := r.checkAddr(); err != nil {
		return err
	}
	if r.Fingerprints != "" {
		if _, err := newFingerprintList(r.Fingerprints); err != nil {
			return fmt.Errorf("invalid Fingerprints: %w", err)
		}
	}
	if r.UDPQueriesPerSocket < keepSocket {
		return fmt.Errorf("UDPQueriesPerSocket (%d) must be at least 1, or %d to keep the socket", r.UDPQueriesPerSocket, keepSocket)
	}
	return nil
}

// checkFields returns an error if one of the fields Open and DialContext would silently
// take the effect from another one: a program must not believe that its sockets are
// protected when they are not. Other fields can be set together, such as DialerControl
// and RoundTripper, because programs for v0.2.9 may do that.
func (r Resolver) checkFields() error {
	if r.Open != nil {
		fields := reflect.ValueOf(r)
		for i := range fields.NumField() {
			if name := fields.Type().Field(i).Name; name != "Open" && name != "RPS" && !fields.Field(i).IsZero() {
				return fmt.Errorf("%s has no effect with Open, which replaces the whole resolver; use client.Resolver{Open: ...}, not NewResolver", name)
			}
		}
	}
	const format = "%s has no effect with %s; set only one of them"
	if r.DialContext != nil {
		if r.DialerControl != nil {
			return fmt.Errorf(format, "DialerControl", "DialContext")
		}
		if r.RoundTripper != nil && r.ResolverType == ResolverTypeDOH {
			return fmt.Errorf(format, "DialContext", "RoundTripper")
		}
	}
	return nil
}

// dialer returns what opens the connections to the resolver, except for UDP sockets
// without DialContext.
func (r Resolver) dialer() dialFunc {
	dialContext := r.DialContext
	if dialContext == nil {
		return (&net.Dialer{Timeout: dialTimeout, Control: r.DialerControl}).DialContext
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		timeout := dialTimeout
		if network == "udp" {
			timeout = udpDialTimeout
		}
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if err := ctx.Err(); err != nil { // no call after Close
			return nil, err
		}
		conn, err := dialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		if conn == nil {
			return nil, errors.New("DialContext returned neither a connection nor an error")
		}
		return &dialedConn{Conn: conn}, nil
	}
}

// packetDialer returns what opens the UDP sockets for the resolver.
func (r Resolver) packetDialer() func(context.Context) (net.PacketConn, error) {
	if r.DialContext == nil {
		return packetListener(r.DialerControl)
	}
	dial, address := r.dialer(), r.ResolverAddr
	return func(ctx context.Context) (net.PacketConn, error) {
		conn, err := dial(ctx, "udp", address)
		if err != nil {
			return nil, err
		}
		return conn.(*dialedConn), nil
	}
}

func packetListener(control func(network, address string, c syscall.RawConn) error) func(context.Context) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: control}
	return func(ctx context.Context) (net.PacketConn, error) {
		return lc.ListenPacket(ctx, "udp", "")
	}
}

// within returns a dialFunc like dial whose attempts to connect also end with life, and
// which gets the values of life instead of those of the caller, which is net/http.
func (dial dialFunc) within(life context.Context) dialFunc {
	return func(caller context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithCancel(life)
		defer cancel()
		defer context.AfterFunc(caller, cancel)()
		return dial(ctx, network, address)
	}
}

// dialedConn is a connection from Resolver.DialContext, which can be of any type. For
// UDP, it is used as a net.PacketConn that is connected to the resolver.
type dialedConn struct {
	net.Conn
	closeOnce sync.Once // the result of a second Close is not defined for an io.Closer
	closeErr  error
	closed    atomic.Bool
	timer     atomic.Pointer[time.Timer] // of closeAt
}

func (c *dialedConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		if timer := c.timer.Load(); timer != nil {
			timer.Stop()
		}
		c.closeErr = c.Conn.Close()
	})
	return c.closeErr
}

// closeAt closes the connection at the given time. It takes the place of a deadline,
// which some connections do not support, not always with an error.
func (c *dialedConn) closeAt(t time.Time) {
	c.timer.Store(time.AfterFunc(time.Until(t), func() { c.Close() }))
}

// isICMPError reports whether err may come from an ICMP message about an earlier
// packet. Only connected UDP sockets get such errors, and they go on working. A forged
// message must not end a query, as it cannot without DialContext: then our sockets are
// not connected.
func isICMPError(err error) bool {
	var errno syscall.Errno
	return errors.As(err, &errno) && isNetworkError(err) && !errno.Timeout()
}

// refusesTCP reports whether err, of an attempt to connect, may mean that nothing at the
// address accepts TCP connections, or that they are blocked. It says nothing about that if
// the lookup of a name has failed.
func refusesTCP(err error) bool {
	const refusedOnWindows = syscall.Errno(10061)
	var lookup *net.DNSError
	var ne net.Error
	if errors.As(err, &lookup) {
		return false
	}
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, refusedOnWindows) || errors.As(err, &ne) && ne.Timeout()
}

// ReadFrom reads one message.
func (c *dialedConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, err := c.Conn.Read(p)
		switch {
		case c.closed.Load(): // some connections do not return an error then
			return 0, turbotunnel.DummyAddr{}, net.ErrClosed
		case n > 0 && err == nil, err != nil && !isICMPError(err):
			return n, turbotunnel.DummyAddr{}, err
		}
		// Do not spin if an error lasts, or if Read does not wait for a message.
		time.Sleep(10 * time.Millisecond)
	}
}

// WriteTo sends one message to the resolver.
func (c *dialedConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil && isICMPError(err) {
		n, err = c.Conn.Write(p) // the first call may have returned an error of an earlier message
	}
	return n, err
}

// connectOptions is what a Tunnel sets for the connections to its resolver, and keeps
// when it connects again. Resolver.Open gets it in its context, for Resolver.PacketConn. The
// zero value has the defaults.
type connectOptions struct {
	queueSize    int
	window       int                 // of KCP, for several resolvers
	unusable     func(answer []byte) // gets the errors and forged answers that a UDPPacketConn does not pass on, or nil
	overflowMode turbotunnel.QueueOverflowMode
	forgedStats  *ForgedStats
	isAnswer     *answerFilter
	dohLimit     func(urlString string) *dohLimit
	fingerprints func(addr, spec string, log logger) (*fingerprintList, error)
	tcpLimit     func(r Resolver) *tcpLimit
	opened       *openedResolvers // by the Open that has this in its context
	rps          float64          // the RPS beside that Open
}

// limitFor returns the tcpLimit for r, a new one outside of a tunnel.
func (o connectOptions) limitFor(r Resolver) *tcpLimit {
	if o.opened != nil {
		r.RPS = o.rps
	}
	if o.tcpLimit == nil {
		return r.newTCPLimit()
	}
	return o.tcpLimit(r)
}

// newTCPLimit returns a new tcpLimit for r.
func (r Resolver) newTCPLimit() *tcpLimit {
	if r.ResolverType == ResolverTypeTCP {
		return newTCPLimit(maxTCPConns, true)
	}
	return newTCPLimit(maxDoTConns, false)
}

type connectOptionsKey struct{}

// PacketConn opens the connection to the resolver that r describes, without a tunnel. It is
// for programs that combine several resolvers in an Open of their own. They should pass
// on the context of that: it carries the queue settings of the tunnel, what an answer of
// its server looks like, the time that a DoH resolver has told the client to wait, and the
// TLS fingerprint that has worked. ctx is only for connecting; the connection stays open
// until it is closed. TCP, DoT and UDPSharedSocket connect at once. Otherwise, the first
// message does that, so there is no error when the resolver cannot be reached.
//
// The connection carries whole DNS messages. WriteTo sends to the resolver, whatever the
// address is. Answers come in any order, and some get lost. The connection opens new
// sockets by itself when old ones fail, so a resolver that is gone just does not answer.
// Only with UDPSharedSocket and without DialContext, WriteTo and ReadFrom can return an
// error of the network. Deadlines may have no effect, but Close ends a ReadFrom that
// waits. A connection is for one tunnel at a time.
//
// With UDP, answers that cannot be from the tunnel server are ignored, as in a tunnel, so
// other DNS queries may get none. The exceptions are the same: UDPSharedSocket, where the
// tunnel above ignores them, and UDPAcceptErrors.
func (r Resolver) PacketConn(ctx context.Context) (net.PacketConn, error) {
	if err := r.checkConnection(); err != nil {
		return nil, err
	}
	o, _ := ctx.Value(connectOptionsKey{}).(connectOptions)
	conn, addr, err := r.connect(ctx, o)
	if err != nil {
		return nil, err
	}
	if conn, ok := conn.(*UDPPacketConn); ok && o.isAnswer == nil {
		isAnswer := canBeAnswer
		conn.isAnswer.Store(&isAnswer)
	}
	o.opened.add(conn)
	return &resolverConn{PacketConn: conn, addr: addr}, nil
}

// resolverConn is a connection to the resolver at addr, or one of the program.
type resolverConn struct {
	net.PacketConn
	addr   net.Addr
	opened *openedResolvers // for one of the program
}

// pause is like dohLimit.pause.
func (c *resolverConn) pause() (left time.Duration, asked bool) { return c.opened.pause() }

func (c *resolverConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.PacketConn.WriteTo(p, c.addr)
}

// openedResolvers are those that a program has opened with PacketConn in its Open. nil is
// valid and has none.
type openedResolvers struct {
	mu     sync.Mutex
	limits map[*dohLimit]bool // nil stands for all that are not for DoH
}

func (r *openedResolvers) add(conn net.PacketConn) {
	if r == nil {
		return
	}
	var limit *dohLimit
	if conn, ok := conn.(*HTTPPacketConn); ok {
		limit = conn.limit
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.limits == nil {
		r.limits = make(map[*dohLimit]bool)
	}
	r.limits[limit] = true
}

// pause returns the shortest pause that the resolvers have asked for. If one of them has
// none, the client does not wait.
func (r *openedResolvers) pause() (left time.Duration, asked bool) {
	if r == nil {
		return 0, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for limit := range r.limits {
		if limit == nil {
			return 0, false
		}
		l, a := limit.pause()
		if !a || l <= 0 {
			return 0, false
		}
		if !asked || l < left {
			left, asked = l, true
		}
	}
	return left, asked
}

// canBeAnswer is like isAnswer, for a connection outside of a tunnel. It knows neither the
// domain nor the record type, but the server repeats the question and answers with its
// name. Without the domain, payloads in names cannot be decoded, so any name is enough.
func canBeAnswer(resp *dns.Message) bool {
	if len(resp.Question) != 1 {
		return len(resp.Answer) > 0
	}
	question := resp.Question[0]
	switch question.Type {
	case dns.RRTypeCNAME, dns.RRTypeNS, dns.RRTypeMX, dns.RRTypeSRV, dns.RRTypePTR:
		if resp.Flags&0x0200 != 0 {
			return true
		}
		if len(resp.Answer) != 1 || resp.Answer[0].Type != question.Type {
			return false
		}
		_, ok := resp.Answer[0].Name.TrimSuffix(question.Name)
		return ok
	default:
		return isAnswer(resp, question.Name, question.Type)
	}
}
