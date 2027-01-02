package client

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/line"
	"github.com/net2share/vaydns/internal/recordtype"
	"github.com/net2share/vaydns/noise"
)

// ConnectError is the error of an attempt to connect that has failed, whatever the reason is.
// Dial, Connect and OnState have it. All other errors of Dial and Connect are about a wrong
// setting, match net.ErrClosed, or wrap the cause of the context.
//
// It counts what has come back since the handshake with the tunnel server began, because that
// says more about the reason than the error itself, which is mostly a timeout. A resolver
// often sends several answers to one query, and forged ones can come before the right one, so
// all the numbers can be above 0. They are 0 if there was no handshake because the connection
// to the resolver did not open.
type ConnectError struct {
	// Answers is the number of DNS answers in the form of the tunnel server. If there are
	// some, the resolver works, and Addr or Domains and RecordType are right.
	Answers int

	// Acknowledged is whether the server has confirmed the first message of the handshake,
	// although its answer has not arrived. Then PubKey is most likely not the key of the
	// server, unless many packets are lost. If it is false in spite of Answers,
	// ClientIDSize or DnsttCompat do not fit the server, or packets are lost, or the server
	// is v0.5 or later, which needs a newer client. The default of ClientIDSize fits servers
	// with 4 and with 2 bytes, unless the longest domain is too long for 4.
	Acknowledged bool

	// The number of DNS answers with an error. SERVFAIL often means that the resolver gets
	// no answer from the tunnel server. NXDOMAIN is also the answer of the server to a
	// wrong RecordType, Addr or Domains. REFUSED means that the resolver does not work for this
	// client, or not for this domain.
	SERVFAIL, NXDOMAIN, REFUSED int

	// Other is the number of DNS answers with another error, and of those without data of a
	// tunnel server, which are most likely forged.
	Other int

	// HTTPErrors is the number of requests over DoH that did not lead to a DNS message:
	// status 429 or 403 if the resolver does not want so many requests or this client, 502
	// or 504 if it has got no answer from the server, and 404 or a web page if there is no
	// DoH resolver at this address, or a network wants its users to log in first.
	HTTPErrors int

	// ResolverErr is the last error of the connection to the resolver, or nil: from the
	// network, TLS, DialerControl, DialContext or Open, or the last answer over HTTP that
	// was not a DNS message.
	ResolverErr error

	// Err is why the attempt has ended: a timeout, the cause of the context, or ResolverErr
	// if the connection to the resolver did not open.
	Err error

	reason  string // if set, it is instead of a reason from the numbers
	newType string // the record type, if servers before v0.4.0 do not know it
}

func (e *ConnectError) Error() string {
	if e.reason != "" {
		return e.text()
	}
	return "no session with the tunnel server: " + e.text()
}

// text is Error without the beginning, for the log.
func (e *ConnectError) text() string {
	var reason string
	switch {
	case e.reason != "":
		return fmt.Sprintf("%s: %v", e.reason, e.Err)
	case e.Acknowledged:
		reason = "the server has received the handshake, but its answer has not arrived; the public key is wrong, too many packets are lost, or the resolver drops long names (see MaxQnameLen)"
	case e.Answers > 0:
		reason = fmt.Sprintf("the server answers (%d times), but not to the handshake; it uses another client ID size or dnstt compatibility, it is v0.5 or later and needs a newer client, too many packets are lost, or the resolver drops long names (see MaxQnameLen)", e.Answers)
	case errors.Is(e.Err, errPaused): // it says for how long
		return e.Err.Error()
	case e.HTTPErrors > 0:
		reason = fmt.Sprintf("%s (%d times, the last one: %v)", httpReason(e.ResolverErr), e.HTTPErrors, e.ResolverErr)
	case e.SERVFAIL+e.NXDOMAIN+e.REFUSED+e.Other > 0:
		reason = e.dnsReason()
	case errors.Is(e.ResolverErr, errPaused):
		reason = e.ResolverErr.Error()
	case e.ResolverErr != nil:
		reason = fmt.Sprintf("the connection to the resolver does not work: %v", e.ResolverErr)
	default:
		reason = "no answer from the resolver"
	}
	return fmt.Sprintf("%s (%v)", reason, e.Err)
}

// unclear returns whether nothing at all has come back, so that the reason can be anything. A
// pause that the resolver has not asked for says nothing either. It also returns true if the
// server answers but does not understand the client: a hint can say more about the client ID
// size.
func (e *ConnectError) unclear() bool {
	if e.reason != "" || e.Acknowledged || errors.Is(e.Err, errPaused) {
		return false
	}
	nothing := e.HTTPErrors+e.SERVFAIL+e.NXDOMAIN+e.REFUSED+e.Other == 0
	return e.Answers > 0 || nothing && (e.ResolverErr == nil || errors.Is(e.ResolverErr, errPaused))
}

// dnsReason returns what the most frequent kind of answers without data means.
func (e *ConnectError) dnsReason() string {
	var most struct {
		n      int
		reason string
	}
	var counts []string
	nxdomain := "the domain or the record type is wrong, or the answers are forged"
	if e.newType != "" {
		nxdomain = fmt.Sprintf("the server does not answer the record type %s, because it has another -record-type or is older than v0.4.0, the domain is wrong, or the answers are forged", e.newType)
	}
	for _, kind := range []struct {
		n            int
		name, reason string
	}{
		{e.SERVFAIL, "SERVFAIL", "the resolver gets no answer from the tunnel server, which may be down or blocked, or the domain is wrong"},
		{e.NXDOMAIN, "NXDOMAIN", nxdomain},
		{e.REFUSED, "REFUSED", "the resolver refuses to work for this client or for this domain"},
		{e.Other, "other", "the answers do not come from the tunnel server: they may be forged, the resolver does not support the record type, or the server is older than v0.3.0, which does not work with the record types a and aaaa"},
	} {
		if kind.n > 0 {
			counts = append(counts, fmt.Sprintf("%s=%d", kind.name, kind.n))
		}
		if kind.n > most.n {
			most.n, most.reason = kind.n, kind.reason
		}
	}
	return most.reason + "; answers: " + strings.Join(counts, ", ")
}

// httpReason returns what err, the last answer over HTTP without a DNS message, means.
func httpReason(err error) string {
	var answer *httpAnswerError
	if errors.As(err, &answer) {
		switch answer.code {
		case http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests:
			return "the DoH resolver refuses this client, or so many requests"
		case http.StatusBadGateway, http.StatusGatewayTimeout:
			return "the DoH resolver gets no answer from the tunnel server, which may be down or blocked, or the domain is wrong"
		case http.StatusOK, http.StatusNotFound, http.StatusMethodNotAllowed:
			return "there is no DoH resolver at this address, or the network wants a login first"
		}
	}
	if errors.Is(err, errPlainRedirect) {
		return "there is no DoH resolver at this address, or the network wants a login first"
	}
	return "the DoH resolver answers with an error"
}

// Unwrap returns Err and ResolverErr, for errors.Is and errors.As.
func (e *ConnectError) Unwrap() []error {
	if e.ResolverErr == nil {
		return []error{e.Err}
	}
	return []error{e.Err, e.ResolverErr}
}

// Timeout returns whether the attempt has ended because its time was over: HandshakeTimeout,
// or that of the context. If the context has a cause of its own (see context.Cause), Err is
// that, and Timeout goes by it. With Temporary, ConnectError is a net.Error.
func (e *ConnectError) Timeout() bool {
	var ne net.Error
	return errors.As(e.Err, &ne) && ne.Timeout()
}

// Temporary returns whether Err is a timeout, or a short lack of something else such as
// files. As with every net.Error, false does not mean that a later attempt has to fail.
func (e *ConnectError) Temporary() bool {
	var ne net.Error
	return errors.As(e.Err, &ne) && (ne.Timeout() || ne.Temporary())
}

// resolverFailed is for an attempt that ends without a connection to the resolver.
func resolverFailed(err error) *ConnectError {
	return &ConnectError{ResolverErr: err, Err: err, reason: "no connection to the resolver"}
}

// pathStats counts what comes back from the resolver during a handshake. All connections to
// the resolver write to it. The methods do nothing if it is nil.
type pathStats struct {
	answers, servfail, nxdomain, refused, other, httpErrors atomic.Int64
	err                                                     atomic.Pointer[error] // the last one of a connection
	news                                                    atomic.Pointer[func(*dns.Message) serverNews]
}

// reset is for the beginning of a handshake.
func (s *pathStats) reset() {
	for _, n := range []*atomic.Int64{&s.answers, &s.servfail, &s.nxdomain, &s.refused, &s.other, &s.httpErrors} {
		n.Store(0)
	}
	s.err.Store(nil)
}

// answer counts a DNS answer of the server.
func (s *pathStats) answer() {
	if s != nil {
		s.answers.Add(1)
	}
}

// unusable counts another DNS answer.
func (s *pathStats) unusable(rcode uint16) {
	if s == nil {
		return
	}
	switch rcode {
	case dns.RcodeServerFailure:
		s.servfail.Add(1)
	case dns.RcodeNameError:
		s.nxdomain.Add(1)
	case dns.RcodeRefused:
		s.refused.Add(1)
	default:
		s.other.Add(1)
	}
}

// httpError counts an answer over HTTP that is not a DNS message.
func (s *pathStats) httpError(err error) {
	if s != nil {
		s.httpErrors.Add(1)
		s.failed(err)
	}
}

// waiting records why nothing is sent, unless there is an error that says more.
func (s *pathStats) waiting(err error) {
	if s != nil {
		s.err.CompareAndSwap(nil, &err)
	}
}

// failed records an error of a connection to the resolver.
func (s *pathStats) failed(err error) {
	if s != nil {
		s.err.Store(&err)
	}
}

func newConnectError(s *pathStats, live *liveness, err error, server *TunnelServer) *ConnectError {
	e := &ConnectError{
		Answers:      int(s.answers.Load()),
		Acknowledged: live.reached.Load(),
		SERVFAIL:     int(s.servfail.Load()),
		NXDOMAIN:     int(s.nxdomain.Load()),
		REFUSED:      int(s.refused.Load()),
		Other:        int(s.other.Load()),
		HTTPErrors:   int(s.httpErrors.Load()),
		Err:          err,
	}
	if err := s.err.Load(); err != nil {
		e.ResolverErr = *err
	}
	if t, err := server.rrType(); err == nil && (t == dns.RRTypeHTTPS || t == dns.RRTypePTR || recordtype.IsPrivate(t)) {
		e.newType = strings.ToLower(strings.TrimSpace(server.RecordType))
	}
	return e
}

// timeoutError is an error with a text of its own that is a net.Error and matches
// os.ErrDeadlineExceeded.
type timeoutError string

func (e timeoutError) Error() string      { return string(e) }
func (timeoutError) Timeout() bool        { return true }
func (timeoutError) Temporary() bool      { return true }
func (timeoutError) Is(target error) bool { return target == os.ErrDeadlineExceeded }

// noiseHandshake performs the Noise handshake on conn with a deadline.
// It sets a deadline before the handshake and clears it after, so the
// deadline does not affect subsequent reads/writes on the connection. The error
// wraps errPaused while the client waits for a DoH resolver, that of resolverConn.
func noiseHandshake(conn kcpConn, resolverConn net.PacketConn, pubkey []byte, timeout time.Duration) (io.ReadWriteCloser, error) {
	conn.SetDeadline(time.Now().Add(timeout))
	rw, err := noise.NewClient(conn, pubkey)
	conn.SetDeadline(time.Time{}) // clear deadline
	if err == nil {
		return rw, nil
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		err = timeoutError(fmt.Sprintf("noise handshake: %v", err))
	} else {
		err = fmt.Errorf("noise handshake: %w", err)
	}
	if c, ok := resolverConn.(interface{ pause() (time.Duration, bool) }); ok {
		if left, asked := c.pause(); asked && left > 0 {
			err = fmt.Errorf("%w; %w (%v left)", err, errPaused, left.Round(time.Second))
		}
	}
	return nil, err
}

// untilDone calls f, which uses conn, and closes conn when ctx is done. Then it returns the
// cause, even if f was just in time: Reset can end an attempt in the moment in which it
// succeeds, and conn is of no use any more.
func untilDone(ctx context.Context, conn io.Closer, f func() error) error {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	err := f()
	if !stop() {
		return context.Cause(ctx)
	}
	return err
}

// kcpConn is the connection of KCP for the Noise channel, with at most maxData bytes of data in a
// packet.
type kcpConn struct {
	kcpSession
	maxData int
	line    *line.Line
}

// kcpSession is what kcpConn needs of a *kcp.UDPSession.
type kcpSession interface {
	net.Conn
	WriteBuffers(v [][]byte) (n int, err error)
}

func (c kcpConn) Write(p []byte) (int, error) {
	c.line.Taken(len(p)) // before KCP has it, because the first packet can leave during the Write
	n, err := c.WriteBuffers(slices.Collect(slices.Chunk(p, c.maxData)))
	c.line.Taken(n - len(p))
	return n, err
}

// errShortID ends a handshake with ClientIDs of oldClientIDSize that the server does not understand.
var errShortID = errors.New("the server does not understand the size of the client ID")

// createSession creates a session over tr. It gives up when ctx is done. started is called
// when a handshake begins.
//
// If the client begins with ClientIDs of oldClientIDSize, and the server shows that it does not understand them, there is another
// handshake at once. It does not always show that. So after any other failure, the next attempt is with the default, and only if that fails as
// well, the one after it is with oldClientIDSize again.
func (t *Tunnel) createSession(ctx context.Context, tr *transport, mtu int, started func(*pathStats, *liveness)) (*session, error) {
	search, memory := tr.dnsPacketConn.search, &cmp.Or(t.original, t).idMemory
	if search != nil && !memory.skip.Swap(false) {
		if short := t.shortIDMTU(tr.dnsPacketConn.domain); short > 0 {
			shortCtx, end := context.WithCancelCause(ctx)
			defer end(nil)
			s, err := t.tryDomains(shortCtx, tr, short, func() { search.beginShort(func() { end(errShortID) }) }, started)
			if err == nil {
				return s, nil
			}
			if !errors.Is(err, errShortID) {
				var failure *ConnectError
				doubt := errors.As(err, &failure) && failure.Answers > 0 && !failure.Acknowledged
				ended := ctx.Err() != nil // by Reset, for example, maybe between the first answers
				memory.doubt.Store(doubt && !ended)
				memory.skip.Store(doubt || !ended)
				return nil, err
			}
		}
	}
	s, err := t.tryDomains(ctx, tr, mtu, func() {}, started)
	if err == nil && memory.doubt.Swap(false) { // so it was the size
		memory.refuse.Store(true)
	}
	return s, err
}

// tryDomains is trySession. With several domains, there can be another handshake through the next domain, see sameServer. before is called
// before each of them. All together have HandshakeTimeout.
func (t *Tunnel) tryDomains(ctx context.Context, tr *transport, mtu int, before func(), started func(*pathStats, *liveness)) (*session, error) {
	many, _ := tr.resolverConn.(*manyConn)
	if many == nil {
		before()
		return t.trySession(ctx, tr, mtu, t.HandshakeTimeout, started)
	}
	for last := time.Now().Add(t.HandshakeTimeout); ; {
		oneCtx, end := context.WithCancelCause(ctx)
		many.onAnother(func() { end(errAnotherDomain) }, last.Add(-shortestTry))
		before()
		s, err := t.trySession(oneCtx, tr, mtu, time.Until(last), started)
		many.onAnother(nil, last)
		end(nil)
		if !errors.Is(err, errAnotherDomain) {
			var failure *ConnectError
			if errors.As(err, &failure) && failure.Timeout() {
				many.timeOver()
			}
			return s, err
		}
		tr.dnsPacketConn.leaveHandshake()
	}
}

func (t *Tunnel) trySession(ctx context.Context, tr *transport, mtu int, timeout time.Duration, started func(*pathStats, *liveness)) (*session, error) {
	path := tr.forgedStats.pathStats()
	if path == nil {
		path = new(pathStats)
	}
	path.reset()
	conn, live, err := t.openKCP(tr, mtu)
	if err != nil {
		return nil, err
	}
	live.patience = t.patience()
	started(path, live)
	var rw io.ReadWriteCloser
	err = untilDone(ctx, conn, func() (err error) {
		rw, err = noiseHandshake(kcpConn{conn, t.maxData(tr.dnsPacketConn.domain, mtu), live.line}, tr.resolverConn, t.TunnelServer.decodedPubKey(), timeout)
		return err
	})
	if err != nil {
		err = newConnectError(path, live, err, &t.TunnelServer)
		conn.Close()
		return nil, err
	}
	sess, err := t.openSmux(rw, live)
	if err != nil {
		conn.Close()
		return nil, err
	}
	t.logger().Infof("session %08x ready", conn.GetConv())
	s := &session{Session: sess, conn: conn, live: live, broken: tr.dnsPacketConn.TransportErrors(), began: time.Now()}
	if t.MaxStreams > 0 {
		s.places = make(chan struct{}, t.MaxStreams)
	}
	return s, nil
}
