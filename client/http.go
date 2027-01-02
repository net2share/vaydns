package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
	"golang.org/x/net/http2"
)

// How many DoH requests may be under way at the same time over HTTP/2. Every
// answer takes a round trip, so this number limits the throughput. dnstt uses the
// same number, but on a single connection. Cloudflare answers only about 75
// queries per second on each, so we use several.
//
// Over HTTP/1.1, where every request under way needs a connection of its own,
// there are only requestsPerConn. The same is true for some time after the
// resolver has refused a request, because it may have a limit: for afterRefusal,
// or only for afterFailure after many requests failed in a way that may have other
// reasons. If that happens again soon after this time, the next one is twice as
// long, up to longestBackOff.
const (
	numDoHConns     = 4
	requestsPerConn = 8
	afterRefusal    = 10 * time.Minute
	afterFailure    = 2 * time.Second
)

// A connection counts as working if it had an answer within workingTime, which is
// more than an idle tunnel has between two. One that could not be opened is not
// tried again before retryConnTime.
const (
	workingTime   = 20 * time.Second
	retryConnTime = 1 * time.Minute
)

// minPatience is how long the client waits without any answer until it tries a new
// connection, because the old ones may have died without a reset. An answer can take a round
// trip, the second for which the tunnel server holds a query, and some more if the resolver
// has to ask it again. When the last answer took long, the client waits twice as long as
// that, and after an attempt twice as long as before it, but not longer than answerTimeout.
// If the new connection cannot be opened, it tries again after retryProbeTime.
//
// A mistake costs only a TLS handshake: the attempt gets a copy of one message for each domain, and the old
// connections are used as before until it has an answer and they still have none. So it does
// no harm if a firewall lets no new connections through.
const (
	minPatience    = 4 * time.Second
	retryProbeTime = 1 * time.Second
)

// quickAnswer is how long a resolver takes at most to refuse a query. An error that
// takes longer means that the resolver has got no answer from the tunnel server.
const quickAnswer = 500 * time.Millisecond

// How long to stop sending after an unexpected HTTP response that has no
// Retry-After header. The pause doubles while such responses continue, and
// starts over after the next good one.
const (
	minRetryAfter = 1 * time.Second
	maxRetryAfter = 10 * time.Second
)

// How long a pause that a Retry-After header asks for may last. In a censored network, the
// resolver or somebody on the way may lie about it, and a date is wrong if a clock is. So
// the client tries again after firstMaxPause. But the block may be real, and every request
// may start it again. So when the resolver still refuses requests after a pause that was
// shorter than it had asked for, the next one may last twice as long, up to lastMaxPause.
//
// After enoughAnswers good answers in a row, that starts over. A few are not enough,
// because a resolver may let some requests through between two blocks.
const (
	firstMaxPause = 15 * time.Second
	lastMaxPause  = 2 * time.Minute
	enoughAnswers = 20
)

// firstAnswer is how long the first request after a pause goes alone if it gets no answer.
const firstAnswer = 1 * time.Second

// errPaused is the reason why the client sends nothing in a pause that the resolver has
// asked for. The short ones without a Retry-After header have many other reasons, also
// that the tunnel server does not answer.
var errPaused = errors.New("the client waits for the DoH resolver, which has refused requests")

// errorLogInterval is how often an error of a request may be logged. Often, many
// requests get the same error at the same time.
const errorLogInterval = networkErrorWarnInterval

// maxHeaderBytes limits the header of an HTTP response. It is what Chrome accepts, and far
// more than a resolver sends.
const maxHeaderBytes = 256 * 1024

// In each errorLogInterval, there is at most one warning for each kind of response without a
// DNS message, such as a status code, and at most maxWarnKinds of them, because every
// request may get one. maxLogText limits what such a line repeats of a status or a header
// of the response, and maxErrorText the text of an error, whose end often says what is wrong.
const (
	maxWarnKinds = 4
	maxLogText   = 200
	maxErrorText = 500
)

var errAnswerTooLong = fmt.Errorf("got an answer of more than %d bytes from the resolver", maxAnswerSize)

// dohLimit remembers that a DoH resolver has refused a request. A Tunnel keeps it
// when it connects to the resolver again.
type dohLimit struct {
	urlString string // the resolver

	warnings kindLimit // about its responses
	errors   rarely    // about requests that failed

	lock     sync.Mutex
	refusals backOff
	failures backOff // after requests that failed, maybe for another reason
	failed   int     // 10 for each of them, less 1 for each good answer

	// notBefore, if not zero, is a time before which we may not send any
	// queries; queries are buffered or dropped until that time. notBefore
	// is set when we get a 429 Too Many Requests HTTP response or other
	// unexpected status code that causes us to need to slow down. It is set
	// according to the Retry-After header if available, but at most
	// longestPause in the future, otherwise it is set to retryAfter in the
	// future.
	notBefore  time.Time
	asked      bool // whether notBefore comes from a Retry-After header
	retryAfter time.Duration

	// maxPause limited the last pause that the resolver has asked for, and cut is
	// whether that made it shorter. answers counts the good answers since the last
	// pause. After enoughAnswers, maxPause is zero, as without a pause.
	maxPause time.Duration
	cut      bool
	answers  int

	refusing bool      // since the last pause began, until the next good answer
	tried    time.Time // when mayTry last returned true
}

// forget returns a new dohLimit to use instead of l, for another network. It takes over only
// the pauses.
func (l *dohLimit) forget() *dohLimit {
	l.lock.Lock()
	defer l.lock.Unlock()
	return &dohLimit{urlString: l.urlString, notBefore: l.notBefore, asked: l.asked, retryAfter: l.retryAfter,
		maxPause: l.maxPause, cut: l.cut, answers: l.answers, refusing: l.refusing, tried: l.tried}
}

// manyFailures is the value of dohLimit.failed that means that the resolver has a
// limit. It takes a tenth of all requests to get there.
const manyFailures = 100

// refused notes that the resolver refused a request at the time now.
func (l *dohLimit) refused(now time.Time) {
	l.lock.Lock()
	defer l.lock.Unlock()
	l.refusals.start(now, afterRefusal)
}

// dohResult is how a request ended.
type dohResult int

const (
	goodAnswer dohResult = iota
	failure              // maybe the resolver has refused the request
	refusal              // the resolver has refused this query, maybe because of a limit
	noResult             // this says nothing about a limit
)

// answered notes that a request ended with result at the time now.
func (l *dohLimit) answered(now time.Time, result dohResult) {
	l.lock.Lock()
	defer l.lock.Unlock()
	switch result {
	case noResult:
		return
	case goodAnswer:
		l.failed = max(l.failed-1, 0)
		return
	}
	l.failed += 10
	if l.failed < manyFailures {
		return
	}
	l.failed = 0
	if result == refusal || now.Before(l.refusals.until) {
		l.refusals.start(now, afterRefusal) // the resolver may block us
	} else {
		l.failures.start(now, afterFailure)
	}
}

// sincePause returns how long ago the last pause ended. It is negative during a pause.
func (l *dohLimit) sincePause(now time.Time) time.Duration {
	l.lock.Lock()
	defer l.lock.Unlock()
	return now.Sub(l.notBefore)
}

// rest returns for how long only requestsPerConn may be under way from now on.
func (l *dohLimit) rest() time.Duration {
	l.lock.Lock()
	defer l.lock.Unlock()
	return max(time.Until(l.refusals.until), time.Until(l.failures.until))
}

// pause returns how long nothing may be sent from now on, which is not positive without
// a pause, and whether the resolver has asked for that.
func (l *dohLimit) pause() (left time.Duration, asked bool) {
	l.lock.Lock()
	defer l.lock.Unlock()
	return time.Until(l.notBefore), l.asked
}

// longestPause returns how long a pause may last that the resolver asks for when it refuses
// a request that was sent at the time sent. The caller holds l.lock.
func (l *dohLimit) longestPause(sent time.Time) time.Duration {
	switch {
	case l.maxPause == 0:
		return firstMaxPause
	case !l.cut, sent.Before(l.notBefore): // or it was already under way when the last pause began
		return l.maxPause
	}
	return min(2*l.maxPause, lastMaxPause)
}

// mayTry returns whether a request may be sent at the time now. After a pause, the
// resolver may still refuse everything, so the others wait until the first request has
// an answer, but not longer than firstAnswer.
func (l *dohLimit) mayTry(now time.Time) bool {
	l.lock.Lock()
	defer l.lock.Unlock()
	if l.refusing && now.Sub(l.tried) < firstAnswer {
		return false
	}
	l.tried = now
	return true
}

// untilTry returns how long to wait at the time now until mayTry allows another request,
// or a second if it is not the reason to wait.
func (l *dohLimit) untilTry(now time.Time) time.Duration {
	l.lock.Lock()
	defer l.lock.Unlock()
	if left := firstAnswer - now.Sub(l.tried); l.refusing && left > 0 {
		return left
	}
	return 1 * time.Second
}

// backOff is a time in which only requestsPerConn may be under way.
type backOff struct {
	until    time.Time
	duration time.Duration
}

// longestBackOff limits the time of a backOff. The reason may be gone long before its end.
const longestBackOff = 1 * time.Hour

// start starts the time, which is at least shortest, or starts it again.
func (b *backOff) start(now time.Time, shortest time.Duration) {
	// For how long have more requests been allowed again?
	switch more := now.Sub(b.until); {
	case more < 0:
	case more < b.duration:
		b.duration = min(2*b.duration, longestBackOff)
	default:
		b.duration = shortest
	}
	b.until = now.Add(b.duration)
}

// logProxy is for logging the proxy only once.
var logProxy sync.Once

// newDoHTransport returns a copy of http.DefaultTransport for one DoH resolver
// connection. With connections of its own, a reconnect cannot end up on an old
// connection that died without a reset. If dial is not nil, it opens the connections,
// also those to a proxy, and the result is an *http.Transport.
func newDoHTransport(dial dialFunc) http.RoundTripper {
	return newLoggingDoHTransport(dial, logrusLogger)
}

func newLoggingDoHTransport(dial dialFunc, log logger) http.RoundTripper {
	tr, ok := http.DefaultTransport.(*http.Transport)
	switch {
	case ok:
		tr = tr.Clone()
	case dial == nil:
		// The program has replaced http.DefaultTransport and may use it
		// elsewhere, so hide its method CloseIdleConnections.
		return struct{ http.RoundTripper }{http.DefaultTransport}
	default:
		// The one of the program cannot use dial, so this is like Go's default.
		tr = &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: time.Duration(tlsHandshakeTimeout.Load()),
		}
	}
	if dial != nil {
		tr.DialContext, tr.Dial, tr.DialTLSContext, tr.DialTLS = dial, nil, nil, nil
	}
	if tr.TLSClientConfig != nil && slices.Contains(tr.TLSClientConfig.NextProtos, "h2") {
		// net/http has made this TLSClientConfig because the original
		// supports HTTP/2. The copy needs this setting for that.
		tr.ForceAttemptHTTP2 = true
	}
	if proxy := tr.Proxy; proxy != nil {
		tr.Proxy = func(req *http.Request) (*url.URL, error) {
			u, err := proxy(req)
			if u != nil {
				// Without the user name and the password.
				logProxy.Do(func() { log.Infof("DoH goes through the proxy %s://%s", u.Scheme, u.Host) })
			}
			return u, err
		}
	}
	if tr.MaxConnsPerHost == 0 {
		// A dial goes on when another connection has already served its
		// request, so dials that hang would pile up without a limit.
		tr.MaxConnsPerHost = 2 * requestsPerConn
	}
	if tr.IdleConnTimeout == 0 {
		tr.IdleConnTimeout = 90 * time.Second // as in Go's default
	}
	if tr.MaxResponseHeaderBytes == 0 {
		tr.MaxResponseHeaderBytes = maxHeaderBytes
	}
	return tr
}

// httpAnswerError is about an answer of a DoH resolver that is not a DNS message.
type httpAnswerError struct {
	code int
	text string
}

func (e *httpAnswerError) Error() string { return e.text }

var errPlainRedirect = errors.New("refusing a redirect from https to a URL without TLS")

// hideURL replaces the URL in an error of package http by its host. The path or the query of
// some resolvers identify their user.
func hideURL(err error) error {
	urlErr, ok := err.(*url.Error)
	if !ok {
		return err
	}
	host := "the resolver"
	if u, err := url.Parse(urlErr.URL); err == nil && u.Host != "" {
		host = u.Scheme + "://" + u.Host
	}
	return fmt.Errorf("%s %s: %w", urlErr.Op, host, urlErr.Err)
}

// cutText cuts a text from a response, which can be very long, after n bytes.
func cutText(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// readableText is cutText for a text that is logged without quotes. A resolver, or somebody on
// the way, can put control characters into it.
func readableText(s string, n int) string {
	s = cutText(s, n)
	if !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
		quoted := strconv.Quote(s) // keeps letters of other languages
		return quoted[1 : len(quoted)-1]
	}
	return s
}

// readableError is an error with a text that readableText has changed.
type readableError struct {
	err  error
	text string
}

func (e *readableError) Error() string { return e.text }

func (e *readableError) Unwrap() error { return e.err }

// readable returns err with a text as readableText returns it.
func readable(err error) error {
	if text := readableText(err.Error(), maxErrorText); text != err.Error() {
		return &readableError{err, text}
	}
	return err
}

// checkRedirect follows redirects like http.Client does by default, but not one from
// a resolver with https to a URL without TLS.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return errPlainRedirect
	}
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	return nil
}

// HTTPPacketConn is an HTTP-based transport for DNS messages, used for DNS over
// HTTPS (DoH). Its WriteTo and ReadFrom methods exchange DNS messages over HTTP
// requests and responses.
//
// HTTPPacketConn deals only with already formatted DNS messages. It does not
// handle encoding information into the messages. That is rather the
// responsibility of DNSPacketConn.
//
// https://tools.ietf.org/html/rfc8484
//
// Deprecated: Use Resolver.PacketConn, which returns a net.PacketConn. It goes away in v0.5.
type HTTPPacketConn struct {
	// urlString is the URL to which HTTP requests will be sent, for example
	// "https://doh.example/dns-query".
	urlString string

	limit *dohLimit

	// conns are the connections to the resolver, and perConn is how many
	// requests may be under way on each, but see ownPlace.
	conns     []*dohConn
	perConn   int
	http2     bool      // whether the resolver supports HTTP/2
	busy      time.Time // when the first connection that works last had perConn requests
	connsLock sync.Mutex
	lanes     []*dohLane                  // the first one is for DummyAddr
	taken     chan struct{}               // for waitForRoom
	limiter   atomic.Pointer[RateLimiter] // of the DNSPacketConn, for the copies of probe
	ownLimit  atomic.Pointer[RateLimiter] // the same for Resolver.RPS, if there are several resolvers

	// These are for attempts to replace conns that have died, see probe.
	// connsLock protects them as well.
	waiting  time.Time     // when conns got the first request after their last answer, or zero without one
	patience time.Duration // see minPatience
	probing  *dohConn      // the last attempt while its request is under way, or nil
	probed   time.Time     // when it began
	warned   time.Time     // when that was logged last

	// newTransport returns a new transport for one of conns. It is nil if
	// somebody else may use those that conns have. Otherwise their
	// connections are closed when sendLoop and all requests have ended,
	// which running counts.
	newTransport func() http.RoundTripper
	running      sync.WaitGroup

	cancelDials context.CancelFunc // ends attempts to connect, or nil
	retired     atomic.Bool        // see retire

	requests    context.Context // of all requests; ends with Close after retire
	endRequests context.CancelFunc

	stats *ForgedStats // has the logger, and counts errors; may be nil

	// oldConnTime is how long after its last request a connection is closed at
	// the latest. net/http takes some time to notice that it is idle.
	oldConnTime time.Duration

	// QueuePacketConn is the direct receiver of ReadFrom and WriteTo calls.
	// sendLoop, via send, removes messages from the outgoing queue that
	// were placed there by WriteTo, and inserts messages into the incoming
	// queue to be returned from ReadFrom.
	*turbotunnel.QueuePacketConn
}

// dohLane is the queue for an address, and what sendLoop knows about it. If there are several domains, each has one of its own, see ownPlace.
type dohLane struct {
	addr     net.Addr
	underWay map[*dohConn]int // requests; connsLock protects it
	freed    chan struct{}    // gets a value when a request of any lane ends
	probing  *dohConn         // the last HTTPPacketConn.probing that has got a request of this lane; connsLock protects it
}

// domainAddr is the address for WriteTo that stands for the queries for a domain.
type domainAddr struct {
	turbotunnel.DummyAddr
	domain string
}

// dohConn is a connection to the resolver over HTTP/2. Over HTTP/1.1, the first
// one stands for all connections. When another dohConn takes its place, the requests that
// are under way on it go on.
type dohConn struct {
	// client is the http.Client used to make requests. We use this instead
	// of http.DefaultClient in order to support setting a timeout and a
	// uTLS fingerprint.
	client *http.Client

	// These are protected by HTTPPacketConn.connsLock.
	underWay int         // requests
	sent     []time.Time // when these were sent, the oldest first
	answered time.Time   // the last answer over HTTP/2, or zero after an error
	last     time.Time   // the last answer
	broken   bool        // whether the last request, and all others since it was sent, got no answer
	failed   time.Time   // the last time that it could not be opened, or that probe tried another one in its place
	instead  *dohConn    // whose place it takes when it has an answer, or nil
}

// works returns whether requests are likely to get an answer.
func (conn *dohConn) works(now time.Time) bool {
	return now.Sub(conn.answered) < workingTime
}

// silence returns for how long requests have been under way without an answer to any.
func (conn *dohConn) silence(now time.Time) time.Duration {
	if len(conn.sent) == 0 {
		return 0
	}
	return min(now.Sub(conn.sent[0]), now.Sub(conn.last))
}

// bracketIPv6 adds the missing brackets to a URL such as https://::1:443/dns-query.
// Without them, net/http does not find its HTTP/2 connections again, and opens new
// ones without a pause.
func bracketIPv6(urlString string) string {
	u, err := url.Parse(urlString)
	if err != nil || u.Port() == "" || strings.HasPrefix(u.Host, "[") {
		return urlString
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err != nil || !ip.Is6() {
		return urlString
	}
	u.Host = net.JoinHostPort(u.Hostname(), u.Port())
	return u.String()
}

// NewHTTPPacketConn creates a new HTTPPacketConn configured to use the HTTP
// server at urlString as a DNS over HTTP resolver. rt is the http.RoundTripper
// that will be used to make requests. urlString should include any necessary
// path components; e.g., "/dns-query". numSenders is how many requests may be
// under way at the same time.
//
// Deprecated: Use Resolver.PacketConn. It goes away in v0.5.
func NewHTTPPacketConn(rt http.RoundTripper, urlString string, numSenders int, queueSize int, overflowMode turbotunnel.QueueOverflowMode) (*HTTPPacketConn, error) {
	return newHTTPPacketConn([]http.RoundTripper{rt}, &dohLimit{urlString: urlString}, 1, numSenders, queueSize, overflowMode), nil
}

// newHTTPPacketConn is like NewHTTPPacketConn, but uses up to numConns connections
// over HTTP/2, with perConn requests at the same time on each. It distributes them
// over rts.
func newHTTPPacketConn(rts []http.RoundTripper, limit *dohLimit, numConns, perConn int, queueSize int, overflowMode turbotunnel.QueueOverflowMode) *HTTPPacketConn {
	c := &HTTPPacketConn{
		urlString:       bracketIPv6(limit.urlString),
		limit:           limit,
		perConn:         perConn,
		taken:           make(chan struct{}, 1),
		oldConnTime:     10 * time.Second,
		patience:        time.Duration(answerTimeout.Load()),
		QueuePacketConn: turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, queueSize, overflowMode),
	}
	c.requests, c.endRequests = context.WithCancel(context.Background())
	for i := 0; i < numConns; i++ {
		c.conns = append(c.conns, &dohConn{client: &http.Client{
			Transport:     rts[i%len(rts)],
			CheckRedirect: checkRedirect,
			Timeout:       1 * time.Minute,
		}})
	}
	c.openLane(turbotunnel.DummyAddr{})
	return c
}

// openLane makes sure that what WriteTo gets for addr is sent.
func (c *HTTPPacketConn) openLane(addr net.Addr) {
	c.connsLock.Lock()
	defer c.connsLock.Unlock()
	if slices.ContainsFunc(c.lanes, func(lane *dohLane) bool { return lane.addr == addr }) {
		return
	}
	select {
	case <-c.Closed(): // Close may wait for running
		return
	default:
	}
	lane := &dohLane{addr: addr, underWay: make(map[*dohConn]int), freed: make(chan struct{}, 1)}
	c.lanes = append(c.lanes, lane)
	c.running.Add(1)
	go c.sendLoop(lane)
}

// Close closes the queues, and ends attempts to connect, except for those of a copy of
// http.DefaultTransport that uses its own dialer. The connections are closed when the
// requests that are under way have ended.
func (c *HTTPPacketConn) Close() error {
	c.connsLock.Lock() // for openLane
	err := c.QueuePacketConn.Close()
	c.connsLock.Unlock()
	if c.retired.Load() { // on a dead connection, the last requests would take a minute to fail
		c.endRequests()
	}
	if c.cancelDials != nil {
		c.cancelDials()
	}
	if c.newTransport != nil {
		go func() {
			c.running.Wait()
			c.endRequests()
			// A connection counts as idle only a moment after the end of
			// a request that got no answer.
			for _, wait := range []time.Duration{0, time.Second, c.oldConnTime} {
				time.Sleep(wait)
				for _, conn := range c.conns {
					conn.client.CloseIdleConnections()
				}
			}
		}()
	}
	return err
}

// pause is like dohLimit.pause.
func (c *HTTPPacketConn) pause() (left time.Duration, asked bool) { return c.limit.pause() }

// retire makes c wait for the answers that are still to come, also to an attempt of probe, but
// send nothing any more.
func (c *HTTPPacketConn) retire() { c.retired.Store(true) }

// send sends a message in an HTTP request on conn, and queues the body HTTP
// response to be returned from a future call to ReadFrom. It returns the major
// version of HTTP, or 0 without a response.
func (c *HTTPPacketConn) send(conn *dohConn, p []byte) (int, error) {
	log := c.stats.logger()
	req, err := http.NewRequestWithContext(c.requests, "POST", c.urlString, bytes.NewReader(p))
	if err != nil {
		return 0, hideURL(err)
	}
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("User-Agent", "") // Disable default "Go-http-client/1.1".
	start := time.Now()
	resp, err := conn.client.Do(req)
	if err != nil {
		if now := time.Now(); now.Sub(start) < quickAnswer && c.requests.Err() == nil { // else it was Close
			// Some resolvers close the connection above a limit.
			c.limit.answered(now, failure)
		}
		if errors.Is(err, errPlainRedirect) {
			c.stats.pathStats().httpError(readable(hideURL(err)))
		}
		return 0, readable(hideURL(err))
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		c.limit.lock.Lock()
		if !start.Before(c.limit.notBefore) {
			c.limit.retryAfter = 0
			c.limit.refusing = false
			if c.limit.maxPause > 0 {
				if c.limit.answers++; c.limit.answers >= enoughAnswers {
					c.limit.maxPause = 0
				}
			}
		}
		c.limit.lock.Unlock()
		ct := resp.Header.Get("Content-Type")
		if mt, _, _ := mime.ParseMediaType(ct); mt != "application/dns-message" {
			err := &httpAnswerError{resp.StatusCode, fmt.Sprintf("unknown HTTP response Content-Type %+q", cutText(ct, maxLogText))}
			c.stats.pathStats().httpError(err)
			return resp.ProtoMajor, err
		}
		// One byte more shows that it is too long. The limit counts after decompression.
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswerSize+1))
		if len(body) > maxAnswerSize {
			return resp.ProtoMajor, errAnswerTooLong
		}
		if err == nil {
			if len(body) > 3 {
				// Some resolvers have such an answer for requests above a limit.
				now, result := time.Now(), goodAnswer
				switch rcode := body[3] & 0xf; rcode {
				case dns.RcodeNoError:
				case dns.RcodeNameError: // probably forged on the way to the server, see isForged
					result = noResult
				case dns.RcodeServerFailure:
					if now.Sub(start) < quickAnswer {
						result = failure
					}
				default: // the server has none of them for our queries
					result = refusal
				}
				c.limit.answered(now, result)
			}
			c.QueuePacketConn.QueueIncoming(body, turbotunnel.DummyAddr{})
		}
		// Ignore err != nil; don't report an error if we at least
		// managed to send.
	default:
		status := cutText(resp.Status, maxLogText)
		c.stats.pathStats().httpError(&httpAnswerError{resp.StatusCode, "HTTP status " + readableText(resp.Status, maxLogText)})
		// We primarily are thinking of 429 Too Many Requests here, but
		// any other unexpected response codes will also cause us to
		// rate-limit ourselves and emit a log message.
		// https://developers.google.com/speed/public-dns/docs/doh/#errors
		now := time.Now()
		var retryAfter time.Time
		if value := resp.Header.Get("Retry-After"); value != "" {
			var err error
			retryAfter, err = parseRetryAfter(value, now)
			if err != nil {
				warnf := log.Debugf
				if c.limit.warnings.ok(0, now) { // no status code is 0
					warnf = log.Warnf
				}
				warnf("cannot parse Retry-After value %+q", cutText(value, maxLogText))
			}
		}
		if code := resp.StatusCode; (code == http.StatusBadGateway || code == http.StatusGatewayTimeout) &&
			retryAfter.IsZero() && now.Sub(start) >= quickAnswer {
			// The resolver has got no answer to our query. Any query
			// can get lost, so that is no reason to slow down.
			log.Debugf("got %+q", status)
			return resp.ProtoMajor, nil
		}
		c.limit.refused(now)
		asked := !retryAfter.IsZero()
		c.limit.lock.Lock()
		if !asked {
			if start.Before(c.limit.notBefore) {
				// This request was already under way when the
				// last pause began, so it does not count.
				c.limit.lock.Unlock()
				return resp.ProtoMajor, nil
			}
			// Supply a default.
			c.limit.retryAfter = min(max(minRetryAfter, 2*c.limit.retryAfter), maxRetryAfter)
			retryAfter = now.Add(c.limit.retryAfter)
		}
		wait, running := retryAfter.Sub(now), c.limit.notBefore.Sub(now)
		longest := c.limit.longestPause(start)
		pause := min(wait, longest)
		if pause > 0 && pause >= running {
			c.limit.notBefore, c.limit.asked, c.limit.refusing = now.Add(pause), asked, true
			c.limit.answers = 0
			if asked {
				c.limit.maxPause, c.limit.cut = longest, pause < wait
			}
		}
		// Not while logging: a log hook of the program may connect again.
		c.limit.lock.Unlock()
		warnf := log.Debugf
		if c.limit.warnings.ok(resp.StatusCode, now) {
			warnf = log.Warnf
		}
		switch {
		case pause < 0:
			warnf("got %+q, but Retry-After is %v in the past",
				status, now.Sub(retryAfter))
		case pause < running:
			warnf("got %+q, but Retry-After is %v earlier than already received Retry-After",
				status, running-pause)
		case pause < wait:
			warnf("got %+q; ceasing sending for %v (the resolver asked for %v)",
				status, pause, wait.Round(time.Second))
		default:
			warnf("got %+q; ceasing sending for %v", status, pause)
		}
	}

	return resp.ProtoMajor, nil
}

// most returns how many requests may be under way, but see ownPlace.
func (c *HTTPPacketConn) most() int {
	c.connsLock.Lock()
	defer c.connsLock.Unlock()
	if !c.http2 || c.limit.rest() > 0 {
		return c.perConn
	}
	return c.perConn * len(c.conns)
}

// next returns the connection for the next request, which counts as under way from
// then on, or nil if none is free or if limit.mayTry forbids another request: the one with the fewest requests, or the first
// one after a refusal or if that has been enough for some time. If all working connections are busy, and the resolver
// supports HTTP/2, it returns another one with opens set. While such a request is
// under way, that connection gets no other, so that few messages have to wait for
// new connections, or are lost if the resolver does not allow several.
//
// Over HTTP/1.1, every request has a connection of its own. While others get answers, one that
// has had none for answerTimeout is not counted.
func (c *HTTPPacketConn) next() (next *dohConn, opens bool) {
	now, refused := time.Now(), c.limit.rest() > 0
	longest, sincePause := time.Duration(answerTimeout.Load()), c.limit.sincePause(now)
	c.connsLock.Lock()
	defer c.connsLock.Unlock()
	works := false
	for _, conn := range c.conns {
		if !conn.works(now) {
			continue
		}
		if !works && conn.underWay >= c.perConn {
			c.busy = now
		}
		works = true
		if conn.underWay < c.perConn && (next == nil || conn.underWay < next.underWay) {
			next = conn
		}
		if refused || now.Sub(c.busy) >= workingTime {
			break // one is enough, and the others can be closed
		}
	}
	if first := c.conns[0]; !works {
		underWay := first.underWay
		if !c.http2 && c.newTransport != nil && min(c.silence(now), sincePause) < minPatience {
			for _, sent := range first.sent {
				if min(now.Sub(sent), sincePause) >= longest {
					underWay--
				}
			}
		}
		if underWay < c.perConn {
			next = first
		}
	}
	if next == nil && c.http2 && !refused {
		for _, conn := range c.conns {
			if !conn.works(now) && conn.underWay == 0 && now.Sub(conn.failed) >= retryConnTime {
				next, opens = conn, true
				break
			}
		}
	}
	// Only now, because a request that finds no connection is not the first one.
	if next != nil && !c.limit.mayTry(now) {
		return nil, false
	}
	if next != nil {
		if next.broken && next.underWay == 0 && c.newTransport != nil {
			next = c.replace(slices.Index(c.conns, next))
		}
		if c.waiting.IsZero() {
			c.waiting = now
		}
		next.underWay++
	}
	return next, opens
}

// ownPlace returns the connection for a request for one of several domains if next has none, or nil. A resolver can hold the requests for a domain
// without answers for much longer than the client waits, and soon they have all places. So each domain gets one all the same, as long as it has fewer
// on the connections that work than there are for all together. It is on the one with the latest answer: another one may have died.
func (c *HTTPPacketConn) ownPlace(lane *dohLane) (conn *dohConn) {
	now, refused := time.Now(), c.limit.rest() > 0
	c.connsLock.Lock()
	defer c.connsLock.Unlock()
	if len(c.lanes) == 1 { // next has looked at all that there is
		return nil
	}
	n, underWay := 0, 0
	for _, other := range c.conns {
		if !other.works(now) {
			continue
		}
		underWay += lane.underWay[other]
		if n == 0 || !refused {
			if n++; conn == nil || other.last.After(conn.last) {
				conn = other
			}
		}
	}
	if conn == nil {
		conn, n, underWay = c.conns[0], 1, lane.underWay[c.conns[0]]
	}
	if underWay >= n*c.perConn || !c.limit.mayTry(now) {
		return nil
	}
	if c.waiting.IsZero() {
		c.waiting = now
	}
	conn.underWay++
	return conn
}

// silence returns for how long there has been no answer to any request on conns. The caller
// holds connsLock.
func (c *HTTPPacketConn) silence(now time.Time) time.Duration {
	if c.waiting.IsZero() {
		return 0
	}
	return now.Sub(c.waiting)
}

// probe returns a new connection for a copy of the next request if some of conns seem to have
// died, or nil. hasRoom is whether next had a connection for the request. The copy counts as under way on the new one from then on. That takes the place
// of what has died when it has an answer first, see answered. Until then, conns are used as
// before.
//
// When conns give no answer at all, all seem to have died. The resolver may hold the first copy because its domain is blocked, so the new one
// gets one from each lane. Otherwise, that is the case for one
// that has no room for the request and has given no answer for answerTimeout.
func (c *HTTPPacketConn) probe(lane *dohLane, hasRoom bool) *dohConn {
	now := time.Now()
	refused, sincePause := c.limit.rest() > 0, c.limit.sincePause(now)
	warning, silence := "", time.Duration(0)
	defer func() { // when connsLock is unlocked, because a log hook of the program may connect again
		if warning != "" {
			c.stats.logger().Warnf(warning, silence.Round(time.Second))
		}
	}()
	c.connsLock.Lock()
	defer c.connsLock.Unlock()
	if c.newTransport == nil {
		return nil
	}
	silence = min(c.silence(now), sincePause)
	if c.probing != nil && c.probing != lane.probing && silence >= minPatience {
		if !hasRoom && !c.limit.mayTry(now) {
			return nil
		}
		lane.probing = c.probing
		c.probing.underWay++
		return c.probing
	}
	since, wait := silence, c.patience
	if !c.probed.Before(c.waiting) { // not the first attempt
		since = min(silence, now.Sub(c.probed))
		if c.probing == nil {
			wait = retryProbeTime
		}
	}
	if since >= wait {
		if !hasRoom && !c.limit.mayTry(now) {
			return nil
		}
		c.probing, c.probed = c.newConn(c.conns[0]), now
		lane.probing = c.probing
		c.probing.underWay++
		c.patience = min(2*c.patience, time.Duration(answerTimeout.Load()))
		if now.Sub(c.warned) >= errorLogInterval {
			c.warned = now
			warning = "no answer from the DoH resolver for %v, trying a new connection"
		}
		return c.probing
	}
	if hasRoom || !c.http2 || refused || silence >= minPatience {
		return nil
	}
	for _, conn := range c.conns {
		died := conn.broken && conn.underWay > 0 // found out by an attempt for all
		silent := min(conn.silence(now), sincePause)
		if now.Sub(conn.failed) < retryConnTime || !died && (conn.underWay < c.perConn || silent < time.Duration(answerTimeout.Load())) {
			continue
		}
		if !died {
			silence, warning = silent, "no answer on one of the connections to the DoH resolver for %v, trying a new one"
		}
		conn.failed = now // no other attempt for some time
		attempt := c.newConn(conn)
		attempt.instead = conn
		attempt.underWay++
		return attempt
	}
	return nil
}

// newConn returns a new connection with a transport of its own and the settings of old.
func (c *HTTPPacketConn) newConn(old *dohConn) *dohConn {
	return &dohConn{client: &http.Client{Transport: c.newTransport(), CheckRedirect: old.client.CheckRedirect, Timeout: old.client.Timeout}}
}

// replace returns a new connection in the place of conns[i], which may have died without
// a reset: its transport would use it again. The caller holds connsLock.
func (c *HTTPPacketConn) replace(i int) *dohConn {
	old := c.conns[i]
	c.conns[i] = c.newConn(old)
	c.closeUnused(old)
	return c.conns[i]
}

// closeUnused closes the connection of conn if it is not one of conns and has no requests.
// The caller holds connsLock.
func (c *HTTPPacketConn) closeUnused(conn *dohConn) {
	if conn.underWay == 0 && !slices.Contains(c.conns, conn) {
		// The transport can close it only a moment after the end of the last request.
		time.AfterFunc(c.oldConnTime, conn.client.CloseIdleConnections)
	}
}

// answered notes that a request that was sent on conn at the time start has got an answer. If
// conn is new, it takes the place of the one that has died, if that has had no answer since
// then. After an attempt of probe, that is the first one, and the others have died as well. The
// caller holds connsLock.
func (c *HTTPPacketConn) answered(conn *dohConn, start time.Time) {
	conn.last = time.Now()
	c.patience = min(max(minPatience, 2*conn.last.Sub(start)), time.Duration(answerTimeout.Load()))
	if slices.Contains(c.conns, conn) {
		c.waiting = time.Time{}
		return
	}
	i, died := 0, c.conns
	if conn.instead != nil {
		i, died = slices.Index(c.conns, conn.instead), []*dohConn{conn.instead}
	}
	if i < 0 || slices.ContainsFunc(died, func(old *dohConn) bool { return old.last.After(start) }) {
		return
	}
	for _, old := range died {
		old.answered, old.broken, old.failed = time.Time{}, true, time.Time{}
	}
	old := c.conns[i]
	c.conns[i], conn.instead, c.waiting = conn, nil, time.Time{}
	c.closeUnused(old)
}

// exchange sends a message on conn, and notes whether conn works.
func (c *HTTPPacketConn) exchange(conn *dohConn, opens bool, p []byte) {
	defer c.running.Done()
	start := time.Now()
	c.connsLock.Lock()
	conn.sent = append(conn.sent, start)
	c.connsLock.Unlock()
	proto, err := c.send(conn, p)

	c.connsLock.Lock()
	if err != nil {
		// When a request ends that got no answer on an old connection, the log has
		// already said that the client has opened another one. After retire, nobody needs
		// the connections any more.
		var timeout net.Error
		known := errors.As(err, &timeout) && timeout.Timeout() && !slices.Contains(c.conns, conn) || c.retired.Load()
		c.connsLock.Unlock()
		select {
		case <-c.Closed(): // that may be the reason
		default:
			c.stats.pathStats().failed(err)
			if !known && c.limit.errors.ok() {
				c.stats.logger().Warnf("cannot send to the resolver: %v", err)
			}
		}
		c.connsLock.Lock()
	}
	conn.underWay--
	i := slices.Index(conn.sent, start)
	conn.sent = slices.Delete(conn.sent, i, i+1)
	if conn == c.probing {
		c.probing = nil
	}
	if proto > 0 {
		c.answered(conn, start)
	}
	// A resolver may reset a single request; then the connection still works. The last
	// answer may have the same time as the start of this request, which it has made room for.
	var reset http2.StreamError
	conn.broken = proto == 0 && !errors.As(err, &reset) && !conn.last.After(start)
	switch {
	case proto >= 2:
		conn.answered = time.Now()
		c.http2 = true
	case proto == 0:
		conn.answered = time.Time{}
		if opens {
			conn.failed = time.Now()
		}
	}
	c.closeUnused(conn)
	c.connsLock.Unlock()
}

// exchangeFor is exchange for a request from lane.
func (c *HTTPPacketConn) exchangeFor(lane *dohLane, conn *dohConn, opens bool, p []byte) {
	c.connsLock.Lock()
	lane.underWay[conn]++
	c.connsLock.Unlock()
	c.running.Add(1)
	go func() {
		c.exchange(conn, opens, p)
		c.connsLock.Lock()
		if lane.underWay[conn]--; lane.underWay[conn] == 0 {
			delete(lane.underWay, conn)
		}
		lanes := c.lanes
		c.connsLock.Unlock()
		for _, lane := range lanes {
			select {
			case lane.freed <- struct{}{}:
			default:
			}
		}
	}()
}

// sendLoop loops over the contents of an outgoing queue and passes them to
// exchange. It drops packets while c.limit.notBefore is in the future.
func (c *HTTPPacketConn) sendLoop(lane *dohLane) {
	defer c.running.Done()
	outgoing := c.QueuePacketConn.OutgoingQueue(lane.addr)
	closed := c.QueuePacketConn.Closed()
	for {
		var p []byte
		select {
		case <-closed:
			return
		case p = <-outgoing:
			noteTaken(c.taken)
		}
		for {
			select {
			case <-closed:
				return
			default:
			}
			if c.retired.Load() {
				break // drop it
			}
			// Stop sending while we are rate-limiting ourselves (as a
			// result of a Retry-After response header, for example).
			if left, _ := c.limit.pause(); left > 0 {
				c.stats.pathStats().waiting(errPaused)
				break // drop it
			}
			conn, opens := c.next()
			hasRoom := conn != nil
			if !hasRoom {
				conn = c.ownPlace(lane)
			}
			if conn != nil {
				c.exchangeFor(lane, conn, opens, p)
			}
			if attempt := c.probe(lane, hasRoom); attempt != nil {
				c.limiter.Load().wait(closed) // the copy is one query more
				c.ownLimit.Load().wait(closed)
				c.exchangeFor(lane, attempt, false, p)
			}
			if conn != nil {
				break
			}
			select {
			case <-closed:
			case <-lane.freed:
			case <-time.After(c.limit.untilTry(time.Now())): // next also depends on the time
			}
		}
	}
}

// waitForRoom waits until no message waits for a request, see DNSPacketConn.waitForRoom.
func (c *HTTPPacketConn) waitForRoom(closed, replaced <-chan struct{}) {
	waitUntilTaken(c.OutgoingQueue(turbotunnel.DummyAddr{}), c.taken, closed, replaced, c.Closed())
}

// parseRetryAfter parses the value of a Retry-After header as an absolute
// time.Time.
func parseRetryAfter(value string, now time.Time) (time.Time, error) {
	// May be a date string or an integer number of seconds.
	// https://tools.ietf.org/html/rfc7231#section-7.1.3
	if t, err := http.ParseTime(value); err == nil {
		return t, nil
	}
	i, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return time.Time{}, err
	}
	return now.Add(time.Duration(i) * time.Second), nil
}
