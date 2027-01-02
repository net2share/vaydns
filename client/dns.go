package client

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/datagram"
	"github.com/net2share/vaydns/internal/kcpcheck"
	"github.com/net2share/vaydns/internal/recordtype"
	"github.com/net2share/vaydns/internal/survive"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

const (
	// pollNonceLen is the number of random bytes appended to poll queries
	// for cache busting. Without this, empty polls would be identical and
	// recursive resolvers would return cached (stale) responses.
	pollNonceLen = 4

	// sendLoop has a poll timer that automatically sends an empty polling
	// query when a certain amount of time has elapsed without a send. The
	// poll timer is initially set to initPollDelay. It increases by a
	// factor of pollDelayMultiplier every time the poll timer expires, up
	// to a maximum of maxPollDelay. The poll timer is reset to
	// initPollDelay whenever an a send occurs that is not the result of the
	// poll timer expiring.
	initPollDelay       = 500 * time.Millisecond
	maxPollDelay        = 10 * time.Second
	pollDelayMultiplier = 2.0

	// A limit on the number of empty poll requests we may send in a burst
	// as a result of receiving data.
	pollLimit = 16
)

// base32Encoding is a base32 encoding without padding.
var base32Encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// forgedInfoMilestones defines the exact totals at which an INFO log is
// emitted. After the last explicit milestone the interval logic in
// forgedInfoMilestone takes over.
var forgedInfoMilestones = [...]uint64{10, 100, 500, 1000, 2500, 5000}

// RateLimiter lets the DNS queries pass evenly, and never more in a second than the limit.
//
// Deprecated: Use TunnelServer.RPS. It goes away in v0.5, with NewDNSPacketConn.
type RateLimiter struct {
	mu     sync.Mutex
	sent   []time.Time   // when the latest queries have passed, as many as may pass in window
	next   int           // the oldest of them
	window time.Duration // a second, or longer with less than one query per second
	gap    time.Duration // between two queries at the full rate
	credit time.Duration // how far behind due a query may be, for a few at once after a pause
	due    time.Time     // when the next query may pass by gap alone
}

// NewRateLimiter creates a new rate limiter with the given
// queries-per-second rate. Returns nil for non-positive or invalid values,
// which means unlimited.
//
// Deprecated: Use TunnelServer.RPS. It goes away in v0.5, with NewDNSPacketConn.
func NewRateLimiter(rps float64) *RateLimiter {
	if rps <= 0 || math.IsNaN(rps) || math.IsInf(rps, 0) {
		return nil
	}
	rl := &RateLimiter{
		sent:   make([]time.Time, int(min(max(rps, 1), maxRPS))),
		window: max(time.Second, time.Duration(float64(time.Second)/rps)),
	}
	rl.gap = rl.window / time.Duration(len(rl.sent))
	rl.credit = time.Duration(max(len(rl.sent)/burstPart, min(len(rl.sent), 2))-1) * rl.gap
	return rl
}

// After a pause, a tenth of the queries of a second can pass at once, and at least two.
const burstPart = 10

// queryRate has the RateLimiter of all sessions of a Tunnel, one after another.
type queryRate struct {
	mu      sync.Mutex
	rps     float64
	current *RateLimiter
}

func (q *queryRate) limiter(rps float64) *RateLimiter {
	q.mu.Lock()
	defer q.mu.Unlock()
	if rps != q.rps {
		q.rps, q.current = rps, NewRateLimiter(rps)
	}
	return q.current
}

// lowerLimit returns the lower one of two limits. As for NewRateLimiter, one that is not a positive number is none.
func lowerLimit(a, b float64) float64 {
	switch {
	case !(a > 0): // also for NaN
		return b
	case !(b > 0):
		return a
	}
	return min(a, b)
}

// leftNow is left without a query that passes. It is 0 for a nil receiver.
func (rl *RateLimiter) leftNow(now time.Time) time.Duration {
	if rl == nil {
		return 0
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return max(rl.left(now), 0)
}

// isInUse returns whether a query has passed within the window, so that the limit still counts.
func (rl *RateLimiter) isInUse(now time.Time) bool {
	if rl == nil {
		return false
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	last := rl.sent[(rl.next+len(rl.sent)-1)%len(rl.sent)]
	return now.Sub(last) < rl.window
}

// maxRPS limits the memory of a RateLimiter, which is 24 bytes for each query of a second.
const maxRPS = 100_000

// Wait blocks until another query may pass. It is safe to call on a nil receiver
// (no-op), which allows clean "unlimited" behavior without nil checks at call sites.
func (rl *RateLimiter) Wait() {
	rl.wait(nil)
}

// wait is like Wait, but also returns when closed is closed.
func (rl *RateLimiter) wait(closed <-chan struct{}) { rl.pass(closed, true) }

// ready waits until a query may pass, and does not count one.
func (rl *RateLimiter) ready(closed <-chan struct{}) { rl.pass(closed, false) }

// reserve counts a query that passes as soon as the limit allows it, and returns after which time that is. Those
// that call Wait after it have to wait for that, so a copy has its turn also while there is always more to send.
func (rl *RateLimiter) reserve() time.Duration {
	if rl == nil {
		return 0
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	wait := max(rl.left(now), 0)
	rl.count(now.Add(wait))
	return wait
}

func (rl *RateLimiter) pass(closed <-chan struct{}, count bool) {
	if rl == nil {
		return
	}
	for {
		rl.mu.Lock()
		now := time.Now()
		left := rl.left(now)
		if left <= 0 && count {
			rl.count(now)
		}
		rl.mu.Unlock()
		if left <= 0 {
			return
		}
		select {
		case <-closed:
			return
		case <-time.After(left):
		}
	}
}

// left returns how long it takes until a query may pass. There are two things to wait for: the even flow,
// which has a gap between two queries, and the window, which has gone by since the oldest of those in sent,
// so that no window has more. The caller holds mu, also for count.
func (rl *RateLimiter) left(now time.Time) time.Duration {
	// After a full window, there are no queries at once: else they would come in each
	// second again, with nothing between them.
	if free := rl.sent[rl.next].Add(rl.window); free.After(now) && free.After(rl.due) {
		rl.due = free
	}
	return rl.due.Sub(now)
}

// count notes a query that passes at this time.
func (rl *RateLimiter) count(at time.Time) {
	if earliest := at.Add(-rl.credit); rl.due.Before(earliest) {
		rl.due = earliest
	}
	rl.due = rl.due.Add(rl.gap)
	rl.sent[rl.next] = at
	rl.next = (rl.next + 1) % len(rl.sent)
}

// ForgedStats tracks forged DNS response counters. It is shared between
// UDPPacketConn (per-query mode) and DNSPacketConn (shared socket mode) so
// that forged response visibility is consistent regardless of transport.
//
// Deprecated: Only NewUDPPacketConn and NewDNSPacketConn need it. It goes away in v0.5, with them.
type ForgedStats struct {
	Total    uint64
	SERVFAIL uint64
	NXDOMAIN uint64
	Other    uint64
	REFUSED  uint64

	log  logger     // for all connections that share it; nil means that of logrus
	path *pathStats // the same; may be nil
}

func (s *ForgedStats) logger() logger {
	if s == nil || s.log == nil {
		return logrusLogger
	}
	return s.log
}

func (s *ForgedStats) pathStats() *pathStats {
	if s == nil {
		return nil
	}
	return s.path
}

// Record increments the appropriate counter for the given RCODE and logs
// a summary at INFO level at milestone counts. Non-milestone forged
// responses are silently counted.
func (s *ForgedStats) Record(rcode uint16) {
	switch rcode {
	case dns.RcodeServerFailure:
		atomic.AddUint64(&s.SERVFAIL, 1)
	case dns.RcodeNameError:
		atomic.AddUint64(&s.NXDOMAIN, 1)
	case dns.RcodeRefused:
		atomic.AddUint64(&s.REFUSED, 1)
	default:
		atomic.AddUint64(&s.Other, 1)
	}
	s.path.unusable(rcode)
	total := atomic.AddUint64(&s.Total, 1)
	if forgedInfoMilestone(total) {
		s.logger().Infof("unusable DNS responses (resolver failure, wrong settings or forged): total=%d, SERVFAIL=%d, NXDOMAIN=%d, REFUSED=%d, other=%d",
			total,
			atomic.LoadUint64(&s.SERVFAIL),
			atomic.LoadUint64(&s.NXDOMAIN),
			atomic.LoadUint64(&s.REFUSED),
			atomic.LoadUint64(&s.Other))
	}
}

func forgedInfoMilestone(total uint64) bool {
	for _, m := range forgedInfoMilestones {
		if total == m {
			return true
		}
	}
	switch {
	case total <= 100_000:
		return total%10_000 == 0
	case total <= 1_000_000:
		return total%50_000 == 0
	default:
		return total%100_000 == 0
	}
}

// DNSPacketConn provides a packet-sending and -receiving interface over various
// forms of DNS. It handles the details of how packets and padding are encoded
// as a DNS name in the Question section of an upstream query, and as an RR in
// downstream responses.
//
// DNSPacketConn does not handle the mechanics of actually sending and receiving
// encoded DNS messages. That is rather the responsibility of some other
// net.PacketConn such as net.UDPConn, HTTPPacketConn, or TLSPacketConn, one of
// which must be provided to NewDNSPacketConn.
//
// We don't have a need to match up a query and a response by ID. Queries and
// responses are vehicles for carrying data and for our purposes don't need to
// be correlated. When sending a query, we generate a random ID, and when
// receiving a response, we ignore the ID.
//
// Deprecated: Use a Tunnel. It goes away in v0.5, with NewDNSPacketConn.
type DNSPacketConn struct {
	clientID   turbotunnel.ClientID // of the next query; only sendLoop uses it
	givenUp    atomic.Uint32        // the KCP conversation of a handshake that is given up for one through another domain, or 0, see leaveHandshake
	left       []uint32             // all of these so far; only sendLoop uses it
	filler     bool                 // whether the packet in it gets one; the same
	fillers    fillers
	search     *idSearch // for the size of the ClientID, or nil
	wireConfig turbotunnel.WireConfig
	domain     dns.Name                    // of the queries that send makes; a manyConn can put another one in its place
	domains    *atomic.Pointer[[]dns.Name] // of the answers, or nil if there is only domain
	// rrType is the DNS record type used for downstream data, one of those that
	// dns.ParseRecordType knows.
	rrType uint16
	// Sending on pollChan permits sendLoop to send an empty polling query.
	// sendLoop also does its own polling according to a time schedule.
	pollChan chan struct{}
	drops    bool // whether a packet of KCP is lost when the queue is full
	// urgent has a packet that sendLoop sends before all others, or up to two in a long silence.
	urgent chan []byte
	// acksWait gets a value when there are acknowledgements in the ackList of live.
	acksWait chan struct{}
	// rateLimiter throttles outgoing DNS queries (nil = unlimited).
	rateLimiter atomic.Pointer[RateLimiter]
	// maxQnameLen is the maximum total QNAME length in wire format (0 = 253 per RFC).
	maxQnameLen int
	// maxNumLabels is the maximum number of data labels (0 = unlimited).
	maxNumLabels int
	// Forged response tracking (shared with UDPPacketConn in per-query mode)
	forgedStats *ForgedStats
	// Transport error reporting for session health monitoring
	transportErr chan error
	// Only recvLoop uses these, after Reset for two transports at the same time. A panic in it
	// does not reset them.
	readWarning, parseWarning rarely
	oldServer                 atomic.Bool // whether we know that the server is too old
	addr                      net.Addr    // of all packets in the queues, whatever the transport is
	// current is what sendLoop sends with, and replaced is closed when it changes.
	// The lock is also held while an error of current is reported.
	currentLock sync.Mutex
	current     *dnsTransport
	replaced    chan struct{}
	live        atomic.Pointer[liveness] // of the latest KCP conversation, or nil
	queries     queryCount
	// QueuePacketConn is the direct receiver of ReadFrom and WriteTo calls.
	// recvLoop and sendLoop take the messages out of the receive and send
	// queues and actually put them on the network.
	*turbotunnel.QueuePacketConn
}

// dnsTransport exchanges the DNS messages with the resolver at addr.
type dnsTransport struct {
	net.PacketConn
	left    atomic.Bool // see leave
	addr    net.Addr
	answers atomic.Int64 // of the tunnel server, for Reset
	known   *knownSession
	filling filling // only sendLoop uses it
}

// knownSession is whether an answer has shown that the server has the session with this
// number. Another client can have the same ClientID, above all if that has only 2 bytes.
type knownSession struct {
	conv uint32
	yes  atomic.Bool
}

// NewDNSPacketConn creates a new DNSPacketConn. transport, through its WriteTo
// and ReadFrom methods, handles the actual sending and receiving the DNS
// messages encoded by DNSPacketConn. addr is the address to be passed to
// transport.WriteTo whenever a message needs to be sent.
// maxQnameLen is the max total QNAME length (0 = 253 per RFC 1035).
// maxNumLabels is the max number of data labels (0 = unlimited).
// forgedStats is shared with the transport layer (e.g. UDPPacketConn) for
// consistent forged response tracking; if nil, a new instance is created.
//
// Deprecated: Use a Tunnel, with Resolver.Open for a transport of your own. It goes away in
// v0.5, whose message format also needs the public key of the server.
func NewDNSPacketConn(transport net.PacketConn, addr net.Addr, domain dns.Name, rateLimiter *RateLimiter, maxQnameLen int, maxNumLabels int, wireConfig turbotunnel.WireConfig, forgedStats *ForgedStats, rrType uint16, queueSize int, overflowMode turbotunnel.QueueOverflowMode) *DNSPacketConn {
	return newDNSPacketConn(transport, addr, domain, nil, rateLimiter, maxQnameLen, maxNumLabels, wireConfig, forgedStats, rrType, queueSize, overflowMode, nil)
}

// newDNSPacketConn is NewDNSPacketConn, but if search is not nil, that finds the size of the
// ClientID, and wireConfig has the largest one.
func newDNSPacketConn(transport net.PacketConn, addr net.Addr, domain dns.Name, domains *atomic.Pointer[[]dns.Name], rateLimiter *RateLimiter, maxQnameLen int, maxNumLabels int, wireConfig turbotunnel.WireConfig, forgedStats *ForgedStats, rrType uint16, queueSize int, overflowMode turbotunnel.QueueOverflowMode, search *idSearch) *DNSPacketConn {
	if maxQnameLen <= 0 || maxQnameLen > 253 {
		maxQnameLen = 253
	}
	if forgedStats == nil {
		forgedStats = &ForgedStats{}
	}
	// Generate a new random ClientID.
	clientID := turbotunnel.NewClientID(wireConfig.ClientIDSize)
	if search != nil {
		clientID = search.ids[0]
	}
	if rrType == 0 {
		rrType = dns.RRTypeTXT
	}
	c := &DNSPacketConn{
		clientID:        clientID,
		search:          search,
		wireConfig:      wireConfig,
		domain:          domain,
		domains:         domains,
		rrType:          rrType,
		pollChan:        make(chan struct{}, pollLimit),
		drops:           overflowMode != turbotunnel.QueueOverflowBlock,
		urgent:          make(chan []byte, 2),
		acksWait:        make(chan struct{}, 1),
		maxQnameLen:     maxQnameLen,
		maxNumLabels:    maxNumLabels,
		forgedStats:     forgedStats,
		transportErr:    make(chan error, 2),
		addr:            addr,
		current:         &dnsTransport{PacketConn: transport, addr: addr, known: new(knownSession)},
		replaced:        make(chan struct{}),
		QueuePacketConn: turbotunnel.NewQueuePacketConn(clientID, 0, queueSize, overflowMode),
	}
	c.rateLimiter.Store(rateLimiter)
	c.shareLimiter(transport)
	go c.receive(c.current)
	go c.sendLoop()
	return c
}

// receive calls recvLoop for tr.
func (c *DNSPacketConn) receive(tr *dnsTransport) {
	onPanic := func(v any) { logAnswerPanic(c.forgedStats.logger(), v) }
	err := survive.Loop(tr, onPanic, func(transport survive.Reader) error { return c.recvLoop(transport, tr, c.addr) })
	if err != nil {
		c.failed(tr, "cannot read from the resolver", err)
	}
}

// failed reports an error of tr, unless tr has been replaced or c is closed.
func (c *DNSPacketConn) failed(tr *dnsTransport, what string, err error) {
	c.currentLock.Lock()
	report := tr == c.current && !tr.left.Load()
	select {
	case <-c.QueuePacketConn.Closed():
		report = false
	default:
	}
	if report {
		select {
		case c.transportErr <- fmt.Errorf("%s: %w", what, err):
		default:
		}
	}
	c.currentLock.Unlock()
	if report {
		c.forgedStats.pathStats().failed(err)
		c.forgedStats.logger().Errorf("%s: %v", what, err)
	}
}

// replace makes c send with transport, to addr, from now on. Answers that arrive with the
// old transport still count until that is closed, but its errors do not. Answers over the new
// one set known.
func (c *DNSPacketConn) replace(transport net.PacketConn, addr net.Addr, known *knownSession) {
	tr := &dnsTransport{PacketConn: transport, addr: addr, known: known}
	c.shareLimiter(transport)
	c.currentLock.Lock()
	c.current = tr
	close(c.replaced)
	c.replaced = make(chan struct{})
	for len(c.transportErr) > 0 {
		<-c.transportErr
	}
	c.currentLock.Unlock()
	go c.receive(tr)
}

// shareLimiter gives the rate limiter to a transport that can send a query twice, or to several resolvers.
func (c *DNSPacketConn) shareLimiter(transport net.PacketConn) {
	switch transport := transport.(type) {
	case *HTTPPacketConn:
		transport.limiter.Store(c.rateLimiter.Load())
	case *manyConn:
		transport.useFor(c.rateLimiter.Load())
	}
}

// leave sends nothing more over the current transport, and also stops what waits in it. The next one replaces it soon.
func (c *DNSPacketConn) leave() {
	tr, _ := c.currentTransport()
	tr.left.Store(true)
	if stopSending(tr.PacketConn) {
		go tr.PacketConn.Close()
	}
}

// stopSending makes a transport of ours send nothing more, also not what waits in it. It returns whether it is one with a queue. Requests to a
// DoH resolver that are under way go on: many that are cut off at once look like an attack, and it may come back. Close can take long or call
// the program, so it has to follow in another goroutine. One of ours in an Open only stops then.
func stopSending(conn net.PacketConn) bool {
	switch conn := conn.(type) {
	case *UDPPacketConn:
		conn.QueuePacketConn.Close()
	case *TLSPacketConn:
		conn.QueuePacketConn.Close()
	case *HTTPPacketConn:
		conn.QueuePacketConn.Close()
	default:
		return false
	}
	return true
}

// sendFirst sends p before the packets in the queue, however full that is, and does not
// wait. If there is one already, or two in a long silence, p is dropped.
func (c *DNSPacketConn) sendFirst(p []byte) {
	if len(c.urgent) > 0 && c.held() == nil {
		return
	}
	select {
	case c.urgent <- p:
	default:
	}
}

func (c *DNSPacketConn) currentTransport() (tr *dnsTransport, replaced <-chan struct{}) {
	c.currentLock.Lock()
	defer c.currentLock.Unlock()
	return c.current, c.replaced
}

// TransportErrors returns a channel that receives errors from the
// underlying transport goroutines (recvLoop and sendLoop). Errors of the
// network, such as a missing route, are not among them.
func (c *DNSPacketConn) TransportErrors() <-chan error {
	return c.transportErr
}

// fromOldServer returns whether resp is from a server before v0.3.0, which did not
// number A and AAAA records.
func fromOldServer(resp *dns.Message, rrType uint16) bool {
	if rrType != dns.RRTypeA && rrType != dns.RRTypeAAAA {
		return false
	}
	var chunks [][]byte
	for _, answer := range resp.Answer {
		chunks = append(chunks, answer.Data)
	}
	return dns.UnnumberedMultiRR(chunks)
}

// errNoTunnelAnswer means that a DNS response is not from the tunnel server.
var errNoTunnelAnswer = errors.New("not an answer of the tunnel server")

// isAnswer returns whether resp, which has no error, is an answer to a query of the
// tunnel. The server always sends a record, so others are most likely forged.
func isAnswer(resp *dns.Message, domain dns.Name, rrType uint16) bool {
	if resp.Flags&0x8200 == 0x8200 {
		// The resolver wants us to use TCP, so there will be no other response.
		return true
	}
	_, err := tunnelPayload(resp, domain, rrType)
	return err == nil || fromOldServer(resp, rrType)
}

// tunnelPayload extracts the downstream payload of a DNS response without an error.
func tunnelPayload(resp *dns.Message, domain dns.Name, rrType uint16) ([]byte, error) {
	if resp.Flags&0x8000 != 0x8000 {
		// QR != 1, this is not a response.
		return nil, errNoTunnelAnswer
	}
	if len(resp.Answer) < 1 {
		return nil, errNoTunnelAnswer
	}

	// For A/AAAA, collect RDATA from all answer RRs.
	if rrType == dns.RRTypeA || rrType == dns.RRTypeAAAA {
		var chunks [][]byte
		for _, answer := range resp.Answer {
			if answer.Type != rrType {
				return nil, errNoTunnelAnswer
			}
			chunks = append(chunks, answer.Data)
		}
		var payload []byte
		var err error
		if rrType == dns.RRTypeA {
			payload, err = dns.DecodeRDataA(chunks)
		} else {
			payload, err = dns.DecodeRDataAAAA(chunks)
		}
		if err != nil {
			return nil, errNoTunnelAnswer
		}
		return payload, nil
	}

	// All other types: single answer RR.
	if len(resp.Answer) != 1 {
		return nil, errNoTunnelAnswer
	}
	answer := resp.Answer[0]

	_, ok := answer.Name.TrimSuffix(domain)
	if !ok {
		return nil, errNoTunnelAnswer
	}

	if answer.Type != rrType {
		return nil, errNoTunnelAnswer
	}

	var payload []byte
	var err error
	switch rrType {
	case dns.RRTypeNULL:
		payload, err = dns.DecodeRDataNULL(answer.Data)
	case dns.RRTypeCAA:
		payload, err = dns.DecodeRDataCAA(answer.Data)
	case dns.RRTypeHTTPS:
		payload, err = dns.DecodeRDataHTTPS(answer.Data)
	case dns.RRTypeCNAME, dns.RRTypePTR:
		payload, err = dns.DecodeRDataCNAME(answer.Data, domain)
	case dns.RRTypeNS:
		payload, err = dns.DecodeRDataNS(answer.Data, domain)
	case dns.RRTypeMX:
		payload, err = dns.DecodeRDataMX(answer.Data, domain)
	case dns.RRTypeSRV:
		payload, err = dns.DecodeRDataSRV(answer.Data, domain)
	default:
		if recordtype.IsPrivate(rrType) {
			payload, err = dns.DecodeRDataNULL(answer.Data)
		} else {
			payload, err = dns.DecodeRDataTXT(answer.Data)
		}
	}
	if err != nil {
		return nil, errNoTunnelAnswer
	}

	return payload, nil
}

// answered tells fillers which query the server has answered with resp.
func (c *DNSPacketConn) answered(resp *dns.Message) {
	name := resp.Answer[0].Name
	if len(resp.Question) > 0 {
		name = resp.Question[0].Name
	}
	sizes := []int{c.wireConfig.ClientIDSize}
	if c.search != nil {
		sizes = []int{DefaultClientIDSize, oldClientIDSize}
	}
	labels, ok := name.TrimSuffix(domainOf(resp, c.domain, c.domains))
	if !ok {
		return
	}
	query, err := base32Encoding.DecodeString(string(bytes.ToUpper(bytes.Join(labels, nil))))
	if err != nil {
		return
	}
	c.fillers.answered(query, DNSNameCapacity(c.domain, c.maxQnameLen, c.maxNumLabels), c.wireConfig.IsDnstt(), sizes...)
}

// nextPacket reads the next length-prefixed packet from r. It returns a nil
// error only when a complete packet was read. It returns io.EOF only when there
// were 0 bytes remaining to read from r. It returns io.ErrUnexpectedEOF when
// EOF occurs in the middle of an encoded packet.
func nextPacket(r *bytes.Reader) ([]byte, error) {
	var n uint16
	err := binary.Read(r, binary.BigEndian, &n)
	if err != nil {
		// We may return a real io.EOF only here.
		return nil, err
	}
	p := make([]byte, n)
	_, err = io.ReadFull(r, p)
	// Here we must change io.EOF to io.ErrUnexpectedEOF.
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return p, err
}

// recvLoop repeatedly calls transport.ReadFrom to receive a DNS message,
// extracts its payload and breaks it into packets, and stores the packets in a
// queue to be returned from a future call to c.ReadFrom.
//
// Whenever we receive a DNS response containing at least one data packet, we
// send on c.pollChan to permit sendLoop to send an immediate polling queries.
//
// A resolver may answer from another address than addr, the one that queries are
// sent to. The packets are queued as coming from addr anyway, because KCP drops
// packets whose source address changes.
//
// The answers count for tr. After Reset, there is another recvLoop for some seconds.
func (c *DNSPacketConn) recvLoop(transport survive.Reader, tr *dnsTransport, addr net.Addr) error {
	log, path := c.forgedStats.logger(), c.forgedStats.pathStats()
	// Over UDP, an answer has at most 4096 bytes, because the queries say so. Over all others it can be
	// larger: some resolvers fill it up to hide its size.
	var buf [65535]byte
	for {
		n, _, err := datagram.ReadFrom(transport, buf[:])
		if err != nil {
			if !isNetworkError(err) {
				return err
			}
			path.failed(err)
			if c.readWarning.ok() {
				log.Warnf("ReadFrom: %v", err)
			}
			// Do not spin while the error lasts.
			select {
			case <-c.QueuePacketConn.Closed():
				return nil
			case <-time.After(10 * time.Millisecond):
			}
			continue
		}
		select {
		case <-c.QueuePacketConn.Closed():
			return nil // transport may be in use by the next DNSPacketConn
		default:
		}

		// Got a response. Try to parse it as a DNS message.
		resp, err := dns.MessageFromWireFormat(bytes.Clone(buf[:n]))
		if err != nil {
			if c.parseWarning.ok() {
				log.Warnf("MessageFromWireFormat: %v", err)
			} else {
				log.Debugf("MessageFromWireFormat: %v", err)
			}
			continue
		}

		if rcode := resp.Flags & 0x000f; resp.Flags&0x8000 == 0x8000 && rcode != dns.RcodeNoError {
			c.forgedStats.Record(rcode) // forged, or the resolver has a problem
			continue
		}
		payload, err := tunnelPayload(&resp, domainOf(&resp, c.domain, c.domains), c.rrType)
		if err == nil {
			path.answer()
			tr.answers.Add(1)
			c.queries.answered.Add(1)
			if live := c.live.Load(); live != nil {
				live.answered()
			}
			c.answered(&resp)
		} else {
			path.unusable(dns.RcodeNoError)
		}
		if payload == nil && !c.oldServer.Load() && fromOldServer(&resp, c.rrType) && !c.oldServer.Swap(true) {
			log.Warnf("the server is too old for the record types a and aaaa; it must be v0.3.0 or later")
		}

		if c.search != nil && !c.search.over.Load() {
			if payload, err := tunnelPayload(&resp, domainOf(&resp, c.domain, c.domains), c.rrType); err == nil && !c.search.received(&resp, payload) {
				continue
			}
		}

		// Pull out the packets contained in the payload.
		r := bytes.NewReader(payload)
		any := false
		for {
			p, err := nextPacket(r)
			if err != nil {
				break
			}
			any = true
			// The server has all segments before this one, so at least those of the handshake. If
			// it has forgotten the session, it may begin a new one with the same number, and has
			// nothing.
			if kcpcheck.Valid(p) && binary.LittleEndian.Uint32(p) == tr.known.conv && binary.LittleEndian.Uint32(p[16:]) > 0 {
				tr.known.yes.Store(true)
			}
			c.QueuePacketConn.QueueIncoming(p, addr)
		}

		// If the payload contained one or more packets, permit sendLoop
		// to poll immediately.
		if any {
			select {
			case c.pollChan <- struct{}{}:
			default:
			}
		}
	}
}

// networkErrorWarnInterval limits the warnings about network errors, and about
// messages that do not parse. While the network is down, every query fails.
const networkErrorWarnInterval = 10 * time.Second

// maxAnswerSize limits an answer over TCP, DoT and DoH. Our queries allow 4096 bytes, and
// some resolvers fill an answer up a little beyond that to hide its size. If the queries
// allow more one day, this must grow as well.
const maxAnswerSize = 16 * 1024

// isNetworkError reports whether err comes from the network, such as a missing
// route, and not from the transport itself. Then the message is lost, but the
// next ones may get through.
func isNetworkError(err error) bool {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case syscall.ENODEV: // the socket is bound to a device that is gone for good
			return false
		case syscall.EBADF, syscall.ECONNABORTED, syscall.ECONNRESET, syscall.ENOTCONN, syscall.EPIPE: // the socket is dead
			return false
		}
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && (ne.Timeout() || ne.Temporary())
}

// chunks breaks p into non-empty subslices of at most n bytes, greedily so that
// only final subslice has length < n.
func chunks(p []byte, n int) [][]byte {
	var result [][]byte
	for len(p) > 0 {
		sz := len(p)
		if sz > n {
			sz = n
		}
		result = append(result, p[:sz])
		p = p[sz:]
	}
	return result
}

// send sends p as a single packet encoded into a DNS query, using
// transport.WriteTo(query, addr).
//
// VayDNS encoding format:
//   - Data query:  [ClientID:N][Filler][DataLen:1][Data]
//   - Poll query:  [ClientID:N][Nonce:4]  (4 random bytes for cache busting)
//
// The filler is a zero byte, or missing, see fillers.
//
// dnstt compatibility encoding format (with -dnstt-compat):
//   - Data query:  [ClientID:8][PaddingPrefix:224+n][Padding:n][DataLen:1][Data], n is 3, or 2 instead of a filler
//   - Poll query:  [ClientID:8][PaddingPrefix:224+8][Padding:8]
//
// The encoded bytes are base32-encoded, split into 63-byte labels, and
// appended with the tunnel domain to form the DNS query name. Label count
// and total QNAME length are constrained by maxQnameLen and maxNumLabels.
// The query QTYPE is set to rrType (e.g. TXT, CNAME, A) to match the
// server's configured response encoding.
func (c *DNSPacketConn) send(transport net.PacketConn, p []byte, addr net.Addr) error {
	tr, isKnown := transport.(*dnsTransport)
	buf, err := c.message(p, isKnown && c.fills(tr), true)
	if err != nil {
		return err
	}
	c.queries.sent.Add(1)
	if isKnown {
		if tr.left.Load() {
			return nil
		}
		if many, ok := tr.PacketConn.(*manyConn); ok {
			packet := c.infoOf(p)
			var poll []byte
			if packet.isFirst() && many.several.Load() {
				if poll, err = c.message(nil, false, false); err != nil {
					return err
				}
			}
			_, err = many.write(buf, poll, packet)
			return err
		}
		tr.filling.sent(tr.answers.Load())
	}
	_, err = transport.WriteTo(buf, addr)
	return err
}

// message returns the query for send. fill is whether to make it as long as it may be, and isSearched whether the search for the size of the
// ClientID looks at the answer.
func (c *DNSPacketConn) message(p []byte, fill, isSearched bool) ([]byte, error) {
	const labelLen = 63 // DNS maximum label size

	domain := c.domain

	// Calculate domain wire length (each label: 1 length byte + content).
	domainWireLen := 0
	for _, label := range domain {
		domainWireLen += 1 + len(label)
	}

	// Calculate available wire bytes for data labels.
	maxQnameLen := c.maxQnameLen
	if maxQnameLen <= 0 || maxQnameLen > 253 {
		maxQnameLen = 253
	}
	availableWireBytes := maxQnameLen - domainWireLen
	if availableWireBytes <= 0 {
		return nil, fmt.Errorf("domain %s is too long for max-qname-len %d", domain.String(), c.maxQnameLen)
	}

	// Calculate encoded capacity from wire bytes.
	encodedCapacity := availableWireBytes * labelLen / (labelLen + 1)

	// If maxNumLabels is limited, also cap the encoded capacity.
	if c.maxNumLabels > 0 {
		maxEncoded := c.maxNumLabels * labelLen
		if encodedCapacity > maxEncoded {
			encodedCapacity = maxEncoded
		}
	}

	var decoded []byte
	{
		var buf bytes.Buffer
		buf.Write(c.clientID.Bytes())
		if len(p) > 0 {
			if len(p) > c.wireConfig.MaxDataLen() {
				return nil, fmt.Errorf("too long")
			}
			if c.wireConfig.IsDnstt() {
				// dnstt data: [ClientID][PaddingPrefix:224+n][Padding:n][DataLen:1][Data]
				n := 3
				if c.filler {
					n--
				}
				buf.WriteByte(224 + byte(n))
				io.CopyN(&buf, rand.Reader, int64(n))
			} else if room := encodedCapacity*5/8 - buf.Len() - 1 - len(p); c.filler && room > 0 {
				buf.WriteByte(0)
			}
			buf.WriteByte(byte(len(p)))
			buf.Write(p)
			if fill {
				c.fill(&buf, encodedCapacity*5/8)
			}
		} else {
			if c.wireConfig.IsDnstt() {
				// dnstt poll: [ClientID][PaddingPrefix:224+8][Padding:8]
				buf.WriteByte(224 + 8)
				io.CopyN(&buf, rand.Reader, 8)
			} else {
				// vaydns poll: [ClientID][Nonce:4]
				io.CopyN(&buf, rand.Reader, pollNonceLen)
			}
		}
		decoded = buf.Bytes()
	}

	encoded := make([]byte, base32Encoding.EncodedLen(len(decoded)))
	base32Encoding.Encode(encoded, decoded)
	encoded = bytes.ToLower(encoded)
	// Truncate encoded data to fit within constraints.
	if len(encoded) > encodedCapacity {
		encoded = encoded[:encodedCapacity]
	}
	labels := chunks(encoded, labelLen)
	if isSearched && c.search != nil && !c.search.over.Load() {
		c.search.sent(c.clientID, labels[0])
	}
	labels = append(labels, domain...)
	name, err := dns.NewName(labels)
	if err != nil {
		return nil, err
	}

	var id uint16
	binary.Read(rand.Reader, binary.BigEndian, &id)
	query := &dns.Message{
		ID:    id,
		Flags: 0x0100, // QR = 0, RD = 1
		Question: []dns.Question{
			{
				Name:  name,
				Type:  c.rrType,
				Class: dns.ClassIN,
			},
		},
		// EDNS(0)
		Additional: []dns.RR{
			{
				Name:  dns.Name{},
				Type:  dns.RRTypeOPT,
				Class: 4096, // requester's UDP payload size
				TTL:   0,    // extended RCODE and flags
				Data:  []byte{},
			},
		},
	}
	return query.WireFormat()
}

// filling decides when to make the queries as long as they may be. Some resolvers send only so many
// bytes of answers over UDP for each byte of the queries of a client, and drop the large answers above
// that. In a long download with short queries, that is a quarter of them.
//
// But longer queries need a faster uplink, and some resolvers are slower with them. So the client only
// begins with them when many answers are missing, stops for some time when that does not help, and
// checks from time to time whether it still needs them.
type filling struct {
	queries int   // in this round
	answers int64 // before it
	missing int   // rounds in a row in which many answers were missing
	wait    int   // rounds until the next decision
	on      bool
	before  int // how many answers were missing in the last round before on
	left    int // rounds until the next check
	every   int // how many that were after the last one
	check   int // rounds until the end of the check
}

const (
	fillRound  = 500 // queries
	fillSettle = 3   // rounds until filled queries must have helped; Google needs 1 to 2 seconds
	fillPause  = 20  // rounds until the next try
	// fillCheck is how many rounds the first check comes after, each one twice as many up to fillMost,
	// and how many one lasts: at Google, it takes about 5 until many answers are missing again.
	fillCheck = 10
	fillMost  = 200
)

// sent is called for each query, with the number of all answers so far.
func (f *filling) sent(answers int64) {
	if f.queries++; f.queries < fillRound {
		return
	}
	missing := fillRound - int(answers-f.answers)
	f.queries, f.answers = 0, answers
	switch {
	case f.on:
		if f.left--; f.left == 0 {
			f.on, f.missing, f.check = false, 0, fillCheck
			return
		}
	case f.check > 0:
		if f.check--; f.check == 0 {
			f.every = 0
		}
	}
	if f.wait > 0 {
		f.wait--
		return
	}
	// When more than half are missing, it is an outage. And some may get lost on the way as well.
	if missing <= fillRound/10 || missing >= fillRound/2 || f.on && missing <= f.before*2/3 {
		f.missing = 0
		return
	}
	// When a download begins, answers are missing because more queries are under way. With the default
	// number of workers, that is one round at most. So it takes two rounds, except in a check.
	if f.missing++; f.missing == 1 && f.check == 0 {
		return
	}
	f.missing = 0
	if f.on {
		f.on, f.wait, f.every = false, fillPause, 0
		return
	}
	f.on, f.wait, f.before, f.check = true, fillSettle, missing, 0
	f.every = min(max(2*f.every, fillCheck), fillMost)
	f.left = f.every
}

// fills returns whether to fill the next query, if it has a packet. Polls are not worth it: a download
// has few, and an idle client sends little else.
//
// The server must be able to read it: with other sizes of the ClientID than the default one, it finds
// out the size from the form of the queries, and with other record types than TXT, that is how it knows
// those of a client.
func (c *DNSPacketConn) fills(tr *dnsTransport) bool {
	if c.rrType != dns.RRTypeTXT || len(c.clientID) != turbotunnel.DefaultClientIDSize { // in dnstt mode, it has 8 bytes
		return false
	}
	if many, ok := tr.PacketConn.(*manyConn); ok {
		return many.fills()
	}
	return tr.filling.on && overUDP(tr.PacketConn)
}

// fillMark is the length of a packet that never fits into a query, so servers ignore it and all after it.
const fillMark = 255

// fill adds fillMark and random bytes until buf has size.
func (c *DNSPacketConn) fill(buf *bytes.Buffer, size int) {
	if n := size - buf.Len(); n > 0 {
		buf.WriteByte(fillMark)
		io.CopyN(buf, rand.Reader, int64(n-1))
	}
}

// sendAs is like send, but with another ClientID, and when the rate limiter allows it. It
// does not return errors: if they last, send has them as well.
func (c *DNSPacketConn) sendAs(id turbotunnel.ClientID, transport net.PacketConn, p []byte, addr net.Addr) {
	closed := c.QueuePacketConn.Closed()
	c.rateLimiter.Load().wait(closed)
	select {
	case <-closed:
		return
	default:
	}
	own := c.clientID
	c.clientID = id
	c.send(transport, p, addr)
	c.clientID = own
}

// waitForRoom waits until the current transport has room for a message, if it can say that.
//
// Messages must not pile up in the transport while it cannot send them: data and
// acknowledgements would wait there behind hundreds of polls. And the rate limiter counts the
// messages that we pass to the transport, so they would all go out at once later.
func (c *DNSPacketConn) waitForRoom() {
	tr, replaced := c.currentTransport()
	if tr, ok := tr.PacketConn.(interface {
		waitForRoom(closed, replaced <-chan struct{})
	}); ok {
		tr.waitForRoom(c.QueuePacketConn.Closed(), replaced)
	}
}

// leaves tells the session of p that sendLoop has taken it from the queue, and returns whether to send it: not if it is a copy that was
// confirmed while it waited. With several resolvers, that happens to many that have gone to the slower ones.
func (c *DNSPacketConn) leaves(p []byte, queued int) bool {
	if live := c.live.Load(); live != nil && len(p) >= kcp.IKCP_OVERHEAD && binary.LittleEndian.Uint32(p) == live.conv.Load() {
		live.line.Queued(queued)
		if live.line.IsConfirmed(p) {
			return false
		}
		live.line.Leaves(p, time.Now())
	}
	return true
}

// sortQueue sorts the packets in the queue by the number of their first segment. While everything was held back, the copies have got there in
// the order in which KCP repeats them, and the server cannot pass on anything before it has the first one. Only sendLoop may call it.
func (c *DNSPacketConn) sortQueue(queue <-chan []byte) {
	live := c.live.Load()
	if live == nil || !c.drops { // without drops, a packet can wait for room in the queue, and nobody else may take writing meanwhile
		return
	}
	live.writing.Lock() // or line would take an empty queue for a loss
	defer live.writing.Unlock()
	type packet struct {
		p      []byte
		number uint32
		isData bool
	}
	var packets []packet
	for range len(queue) {
		next := packet{p: <-queue}
		for seg := range kcpcheck.Segments(next.p) {
			if seg[4] == kcp.IKCP_CMD_PUSH {
				next.number, next.isData = binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:]), true
				break
			}
		}
		packets = append(packets, next)
	}
	slices.SortStableFunc(packets, func(a, b packet) int {
		switch {
		case a.isData == b.isData:
			return int(int32(a.number - b.number))
		case a.isData:
			return 1
		}
		return -1
	})
	live.line.Sorted(func(yield func([]byte) bool) {
		for _, next := range packets {
			c.QueuePacketConn.WriteTo(next.p, c.addr)
			if !yield(next.p) {
				return
			}
		}
	})
}

// noteTaken is for a transport, after it has taken a message from its outgoing queue.
func noteTaken(taken chan<- struct{}) {
	select {
	case taken <- struct{}{}:
	default:
	}
}

// waitUntilTaken waits until queue is empty, or one of the other channels is closed. taken
// gets a value from noteTaken.
func waitUntilTaken(queue <-chan []byte, taken, closed, replaced, done <-chan struct{}) {
	for len(queue) > 0 {
		select {
		case <-taken:
		case <-closed:
			return
		case <-replaced:
			return
		case <-done:
			return
		}
	}
}

// held returns a channel that is closed when the server answers again, if the session holds back everything until then, or nil. See
// liveness.holdBack.
func (c *DNSPacketConn) held() <-chan struct{} {
	if live := c.live.Load(); live != nil {
		if heard := live.held.Load(); heard != nil {
			return *heard
		}
	}
	return nil
}

// sendLoop takes packets that have been written using c.WriteTo, and sends them
// on the network using send. It also does polling with empty packets when
// requested by pollChan or after a timeout.
func (c *DNSPacketConn) sendLoop() {
	pollDelay := initPollDelay
	pollTimer := time.NewTimer(pollDelay)
	defer pollTimer.Stop()
	outgoing := c.QueuePacketConn.OutgoingQueue(c.addr)
	closed := c.QueuePacketConn.Closed()
	log := c.forgedStats.logger()
	var searchAgain chan struct{}
	if c.search != nil {
		searchAgain = c.search.wake
	}
	var lastWarning time.Time
	others := 0 // how many packets have left since the last one with only acknowledgements
	wasHeld := false
	for {
		c.waitForRoom()
		c.rateLimiter.Load().ready(closed) // so that we choose what to send as late as possible
		var p []byte
		pollTimerExpired := false
		// The search comes first: with a low rate limit, KCP repeats packets
		// faster than we can send them.
		select {
		case <-searchAgain:
			packets, id := c.search.again()
			for _, p := range packets {
				tr, _ := c.currentTransport()
				c.sendAs(id, tr, p, tr.addr)
			}
			continue
		default:
		}
		held := c.held()
		if wasHeld && held == nil {
			c.sortQueue(outgoing)
		}
		wasHeld = held != nil
		// Prioritize sending an actual data packet from outgoing. Only
		// consider a poll when outgoing is empty.
		select {
		case <-closed:
			return
		case p = <-c.urgent:
		default:
			if held != nil {
				select {
				case <-closed:
					return
				case p = <-c.urgent:
				case <-held:
					continue
				}
			}
		}
		// Acknowledgements go when nothing else waits: until then, more can join them. If there is something else, few of them go before it.
		var acks *ackList
		if live := c.live.Load(); live != nil {
			acks = &live.acks
		}
		onlyAcks := false
		if p == nil && acks.isDue(others) {
			p = acks.join(nil)
			onlyAcks = true
		}
		if p == nil {
			select {
			case <-closed:
				return
			case p = <-outgoing:
				if !c.leaves(p, len(outgoing)) {
					continue
				}
			default:
				p = acks.join(nil)
				onlyAcks = p != nil
			}
		}
		if p == nil && !acks.poll() {
			select {
			case <-closed:
				return
			case p = <-c.urgent:
			case p = <-outgoing:
				if !c.leaves(p, len(outgoing)) {
					continue
				}
			case <-searchAgain:
				c.search.wakeUp() // for the select above
				continue
			case <-c.acksWait:
				continue
			case <-c.pollChan:
			case <-pollTimer.C:
				pollTimerExpired = true
			}
		}

		if c.isLeft(p) {
			continue
		}

		if len(p) > 0 && !onlyAcks {
			p = acks.join(p)
		}
		if others++; onlyAcks {
			others = 0
		}
		if len(p) > 0 {
			// A data-carrying packet displaces one pending poll
			// opportunity, if any.
			select {
			case <-c.pollChan:
			default:
			}
		}

		if pollTimerExpired {
			// We're polling because it's been a while since we last
			// polled. Increase the poll delay.
			pollDelay = time.Duration(float64(pollDelay) * pollDelayMultiplier)
			if pollDelay > maxPollDelay {
				pollDelay = maxPollDelay
			}
		} else {
			// We're sending an actual data packet, or we're polling
			// in response to a received packet. Reset the poll
			// delay to initial.
			if !pollTimer.Stop() {
				<-pollTimer.C
			}
			pollDelay = initPollDelay
		}
		if live := c.live.Load(); live != nil && live.isFetching() {
			pollDelay = fetchPause
		}
		pollTimer.Reset(pollDelay)

		c.filler = c.fillers.use(p)
		if c.search != nil {
			id, other := c.search.next(p)
			c.clientID = id
			if other != "" {
				tr, _ := c.currentTransport()
				c.sendAs(other, tr, p, tr.addr)
			}
		}

		// Unlike in the server, in the client we assume that because
		// the data capacity of queries is so limited, it's not worth
		// trying to send more than one packet per query.
		c.rateLimiter.Load().wait(closed)
		select {
		case <-closed:
			return
		default:
		}
		tr, replaced := c.currentTransport()
		err := c.send(tr, p, tr.addr)
		if err != nil {
			if !isNetworkError(err) {
				c.failed(tr, "cannot send to the resolver", err)
				select { // the end, unless there is another transport
				case <-closed:
					return
				case <-replaced:
				}
				continue
			}
			c.forgedStats.pathStats().failed(err)
			if time.Since(lastWarning) >= networkErrorWarnInterval {
				log.Warnf("send: %v", err)
				lastWarning = time.Now()
			}
		}
	}
}
