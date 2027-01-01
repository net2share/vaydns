package client

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/kcp-go/v5"
)

const (
	// A segment that the server does not acknowledge must be this old, and it must be this
	// unlikely that all attempts got lost by chance. That is calculated as if each query got
	// lost with the same chance, whatever happens to the others. On bad paths, this is not so,
	// and sessions that could go on end more often than that: in a model, up to 1 of 2000
	// segments did that when half of the queries got lost, and up to 1 of 50 with 70 %.
	stuckTime   = 8 * time.Second
	stuckChance = 1e-6
	// repeatInterval is after which time the client sends it again if KCP does not, on average.
	// After an upload, KCP can take 10 seconds for each attempt. See repeatDelay.
	repeatInterval = time.Second
	// leastLoss is the share of lost attempts to expect at least, also if all other queries are
	// answered.
	leastLoss = 0.2
	// The client does not see how often the server has sent a segment. So one that does not
	// arrive must be older: missingFactor times the timeout after which KCP repeats a segment,
	// which is enough for about 8 attempts, and slowFactor times as late as the slowest other.
	// Without the latter, twice as many sessions ended in simulations with half of the queries
	// lost, although the segment still arrived.
	missingTime   = 20 * time.Second
	missingFactor = 40
	slowFactor    = 5
	// stuckInterval is the shortest time between two sessions that end because they are stuck.
	stuckInterval = 30 * time.Second
	// outagePause is how long a pause without any packet is an outage. What was sent in it says nothing. But with heavy losses, there are such
	// pauses as well, so what was counted before stays.
	outagePause = 5 * time.Second
)

var errStuck = errors.New("a packet does not get through, although others do")

// queryCount counts the queries, and the answers of the server.
type queryCount struct{ sent, answered atomic.Int64 }

// stuck finds out whether a session can never go on.
//
// KCP sends a segment that gets lost again, and what comes after it has to wait. But something
// on the way may drop this segment each time, for example a filter that does not like its bytes.
// Then nothing works any more, and nobody notices, because everything else arrives. In a new
// session, the same data has other bytes, because it has new keys.
//
// On a slow or lossy path, a segment can also take long. But then other queries are not answered
// either, or there were only a few attempts.
type stuck struct {
	queries *queryCount
	last    *atomic.Pointer[time.Time] // when a session of the tunnel has ended as stuck, or nil

	mu       sync.Mutex
	previous time.Time // when a packet arrived last
	delay    serverDelay

	// The first segment that the server has not acknowledged.
	number             uint32
	attempts           int
	first, lastAttempt time.Time // when the first and the last of them were
	segment            []byte
	sent, answered     int64         // of queries, before that
	pause              time.Duration // the longest time without any packet since then, except for outages
	before             counted       // when the last packet arrived

	// The first segment of the server that has not arrived.
	next         uint32
	window       uint16    // how many more we have room for
	hasArrived   bool      // but nobody takes the data before it, so KCP does not go on
	since        time.Time // when a later one arrived first, or zero
	latest       uint32    // the highest number so far
	latestAt     time.Time
	slowest      time.Duration // how much later than that another one arrived
	missingPause time.Duration // like pause
}

// counted is what stuck.skip needs.
type counted struct {
	attempts       int
	sent, answered int64 // of queries, since the start
}

// progress is up to which segment the server has everything of us, and we of the server.
type progress struct {
	sent, got uint32
	isLate    bool // whether the last packet of the server had waited there for long, see returns.add
}

func (s *stuck) progress() progress {
	s.mu.Lock()
	defer s.mu.Unlock()
	return progress{s.number, s.next, s.delay.Duration >= outagePause}
}

// serverDelay is for how long the last packet of the server has waited in its queue. During a
// download, hundreds of packets can wait there, and on a path that lets only a few answers
// through, each waits for up to a minute. What a packet acknowledges is as old as that.
type serverDelay struct {
	time.Duration
	at          time.Time     // when the last packet with data arrived
	clock       uint32        // of the server in it, in ms
	late, least time.Duration // how much later packets arrive than their clocks say, compared to the first one
}

func (d *serverDelay) update(p []byte, now time.Time) {
	data := lastSegment(p, kcp.IKCP_CMD_PUSH)
	if data == nil {
		return
	}
	clock := binary.LittleEndian.Uint32(data[8:])
	if !d.at.IsZero() {
		passed := now.Sub(d.at)
		const drift = 5000 // the clock of the server may be slower by one part in so many
		d.late += passed - passed/drift - time.Duration(int32(clock-d.clock))*time.Millisecond
	}
	d.at, d.clock, d.least = now, clock, min(d.least, d.late)
	d.Duration = d.late - d.least
}

// send is called for each packet of KCP. If it has our first segment for the second time, so that
// this may be lost, it returns true and the number.
func (s *stuck) send(p []byte, now time.Time) (number uint32, again bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.window = binary.LittleEndian.Uint16(p[6:])
	// Never back: while repeat sends a packet, KCP may send a newer one.
	if next := binary.LittleEndian.Uint32(p[kcp.IKCP_SN_OFFSET+4:]); int32(next-s.next) > 0 {
		s.next, s.hasArrived, s.since = next, false, time.Time{}
	}
	for seg := range segments(p) {
		if seg[4] != kcp.IKCP_CMD_PUSH || binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:]) != s.number {
			continue
		}
		s.lastAttempt, s.segment = now, append(s.segment[:0], seg...)
		if s.attempts++; s.attempts == 1 {
			s.first, s.pause = now, 0
			s.sent, s.answered = s.queries.sent.Load(), s.queries.answered.Load()
		}
		again = again || s.attempts == 2
	}
	return s.number, again
}

// repeatDelay is the time until the next attempt. It varies, because a resolver with a limit may
// answer only at the start of each second. With the same time between all attempts, it could drop
// each of them, although it answers others.
func repeatDelay() time.Duration { return repeatInterval/2 + rand.N(repeatInterval) }

// repeat returns whether the segment is still the first one that the server has not
// acknowledged, and it itself if nobody has sent it lately.
func (s *stuck) repeat(number uint32, now time.Time) (p []byte, isFirst bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if number != s.number || s.attempts == 0 {
		return nil, false
	}
	passed := now.Sub(s.lastAttempt)
	if passed < repeatInterval/2 {
		return nil, true
	}
	p = bytes.Clone(s.segment)
	// As KCP would send it now. It measures the path with the time in the answer.
	binary.LittleEndian.PutUint16(p[6:], s.window)
	binary.LittleEndian.PutUint32(p[kcp.IKCP_SN_OFFSET+4:], s.next)
	binary.LittleEndian.PutUint32(p[8:], binary.LittleEndian.Uint32(p[8:])+uint32(passed.Milliseconds()))
	return p, true
}

// receive is called for each packet of the server, and returns whether the session is stuck.
// timeout is that of KCP.
func (s *stuck) receive(p []byte, now time.Time, timeout time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if pause := now.Sub(s.previous); pause >= outagePause {
		s.skip(pause, now)
	} else {
		s.pause, s.missingPause = max(s.pause, pause), max(s.missingPause, pause)
	}
	s.previous = now
	defer func() { s.before = counted{s.attempts, s.queries.sent.Load(), s.queries.answered.Load()} }()
	s.delay.update(p, now)
	for seg := range segments(p) {
		number := binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:])
		if acknowledged := binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET+4:]); int32(acknowledged-s.number) > 0 {
			s.number, s.attempts = acknowledged, 0
		}
		switch {
		case seg[4] == kcp.IKCP_CMD_ACK && number == s.number:
			s.attempts = 0 // it is there, but the server has no room for what comes next
		case seg[4] != kcp.IKCP_CMD_PUSH || int32(number-s.next) < 0 || s.hasArrived:
		case number == s.next:
			s.hasArrived, s.since = true, time.Time{}
		case s.since.IsZero():
			s.since, s.latest, s.latestAt, s.slowest, s.missingPause = now, number, now, 0, 0
		case int32(number-s.latest) > 0:
			s.latest, s.latestAt = number, now
		default:
			s.slowest = max(s.slowest, now.Sub(s.latestAt))
		}
	}
	if !s.isRefused(now, timeout) && !s.isMissing(now, timeout) {
		return false
	}
	last := s.last.Load()
	return last == nil || now.Sub(*last) >= stuckInterval
}

// skip is for an outage that ends now: everything goes on as if it had not been there.
func (s *stuck) skip(pause time.Duration, now time.Time) {
	sent, answered := s.queries.sent.Load(), s.queries.answered.Load()
	switch {
	case s.attempts == 0:
	case s.before.attempts == 0: // all were in it, and the server may have got the last one
		s.attempts, s.first, s.pause, s.sent, s.answered = 1, now, 0, sent, answered
	default:
		s.attempts, s.first = s.before.attempts, s.first.Add(pause)
		s.sent += sent - s.before.sent
		s.answered += answered - s.before.answered
	}
	if !s.since.IsZero() {
		s.since, s.latestAt = s.since.Add(pause), s.latestAt.Add(pause)
	}
}

// isRefused returns whether the server never gets our segment. The time of an outage does not
// count, nor do the last attempts, which the server may have got since it sent this packet.
func (s *stuck) isRefused(now time.Time, timeout time.Duration) bool {
	// At most one counts for each repeatInterval: a full uplink loses those together that follow each other closely.
	attempts := min(float64(s.attempts), float64(now.Sub(s.first))/float64(repeatInterval)+1) - float64(timeout+s.delay.Duration)/float64(repeatInterval)
	if attempts <= 0 || now.Sub(s.first)-s.pause-s.delay.Duration < stuckTime {
		return false
	}
	others, answered := s.queries.sent.Load()-s.sent-int64(s.attempts), s.queries.answered.Load()-s.answered
	lost := float64(max(others-answered, 0)+1) / float64(max(others, answered)+2)
	return math.Pow(max(lost, leastLoss), attempts) < stuckChance
}

// isMissing returns whether we never get a segment of the server.
func (s *stuck) isMissing(now time.Time, timeout time.Duration) bool {
	return !s.since.IsZero() && now.Sub(s.since) >= max(missingTime+s.missingPause, missingFactor*timeout, slowFactor*max(s.slowest, s.delay.Duration))
}
