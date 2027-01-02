package client

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync/atomic"
	"time"

	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/kcpcheck"
	"github.com/net2share/vaydns/turbotunnel"
)

// sameServer finds out whether all domains of a manyConn lead to the same server. If not, a part of the packets of the session would get lost,
// and another server would even confirm those at the beginning: it takes them for a session of its own, with the same number.
//
//   - The first packets of a session go through one domain only, home. The others get only polls, which begin nothing at a server. If one of these
//     brings a packet of the session, its server has the session, and the domain gets the next packets as well. If another domain has to
//     take over, that is for a new session with another number. So no two servers ever have one with the same number.
//   - After that, another server says that it does not have the session when it gets a packet of it, at the latest in its answer to the next
//     query. So the first copies of packets that other pairs of a resolver and a domain get, to see how good these are, also show this. Before
//     that, a pair gets nothing else. The answers of a wrong server do not reach the session.
//   - One that is no server of ours never says anything, such as one for dnstt. So after that, a pair is used, and there are two kinds of proof that
//     it is right, again and again: one of its answers has a packet of the session, or the server has got a segment that went only through this
//     pair. If both are missing for long, while the others have them, it leads to another server.
//   - A domain can also lead to another server later. That counts only if the session goes on through another pair after it: a server that was
//     started again does not have the session either.
type sameServer struct {
	several atomic.Bool // whether there is more than one domain
	conv    uint32      // of the session, or 0 before the first one
	home    *suffix     // nil before the first packet

	// Until the server has answered the handshake.
	another    func()    // ends the handshake, for another one through next; or nil
	movesUntil time.Time // after that, it does not
	next       *suffix   // the next home
	moves      int       // how often home has changed since the last session
	opened     time.Time // when home got the first packet
	further    time.Time // when its server has last confirmed more of the handshake, or opened

	begun   time.Time // when the server has shown first that it has the beginning of the session
	una     uint32    // how many segments the server has
	carried [256]carrier
}

// carrier says through which pair a segment has gone.
type carrier struct {
	sn         uint32
	w          *way
	isAnswered bool   // whether the query with it was answered before it went through others
	isShared   bool   // whether it has gone through others as well
	isThere    bool   // whether the server of the session has it
	answered   []*way // all pairs that have answered a query with it
}

const (
	// otherKeyTime is for how long at least a server may send answers without getting further with the handshake. One with another key confirms
	// it, but never answers it, and the answers of one for dnstt have nothing to do with it.
	otherKeyTime = 3 * time.Second
	// homeTime is how long home has at least for its first answer, after one has come through another domain. That one can lead to a wrong server
	// that is much nearer, and then the handshake through it would cost otherKeyTime.
	homeTime = 300 * time.Millisecond
	// shortestTry is the time that a handshake through another domain needs at least. One that begins later is cut off before the first answer, and then
	// the error would say that nobody answers.
	shortestTry = time.Second
	// wordTime is for how long the session does not hear from a pair without a proof that its server does not have the session, as long as another
	// pair has one. After a silence, a wrong server that is near answers long before the right one.
	wordTime = 10 * time.Second
	// otherServerRest is the first rest of a pair that leads to another server.
	otherServerRest = 10 * time.Second
	// A pair leads to another server if it has answered so many queries whose segments the server of the session got only after they went through
	// others as well, and if it is less likely than accident that all packets of the session since the last proof came through the others only
	// by accident. One of the two is not enough: the answer that confirms a segment can get lost, and in a tunnel with little to do, one pair
	// can get all the packets, and another one all the polls. The share of a pair of all answers is measured over about partUnit of them.
	manyTries = 10
	accident  = 1e-12
	partUnit  = 32
	// After a rest, such a pair gets up to so many queries, one after the other, that others get as well. In an upload, only about one of ten
	// answers of the right server has a packet of the session.
	manyLooks = 30
)

// whichServer is what is known about the server behind a pair.
type whichServer int

const (
	unknownServer whichServer = iota
	// probableServer is for one that did not say that it does not have the session, although it has got a packet of it. There is no proof yet.
	probableServer
	ourServer
	// suspectServer is for one that does not have the session, but nobody else has it since then either.
	suspectServer
	otherServer
)

// serverSign is what an answer says about its server.
type serverSign int

const (
	noSign serverSign = iota
	hasSession
	// beginsSession is for a packet of the session from a server that has nothing of it yet. Only home gets the first packets, so elsewhere it is
	// a server before v0.3.0 that takes a later one for the beginning.
	beginsSession
	lostSession
)

// serverNews is what there is in an answer about the session.
type serverNews struct {
	sign serverSign
	una  uint32   // how many segments the server has without a gap
	acks []uint32 // others that it has
}

// packetInfo is what a manyConn knows about the packet in a query.
type packetInfo struct {
	hasData bool     // whether the server has to acknowledge something, so that it does not hold the query
	conv    uint32   // the number of the session, or 0 if there is no packet of it
	una     uint32   // 0 as long as the client has nothing from the server
	numbers []uint32 // of its segments with data, if there are several domains

	isQuestion bool // whether it only asks if anybody answers again, see liveness.holdBack
}

// usualPacket is for questions about most queries.
var usualPacket = packetInfo{hasData: true, conv: 1, una: 1}

// isFirst returns whether any server would take the packet for the beginning of a new session.
func (p packetInfo) isFirst() bool { return p.conv != 0 && p.una == 0 }

// infoOf returns what there is to know about p, which is empty for a poll.
func (c *DNSPacketConn) infoOf(p []byte) (info packetInfo) {
	info.isQuestion = c.held() != nil
	if !kcpcheck.Valid(p) {
		return info
	}
	last := lastSegment(p, kcp.IKCP_CMD_PUSH)
	info.hasData = last != nil
	// Packets of an earlier session can still be in the queue.
	if live := c.live.Load(); live != nil && live.conv.Load() == binary.LittleEndian.Uint32(p) {
		info.conv, info.una = live.conv.Load(), binary.LittleEndian.Uint32(p[16:])
		if c.domains != nil {
			for seg := range segments(p) {
				if seg[4] == kcp.IKCP_CMD_PUSH {
					info.numbers = append(info.numbers, binary.LittleEndian.Uint32(seg[12:]))
				}
			}
		}
	}
	return info
}

// leaveHandshake is for a handshake that is given up for one through another domain. Its packets may have reached a server, which then has a session
// that nobody uses. With the same ClientID, it would send the packets of both in its answers, and repeat them again and again. So the next
// handshake gets another one.
func (c *DNSPacketConn) leaveHandshake() {
	if live := c.live.Load(); live != nil {
		c.givenUp.Store(live.conv.Load())
	}
}

// isLeft returns whether p is from a handshake that is given up: it must not go out with the next ClientID. Only sendLoop calls it, for each packet.
func (c *DNSPacketConn) isLeft(p []byte) bool {
	if conv := c.givenUp.Swap(0); conv != 0 {
		c.left, c.clientID = append(c.left, conv), turbotunnel.NewClientID(c.clientID.Len())
		if c.search != nil {
			c.search.renew()
		}
	}
	return len(p) >= 4 && slices.Contains(c.left, binary.LittleEndian.Uint32(p))
}

// news returns what an answer says about its server.
func (c *DNSPacketConn) news(resp *dns.Message) (news serverNews) {
	live := c.live.Load()
	if live == nil {
		return news
	}
	payload, err := tunnelPayload(resp, domainOf(resp, c.domain, c.domains), c.rrType)
	if err != nil {
		return news
	}
	conv := live.conv.Load()
	for r := bytes.NewReader(payload); ; {
		p, err := nextPacket(r)
		switch {
		case err != nil:
			return news
		case len(p) < 4 || binary.LittleEndian.Uint32(p) != conv:
		case kcpcheck.Valid(p):
			if news.una = max(news.una, binary.LittleEndian.Uint32(p[16:])); news.una > 0 {
				news.sign = hasSession
			} else if news.sign != hasSession {
				news.sign = beginsSession
			}
			for seg := range segments(p) {
				if seg[4] == kcp.IKCP_CMD_ACK {
					news.acks = append(news.acks, binary.LittleEndian.Uint32(seg[12:]))
				}
			}
		case len(p) == 4 && news.sign == noSign: // see docs/protocol.md
			news.sign = lostSession
		}
	}
}

// compares returns whether there is anything to find out.
func (c *manyConn) compares() bool { return len(c.domains) > 1 && c.conv != 0 }

// isTrusted returns whether w can get any query of the session.
func (w *way) isTrusted() bool {
	c := w.many
	return c == nil || !c.compares() || w.server == ourServer || w.server == probableServer || w.server == unknownServer && w.domain == c.home && !c.hasProof()
}

// hasProof returns whether any pair is known to lead to the server of the session. Until then, home has to do without, but not later: its server
// can be one that says nothing, while the session goes on through the others.
func (c *manyConn) hasProof() bool {
	return slices.ContainsFunc(c.ways, func(w *way) bool { return w.server == ourServer })
}

// answersSince returns whether an answer has come through a domain since the handshake began.
func (c *manyConn) answersSince(d *suffix) bool {
	return slices.ContainsFunc(c.ways, func(w *way) bool { return w.domain == d && w.isOpen() && w.answered.After(c.opened) })
}

// mark sets may for a query with this packet.
func (c *manyConn) mark(packet packetInfo) {
	compares := c.compares()
	// The server of home has the answer to the handshake, and needs queries to send it. So as long as home works, the polls go there, also if
	// another domain is nearer: that one can lead to another server. See mayPoll for the others.
	homeAnswers := compares && !c.opened.IsZero() && c.home != nil && c.answersSince(c.home)
	hasTrusted := compares && slices.ContainsFunc(c.ways, func(w *way) bool { return w.isTrusted() && w.isOpen() })
	for _, w := range c.ways {
		switch {
		case !compares:
			w.may = true
		case packet.isFirst():
			w.may = w.domain == c.home || w.server == ourServer
		case packet.conv == 0 && !c.opened.IsZero():
			w.may = w.domain == c.home || !homeAnswers && w.server != otherServer
		default:
			w.may = w.isTrusted() || !hasTrusted && w.server != otherServer
		}
	}
	if compares {
		c.avoid(packet)
	}
}

// avoid is for a packet that KCP sends again although pairs have answered a query with a segment of it. Maybe their server is another one. It answers
// at once, so that they always seem to have the least to do, and would get the segment again and again.
func (c *manyConn) avoid(packet packetInfo) {
	hasAnswered := func(w *way) bool {
		return slices.ContainsFunc(packet.numbers, func(sn uint32) bool {
			slot := c.slotOf(sn)
			return slot != nil && !slot.isThere && slices.Contains(slot.answered, w)
		})
	}
	if slices.ContainsFunc(c.ways, func(w *way) bool { return w.may && w.isOpen() && !hasAnswered(w) }) {
		for _, w := range c.ways {
			w.may = w.may && !hasAnswered(w)
		}
	}
}

// follow notes that there is a query with this packet, maybe the first one of a session. The caller holds mu.
func (c *manyConn) follow(packet packetInfo, now time.Time) {
	conv := packet.conv
	if conv == 0 && c.conv == 0 { // the first query of a new connection during a session can be a poll
		conv = c.lastConv()
	}
	if conv == 0 {
		return
	}
	if conv != c.conv {
		c.conv, c.home, c.opened = conv, nil, time.Time{}
		for _, w := range c.ways {
			if w.server == otherServer {
				w.resting, w.rest = false, 0
			}
			w.server, w.lostSent, w.saidLost, w.packetAt, w.part, w.byOthers, w.tries = unknownServer, time.Time{}, false, time.Time{}, 0, 1, 0 // another server can be the right one now
		}
		c.una, c.carried, c.begun = 0, [256]carrier{}, time.Time{}
		c.takeOver()
	}
	if packet.conv == 0 {
		return
	}
	if packet.isFirst() {
		if c.home == nil {
			c.home, c.next = c.bestHome(now), nil
			if !slices.ContainsFunc(c.ways, func(w *way) bool { return w.domain == c.home && !w.resting }) {
				for _, w := range c.ways { // else it gets nothing
					if w.domain == c.home {
						w.resting, w.rest = false, 0
					}
				}
			}
		}
		if c.opened.IsZero() {
			c.opened, c.further = now, now
		}
		return
	}
	if c.home != nil && !c.opened.IsZero() {
		delete(c.memory.inVain, c.home.key)
	}
	c.moves, c.opened = 0, time.Time{} // the server has answered
	switch {
	case c.home != nil:
	case slices.Contains(c.domains, c.from): // the session has begun with it, without a list
		c.home = c.from
	case !slices.ContainsFunc(c.ways, func(w *way) bool { return w.server == ourServer }) && len(c.domains) > 0:
		c.home = c.domains[0]
	}
}

// lastConv returns the number of the session that the last connection to the resolvers was for, or 0.
func (c *manyConn) lastConv() (conv uint32) {
	if len(c.domains) < 2 {
		return 0
	}
	for _, last := range c.memory.conns {
		if last != c && last.conv != 0 {
			conv = last.conv
		}
	}
	return conv
}

// isSameResolver returns whether e of c and other of the connection d are for the same resolver. Their records can differ: Reset makes new ones. Those
// with Open have no address, so it is their place in the list that counts.
func (c *manyConn) isSameResolver(e *entry, d *manyConn, other *entry) bool {
	if e.resolver.Open != nil || other.resolver.Open != nil {
		return e.resolver.Open != nil && other.resolver.Open != nil && len(c.entries) == len(d.entries) && slices.Index(c.entries, e) == slices.Index(d.entries, other)
	}
	return e.resolver.key("") == other.resolver.key("")
}

// takeOver is for a new connection to the resolvers during a session, for example in a silence or after Reset: the last one knows which pairs lead to
// the server. Those that lead to another one are asked again at once, up to manyLooks times, because that can have changed. But until there is a proof, their answers
// are not for the session: if only the right ones are silent, it would take a wrong one for a sign of life, or for a server that was started again.
// Two answers without a word are no proof here, whatever the server has said before.
func (c *manyConn) takeOver() {
	for _, w := range c.ways {
		var known *way // what the newest connection says that knows it
		for _, last := range c.memory.conns {
			if last == c || last.conv != c.conv {
				continue
			}
			for _, old := range last.ways {
				if last.isSameResolver(old.entry, c, w.entry) && old.domain.key == w.domain.key && (old.server == ourServer || old.server == otherServer) {
					known = old
				}
			}
			if last.home != nil && w.domain.key == last.home.key {
				c.home = w.domain
			}
		}
		switch {
		case known == nil:
		case known.server == ourServer:
			w.server = ourServer
		default:
			w.server, w.saidLost, w.resting, w.rest, w.isLeftOut = otherServer, false, true, 0, true
		}
	}
}

// mayPoll returns whether w gets a poll in the handshake beside a query that it must not get, to show whether answers come through it.
func (c *manyConn) mayPoll(w *way, now time.Time) bool {
	if w.resting {
		return c.mayLook(w, 0, false, now)
	}
	return w.isOpen() && len(w.waiting) == 0 && !w.answered.After(c.opened)
}

// answersNow returns whether answers come through a domain at the moment, as far as is known.
func (c *manyConn) answersNow(d *suffix, now time.Time) bool {
	return slices.ContainsFunc(c.ways, func(w *way) bool { return w.domain == d && w.isOpen() && w.rtt > 0 && !w.isSilent(now) })
}

// bestHome returns the domain for the beginning of a session: the first one of the list that works, or else the first one that may work.
func (c *manyConn) bestHome(now time.Time) *suffix {
	if c.next != nil && slices.Contains(c.domains, c.next) {
		return c.next
	}
	if len(c.domains) == 0 { // SetDomains has left only longer ones, and the tunnel is about to connect again
		return nil
	}
	least := math.MaxInt
	for _, d := range c.domains {
		least = min(least, c.memory.inVain[d.key])
	}
	rank := func(d *suffix) int {
		n := 0
		if !c.answersNow(d, now) {
			n++
			if !slices.ContainsFunc(c.ways, func(w *way) bool { return w.domain == d && !w.resting }) {
				n += 2
			}
		}
		if c.memory.inVain[d.key] > least { // one that does not answer now is the better choice
			n += 4
		}
		return n
	}
	return slices.MinFunc(c.domains, func(a, b *suffix) int { return rank(a) - rank(b) })
}

// handshakeDue returns when to give the handshake up for one through next, or zero if there is no reason for it so far.
//
// If no answer comes through home, but one through another domain, it is after about twice the time that this has taken, but at least homeTime, or at
// once if there are errors through home. Each time, it is twice as long as the last one. If answers come, but the handshake gets no further, see otherKeyTime: then it goes
// through the other domains that work, one after the other, and around again. With heavy losses, the right server looks like one with another key,
// too. So a domain with which this has happened less often gets twice the time. While nothing
// comes through any domain, the time stands still: after an outage, all of them work again at the same moment. So it begins only when home has got a
// query as well since the one that was answered through the other domain.
func (c *manyConn) handshakeDue() (next *suffix, due time.Time) {
	if c.another == nil || c.home == nil || !c.compares() || c.opened.IsZero() || time.Now().After(c.movesUntil) {
		return nil, due
	}
	var slowest time.Duration // through home
	further := c.further
	answers, fails := false, false
	for _, w := range c.ways {
		if w.domain == c.home {
			if w.answered.After(c.opened) {
				answers, further = true, later(further, w.heard)
			}
			fails = fails || w.silent > 0 && w.condition.reason() != ErrNoAnswer
			slowest = max(slowest, w.patience())
		}
	}
	inVain := c.memory.inVain
	stay := func(next *suffix) time.Duration {
		if inVain[c.home.key] < inVain[next.key] {
			return 2 * max(otherKeyTime, 4*slowest)
		}
		return max(otherKeyTime, 4*slowest)
	}
	if answers {
		at := slices.Index(c.domains, c.home)
		for i := range c.domains {
			d := c.domains[(at+1+i)%len(c.domains)]
			if d != c.home && c.answersSince(d) && (next == nil || inVain[d.key] < inVain[next.key]) {
				next = d
			}
		}
		if next == nil {
			return nil, due
		}
		return next, further.Add(stay(next))
	}
	for _, d := range c.domains {
		for _, w := range c.ways {
			if w.domain != d || d == c.home || !w.answered.After(c.opened) {
				continue
			}
			var at time.Time
			switch {
			case fails && !w.heard.After(c.opened):
				at = w.answered
			case w.tried.IsZero():
				continue
			default:
				at = w.tried.Add(max(2*w.rtt+jitter, homeTime) << min(c.moves, 6))
				if inVain[c.home.key] < inVain[d.key] {
					at = later(at, c.opened.Add(stay(d)))
				}
			}
			if due.IsZero() || at.Before(due) {
				next, due = d, at
			}
		}
	}
	return next, due
}

// hears notes the first answer of this handshake through w, to a query that was sent at that time.
func (c *manyConn) hears(w *way, sent time.Time) {
	w.heard, w.tried = sent, time.Time{}
	for _, other := range c.ways {
		if other.domain != c.home {
			continue
		}
		for _, a := range slices.Concat(other.late, other.waiting) {
			if !a.sent.Before(sent) && (w.tried.IsZero() || a.sent.Before(w.tried)) {
				w.tried = a.sent
			}
		}
	}
}

// triesHome notes that w gets a query now.
func (c *manyConn) triesHome(w *way, now time.Time) {
	if w.domain != c.home || c.opened.IsZero() {
		return
	}
	for _, other := range c.ways {
		if other.tried.IsZero() {
			other.tried = now
		}
	}
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// watchHandshake gives a handshake up if it is time for that. The caller holds mu.
func (c *manyConn) watchHandshake(now time.Time) {
	next, due := c.handshakeDue()
	if next == nil || due.After(now) {
		return
	}
	if slices.ContainsFunc(c.ways, func(w *way) bool { return w.domain == c.home && w.answered.After(c.opened) }) {
		c.failsInVain()
		c.say(logger.Infof, "no handshake through the domain %s yet, although answers come; trying %s (normal if the network loses a lot; if it happens often, check that all domains lead to the same server)", c.home.key, next.key)
	}
	c.next, c.opened = next, time.Time{}
	c.moves++
	c.another()
	c.another = nil
}

// homeIsGone is for SetDomains without the domain of the handshake or of the session. In a handshake, its server can have the beginning of the session, and
// no other one may get that as well. So home stays what it is, which means that nobody gets these packets any more, and a new handshake begins.
func (c *manyConn) homeIsGone() {
	if c.another == nil || c.opened.IsZero() {
		c.home = nil // see follow
		return
	}
	c.next, c.opened = nil, time.Time{}
	c.another()
	c.another = nil
}

// timeOver is for an attempt to connect that has ended because its time was over. With a short HandshakeTimeout or on a slow path, that can be before
// watchHandshake gives the handshake up. If another domain works, the next attempt has to begin with that one, or it could go on like this for ever.
func (c *manyConn) timeOver() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.compares() && c.home != nil && !c.opened.IsZero() && slices.ContainsFunc(c.domains, func(d *suffix) bool { return d != c.home && c.answersSince(d) }) {
		c.failsInVain()
	}
}

// failsInVain counts that a handshake through home got no further.
func (c *manyConn) failsInVain() {
	if c.memory.inVain == nil {
		c.memory.inVain = make(map[string]int)
	}
	c.memory.inVain[c.home.key]++
}

// onAnother sets what ends the handshake, until that time.
func (c *manyConn) onAnother(f func(), until time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.another, c.movesUntil = f, until
}

// slotOf returns what is known about a segment, or nil.
func (c *manyConn) slotOf(sn uint32) *carrier {
	if slot := &c.carried[sn%uint32(len(c.carried))]; slot.w != nil && slot.sn == sn {
		return slot
	}
	return nil
}

// carries notes that the segments of a packet go through w.
func (c *manyConn) carries(w *way, packet packetInfo) {
	if !c.compares() || packet.conv != c.conv {
		return
	}
	for _, sn := range packet.numbers {
		if slot := c.slotOf(sn); slot == nil {
			c.carried[sn%uint32(len(c.carried))] = carrier{sn: sn, w: w}
		} else if slot.w != w {
			slot.isShared = true
		}
	}
}

// has notes which segments the server of the session has. If the first one that it does not have gets lost several times, that can take long, so
// the acks count as well.
func (c *manyConn) has(news serverNews) {
	for ; c.una < news.una; c.una++ {
		c.isThere(c.una)
	}
	for _, sn := range news.acks {
		c.isThere(sn)
	}
}

// isThere is for a segment that the server of the session has. If it has gone through only one pair, that is a proof for this one.
func (c *manyConn) isThere(sn uint32) {
	slot := c.slotOf(sn)
	if slot == nil || slot.isThere {
		return
	}
	slot.isThere = true
	switch {
	case slot.w.server != probableServer && slot.w.server != ourServer:
	case !slot.isShared:
		slot.w.prove()
	case slot.isAnswered:
		slot.w.tries++
	}
}

// isAnswered notes that an answer to a has come.
func (c *manyConn) isAnswered(a *ask) {
	if a.packet.conv != c.conv {
		return
	}
	for _, sn := range a.packet.numbers {
		if slot := c.slotOf(sn); slot != nil {
			slot.isAnswered = slot.isAnswered || slot.w == a.w && !slot.isShared
			if !slices.Contains(slot.answered, a.w) {
				slot.answered = append(slot.answered, a.w)
			}
		}
	}
}

// prove is for a proof that w leads to the server of the session.
func (w *way) prove() {
	w.server, w.lostSent, w.saidLost, w.byOthers, w.tries = ourServer, time.Time{}, false, 1, 0
}

// compareParts is for an answer through w, with a packet of the session or without one.
func (c *manyConn) compareParts(w *way, hasPacket bool, now time.Time) {
	for _, other := range c.ways {
		if other.server != probableServer && other.server != ourServer {
			continue
		}
		part := 0.0
		if other == w {
			part = 1
		}
		other.part += (part - other.part) / partUnit
		if hasPacket && other != w {
			if other.byOthers *= 1 - other.part; other.byOthers < accident && other.tries >= manyTries {
				c.leave(other, now)
			}
		}
	}
}

// isFromServer notes what the answer to a says about its server, and returns whether it can be that of the session. The caller holds mu.
func (c *manyConn) isFromServer(a *ask, news serverNews, now time.Time) bool {
	w, sign := a.w, news.sign
	if !c.compares() {
		return true
	}
	c.isAnswered(a)
	if !w.answered.After(c.opened) {
		c.hears(w, later(c.opened, a.sent))
	}
	if sign == hasSession && c.begun.IsZero() {
		c.begun = now
	}
	switch {
	case sign == beginsSession && c.opened.IsZero() && (c.begun.IsZero() || !a.firstSent().After(c.begun)):
		// The first packets have overtaken each other, and the right server has confirmed a later one before it had the beginning. That answer is late,
		// and says nothing. But it can also be from a server before v0.3.0, so the session does not get it.
		return false
	case sign == hasSession || sign == beginsSession && !c.opened.IsZero(): // during the handshake, only the server behind home can have one
		if !a.sent.Before(w.lostSent) { // else it can be from the server that w has led to before
			c.isBack(w)
			w.prove()
		}
		if news.una > c.una {
			c.further = now
		}
		c.has(news)
		c.compareParts(w, true, now)
		if w.domain != c.home && c.opened.IsZero() { // during the handshake, the server of both can be one with another key
			delete(c.memory.inVain, w.domain.key)
		}
		for _, other := range c.ways { // the session goes on, so these have another server
			if other.server == suspectServer && a.firstSent().After(other.lostSent) {
				c.leave(other, now)
			}
		}
		return true
	case sign == noSign:
		c.compareParts(w, false, now)
		switch {
		case w.server == otherServer:
			if a.packet.conv != c.conv || a.sent.Before(w.lostSent) {
				break
			}
			if w.saidLost && w.tries > 0 { // it does not say so any more
				c.isBack(w)
				w.server, w.tries = probableServer, 0
			} else {
				c.looked(w, now)
			}
		case w.server != unknownServer || w.domain == c.home && !c.hasProof():
		case w.packetAt.IsZero() && a.packet.conv == c.conv:
			w.packetAt = now
		case !w.packetAt.IsZero() && a.sent.After(w.packetAt):
			w.server = probableServer
		}
		return w.server != otherServer
	case w.server == otherServer:
		if a.sent.After(w.lostSent) { // else it was under way when the pair was left
			c.leave(w, now)
		}
	case w.server != suspectServer:
		w.hadProof = w.server == ourServer
		w.server, w.lostSent, w.saidLost = suspectServer, a.sent, true
	}
	if sign == lostSession && !w.hadProof && c.hasProof() && now.Sub(w.lostSent) < wordTime {
		return false // if the right server was started again, the others say so as well
	}
	return w.server != otherServer && sign != beginsSession
}

// isUseful is isFromServer for an answer to a query that is not known any more: it is late, or there was one already, because the query has gone out twice
// through this pair, or because the resolver repeats its answers. It is no evidence, but it must not get to the session if it is from another server.
func (c *manyConn) isUseful(e *entry, p []byte, news serverNews) bool {
	switch {
	case !c.compares(), news.sign == hasSession:
		return true
	case news.sign == lostSession, news.sign == beginsSession && c.opened.IsZero(): // the server says it again
		return false
	}
	var name []byte // without the root, or nil if the resolver leaves the question out
	if p[4]|p[5] != 0 {
		end := 12
		for end < len(p) && p[end] != 0 {
			end += 1 + int(p[end])
		}
		name = p[12:min(end, len(p))]
	}
	return !slices.ContainsFunc(e.ways, func(w *way) bool {
		at := len(name) - len(w.domain.wire)
		return w.server == otherServer && (name == nil || at >= 0 && bytes.EqualFold(name[at:], w.domain.wire))
	})
}

// looked is for a query to a pair with another server that has shown nothing new, or that got lost. One alone does not show much, so the next one
// follows at once.
func (c *manyConn) looked(w *way, now time.Time) {
	if w.tries++; w.tries >= manyLooks {
		c.leave(w, now)
	} else {
		w.asked = w.asked.Add(-w.rest)
	}
}

// firstSent returns when the query has gone out first, maybe through another resolver. The server repeats its answer to a question that it has seen in the
// last seconds, so what an answer says about the session can be as old as that.
func (q *dnsQuery) firstSent() time.Time { return q.asked[0].sent }

// isBack is for a pair that leads to the right server, maybe again. Then gotAnswer ends its rest.
func (c *manyConn) isBack(w *way) {
	if w.server == otherServer {
		w.saidLost = false
		c.say(logger.Infof, "resolver %s leads to the server of the session again", w.label())
	}
}

// leave is for a pair that leads to another server.
func (c *manyConn) leave(w *way, now time.Time) {
	if w.server != otherServer {
		w.server, w.rest = otherServer, 0
		why := fmt.Sprintf("%d queries were answered, but their data did not arrive, and nothing of the session came", w.tries)
		if w.saidLost {
			why = "the server says that it does not have the session"
		}
		c.say(logger.Debugf, "resolver %s is left out: %s", w.label(), why)
		c.say(logger.Warnf, "the domain %s leads to another server than the others (resolver %s); not using it (behind a DNS router, each tunnel is a server of its own)", w.domain.key, w.name)
	}
	w.resting, w.rest, w.asked, w.lostSent = true, min(max(2*w.rest, otherServerRest), maxRest), now, now
	w.isLeftOut = true
	w.packetAt, w.part, w.byOthers, w.tries = time.Time{}, 0, 1, 0
}

// errAnotherDomain ends a handshake for one through another domain.
var errAnotherDomain = errors.New("trying the handshake through another domain")
