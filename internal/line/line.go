// Package line knows which data of a KCP session waits for a DNS message and which is on its way, so that KCP repeats only what may
// be lost, and does not take more than can leave soon.
//
// KCP repeats a segment when its timeout has passed since it has passed the segment on, and the timeout does not change after that.
// So it repeats segments that still wait in our line, or that have just left it. With few messages per second, that was a third
// of all of them, and the copies made the wait even longer.
package line

import (
	"bytes"
	"encoding/binary"
	"iter"
	"sync"
	"time"

	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/internal/kcpcheck"
)

// maxWaiting is how many full packets may wait before Wait waits. With as many as the window of KCP has, each step of a new
// connection waits for seconds beside an upload when there are few messages per second.
//
// More than none, because the line must not be empty before the next data is there. That does not take a round trip, so the number is
// the same for all paths.
const maxWaiting = 16

// At the server, as much data may wait as has left within lately, or maxWaiting packets if that is more. So with many messages, there is always
// enough for the next ones, and with few, new data does not wait for much longer than that. After an outage, it begins with maxWaiting again.
// What leaves within oneMoment counts together.
//
// Some networks and resolvers let queries through in bunches, for example once a second. A bunch is over in a moment, before new data gets into
// the line, and more queries of it could have taken some. So twice as much as has left in one moment may wait for the next bunch. That way, the
// line grows until it is enough. With steady queries, that is less than one of the other two.
const (
	lately    = 500 * time.Millisecond
	oneMoment = lately / 50
)

// leastEarlier is how much earlier a time from Stamp is at least. On a fast path, it would be less, and there KCP's own times stay.
const leastEarlier = time.Second

// keepEarlier is for how many confirmed segments we still know what Stamp has done, as a multiple of Line.usual: a second confirmation can
// come late.
const keepEarlier = 4

// share is which part of the packets in a long queue may have data, as one of so many.
const share = 2

// fewWaiting is how many packets with data may wait at the server while copies still go at once: about as many as a small page has. KCP
// can repeat a hundred segments in one moment, and new data would have to wait behind all of them.
const fewWaiting = 24

// recent is how many confirmations isFast looks at. In a blackout, a resolver can send most answers late at random, so there have to be
// enough that one of them was on time.
const recent = 32

// nearly is how much longer than twice the shortest time a confirmation may take and still counts as soon. If the shortest one is very
// short, that says nothing about the others.
const nearly = 100 * time.Millisecond

// order is by how much we expect a network to change the order of packets at most, if it is not late at random.
const order = 100 * time.Millisecond

// silence is after how long without anything from the other side we do not measure with what left so long ago. After an outage, a
// confirmation can come that has waited for all of it, and the outage would count as the time that the path takes. But an idle session can
// also be silent for so long between two keepalives.
const silence = 5 * time.Second

// The waits of Next get longer up to maxNext times the first one, which is at least leastNext, as that of KCP.
const (
	maxNext   = 8
	leastNext = 100 * time.Millisecond
)

// blink is how long something has to wait before we take it for a sign that there are not enough messages. KCP passes on many packets
// at once, and it takes a moment until all have left.
const blink = 10 * time.Millisecond

// Line is for one direction of a session. KCP numbers its segments in the order in which it passes them on, and they have to
// leave in the same order.
type Line struct {
	segment  int           // bytes in a full segment, or 0 without a limit for what waits
	room     chan struct{} // gets a value when something has left
	isServer bool          // see ForServer

	mu                sync.Mutex
	waiting           int       // bytes that KCP has taken, and that have not left yet
	passed            uint32    // the number of the next segment that KCP passes on for the first time
	left              uint32    // the same for the next one that leaves
	free              time.Time // when these two were the same the last time
	queued            int       // see Queued
	places            int64     // how many packets with data have got a place in the line
	gone              int64     // the last place whose packet has left or was lost, as those before it
	fronts, frontGone int64     // the same for those that go before the line, see ToFront

	segments map[uint32]state // those from first on that KCP has passed on
	first    uint32           // the other side has confirmed all before this one

	heard, back time.Time // when the last packet of the other side came, and the first one after the last silence

	ways []way // at least one

	// Only at the client: all before this one was lost in a silence, see Sorted.
	lostTo uint32

	// Only at the server, because its segments have different sizes, in bytes since the start of the session: what KCP has got, what it has
	// passed on, and up to where that has left. lastTimes are the moments within lately at which something has left, and before is up to
	// where everything had left until then.
	taken, given, departed, before int64
	lastTimes                      []departure

	// Also only at the server: whether Wait waits, and when something has left last while it did.
	isWaiting bool
	held      time.Time

	// Also only at the server, see Stamp: since when some data has waited all the time, when the other side has confirmed what, for the last
	// usual segments, and by how many ms the times in our segments are earlier than those of KCP. usual is how many packets a new one waits for
	// at a server without Wait: the window of KCP, and half as many again, because copies wait there too. In tests, clients saw a wait of
	// this length.
	usual     uint32
	busy      time.Time
	confirmed []confirmation
	earlier   map[uint32]uint32
}

// confirmation is a moment at which the other side had all segments before next.
type confirmation struct {
	next uint32
	at   time.Time
}

// departure is a moment at which data has left.
type departure struct {
	end int64 // Line.departed after it
	at  time.Time
}

// way is one of several on which segments leave at the same time, because the other side uses more than one resolver. Each takes a time
// of its own. A confirmation can come back on another one, so what we measure is a mixture, and varies more.
type way struct {
	path, spread time.Duration // how long a confirmation takes after a segment has left, on average, and how much that varies
	newest       time.Time     // when the one has left that is the last of the confirmed ones

	fastest  time.Duration    // the shortest time of all
	lately   [2]time.Duration // the shortest one of the last recent confirmations, and of so many before them
	measured int              // how many are in the first one
}

// state is what happened to a segment. Until it is confirmed, it is in one of these states:
//
//   - It waits in the line. No copy of it may come there as well: in an outage, copies would fill the line until packets are lost.
//   - It is on its way, for the first time or again, and may still be confirmed.
//   - The same, but a copy is held back.
//   - It was lost in the line. Then the next copy goes at once.
type state struct {
	place     int64     // the last one that it got in the line; it waits there if that is after gone
	held      time.Time // when the copy that is held back comes to Check again
	at        time.Time // when it has left last
	times     int       // how often it has
	copies    [4]copied // the first times and the last one, see copied
	way       int       // and on which way last
	front     int64     // as place, but before the line
	confirmed bool
	end       int64 // where its data ends, see Line.given
	dropped   bool  // whether KCP has passed it on again while it waited, see Look
}

// copied is one time that a segment has left. The other side sends the time that KCP has written into it back with the confirmation, so we
// know to which copy that belongs. If the server measured only segments that have left once, the slow ones would be missing, because they
// get a copy. Then the path would seem shorter, and even more would get one. The client does so: it has few copies.
//
// If the path gets longer by seconds, many copies leave before the first one is confirmed. So we keep the first times. If many got lost, the
// last one is confirmed.
type copied struct {
	written uint32 // without the change of Stamp
	at      time.Time
	way     int
}

// New returns the line of a new session. segment is how much data a packet of KCP has at most, or 0: then Wait does not wait.
func New(segment int) *Line {
	return &Line{segment: segment, room: make(chan struct{}, 1), segments: make(map[uint32]state), ways: make([]way, 1)}
}

// ForServer returns the line of a new session at the server. There, a copy costs something also when nothing waits: the client needs a
// query to confirm it. With few queries per second, confirmations wait there already, and small requests behind them. So copies go at
// once only while some confirmations come nearly as soon as ever, and never those of confirmed data. Wait waits only after SetSegment.
// window is that of KCP, in packets.
func ForServer(window int) *Line {
	l := New(0)
	l.isServer, l.usual, l.earlier = true, uint32(window+window/2), make(map[uint32]uint32)
	return l
}

// SetSegment sets how much data a packet of KCP has at most, from now on.
func (l *Line) SetSegment(bytes int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.segment = bytes
}

// Queued is for the number of packets in the queue, also those without new data, for example copies of lost ones. New data waits behind them
// in any case, so if no more than a few packets of it were in there at a time, hardly any would get through. So as much of it may wait as
// there are other packets. Packets with only acknowledgements are not in this queue.
func (l *Line) Queued(packets int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.queued = packets
}

// Taken is for data that KCP gets. Call it before that, because the data can leave at once.
func (l *Line) Taken(bytes int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.isServer {
		if now := time.Now(); l.taken <= l.departed && now.Sub(l.held) > lately {
			l.busy = now
		}
		l.taken += int64(bytes)
		return
	}
	l.waiting += bytes
}

// Stamp is for a packet of the server that KCP passes on, before Check. It changes the times in it to those that they would have without Wait:
// KCP would have passed the segment on earlier, when the one usual before it was confirmed, and it would have waited here since then.
//
// Clients from v0.3.0 on see from these times how long our packets wait. When a resolver drops most queries, they give a packet of their own
// more time if ours come late, and otherwise take the loss for a filter and end the session. Without Stamp, a server with short lines would
// make those up to v0.4.0 do that much more often. Received turns the times in the confirmations back, so KCP and we measure with the real ones.
func (l *Line) Stamp(p []byte, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for seg := range kcpcheck.Segments(p) {
		number := binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:])
		if seg[4] != kcp.IKCP_CMD_PUSH {
			continue
		}
		if int32(number-l.passed) >= 0 { // new; its copies get the same later on
			for len(l.confirmed) > 0 && int32(l.confirmed[0].next-(number-l.usual)) <= 0 {
				l.confirmed = l.confirmed[1:]
			}
			since := now
			switch before := number - l.usual; {
			case len(l.confirmed) > 0: // for one of the first segments, that is the first confirmation of the session
				since = l.confirmed[0].at
			case !l.segments[before].at.IsZero(): // the window is larger, and it is still on its way
				since = l.segments[before].at
			}
			if since.Before(l.busy) {
				since = l.busy
			}
			if d := now.Sub(since); d >= leastEarlier {
				l.earlier[number] = uint32(d.Milliseconds())
			}
		}
		binary.LittleEndian.PutUint32(seg[8:], binary.LittleEndian.Uint32(seg[8:])-l.earlier[number])
	}
}

// Check is for a packet that KCP passes on. If it is useless, because all its data waits already or is confirmed, drop it.
// Otherwise, call Check again after wait: until then, the confirmation can still come. Without a wait, put it into the line. If that
// has no room, do not call Check.
//
// When packets do not have to wait for messages, those of the client can all go at once: a copy takes nobody's place, it repairs a loss as
// soon as possible, and the message with it can bring an answer.
//
// timeout is that of KCP, and the longest wait. isEmpty is whether no packet is in the line. Then what has not left was lost there.
func (l *Line) Check(p []byte, now time.Time, timeout time.Duration, isEmpty bool) (wait time.Duration, useless bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.passed == l.left {
		l.free = now
	}
	if isEmpty {
		l.gone, l.frontGone = l.places, l.fronts
	}
	atOnce := isEmpty || now.Sub(l.free) < blink
	if l.isServer {
		atOnce = atOnce && l.places-l.gone+l.fronts-l.frontGone < fewWaiting
	}
	useless, wait = true, timeout
	hasData := false
	for seg := range kcpcheck.Segments(p) {
		number := binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:])
		s, isKnown := l.segments[number]
		hasData = hasData || seg[4] == kcp.IKCP_CMD_PUSH
		if !isKnown && seg[4] == kcp.IKCP_CMD_PUSH && int32(number-l.first) >= 0 { // for the first time here, but there may have been no room before
			l.given += int64(len(seg) - kcp.IKCP_OVERHEAD)
			s.end = l.given
			l.segments[number] = s
		}
		switch {
		case seg[4] != kcp.IKCP_CMD_PUSH:
			wait, useless = 0, false
		case int32(number-l.passed) >= 0: // new
			l.passed = number + 1
			wait, useless = 0, false
		case s.place > l.gone || s.front > l.frontGone: // it waits
			s.dropped = true
			l.segments[number] = s
		case int32(number-l.first) < 0 || s.confirmed:
		case atOnce && (!l.isServer || l.ways[s.way].isFast()):
			wait, useless = 0, false
		case len(l.ways) == 1 && s.at.Add(l.byFar()).Before(l.ways[0].newest): // one that has left later has overtaken it by far
			wait, useless = 0, false
		case !now.Before(s.held): // otherwise, there is a copy already that is held back
			wait, useless = min(wait, max(s.at.Add(l.patience(s.way, timeout)).Sub(now), 0)), false
		}
	}
	if useless {
		return 0, true
	}
	if l.isServer && wait > 0 {
		// Look again soon: KCP passes on no other copy before its timeout, but the line can be empty by then, or the segment overtaken.
		wait = min(wait, max(l.ways[0].path/8, blink))
	}
	if wait == 0 && hasData {
		l.places++
	}
	for seg := range kcpcheck.Segments(p) {
		number := binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:])
		if seg[4] != kcp.IKCP_CMD_PUSH || int32(number-l.first) < 0 {
			continue
		}
		s := l.segments[number]
		if wait > 0 {
			s.held = now.Add(wait)
		} else {
			if s.place <= l.gone { // else it waits already, and comes once more in a packet with another one
				s.place = l.places
			}
		}
		l.segments[number] = s
	}
	return wait, false
}

// QueueIsGone is for when the queue was thrown away, with all packets in it. They count as lost then, so their next copies go. Those of ToFront
// do not wait there, and have to stay.
func (l *Line) QueueIsGone() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.gone = l.places
}

// HasData returns whether the other side has not confirmed all that KCP has passed on.
func (l *Line) HasData() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.passed != l.first
}

// Sorted is for the end of a long silence, in which everything was lost, and the packets that wait are in this order now. Without it, the
// first one that leaves would make all lost that have come before it. And until the other side has what was lost, few new data may follow:
// the line is full of copies, so there would be room for many, and a small request would stand behind them.
func (l *Line) Sorted(packets iter.Seq[[]byte]) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lostTo = l.passed
	l.gone = l.places
	for p := range packets {
		l.places++
		for seg := range kcpcheck.Segments(p) {
			number := binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:])
			if s, ok := l.segments[number]; ok && seg[4] == kcp.IKCP_CMD_PUSH {
				s.place = l.places
				l.segments[number] = s
			}
		}
	}
}

// Repeats returns whether KCP has passed on a segment of p before.
func (l *Line) Repeats(p []byte) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for seg := range kcpcheck.Segments(p) {
		if seg[4] == kcp.IKCP_CMD_PUSH && int32(binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:])-l.passed) < 0 {
			return true
		}
	}
	return false
}

// byFar is by how much a later segment must have overtaken another one, if there is only one way, so that this one was lost. A resolver
// that is late at random changes the order all the time, and what it needs more for some is in spread. A long path alone does not mean
// more than order: confirmations can wait for seconds in a queue at the other side, and that does not change their order.
func (l *Line) byFar() time.Duration {
	return max(min(l.ways[0].path/4, order), 2*l.ways[0].spread)
}

// patience is how long to wait for a confirmation before a segment counts as lost, if nothing that has left later is confirmed. As in
// RFC 8985 (RACK), segments that have only overtaken each other are not lost.
//
// With several ways, those on the longer one are always overtaken. So then only the time of the own way counts. For a way that is not
// measured yet, that is the time of the slowest one.
func (l *Line) patience(way int, timeout time.Duration) time.Duration {
	longest := time.Duration(0)
	for i, w := range l.ways {
		if w.path == 0 { // not measured yet
			continue
		}
		d := w.path + max(w.path/4, 4*w.spread)
		if i == way {
			return min(d, timeout)
		}
		longest = max(longest, d)
	}
	if longest == 0 {
		return timeout
	}
	return min(longest, timeout)
}

// Look is for a packet after Leaves, if somebody still has it. If ok, call Check for it once more after wait. While the packet waited, Check
// has dropped the copies that KCP passed on, and KCP may take very long until the next one: its timeout contains the time in the line, and
// gets longer after each copy. So if the packet gets lost now, nobody else would repeat it soon.
func (l *Line) Look(p []byte) (wait time.Duration, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for seg := range kcpcheck.Segments(p) {
		number := binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:])
		if s := l.segments[number]; seg[4] == kcp.IKCP_CMD_PUSH && s.dropped {
			s.dropped = false
			l.segments[number] = s
			wait, ok = max(wait, l.ways[s.way].path), true
		}
	}
	return wait, ok
}

// IsConfirmed returns whether the other side has everything in p. Ask it when a packet would leave: a copy can be confirmed while it waits,
// and then it must not take the place of another one. A packet with anything else than data is never confirmed.
func (l *Line) IsConfirmed(p []byte) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for seg := range kcpcheck.Segments(p) {
		number := binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:])
		if seg[4] != kcp.IKCP_CMD_PUSH || int32(number-l.first) >= 0 && !l.segments[number].confirmed {
			return false
		}
	}
	return true
}

// Next is for a packet that was lost, after its next copy has got a place. It returns when to call Check for one more, or 0 if it has not
// left yet. This one can get lost as well, and KCP notices only the first time early that something was lost. Some networks drop a packet
// every time, so the wait gets longer. But it goes on: if 40 of 100 answers get lost, some packets need a dozen copies, and KCP can take a
// minute for each. Clients end the session before that.
func (l *Line) Next(p []byte, timeout time.Duration) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	times, longest := 0, time.Duration(0)
	for seg := range kcpcheck.Segments(p) {
		if seg[4] == kcp.IKCP_CMD_PUSH {
			times = max(times, l.segments[binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:])].times)
		}
	}
	if times == 0 {
		return 0
	}
	for i := range l.ways {
		longest = max(longest, l.patience(i, timeout))
	}
	return time.Duration(min(times, maxNext)) * max(longest, leastNext)
}

// often is after how many times that it has left a packet is one that was lost often.
const often = 4

// IsLostOften returns whether p has a segment that has left often and is not confirmed.
func (l *Line) IsLostOften(p []byte) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for seg := range kcpcheck.Segments(p) {
		s := l.segments[binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:])]
		if seg[4] == kcp.IKCP_CMD_PUSH && s.times >= often && !s.confirmed {
			return true
		}
	}
	return false
}

// ToFront is for a packet that Check has let pass. If all its data has left before, it was lost, and the other side cannot use the later
// data without it. Then ToFront returns true, and the packet has to leave before the line.
func (l *Line) ToFront(p []byte) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	hasData := false
	for seg := range kcpcheck.Segments(p) {
		if seg[4] == kcp.IKCP_CMD_PUSH {
			if hasData = true; int32(binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:])-l.left) >= 0 {
				return false
			}
		}
	}
	if !hasData {
		return false
	}
	l.fronts++
	for seg := range kcpcheck.Segments(p) {
		number := binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:])
		if s, ok := l.segments[number]; ok && seg[4] == kcp.IKCP_CMD_PUSH {
			s.front, s.place = l.fronts, 0
			l.segments[number] = s
		}
	}
	return true
}

// Leaves is for a packet that gets a message.
func (l *Line) Leaves(p []byte, now time.Time) { l.LeavesBy(p, now, 0) }

// LeavesBy is the same if there are several ways. They have small numbers from 0 on.
func (l *Line) LeavesBy(p []byte, now time.Time, by int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for by >= len(l.ways) {
		l.ways = append(l.ways, way{})
	}
	for seg := range kcpcheck.Segments(p) {
		number := binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:])
		if seg[4] != kcp.IKCP_CMD_PUSH || int32(number-l.first) < 0 {
			continue
		}
		l.noteLeft(number, len(seg)-kcp.IKCP_OVERHEAD)
		s := l.segments[number]
		l.departs(s.end, now)
		l.gone, l.frontGone = max(l.gone, s.place), max(l.frontGone, s.front)
		s.copies[min(s.times, len(s.copies)-1)] = copied{binary.LittleEndian.Uint32(seg[8:]) + l.earlier[number], now, by}
		s.at, s.times, s.way = now, s.times+1, by
		l.segments[number] = s
	}
	if l.passed == l.left {
		l.free = now
	}
	l.signalRoom()
}

// Asked is for a packet of the client that has left without the line, as a question in a long silence. So its data does not wait any more,
// and there is room for more. But its place stays, because the packet still stands in the queue, and copies of it are useless.
func (l *Line) Asked(p []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for seg := range kcpcheck.Segments(p) {
		if seg[4] == kcp.IKCP_CMD_PUSH {
			l.noteLeft(binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:]), len(seg)-kcp.IKCP_OVERHEAD)
		}
	}
	l.signalRoom()
}

func (l *Line) noteLeft(number uint32, bytes int) {
	if new := int32(number - l.left); new >= 0 {
		// Those between them were lost, or come later, because there was no room for them.
		l.waiting = max(l.waiting-int(new)*l.segment-bytes, 0)
		l.left = number + 1
	}
}

func (l *Line) signalRoom() {
	select {
	case l.room <- struct{}{}:
	default:
	}
}

// Received is for a packet of the other side, before anybody looks at the times in it: it turns back what Stamp has done.
func (l *Line) Received(p []byte, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.heard.IsZero() && now.Sub(l.heard) > silence {
		l.back = now
	}
	l.heard = now
	for seg := range kcpcheck.Segments(p) {
		if number := binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:]); seg[4] == kcp.IKCP_CMD_ACK {
			binary.LittleEndian.PutUint32(seg[8:], binary.LittleEndian.Uint32(seg[8:])+l.earlier[number])
			if s, ok := l.segments[number]; ok && s.times > 0 && !s.confirmed {
				for _, c := range s.copies[:min(s.times, len(s.copies))] {
					if c.written == binary.LittleEndian.Uint32(seg[8:]) && (l.isServer || s.times == 1) {
						l.ways[c.way].confirm(c.at, now, !c.at.Before(l.back) || now.Sub(c.at) < silence)
						break
					}
				}
				s.confirmed = true
				l.segments[number] = s
			}
		}
		next := binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET+4:])
		if int32(next-l.left) > 0 { // from the network, so anything can be in it
			continue
		}
		if l.isServer && int32(next-l.first) > 0 {
			l.confirmed = append(l.confirmed, confirmation{next, now})
		}
		for ; int32(next-l.first) > 0; l.first++ {
			delete(l.segments, l.first)
			delete(l.earlier, l.first-keepEarlier*l.usual)
		}
	}
}

// confirm is for a segment that has left at that time and is confirmed now.
func (w *way) confirm(left, now time.Time, measure bool) {
	if measure {
		w.measure(now.Sub(left))
	}
	if left.After(w.newest) {
		w.newest = left
	}
}

// isFast returns whether confirmations do not wait at the client, or nothing is known yet. If many wait there, all of them are late, by
// seconds. If only the resolver is late with some, others are nearly as soon as ever.
func (w *way) isFast() bool { return min(w.lately[0], w.lately[1]) <= 2*w.fastest+nearly }

// measure is as in RFC 6298.
func (w *way) measure(took time.Duration) {
	if w.path == 0 {
		w.path, w.spread, w.fastest, w.lately = max(took, 1), took/2, took, [2]time.Duration{took, took}
		return
	}
	w.spread += ((took - w.path).Abs() - w.spread) / 4
	w.path += (took - w.path) / 8
	w.fastest = min(w.fastest, took)
	if w.measured++; w.measured == recent {
		w.measured, w.lately = 0, [2]time.Duration{took, w.lately[0]}
	}
	w.lately[0] = min(w.lately[0], took)
}

// departs is for data that has left, up to end. If something before that has not, it was lost, and comes again.
func (l *Line) departs(end int64, now time.Time) {
	if end <= l.departed {
		return
	}
	l.departed = end
	if l.isWaiting {
		l.held = now
	}
	l.departedLately(now) // to forget the moments before that
	if n := len(l.lastTimes); n > 0 && now.Sub(l.lastTimes[n-1].at) < oneMoment {
		l.lastTimes[n-1].end = end
		return
	}
	l.lastTimes = append(l.lastTimes, departure{end, now})
}

// departedLately returns how much data has left within lately, and how much of it at most in one moment.
func (l *Line) departedLately(now time.Time) (all, atOnce int64) {
	for len(l.lastTimes) > 0 && now.Sub(l.lastTimes[0].at) > lately {
		l.before, l.lastTimes = l.lastTimes[0].end, l.lastTimes[1:]
	}
	before := l.before
	for _, d := range l.lastTimes {
		atOnce, before = max(atOnce, d.end-before), d.end
	}
	return l.departed - l.before, atOnce
}

// isFull is for Wait.
func (l *Line) isFull() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.isServer {
		all, atOnce := l.departedLately(time.Now())
		l.isWaiting = l.segment > 0 && l.taken-l.departed >= max(int64(maxWaiting*l.segment), all, 2*atOnce)
		return l.isWaiting
	}
	limit := max(maxWaiting, l.queued/share)
	if int32(l.first-l.lostTo) < 0 {
		limit = maxWaiting
	}
	return l.segment > 0 && l.waiting >= limit*l.segment
}

// Wait returns when there is room for more data, or when closed is closed. Only one goroutine may call it.
func (l *Line) Wait(closed <-chan struct{}) {
	for l.isFull() {
		select {
		case <-l.room:
		case <-closed:
			return
		}
	}
}

// Later returns the packet as KCP would pass it on after wait: the other side sends the times in it back, and KCP measures with them.
func Later(p []byte, wait time.Duration) []byte {
	p = bytes.Clone(p)
	for seg := range kcpcheck.Segments(p) {
		sent := seg[8:]
		binary.LittleEndian.PutUint32(sent, binary.LittleEndian.Uint32(sent)+uint32(wait.Milliseconds()))
	}
	return p
}
