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

// share is which part of the packets in a long queue may have data, as one of so many.
const share = 2

// blink is how long something has to wait before we take it for a sign that there are not enough messages. KCP passes on many packets
// at once, and it takes a moment until all have left.
const blink = 10 * time.Millisecond

// Line is for one direction of a session. KCP numbers its segments in the order in which it passes them on, and they have to
// leave in the same order.
type Line struct {
	segment int           // bytes in a full segment, or 0 without a limit for what waits
	room    chan struct{} // gets a value when something has left

	mu      sync.Mutex
	waiting int       // bytes that KCP has taken, and that have not left yet
	passed  uint32    // the number of the next segment that KCP passes on for the first time
	left    uint32    // the same for the next one that leaves
	free    time.Time // when these two were the same the last time
	queued  int       // see Queued
	places  int64     // how many packets have got a place in the line
	gone    int64     // the last place whose packet has left or was lost, as those before it

	segments map[uint32]state // those from first on that KCP has passed on
	first    uint32           // the other side has confirmed all before this one

	path, spread time.Duration // how long a confirmation takes after a segment has left, on average, and how much that varies
	newest       time.Time     // when the one has left that is the last of the confirmed ones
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
	confirmed bool
}

// New returns the line of a new session. segment is how much data a packet of KCP has at most, or 0: then Wait does not wait.
func New(segment int) *Line {
	return &Line{segment: segment, room: make(chan struct{}, 1), segments: make(map[uint32]state)}
}

// Queued is for the number of packets in the queue, with those that have no data. In a download with few queries per second, there can be
// hundreds of acknowledgements. New data waits behind them in any case, so if no more than a few packets of it were in there at a time,
// hardly any would get through. So as much data may wait as there are other packets.
func (l *Line) Queued(packets int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.queued = packets
}

// Taken is for data that KCP gets. Call it before that, because the data can leave at once.
func (l *Line) Taken(bytes int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.waiting += bytes
}

// Check is for a packet that KCP passes on. If it is useless, because all its data waits already or is confirmed, drop it.
// Otherwise, call Check again after wait: until then, the confirmation can still come. Without a wait, put it into the line. If that
// has no room, do not call Check.
//
// When packets do not have to wait for messages, all can go at once: a copy takes nobody's place, it repairs a loss as soon as possible,
// and the message with it can bring an answer.
//
// timeout is that of KCP, and the longest wait. isEmpty is whether no packet is in the line. Then what has not left was lost there.
func (l *Line) Check(p []byte, now time.Time, timeout time.Duration, isEmpty bool) (wait time.Duration, useless bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.passed == l.left {
		l.free = now
	}
	if isEmpty {
		l.gone = l.places
	}
	atOnce := isEmpty || now.Sub(l.free) < blink
	useless, wait = true, timeout
	for seg := range kcpcheck.Segments(p) {
		number := binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:])
		s := l.segments[number]
		switch {
		case seg[4] != kcp.IKCP_CMD_PUSH:
			wait, useless = 0, false
		case int32(number-l.passed) >= 0: // new
			l.passed = number + 1
			wait, useless = 0, false
		case s.place > l.gone: // it waits
		case atOnce:
			wait, useless = 0, false
		case int32(number-l.first) < 0 || s.confirmed:
		case s.at.Add(l.path / 4).Before(l.newest): // one that has left later has overtaken it by far
			wait, useless = 0, false
		case !now.Before(s.held): // otherwise, there is a copy already that is held back
			wait, useless = min(wait, max(s.at.Add(l.patience(timeout)).Sub(now), 0)), false
		}
	}
	if useless {
		return 0, true
	}
	if wait == 0 {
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
			s.place = l.places
		}
		l.segments[number] = s
	}
	return wait, false
}

// patience is how long to wait for a confirmation before a segment counts as lost, if nothing that has left later is confirmed. As in
// RFC 8985 (RACK), segments that have only overtaken each other are not lost.
func (l *Line) patience(timeout time.Duration) time.Duration {
	if l.path == 0 { // not measured yet
		return timeout
	}
	return min(l.path+max(l.path/4, 4*l.spread), timeout)
}

// Leaves is for a packet that gets a message.
func (l *Line) Leaves(p []byte, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for seg := range kcpcheck.Segments(p) {
		number := binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:])
		if seg[4] != kcp.IKCP_CMD_PUSH || int32(number-l.first) < 0 {
			continue
		}
		if new := int32(number - l.left); new >= 0 {
			// Those between them were lost, or come later, because there was no room for them.
			l.waiting = max(l.waiting-int(new)*l.segment-len(seg)+kcp.IKCP_OVERHEAD, 0)
			l.left = number + 1
		}
		s := l.segments[number]
		l.gone = max(l.gone, s.place)
		s.at, s.times = now, s.times+1
		l.segments[number] = s
	}
	if l.passed == l.left {
		l.free = now
	}
	select {
	case l.room <- struct{}{}:
	default:
	}
}

// Received is for a packet of the other side.
func (l *Line) Received(p []byte, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for seg := range kcpcheck.Segments(p) {
		if number := binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:]); seg[4] == kcp.IKCP_CMD_ACK {
			if s, ok := l.segments[number]; ok && s.times > 0 && !s.confirmed {
				l.confirm(s)
				if s.times == 1 {
					l.measure(now.Sub(s.at))
				}
				s.confirmed = true
				l.segments[number] = s
			}
		}
		next := binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET+4:])
		if int32(next-l.left) > 0 { // from the network, so anything can be in it
			continue
		}
		for ; int32(next-l.first) > 0; l.first++ {
			delete(l.segments, l.first)
		}
	}
}

// confirm is for a segment that the other side has. If it has left more than once, nobody knows which one was confirmed.
func (l *Line) confirm(s state) {
	if s.times == 1 && s.at.After(l.newest) {
		l.newest = s.at
	}
}

// measure is as in RFC 6298.
func (l *Line) measure(took time.Duration) {
	if l.path == 0 {
		l.path, l.spread = max(took, 1), took/2
		return
	}
	l.spread += ((took - l.path).Abs() - l.spread) / 4
	l.path += (took - l.path) / 8
}

func (l *Line) isFull() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.segment > 0 && l.waiting >= max(maxWaiting, l.queued/share)*l.segment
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
