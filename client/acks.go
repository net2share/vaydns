package client

import (
	"encoding/binary"
	"slices"
	"sync"

	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/internal/kcpcheck"
)

// maxWishes limits how many polls can follow a download at once.
const maxWishes = 64

// betweenAcks is how many other packets go between two that have only acknowledgements, if others wait. Few of these are enough: all packets
// say what has arrived in order (una), and data and requests would have to wait behind the rest.
const betweenAcks = 3

// ackList has the acknowledgements of a session that wait for a query. In a download, KCP makes a packet with one of them for
// nearly every answer. With few queries per second, hundreds of such packets would wait for a query each, and everything
// else behind them.
type ackList struct {
	mtu int // of KCP, or 0: then nothing waits here

	mu   sync.Mutex
	list [][]byte // the segments, the oldest first
	// sent has those that have left once. They go again if there is room beside others: a lost query can have had several, and what
	// is behind a gap is in no later una.
	sent [][]byte
	// wishes is how many queries KCP would have had for acknowledgements, and that they do not need any more. Some of them are
	// polls instead: when answers get lost, there would be fewer and fewer queries otherwise.
	wishes int

	// What KCP has said last, and in which conversation: una (all before it has arrived) and how much more may come.
	conv   uint32
	una    uint32
	window uint16
}

// note remembers what p, which KCP has just made, says about what has arrived.
func (a *ackList) note(p []byte) {
	if len(p) < kcp.IKCP_OVERHEAD {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	una := binary.LittleEndian.Uint32(p[16:])
	if int32(una-a.una) < 0 {
		return
	}
	a.conv, a.una, a.window = binary.LittleEndian.Uint32(p), una, binary.LittleEndian.Uint16(p[6:])
}

// add takes the acknowledgements of p if it has nothing else, and returns whether it has.
func (a *ackList) add(p []byte) bool {
	if a.mtu == 0 || len(p) < kcp.IKCP_OVERHEAD {
		return false
	}
	for seg := range kcpcheck.Segments(p) {
		if seg[4] != kcp.IKCP_CMD_ACK {
			return false
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for seg := range kcpcheck.Segments(p) {
		number := binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:])
		a.list, a.sent = a.without(a.list, number), a.without(a.sent, number)
		a.list = append(a.list, append([]byte(nil), seg...))
	}
	a.wishes = min(a.wishes+1, maxWishes)
	return true
}

// without returns the list without the acknowledgement of a segment, and without those that una makes needless.
func (a *ackList) without(list [][]byte, number uint32) [][]byte {
	kept := list[:0]
	for _, seg := range list {
		if n := binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:]); n != number && int32(n-a.una) >= 0 {
			kept = append(kept, seg)
		}
	}
	clear(list[len(kept):])
	return kept
}

// poll returns whether to send a poll in the place of an acknowledgement that has gone with others.
func (a *ackList) poll() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.wishes == 0 {
		return false
	}
	a.wishes--
	return true
}

// isDue returns whether acknowledgements go in a packet of their own although others wait, after so many others: if una does not cover all of
// them. Then something is missing before them, only they say what has arrived, and beside full packets they would never find room.
//
// With names of about 60 characters, or the usual ones and a domain of 14 or more, a packet has room for only one. If answers get lost, one in
// every fourth packet would be too few.
func (a *ackList) isDue(others int) bool {
	if a == nil || others < betweenAcks && (others == 0 || a.mtu >= 2*kcp.IKCP_OVERHEAD) {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.ContainsFunc(a.list, func(seg []byte) bool { return int32(binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:])-a.una) >= 0 })
}

// join returns the packet that leaves: p, which can be nil, with as many acknowledgements as there is room for. The oldest go first,
// because the server takes segments for lost when later ones are confirmed before them. All of it says what KCP has said last.
func (a *ackList) join(p []byte) []byte {
	if a == nil {
		return p
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(p) > 0 && binary.LittleEndian.Uint32(p) != a.conv { // of the session before, for example
		return p
	}
	var joined []byte
	hasRoom := func(more int) bool { return len(joined)+len(p)+more*kcp.IKCP_OVERHEAD <= a.mtu }
	isNeedless := func(seg []byte) bool { return int32(binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:])-a.una) < 0 }
	// The last one tells the server how long the path takes. So it goes also if una makes it needless, and those that go again are
	// before it.
	for len(a.list) > 1 && isNeedless(a.list[0]) {
		a.list = a.list[1:]
	}
	for len(a.list) > 0 && len(a.sent) > 0 && hasRoom(1+len(a.list)) {
		if !isNeedless(a.sent[0]) {
			joined = append(joined, a.sent[0]...)
		}
		a.sent = a.sent[1:]
	}
	for len(a.list) > 0 && hasRoom(1) {
		joined = append(joined, a.list[0]...)
		a.sent = append(a.sent, a.list[0])
		a.list = a.list[1:]
	}
	if len(joined) > 0 {
		a.wishes = max(a.wishes-1, 0)
		p = append(joined, p...)
	}
	for seg := range kcpcheck.Segments(p) {
		binary.LittleEndian.PutUint16(seg[6:], a.window)
		binary.LittleEndian.PutUint32(seg[16:], a.una)
	}
	return p
}
