package client

import (
	"encoding/binary"
	"sync/atomic"

	"github.com/xtaci/kcp-go/v5"
)

// fillers decides which packets get a filler. A filler is an empty packet before the real one: a
// zero byte, for its length. Servers skip it, and all letters after it are other ones.
//
// Some networks silently drop queries that have certain words in their names. By chance, one
// packet in thousands has such a word, and the same data would always give the same letters. So
// no repetition would ever arrive, nor anything after it, because KCP keeps the order. With a
// filler every second time, the next repetition does.
//
// The word can also be in what the names of all packets of a session have in common, the ClientID
// and the number of the conversation. That is why new data and all other packets take turns, too. As
// long as only one of the two ways gets answers, everything goes that way, except for the third
// of four repetitions and every 64th other packet. They show when the other way works again: with
// losses, it may only have had bad luck.
type fillers struct {
	conv atomic.Uint32
	next uint32 // the number after the highest one of a segment so far
	last [256]struct {
		filler   bool // with the last try
		repeated uint8
	} // the last segments, by their numbers
	others uint8 // how many packets without data there were

	// For packets with data and for all others, because a word may be only in what one kind has in
	// common. recvLoop uses only these fields and conv.
	withData, without ways
}

// ways counts how many queries of each way have got an answer since the last one of the other way
// did. The second number is for those with a filler.
type ways [2]atomic.Int32

// onlyOther is how many answers for the one way without any for the other are enough.
const onlyOther = 8

// use returns whether a packet that is about to be sent gets a filler. Only sendLoop calls it.
func (f *fillers) use(p []byte) (filler bool) {
	if len(p) < kcp.IKCP_OVERHEAD { // a poll
		return false
	}
	data := false
	for len(p) >= kcp.IKCP_OVERHEAD {
		conv, number := binary.LittleEndian.Uint32(p), binary.LittleEndian.Uint32(p[12:])
		if conv != f.conv.Load() {
			f.conv.Store(conv)
			f.next = 0
			for i := range 2 {
				f.withData[i].Store(0)
				f.without[i].Store(0)
			}
		}
		if p[4] == kcp.IKCP_CMD_PUSH {
			last := &f.last[byte(number)]
			tryOther := false
			if int32(number-f.next) >= 0 {
				f.next = number + 1
				last.filler, last.repeated = number%2 == 0, 0
				tryOther = number%64 == 0
			} else {
				last.repeated++
				tryOther = last.repeated%4 == 3
			}
			if !data { // the oldest segment decides
				data, filler = true, f.withData.choose(!last.filler, tryOther)
			}
			last.filler = filler
		}
		length := binary.LittleEndian.Uint32(p[20:])
		p = p[kcp.IKCP_OVERHEAD:]
		p = p[min(uint64(length), uint64(len(p))):]
	}
	if !data {
		f.others++
		filler = f.without.choose(f.others%2 == 0, f.others%64 == 0)
	}
	return filler
}

// choose returns turn, or the way that gets answers if it is the only one, or the other one if
// tryOther is set.
func (w *ways) choose(turn, tryOther bool) (filler bool) {
	switch {
	case w[0].Load() >= onlyOther:
		return !tryOther
	case w[1].Load() >= onlyOther:
		return tryOther
	}
	return turn
}

// answered is for a query that the server has answered. It counts if it had a packet of this
// session, and enough room for a filler: capacity is how many bytes fit into a query. idSizes are
// the sizes that the ClientID can have.
func (f *fillers) answered(query []byte, capacity int, isDnstt bool, idSizes ...int) {
	for _, size := range idSizes {
		if len(query) <= size {
			continue
		}
		p, way := query[size:], 0
		if isDnstt { // padding, which is one byte shorter instead of a filler
			n := 3
			if p[0] == 224+2 {
				n, way = 2, 1
			}
			p = p[min(1+n, len(p)):]
		} else if p[0] == 0 {
			p, way = p[1:], 1
		}
		if len(p) < 1+kcp.IKCP_OVERHEAD || int(p[0]) >= len(p) || binary.LittleEndian.Uint32(p[1:]) != f.conv.Load() {
			continue
		}
		filled := len(p) - 1 - int(p[0]) // see DNSPacketConn.fill
		if filled > 0 && p[len(p)-filled] != fillMark {
			continue
		}
		p = p[:len(p)-filled]
		if way == 1 || isDnstt || len(query)-filled < capacity {
			ways := &f.without
			if hasData(p[1:]) {
				ways = &f.withData
			}
			ways[way].Store(0)
			ways[1-way].Add(1)
		}
		return
	}
}

// hasData returns whether a packet has a segment with data. Those before it have none.
func hasData(p []byte) bool {
	for ; len(p) >= kcp.IKCP_OVERHEAD; p = p[kcp.IKCP_OVERHEAD:] {
		if p[4] == kcp.IKCP_CMD_PUSH {
			return true
		}
	}
	return false
}
