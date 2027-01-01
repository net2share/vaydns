package kcpcheck

import (
	"encoding/binary"
	"testing"

	"github.com/xtaci/kcp-go/v5"
)

// Each segment counts once, also one that fills a gap, and nothing counts that is there already.
func TestArrived(t *testing.T) {
	packet := func(first uint32, acks ...uint32) (p []byte) {
		seg := func(cmd byte, number uint32) {
			s := make([]byte, kcp.IKCP_OVERHEAD)
			s[4] = cmd
			binary.LittleEndian.PutUint32(s[12:], number)
			binary.LittleEndian.PutUint32(s[16:], first)
			p = append(p, s...)
		}
		for _, number := range acks {
			seg(kcp.IKCP_CMD_ACK, number)
		}
		if len(acks) == 0 {
			seg(kcp.IKCP_CMD_PUSH, 1000) // data of the other direction
		}
		return p
	}
	var a Arrived
	for i, step := range []struct {
		p     []byte
		isNew bool
	}{
		{packet(0), false},
		{packet(1, 0), true},
		{packet(1, 0), false}, // the first one again
		{packet(1, 5), true},  // behind a gap
		{packet(1, 5), false},
		{packet(1, 3), true}, // in the gap, below the highest one
		{packet(1, 3, 5, 0), false},
		{packet(1, 5, 4), true}, // one of them is new
		{packet(1), false},
		{packet(6, 1), true}, // the gap is closed
		{packet(6, 4), false},
		{packet(5), false}, // from before
		{packet(6, 7), true},
	} {
		if got := a.Note(step.p); got != step.isNew {
			t.Errorf("step %d: new is %v", i, got)
		}
	}
	if a.first != 6 || len(a.later) != 1 {
		t.Errorf("it remembers %d and %v", a.first, a.later)
	}
	a = Arrived{first: 1<<32 - 2}
	for i, p := range [][]byte{packet(1<<32-2, 1<<32-1), packet(1<<32-2, 1), packet(0), packet(2, 1)} { // over the end of the numbers
		if !a.Note(p) {
			t.Errorf("packet %d at the end of the numbers is not new", i)
		}
	}
	if a.first != 2 || len(a.later) != 0 {
		t.Errorf("after the end of the numbers, it remembers %d and %v", a.first, a.later)
	}
}
