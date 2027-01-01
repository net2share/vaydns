package kcpcheck

import (
	"encoding/binary"
	"maps"
	"sync"

	"github.com/xtaci/kcp-go/v5"
)

// Arrived knows which segments one side of a session has got, from the packets that this side sends.
//
// On a path with heavy losses, it can take minutes until the segment arrives that everything else waits for, or until a whole record is there. The session
// moves on all the same, as long as other segments arrive that were not there before. What only comes again and again says nothing.
type Arrived struct {
	mu    sync.Mutex
	first uint32              // the first one that is missing
	later map[uint32]struct{} // those after it that are there, at most a window of KCP
}

// Note returns whether a valid packet says of a segment for the first time that it is there.
func (a *Arrived) Note(p []byte) (isNew bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for seg := range Segments(p) {
		if first := binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET+4:]); int32(first-a.first) > 0 {
			a.first, isNew = first, true
			maps.DeleteFunc(a.later, func(number uint32, _ struct{}) bool { return int32(number-first) < 0 })
		}
		number := binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:])
		if seg[4] != kcp.IKCP_CMD_ACK || int32(number-a.first) < 0 || len(a.later) >= MaxWindow {
			continue
		}
		if _, isThere := a.later[number]; !isThere {
			if a.later == nil {
				a.later = make(map[uint32]struct{})
			}
			a.later[number], isNew = struct{}{}, true
		}
	}
	return isNew
}
