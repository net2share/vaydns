// Package kcpcheck checks KCP packets before kcp-go gets them.
package kcpcheck

import (
	"encoding/binary"
	"iter"
	"math"

	"github.com/xtaci/kcp-go/v5"
)

// MaxWindow is the largest window that KCP can tell the other side: it has 16 bits for the number. One of 65,536 would become 0, and the
// other side would send nothing.
const MaxWindow = math.MaxUint16

// Valid reports whether p is a plain KCP packet with segments that fit into it, so that
// nothing depends on the checks of kcp-go, which are not the same on every system.
// kcp-go has other packet types of its own, which no client or server sends.
func Valid(p []byte) bool {
	return rest(p) >= 0
}

// Exact reports whether p is valid and ends with its last segment, as all packets do that
// KCP sends.
func Exact(p []byte) bool {
	return rest(p) == 0
}

// Segments returns the segments of a valid packet.
func Segments(p []byte) iter.Seq[[]byte] {
	return func(yield func([]byte) bool) {
		for len(p) >= kcp.IKCP_OVERHEAD {
			n := kcp.IKCP_OVERHEAD + int(binary.LittleEndian.Uint32(p[20:]))
			if !yield(p[:n]) {
				return
			}
			p = p[n:]
		}
	}
}

// rest returns how many bytes follow the last segment of p, or -1 if p is not valid.
func rest(p []byte) int {
	// The fifth byte is the command of the first segment.
	if len(p) < kcp.IKCP_OVERHEAD || p[4] < kcp.IKCP_CMD_PUSH || p[4] > kcp.IKCP_CMD_WINS {
		return -1
	}
	for len(p) >= kcp.IKCP_OVERHEAD {
		length := binary.LittleEndian.Uint32(p[20:])
		p = p[kcp.IKCP_OVERHEAD:]
		if uint64(length) > uint64(len(p)) {
			return -1
		}
		p = p[length:]
	}
	return len(p)
}
