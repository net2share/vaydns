package kcpcheck

import (
	"encoding/binary"
	"math"
	"slices"
	"testing"

	"github.com/xtaci/kcp-go/v5"
)

// segment is a KCP segment whose header says that it has length bytes of data.
func segment(cmd byte, length uint32, data string) []byte {
	p := make([]byte, kcp.IKCP_OVERHEAD)
	p[4] = cmd
	binary.LittleEndian.PutUint32(p[20:], length)
	return append(p, data...)
}

func TestValid(t *testing.T) {
	data := segment(kcp.IKCP_CMD_PUSH, 4, "data")
	ack := segment(kcp.IKCP_CMD_ACK, 0, "")
	tests := []struct {
		name     string
		p        []byte
		expected bool
	}{
		{"data", data, true},
		{"acknowledgement", ack, true},
		{"window probe", segment(kcp.IKCP_CMD_WASK, 0, ""), true},
		{"window size", segment(kcp.IKCP_CMD_WINS, 0, ""), true},
		{"several segments", slices.Concat(ack, data, data), true},
		{"bytes after the last segment", slices.Concat(data, []byte("x")), true},
		{"empty", nil, false},
		{"short header", ack[:kcp.IKCP_OVERHEAD-1], false},
		{"another packet type", segment(0xf1, 0, ""), false},
	}
	for _, length := range []uint32{5, math.MaxInt32, math.MaxInt32 + 1, math.MaxUint32} {
		for _, cmd := range []byte{kcp.IKCP_CMD_PUSH, kcp.IKCP_CMD_ACK} {
			long := segment(cmd, length, "data")
			tests = append(tests, []struct {
				name     string
				p        []byte
				expected bool
			}{
				{"long segment", long, false},
				{"long later segment", slices.Concat(data, long), false},
			}...)
		}
	}
	for _, test := range tests {
		if got := Valid(test.p); got != test.expected {
			t.Errorf("%s %x: got %v", test.name, test.p, got)
		}
		// Only one of the valid packets has something after its last segment.
		if got := Exact(test.p); got != (test.expected && test.name != "bytes after the last segment") {
			t.Errorf("%s %x: exact: got %v", test.name, test.p, got)
		}
	}
}
