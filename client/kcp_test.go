package client

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/turbotunnel"
)

// Not every version of kcp-go can be used. Those before v5.6.72 refuse packets of less
// than 50 bytes, which is all that fits into a query with a domain of 14 characters.
// Those since v5.7.4 cut packets after 1472 bytes, but servers up to v0.2.9 send up to
// 1500 with a high -mtu.
func TestKCPPacketSizes(t *testing.T) {
	packetConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, "")
	defer packetConn.Close()
	conn, err := kcp.NewConn2(turbotunnel.DummyAddr{}, nil, 0, 0, packetConn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if !conn.SetMtu(25) {
		t.Error("cannot send packets of 25 bytes")
	}

	p := make([]byte, 1500)
	binary.LittleEndian.PutUint32(p, conn.GetConv())
	p[4] = kcp.IKCP_CMD_PUSH
	binary.LittleEndian.PutUint32(p[20:], uint32(len(p)-kcp.IKCP_OVERHEAD))
	packetConn.QueueIncoming(p, turbotunnel.DummyAddr{})
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if n, err := conn.Read(make([]byte, len(p))); n != len(p)-kcp.IKCP_OVERHEAD || err != nil {
		t.Errorf("received %d bytes from a packet of %d: %v", n, len(p), err)
	}
}
