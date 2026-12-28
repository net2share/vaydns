package client

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/turbotunnel"
)

// kcpPacket returns a packet of a KCP conversation with one byte of data.
func kcpPacket(conv, sn uint32) []byte {
	p := make([]byte, kcp.IKCP_OVERHEAD+1)
	binary.LittleEndian.PutUint32(p, conv)
	p[4] = kcp.IKCP_CMD_PUSH
	binary.LittleEndian.PutUint16(p[6:], 256)
	binary.LittleEndian.PutUint32(p[12:], sn)
	binary.LittleEndian.PutUint32(p[20:], 1)
	return p
}

// mustSend returns the next packet that KCP sends.
func mustSend(t *testing.T, queue <-chan []byte, otherwise string) []byte {
	t.Helper()
	select {
	case p := <-queue:
		return p
	case <-time.After(10 * time.Second):
		t.Fatal(otherwise)
		return nil
	}
}

func newKCPConn(t *testing.T, window int) (*turbotunnel.QueuePacketConn, *kcp.UDPSession) {
	t.Helper()
	packetConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, "")
	conn, err := kcp.NewConn2(turbotunnel.DummyAddr{}, nil, 0, 0, packetConn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close(); packetConn.Close() })
	conn.SetStreamMode(true)
	conn.SetNoDelay(0, 10, 0, 1) // as the client and the server do
	conn.SetWindowSize(window, window)
	time.Sleep(50 * time.Millisecond) // kcp-go since v5.7.11 stops the timer of a quiet session
	return packetConn, conn
}

// Not every version of kcp-go can be used. Those before v5.6.72 refuse packets of less
// than 50 bytes, which is all that fits into a query with a domain of 14 characters.
// Those since v5.7.3 cut packets after 1472 bytes, but servers up to v0.2.9 send up to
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

// stuckPacketConn is a connection that has no room for more packets: with
// -queue-overflow block, writes wait until it is closed.
type stuckPacketConn struct {
	*turbotunnel.QueuePacketConn
	writing chan struct{} // receives a value when a write begins
}

func (c stuckPacketConn) WriteTo([]byte, net.Addr) (int, error) {
	c.writing <- struct{}{}
	<-c.Closed()
	return 0, net.ErrClosed
}

// In kcp-go since v5.7.1, all sessions share a few goroutines for sending, and a
// connection that blocks keeps one of them. A program with several tunnels then stands
// still when some of them have no room. Since v5.7.3, Close waits for the write.
func TestKCPBlockedConnections(t *testing.T) {
	mustReceive := func(ch <-chan struct{}, otherwise string) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(10 * time.Second):
			t.Fatal(otherwise)
		}
	}
	closed := make(chan struct{})
	for i := range 20 {
		stuck := stuckPacketConn{
			turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, turbotunnel.QueueOverflowBlock),
			make(chan struct{}, 100),
		}
		conn, err := kcp.NewConn2(turbotunnel.DummyAddr{}, nil, 0, 0, stuck)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		defer stuck.Close() // first, so that no write blocks any more
		if _, err := conn.Write([]byte("data")); err != nil {
			t.Fatal(err)
		}
		mustReceive(stuck.writing, "a session does not send while others are blocked")
		if i == 0 {
			go func() { conn.Close(); close(closed) }()
		}
	}
	mustReceive(closed, "Close waits for a write that blocks")
}

// A server gets many packets at the same time and has one answer for each query at most.
// kcp-go since v5.7.11 acknowledges every packet of a quiet session with a packet of its
// own, which makes uploads much slower. Others collect the acknowledgements.
func TestKCPCollectsAcknowledgements(t *testing.T) {
	packetConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, "")
	defer packetConn.Close()
	conn, err := kcp.NewConn2(turbotunnel.DummyAddr{}, nil, 0, 0, packetConn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetStreamMode(true)
	conn.SetNoDelay(0, 10, 0, 1) // as the client and the server do
	conn.SetWindowSize(256, 256)

	const packets = 50
	start := time.Now()
	for sn := range uint32(packets) {
		p := make([]byte, 100)
		binary.LittleEndian.PutUint32(p, conn.GetConv())
		p[4] = kcp.IKCP_CMD_PUSH
		binary.LittleEndian.PutUint16(p[6:], 256)
		binary.LittleEndian.PutUint32(p[12:], sn)
		binary.LittleEndian.PutUint32(p[20:], uint32(len(p)-kcp.IKCP_OVERHEAD))
		packetConn.QueueIncoming(p, turbotunnel.DummyAddr{})
		time.Sleep(time.Millisecond)
	}
	sent := 0
	timeout := time.After(10 * time.Second)
	for received := uint32(0); received < packets; {
		select {
		case p := <-packetConn.OutgoingQueue(turbotunnel.DummyAddr{}):
			sent++
			received = binary.LittleEndian.Uint32(p[16:]) // all packets below this number
		case <-timeout:
			t.Fatalf("%d of %d packets are acknowledged", received, packets)
		}
	}
	// The timer of a session runs every 10 ms, and in newer versions up to 5 ms early.
	if most := 2 + int(time.Since(start)/(5*time.Millisecond)); sent > most {
		t.Errorf("%d packets to acknowledge %d, expected at most %d", sent, packets, most)
	}
}

// The interval of a tunnel must get to KCP. How often KCP runs shows in how often it
// acknowledges what it gets.
func TestKCPInterval(t *testing.T) {
	packetConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, "")
	defer packetConn.Close()
	const packets = 40
	tunnel := &Tunnel{transport: transport{remoteAddr: turbotunnel.DummyAddr{}, dnsPacketConn: &DNSPacketConn{QueuePacketConn: packetConn}}}
	// KCP does not wait for its next run when the acknowledgements fill a packet.
	conn, live, err := tunnel.openKCP(&tunnel.transport, 2*packets*kcp.IKCP_OVERHEAD)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	live.setInterval(1000) // the default of kcp-go is 100

	start := time.Now()
	for range packets {
		packetConn.QueueIncoming(kcpPacket(conn.GetConv(), 0), turbotunnel.DummyAddr{})
		time.Sleep(10 * time.Millisecond)
	}
	sent, took := len(packetConn.OutgoingQueue(turbotunnel.DummyAddr{})), time.Since(start)
	// On a slow machine, KCP runs less often, never more often.
	if most := 2 + int(took/time.Second); sent > most {
		t.Errorf("KCP has acknowledged %d times in %v, expected at most %d", sent, took, most)
	}
}

// Queries and answers get lost, also the only one of a session that is quiet otherwise.
func TestKCPSendsLostPacketAgain(t *testing.T) {
	packetConn, conn := newKCPConn(t, 256)
	if _, err := conn.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		mustSend(t, packetConn.OutgoingQueue(turbotunnel.DummyAddr{}), "a lost packet is not sent again")
	}
}

// While nobody reads, for example because a program has paused its downloads, the window
// closes. When it opens, the other side must hear of it, or it waits for up to two minutes.
func TestKCPTellsOpenWindow(t *testing.T) {
	const window = 4
	packetConn, conn := newKCPConn(t, window)
	queue := packetConn.OutgoingQueue(turbotunnel.DummyAddr{})
	for sn := range uint32(window) {
		packetConn.QueueIncoming(kcpPacket(conn.GetConv(), sn), turbotunnel.DummyAddr{})
	}
	for binary.LittleEndian.Uint16(mustSend(t, queue, "the window does not close")[6:]) != 0 {
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := conn.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	for binary.LittleEndian.Uint16(mustSend(t, queue, "nothing tells the other side that the window is open")[6:]) == 0 {
	}
}

// The same as TestKCPBlockedConnections for a server with -queue-overflow block: clients
// that do not ask for their packets must not hold up the others.
func TestKCPBlockedClients(t *testing.T) {
	packetConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, time.Hour, 1, turbotunnel.QueueOverflowBlock)
	ln, err := kcp.ServeConn(nil, 0, 0, packetConn)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ln.SetDeadline(time.Now().Add(60 * time.Second))
	for i := range uint32(20) {
		id := turbotunnel.ClientID(binary.BigEndian.AppendUint32(nil, i))
		packetConn.QueueIncoming(kcpPacket(i+1, 0), id)
		conn, err := ln.AcceptKCP()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetNoDelay(0, 0, 0, 1)
		defer packetConn.Close() // first, so that no write blocks any more
		mustSend(t, packetConn.OutgoingQueue(id), "a session does not send while others are blocked")
		for range 3 { // more than there is room for
			if _, err := conn.Write([]byte("data")); err != nil {
				t.Fatal(err)
			}
		}
	}
}
