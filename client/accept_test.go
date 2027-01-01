package client

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/net2share/vaydns/turbotunnel"
)

func TestReservedFiles(t *testing.T) {
	for _, test := range []struct {
		workers, sockets, locals, expected int
	}{
		{100, 0, 0, 16},
		{100, 0, 50, 50},
		{100, 0, 1000, 100},
		{100, 30, 0, -14},
		{100, 30, 50, 20},
		{100, 100, 1000, 0},
		{4, 1, 50, 3},
	} {
		c := &UDPPacketConn{numWorkers: test.workers}
		c.sockets.Store(int32(test.sockets))
		tr := &transport{resolverConn: c}
		if n := tr.reservedFiles(test.locals); n != test.expected {
			t.Errorf("%+v: got %d", test, n)
		}
	}
	tr := &transport{resolverConn: &TLSPacketConn{}}
	if n := tr.reservedFiles(1000); n != 16 {
		t.Errorf("with a DoT connection: got %d, expected 16", n)
	}
}

// severalConns returns a manyConn with these connections, and with a resolver that is not open.
func severalConns(conns ...net.PacketConn) *manyConn {
	c := &manyConn{mu: new(sync.Mutex), entries: []*entry{{}}}
	for _, conn := range conns {
		c.entries = append(c.entries, &entry{conn: &wayConn{PacketConn: conn}})
	}
	return c
}

// With several resolvers, the UDP workers of all of them need files.
func TestReservedFilesSeveral(t *testing.T) {
	first, second := &UDPPacketConn{numWorkers: 100}, &UDPPacketConn{numWorkers: 20}
	first.sockets.Store(30)
	second.sockets.Store(5)
	tr := &transport{resolverConn: severalConns(first, &TLSPacketConn{}, second)}
	for locals, expected := range map[int]int{0: 16 - 35, 50: 50 - 35, 1000: 120 - 35} {
		if n := tr.reservedFiles(locals); n != expected {
			t.Errorf("with %d local connections: got %d, expected %d", locals, n, expected)
		}
	}
	tr = &transport{resolverConn: severalConns(&TLSPacketConn{})}
	if n := tr.reservedFiles(1000); n != 16 {
		t.Errorf("without UDP: got %d, expected 16", n)
	}
}

// The sockets of the UDP workers are counted while their queries are open.
func TestUDPPacketConnCountsSockets(t *testing.T) {
	resolver, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	c, _, err := NewUDPPacketConn(resolver.LocalAddr(), nil, 5, time.Minute, true, 8, turbotunnel.QueueOverflowDrop)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	const queries = 3
	for i := 0; i < queries; i++ {
		c.WriteTo([]byte("query"), resolver.LocalAddr())
	}
	var from []net.Addr
	resolver.SetDeadline(time.Now().Add(20 * time.Second))
	for i := 0; i < queries; i++ {
		_, addr, err := resolver.ReadFrom(make([]byte, 100))
		if err != nil {
			t.Fatal(err)
		}
		from = append(from, addr)
	}
	if n := c.sockets.Load(); n != queries {
		t.Errorf("%d queries are open, but %d sockets are counted", queries, n)
	}

	for _, addr := range from {
		resolver.WriteTo(make([]byte, 12), addr) // an empty DNS message
	}
	for i := 0; c.sockets.Load() != 0; i++ {
		if i == 2000 {
			t.Fatalf("no query is open, but %d sockets are counted", c.sockets.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
}
