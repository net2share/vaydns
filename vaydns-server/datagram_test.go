package main

import (
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/net2share/vaydns/turbotunnel"
)

// windowsConn fails its first read as Windows does for a datagram that is longer
// than the buffer.
type windowsConn struct {
	net.PacketConn
	failed bool
}

func (c *windowsConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if !c.failed {
		c.failed = true
		return 0, nil, &net.OpError{Op: "read", Net: "udp", Err: os.NewSyscallError("wsarecvfrom", syscall.Errno(10040))}
	}
	return c.PacketConn.ReadFrom(p)
}

func TestRecvLoopLongDatagram(t *testing.T) {
	for _, windows := range []bool{false, true} {
		server, client := udpPair(t)
		if windows {
			server = &windowsConn{PacketConn: server}
		}
		ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
		defer ttConn.Close()
		ch := make(chan *record, 8)
		ended := make(chan error, 1)
		go func() {
			ended <- recvLoop(oneDomain(testDomain), server, ttConn, newRecentAnswers(), newClientPaths(nil), newShortNames(), ch, nil, &ServerStats{}, turbotunnel.WireConfig{ClientIDSize: 2})
		}()
		for _, p := range [][]byte{make([]byte, 5000), testQuery(t, []byte("ab"))} {
			if _, err := client.Write(p); err != nil {
				t.Fatal(err)
			}
		}
		select {
		case <-ch:
		case err := <-ended:
			t.Fatalf("the loop ended: %v", err)
		case <-time.After(10 * time.Second):
			t.Fatal("no answer")
		}
	}
}
