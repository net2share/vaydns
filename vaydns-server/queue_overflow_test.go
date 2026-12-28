//go:build !race

// Not with -race: some time after the test, the server closes the queue of the client, while KCP
// still waits for room in it. QueuePacketConn expects that, but the race detector reports it.

package main

import (
	"io"
	"net"
	"testing"

	"github.com/net2share/vaydns/turbotunnel"
)

// With -queue-overflow block, KCP waits while the queue for a client is full.
func TestServerQueueOverflowBlock(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		conn, err := upstream.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		for err == nil {
			_, err = conn.Write(make([]byte, 1<<16))
		}
	}()
	// KCP sends more at once than there is room for.
	conn := mustDial(t, newTunnelTo(t, upstream.Addr().String(), 2, turbotunnel.QueueOverflowBlock))
	go io.Copy(io.Discard, conn)
	waitFor(t, "KCP to wait", func() bool { return goroutines("turbotunnel.(*QueuePacketConn).blockingSend") > 0 })
}
