package main

import (
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"runtime/debug"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
)

// newTunnelTo starts a server for upstream, and returns a client for it.
func newTunnelTo(t *testing.T, upstream string, queueSize int, mode turbotunnel.QueueOverflowMode) *client.Tunnel {
	t.Helper()
	privkey, err := noise.GeneratePrivkey()
	if err != nil {
		t.Fatal(err)
	}
	dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		run(privkey, testDomain, upstream, dnsConn, nil, nil, defaultIdleTimeout, defaultKeepAlive, queueSize, 100, mode, turbotunnel.WireConfig{})
	}()
	t.Cleanup(func() { dnsConn.Close(); <-done })
	tunnel := newClient(t, dnsConn.LocalAddr().String(), hex.EncodeToString(noise.PubkeyFromPrivkey(privkey)))
	tunnel.TunnelServer.Addr = testDomain
	t.Cleanup(func() { tunnel.Close() })
	return tunnel
}

// Without the upstream, connections end, and the log of the server says why.
func TestUpstreamFails(t *testing.T) {
	defer debug.SetGCPercent(debug.SetGCPercent(-1)) // it would also close a stream that is left over
	hook := recordLog(t, log.WarnLevel)
	tunnel := newTunnelTo(t, "127.0.0.1:0", 100, "") // nobody can listen on port 0
	err := os.ErrDeadlineExceeded
	for try := 0; try < 5 && errors.Is(err, os.ErrDeadlineExceeded); try++ { // the client can miss an end that comes too soon
		conn := mustDial(t, tunnel)
		conn.SetReadDeadline(time.Now().Add(4 * time.Second))
		_, err = conn.Read(make([]byte, 1))
	}
	if err != io.EOF {
		t.Errorf("read: %v, expected the end", err)
	}
	waitFor(t, "a message about the upstream", func() bool { return logged(hook, "connect upstream") > 0 })
}
