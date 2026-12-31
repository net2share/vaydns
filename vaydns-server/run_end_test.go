package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
)

// endingConn is a socket that fails for good after broken is set.
type endingConn struct {
	net.PacketConn
	broken atomic.Bool
}

var errBroken = errors.New("the socket is broken")

func (c *endingConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if c.broken.Load() {
		return 0, nil, errBroken
	}
	return n, addr, err
}

// When the server ends, nobody serves its sessions any more, so they end as well, and do not wait for their clients.
func TestSessionsEndWithServer(t *testing.T) {
	recordLog(t, log.ErrorLevel) // also waits until there are no other sessions
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conn := &endingConn{PacketConn: udp}
	key := bytes.Repeat([]byte{1}, noise.KeyLen)
	ended := make(chan error, 1)
	go func() {
		ended <- run(key, oneDomain(domain), "127.0.0.1:9", conn, nil, nil, time.Minute, defaultKeepAlive, 512, 256, turbotunnel.QueueOverflowDrop, turbotunnel.WireConfig{})
	}()
	tunnel := newClient(t, udp.LocalAddr().String(), hex.EncodeToString(noise.PubkeyFromPrivkey(key)))
	defer tunnel.Close()
	mustDial(t, tunnel)
	waitFor(t, "the session", hasSessions)
	conn.broken.Store(true)
	udp.SetReadDeadline(time.Now()) // so that ReadFrom returns
	if err := <-ended; !errors.Is(err, errBroken) {
		t.Fatalf("run ends with %v", err)
	}
	began := time.Now()
	for hasSessions() {
		if time.Since(began) > 30*time.Second { // without the end of the server, it would be two minutes
			t.Fatal("there is still a session")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
