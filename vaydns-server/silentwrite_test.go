package main

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/net2share/vaydns/turbotunnel"
)

// A write in a silence waits. It is no lost session, whatever its deadline.
func TestWriteInSilence(t *testing.T) {
	for _, network := range []string{"UDP", "TCP"} {
		t.Run(network, func(t *testing.T) {
			t.Parallel()
			upstream, upstreamAddr := listenUpstream(t)
			go func() {
				if c, err := upstream.Accept(); err == nil {
					defer c.Close()
					c.Write([]byte("x"))
					io.Copy(io.Discard, c)
				}
			}()
			privkey, pubkey := newKey(t)
			dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			goRun(t, dnsConn, func() {
				run(privkey, oneDomain(mustParseNames(t, "t.example.com")[0]), upstreamAddr, dnsConn, nil, nil, time.Second, 200*time.Millisecond, 512, 256, "", turbotunnel.WireConfig{})
			})
			p := newPath(t, network, dnsConn.LocalAddr().String(), pubkey)
			tunnel := p.newTunnel(t)
			quickOutages(tunnel)
			conn := mustDial(t, tunnel)
			conn.Write([]byte("x"))
			if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			p.silent.Store(true)
			sent := 1
			for i := range 4 { // 0 to 6 seconds: before and after the client has noticed the silence
				conn.SetWriteDeadline(time.Now().Add(1500 * time.Millisecond))
				n, err := conn.Write(make([]byte, 3_000_000))
				sent += n
				if errors.Is(err, net.ErrClosed) || !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("write %d in the silence: %d bytes, %v", i, n, err)
				}
			}
			conn.SetWriteDeadline(time.Time{})
			time.AfterFunc(time.Second, func() { p.silent.Store(false) })
			n, err := conn.Write(make([]byte, 1000))
			if err != nil {
				t.Errorf("write at the end of the silence: %v", err)
			}
			t.Logf("%d bytes written in all", sent+n)
		})
	}
}
