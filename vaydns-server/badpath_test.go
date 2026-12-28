package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/net2share/vaydns/client"
)

// startTunnel connects a client to its server.
func startTunnel(t *testing.T, tunnel *client.Tunnel) {
	t.Helper()
	for _, open := range []func() error{
		tunnel.InitiateResolverConnection,
		func() error { return tunnel.InitiateDNSPacketConn(tunnel.TunnelServer.Addr) },
		func() error { return tunnel.InitiateKCPConn(0) },
		tunnel.InitiateNoiseChannel,
		tunnel.InitiateSmuxSession,
	} {
		if err := open(); err != nil {
			t.Fatal(err)
		}
	}
}

// Over a path with a long delay that loses packets, all data must arrive unchanged,
// and a large transfer must not hold up small requests.
func TestBadPath(t *testing.T) {
	serverAddr, pubkey := newEchoServer(t)
	var answers atomic.Int32
	relayAddr := newRelay(t, serverAddr, func(p []byte) []byte {
		if answers.Add(1)%20 == 0 {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
		return p
	})
	for _, shared := range []bool{false, true} {
		t.Run(fmt.Sprintf("shared socket %v", shared), func(t *testing.T) {
			t.Parallel()
			tunnel := newClient(t, relayAddr, pubkey)
			tunnel.Resolver.UDPSharedSocket = shared
			defer tunnel.Close()
			startTunnel(t, tunnel)

			// request sends n bytes over a stream of its own and gets them back.
			var received atomic.Int64 // by all requests
			request := func(n int) error {
				stream, err := tunnel.OpenStream()
				if err != nil {
					return err
				}
				defer stream.Close()
				stream.SetDeadline(time.Now().Add(2 * time.Minute))
				data, got := make([]byte, n), make([]byte, n)
				rand.Read(data)
				go stream.Write(data)
				for rest := got; len(rest) > 0; {
					n, err := stream.Read(rest)
					if err != nil {
						return err
					}
					received.Add(int64(n))
					rest = rest[n:]
				}
				if !bytes.Equal(got, data) {
					return errors.New("the data has changed")
				}
				return nil
			}
			large := make(chan error, 1)
			go func() { large <- request(100_000) }()
			for most := int64(0); ; {
				select {
				case err := <-large:
					if err != nil {
						t.Errorf("large transfer: %v", err)
					}
					t.Logf("small requests waited for up to %d bytes of the large transfer", most)
					if most > 60_000 {
						t.Error("the large transfer holds up small requests")
					}
					return
				default:
				}
				before := received.Load()
				if err := request(10); err != nil {
					t.Fatalf("small request: %v", err)
				}
				most = max(most, received.Load()-before)
			}
		})
	}
}
