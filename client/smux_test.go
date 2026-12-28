package client

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/net2share/vaydns/internal/smux"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

// A small request has to wait until the current frame of an upload is sent, so
// the frames must be small. This holds for both ways to make a session.
func TestSmuxFrameSize(t *testing.T) {
	for name, open := range map[string]func(*Tunnel) error{
		"Connect, Dial, Serve": func(tunnel *Tunnel) error {
			tunnel.applyDefaults()
			s, err := tunnel.createSession(context.Background(), &tunnel.transport, 1000, func(*pathStats, *liveness) {})
			if err == nil {
				tunnel.kcpConn, tunnel.smuxSession = s.conn, s.Session
			}
			return err
		},
		"step by step": func(tunnel *Tunnel) error {
			if err := tunnel.InitiateKCPConn(1000); err != nil {
				return err
			}
			if err := tunnel.InitiateNoiseChannel(); err != nil {
				return err
			}
			return tunnel.InitiateSmuxSession()
		},
	} {
		t.Run(name, func(t *testing.T) {
			tunnel, ln, privkey := newTunnelInMemory(t)
			const upload = 100_000
			largest := make(chan int, 1)
			go func() {
				defer close(largest)
				conn, err := ln.AcceptKCP()
				if err != nil {
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(20 * time.Second))
				rw, err := noise.NewServer(conn, privkey)
				if err != nil {
					return
				}
				size := 0
				for received := 0; received < upload; {
					var header [8]byte
					if _, err := io.ReadFull(rw, header[:]); err != nil {
						return
					}
					n := int(binary.LittleEndian.Uint16(header[2:]))
					if _, err := io.CopyN(io.Discard, rw, int64(n)); err != nil {
						return
					}
					size = max(size, len(header)+n)
					received += n
				}
				largest <- size
			}()

			if err := open(tunnel); err != nil {
				t.Fatal(err)
			}
			stream, err := tunnel.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			stream.SetWriteDeadline(time.Now().Add(20 * time.Second))
			if _, err := stream.Write(make([]byte, upload)); err != nil {
				t.Fatal(err)
			}
			// Larger frames would also need a second Noise message each.
			if n := <-largest; n == 0 || n > 4096 {
				t.Errorf("largest frame: %d bytes", n)
			}
		})
	}
}

// Streams that nobody reads from must not block the others.
func TestStalledStreams(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	server, err := smux.Server(serverConn, (&Tunnel{KeepAlive: time.Second, IdleTimeout: time.Minute}).smuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		for {
			stream, err := server.AcceptStream()
			if err != nil {
				return
			}
			go func() {
				// Wait for a request: what arrives before OpenStream
				// has returned is lost.
				_, err := stream.Read(make([]byte, 1))
				for err == nil {
					_, err = stream.Write(make([]byte, 100_000))
				}
			}()
		}
	}()

	tunnel := withSettings(&Tunnel{noiseChannel: clientConn, live: newLiveness()})
	defer tunnel.Close()
	if err := tunnel.InitiateSmuxSession(); err != nil {
		t.Fatal(err)
	}
	read := func(n int64) error {
		stream, err := tunnel.OpenStream()
		if err != nil {
			return err
		}
		if _, err := stream.Write([]byte{1}); err != nil {
			return err
		}
		stream.SetReadDeadline(time.Now().Add(20 * time.Second))
		_, err = io.CopyN(io.Discard, stream, n)
		return err
	}
	// After the first byte, the server may send a full MaxStreamBuffer.
	const stalled = 15
	for i := 0; i < stalled; i++ {
		if err := read(1); err != nil {
			t.Fatalf("with %d stalled streams: %v", i, err)
		}
	}
	// The streams take turns, so the others are full before this one is done.
	if err := read(3 << 20); err != nil {
		t.Fatalf("with %d stalled streams: %v", stalled, err)
	}
}

// newTunnelInMemory returns a tunnel whose packets go straight to a server's KCP
// listener, and that server's private key.
func newTunnelInMemory(t *testing.T) (*Tunnel, *kcp.Listener, []byte) {
	privkey, err := noise.GeneratePrivkey()
	if err != nil {
		t.Fatal(err)
	}
	addr := turbotunnel.DummyAddr{}
	client := turbotunnel.NewQueuePacketConn(addr, 0, 0, "")
	server := turbotunnel.NewQueuePacketConn(addr, 0, 0, "")
	for from, to := range map[*turbotunnel.QueuePacketConn]*turbotunnel.QueuePacketConn{client: server, server: client} {
		go func() {
			for {
				select {
				case p := <-from.OutgoingQueue(addr):
					to.QueueIncoming(p, addr)
				case <-from.Closed():
					return
				}
			}
		}()
	}
	ln, err := kcp.ServeConn(nil, 0, 0, server)
	if err != nil {
		t.Fatal(err)
	}
	tunnel := withSettings(&Tunnel{transport: transport{remoteAddr: addr, dnsPacketConn: &DNSPacketConn{QueuePacketConn: client}}})
	tunnel.TunnelServer.PubKey = noise.EncodeKey(noise.PubkeyFromPrivkey(privkey))
	t.Cleanup(func() { tunnel.Close(); ln.Close(); server.Close() })
	return tunnel, ln, privkey
}
