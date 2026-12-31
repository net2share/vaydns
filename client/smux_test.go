package client

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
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
			// A small request waits for one frame of each step, and with larger ones, that takes twice as long.
			if n := <-largest; n == 0 || n > 2048 {
				t.Errorf("largest frame: %d bytes", n)
			}
		})
	}
}

func TestEffectiveBuffers(t *testing.T) {
	const kb, mb = 1 << 10, 1 << 20
	for _, test := range []struct{ session, stream, expectedSession, expectedStream int }{
		{0, 0, 16 * mb, 1 * mb},
		{0, 256 * kb, 16 * mb, 256 * kb},
		{64 * mb, 0, 64 * mb, 1 * mb},
		{8 * mb, 0, 8 * mb, 512 * kb},
		{4 * mb, 0, 4 * mb, 256 * kb},
		{1 * mb, 0, 1 * mb, 256 * kb},
		{4 * mb, 2 * mb, 4 * mb, 2 * mb},
	} {
		config := (&Tunnel{MaxSessionBuffer: test.session, MaxStreamBuffer: test.stream}).smuxConfig()
		if config.MaxReceiveBuffer != test.expectedSession || config.MaxStreamBuffer != test.expectedStream {
			t.Errorf("%+v: got %d and %d", test, config.MaxReceiveBuffer, config.MaxStreamBuffer)
		}
	}
	for session, expected := range map[int]bool{0: false, 4 * mb: true} {
		tunnel := withSettings(&Tunnel{MaxSessionBuffer: session})
		if logged := logs(t, tunnel, " MaxSessionBuffer=4194304 MaxStreamBuffer=262144"); logged != expected {
			t.Errorf("MaxSessionBuffer %d is logged with the settings: %v", session, logged)
		}
	}
	if math.MaxInt > math.MaxInt32 { // smux would refuse it in every attempt to connect
		tunnel := withSettings(&Tunnel{MaxSessionBuffer: math.MaxInt})
		if err := tunnel.Check(); err == nil || !strings.Contains(err.Error(), "must be at most 2147483647") {
			t.Errorf("a very large MaxSessionBuffer: %v", err)
		}
	}
}

// Of paused downloads, no more than the limits is in memory. When the session is full, new
// streams get no answer until another one is closed.
func TestBufferLimits(t *testing.T) {
	const kb, mb = 1 << 10, 1 << 20
	for _, test := range []struct {
		session, stream, downloads int
		expected                   int // bytes in memory
	}{
		{0, 0, 1, 1 * mb},
		{0, 256 * kb, 1, 256 * kb},
		{1 * mb, 0, 3, 3 * 256 * kb},
		{1 * mb, 0, 6, 1 * mb},
	} {
		t.Run(fmt.Sprintf("%+v", test), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				clientConn, serverConn := net.Pipe()
				server, err := smux.Server(serverConn, new(Tunnel).smuxConfig())
				if err != nil {
					t.Fatal(err)
				}
				defer server.Close()
				var sent atomic.Int64
				go func() {
					for {
						stream, err := server.AcceptStream()
						if err != nil {
							return
						}
						go func() {
							defer stream.Close() // or its finalizer does that, which synctest does not allow
							_, err := stream.Read(make([]byte, 1))
							for err == nil {
								var n int
								n, err = stream.Write(make([]byte, 1000))
								sent.Add(int64(n))
							}
						}()
					}
				}()
				sess, err := smux.Client(clientConn, (&Tunnel{MaxSessionBuffer: test.session, MaxStreamBuffer: test.stream}).smuxConfig())
				if err != nil {
					t.Fatal(err)
				}
				defer sess.Close()
				open := func() (stream *smux.Stream, answers bool) {
					stream, err := sess.OpenStream()
					if err != nil {
						t.Fatal(err)
					}
					stream.Write([]byte{1})
					stream.SetReadDeadline(time.Now().Add(time.Second))
					_, err = stream.Read(make([]byte, 1))
					return stream, err == nil
				}
				streams := make([]*smux.Stream, test.downloads)
				for i := range streams {
					streams[i], _ = open()
				}
				synctest.Wait()
				if n, most := int(sent.Load()), test.expected+test.downloads*1000+4096; n < test.expected-test.downloads*1000 || n > most {
					t.Errorf("%d bytes are in memory, expected about %d", n, test.expected)
				}
				_, answers := open()
				if isFull := test.expected == test.session; answers == isFull {
					t.Errorf("a new stream gets an answer: %v", answers)
				}
				streams[0].Close()
				if _, answers := open(); !answers {
					t.Error("a new stream gets no answer after another one was closed")
				}
			})
		})
	}
}

// Streams that nobody reads from must not block the others.
func TestStalledStreams(t *testing.T) {
	for _, test := range []struct{ session, stalled int }{{0, 15}, {4 << 20, 15}, {1 << 20, 3}} {
		t.Run(fmt.Sprint(test), func(t *testing.T) { testStalledStreams(t, test.session, test.stalled) })
	}
}

func testStalledStreams(t *testing.T, session, stalled int) {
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

	tunnel := withSettings(&Tunnel{noiseChannel: clientConn, live: newLiveness(), MaxSessionBuffer: session})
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
	dnsConn := &DNSPacketConn{QueuePacketConn: client, acksWait: make(chan struct{}, 1)}
	for from, to := range map[*turbotunnel.QueuePacketConn]*turbotunnel.QueuePacketConn{client: server, server: client} {
		var acksWait chan struct{}
		if from == client {
			acksWait = dnsConn.acksWait
		}
		go func() {
			for {
				select {
				case <-acksWait:
					if live := dnsConn.live.Load(); live != nil {
						for p := live.acks.join(nil); p != nil; p = live.acks.join(nil) {
							to.QueueIncoming(p, addr)
						}
					}
				case p := <-from.OutgoingQueue(addr):
					if from == client {
						if !dnsConn.leaves(p, 0) { // as sendLoop does
							continue
						}
					}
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
	tunnel := withSettings(&Tunnel{transport: transport{remoteAddr: addr, dnsPacketConn: dnsConn}})
	tunnel.TunnelServer.PubKey = noise.EncodeKey(noise.PubkeyFromPrivkey(privkey))
	t.Cleanup(func() { tunnel.Close(); ln.Close(); server.Close() })
	return tunnel, ln, privkey
}
