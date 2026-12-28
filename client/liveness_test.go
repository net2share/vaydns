package client

import (
	"context"
	"encoding/binary"
	"io"
	"math"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/net2share/vaydns/internal/smux"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

// newSessionInMemory starts a session. It returns the client's end, and the
// server's KCP connection and Noise channel.
func newSessionInMemory(t *testing.T, idleTimeout, keepAlive time.Duration) (*smux.Session, *kcp.UDPSession, io.ReadWriteCloser) {
	tunnel, ln, privkey := newTunnelInMemory(t)
	tunnel.IdleTimeout, tunnel.KeepAlive = idleTimeout, keepAlive
	tunnel.applyDefaults()
	type end struct {
		conn *kcp.UDPSession
		rw   io.ReadWriteCloser
	}
	server := make(chan end, 1)
	go func() {
		defer close(server)
		conn, err := ln.AcceptKCP()
		if err != nil {
			return
		}
		if rw, err := noise.NewServer(conn, privkey); err == nil {
			server <- end{conn, rw}
		}
	}()
	sess, err := tunnel.createSession(context.Background(), &tunnel.transport, 1000, func(*pathStats, *liveness) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sess.close)
	s := <-server
	if s.rw == nil {
		t.Fatal("no session at the server")
	}
	return sess.Session, s.conn, s.rw
}

func waitClosed(t *testing.T, sess *smux.Session) {
	t.Helper()
	select {
	case <-sess.CloseChan():
	case <-time.After(20 * time.Second):
		t.Fatal("the session is still open")
	}
}

// On a slow path, a message may take much longer than the idle timeout. The
// session goes on as long as parts of it arrive, up to a limit (see TestStalledServer).
// Acknowledgements are not enough.
func TestSlowServer(t *testing.T) {
	const idleTimeout, maxSilence = 500 * time.Millisecond, 750 * time.Millisecond
	sess, conn, rw := newSessionInMemory(t, idleTimeout, 20*time.Millisecond)
	go io.Copy(io.Discard, rw)                                    // acknowledges what it reads
	if _, err := conn.Write([]byte{60_000 >> 8, 0}); err != nil { // the length of a Noise message
		t.Fatal(err)
	}
	var longest time.Duration
	last := time.Now()
	for start := last; last.Sub(start) < maxSilence*3/2; time.Sleep(maxSilence / 50) {
		now := time.Now()
		longest = max(longest, now.Sub(last))
		last = now
		if _, err := conn.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		if sess.IsClosed() {
			if longest > maxSilence/2 {
				t.Skipf("this machine is too slow: %v between two packets", longest)
			}
			t.Fatalf("closed after %v although data arrives", now.Sub(start))
		}
	}
	waitClosed(t, sess)
	if d := time.Since(last); d < maxSilence {
		t.Errorf("closed only %v after the last data", d)
	}
}

// If only small answers get through, one lost large answer holds back everything after
// it, although data goes on arriving. The session must end some time.
func TestStalledServer(t *testing.T) {
	const idleTimeout, maxSilence = 200 * time.Millisecond, 300 * time.Millisecond
	sess, conn, _ := newSessionInMemory(t, idleTimeout, 20*time.Millisecond)
	if _, err := conn.Write([]byte{60_000 >> 8, 0}); err != nil { // the length of a Noise message
		t.Fatal(err)
	}
	start := time.Now()
	for !sess.IsClosed() {
		if d := time.Since(start); d > 20*time.Second {
			t.Fatalf("still open after %v", d)
		}
		conn.Write([]byte("x"))
		time.Sleep(maxSilence / 50)
	}
	if d := time.Since(start); d < maxStall*maxSilence {
		t.Logf("closed after %v, because this machine is slow", d)
	}
}

// So does one whose data smux does not understand.
func TestWrongProtocol(t *testing.T) {
	sess, _, rw := newSessionInMemory(t, time.Hour, time.Minute)
	if _, err := rw.Write([]byte{99, 0, 0, 0, 0, 0, 0, 0}); err != nil { // the version of smux
		t.Fatal(err)
	}
	waitClosed(t, sess)
}

// A session that cannot be read from any more ends at once.
func TestBrokenChannel(t *testing.T) {
	sess, conn, _ := newSessionInMemory(t, time.Hour, time.Minute)
	if _, err := conn.Write([]byte("\x00\x14 not encrypted at all")); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, sess)
}

// While local connections do not take their data, smux stops reading, and so no
// more data arrives. That must not end the session.
func TestPausedDownloads(t *testing.T) {
	const idleTimeout = 300 * time.Millisecond
	clientConn, serverConn := net.Pipe()
	tunnel := withSettings(&Tunnel{noiseChannel: clientConn, live: newLiveness(), IdleTimeout: idleTimeout, KeepAlive: idleTimeout / 10})
	defer tunnel.Close()
	server, err := smux.Server(serverConn, tunnel.smuxConfig())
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
				for err == nil {
					_, err = stream.Write(make([]byte, 100_000))
				}
			}()
		}
	}()
	if err := tunnel.InitiateSmuxSession(); err != nil {
		t.Fatal(err)
	}

	hasStopped := func() bool {
		for i := 0; i < 100; i++ {
			if tunnel.live.wait.Load() != 0 || tunnel.smuxSession.IsClosed() {
				return false
			}
			time.Sleep(time.Millisecond)
		}
		return true
	}
	var streams []net.Conn
	for !hasStopped() {
		stream, err := tunnel.OpenStream()
		if err != nil {
			t.Fatalf("after %d streams: %v", len(streams), err)
		}
		streams = append(streams, stream)
		// The server sends much only after a part has been read.
		stream.SetReadDeadline(time.Now().Add(time.Second))
		io.CopyN(io.Discard, stream, 600_000)
	}
	time.Sleep(5 * idleTimeout)
	results := make(chan error)
	for _, stream := range streams {
		stream.SetReadDeadline(time.Now().Add(20 * time.Second))
		go func() {
			_, err := io.CopyN(io.Discard, stream, 2_000_000)
			results <- err
		}()
	}
	for range streams {
		if err := <-results; err != nil {
			t.Errorf("with %d streams: %v", len(streams), err)
		}
	}
}

func TestLivenessLeft(t *testing.T) {
	const maxSilence = 15 * time.Second
	for _, test := range []struct {
		name             string
		data, wait, late time.Duration // data and wait: how long ago; 0 for never
		left             time.Duration
		reason           string
	}{
		{"not waiting", time.Hour, 0, 0, maxSilence, ""},
		{"no data yet", 0, 10 * time.Second, 0, 5 * time.Second, ""},
		{"no data since it waits", 20 * time.Second, 10 * time.Second, 0, 5 * time.Second, ""},
		{"data while it waits", 2 * time.Second, 10 * time.Second, 0, 13 * time.Second, ""},
		{"data for a long time", time.Second, 70 * time.Second, 0, 5 * time.Second, ""},
		{"silent", time.Minute, 20 * time.Second, 0, 0, "no data from the server for 20s"},
		{"only parts", time.Second, 80 * time.Second, 0, 0, "no complete data from the server for 1m20s, only parts"},
		{"program was stopped", time.Minute, time.Minute, 30 * time.Second, resumeTime, ""},
	} {
		l := newLiveness()
		l.start = l.start.Add(-2 * time.Hour)
		if test.data > 0 {
			l.data.Store(l.now() - int64(test.data))
		}
		if test.wait > 0 {
			l.wait.Store(l.now() - int64(test.wait))
		}
		left, reason := l.left(maxSilence, test.late)
		if left > test.left || left < test.left-time.Second/2 || reason != test.reason {
			t.Errorf("%s: %v, %q", test.name, left, reason)
		}
	}
}

func TestDataLength(t *testing.T) {
	const conv = 0x01020304
	segment := func(conv uint32, cmd byte, data string) string {
		p := binary.LittleEndian.AppendUint32(nil, conv)
		p = append(p, cmd)
		p = append(p, make([]byte, 15)...)
		p = binary.LittleEndian.AppendUint32(p, uint32(len(data)))
		return string(p) + data
	}
	const push, ack, ask = kcp.IKCP_CMD_PUSH, kcp.IKCP_CMD_ACK, kcp.IKCP_CMD_WASK
	for _, test := range []struct {
		packet   string
		expected int // -1 without data
	}{
		{"", -1},
		{segment(conv, push, "x"), 1},
		{segment(conv, push, "x")[:23], -1},
		{segment(conv, ack, "") + segment(conv, ask, ""), -1},
		{segment(conv, ack, "") + segment(conv, ack, "") + segment(conv, push, "data"), 4},
		{segment(conv, push, "x") + segment(conv, push, "data") + segment(conv, push, "yz"), 4},
		{segment(conv+1, push, "x"), -1},
		{segment(conv, ack, "") + segment(conv+1, push, "x"), -1},
		{segment(conv, ack, "longer than the packet")[:30], -1},
		{segment(conv, ack, "")[:20] + "\xff\xff\xff\xff" + segment(conv, push, "x"), -1},
	} {
		if got := dataLength([]byte(test.packet), conv); got != test.expected {
			t.Errorf("%x: got %d, expected %d", test.packet, got, test.expected)
		}
	}
}

// A segment that says it is longer than its packet does not get to KCP.
func TestSegmentLengths(t *testing.T) {
	addr := turbotunnel.DummyAddr{}
	transport := turbotunnel.NewQueuePacketConn(addr, 0, 16, "")
	defer transport.Close()
	conn := livePacketConn{transport, newLiveness()}
	kcpConn, err := kcp.NewConn2(addr, nil, 0, 0, conn)
	if err != nil {
		t.Fatal(err)
	}
	defer kcpConn.Close()

	// packet is a data segment of the session, which says that it has length
	// bytes of data.
	packet := func(length uint32) []byte {
		p := make([]byte, kcp.IKCP_OVERHEAD, kcp.IKCP_OVERHEAD+1)
		binary.LittleEndian.PutUint32(p, kcpConn.GetConv())
		p[4] = kcp.IKCP_CMD_PUSH
		binary.LittleEndian.PutUint16(p[6:], 64)
		binary.LittleEndian.PutUint32(p[20:], length)
		return append(p, 'x')
	}
	for _, length := range []uint32{2, math.MaxInt32, math.MaxInt32 + 1, math.MaxUint32} {
		transport.QueueIncoming(packet(length), addr)
	}
	transport.QueueIncoming(packet(1), addr)
	kcpConn.SetReadDeadline(time.Now().Add(20 * time.Second))
	buf := make([]byte, 100)
	if n, err := kcpConn.Read(buf); err != nil || string(buf[:n]) != "x" {
		t.Errorf("got %q, %v", buf[:n], err)
	}

	// The same, without KCP, which would refuse them too where int has 64 bits.
	other := turbotunnel.NewQueuePacketConn(addr, 0, 16, "")
	defer other.Close()
	other.QueueIncoming(packet(2), addr)
	other.QueueIncoming(packet(1), addr)
	n, _, err := livePacketConn{other, newLiveness()}.ReadFrom(buf)
	if err != nil || binary.LittleEndian.Uint32(buf[20:n]) != 1 {
		t.Errorf("got %x, %v", buf[:n], err)
	}
}

// packetReader is a connection that always gets the same packet.
type packetReader struct {
	net.PacketConn
	packet []byte
}

func (r packetReader) ReadFrom(p []byte) (int, net.Addr, error) {
	return copy(p, r.packet), turbotunnel.DummyAddr{}, nil
}

// A stream begins just when KCP is about to rest.
func TestUseWhenRestBegins(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		live, interval := newLiveness(), 0
		live.setInterval = func(ms int) {
			if ms == kcpIdleInterval {
				live.use()
			}
			interval = ms
		}
		time.Sleep(idleAfter + time.Second)
		channel := liveChannel{struct {
			io.Reader
			io.Writer
			io.Closer
		}{Writer: io.Discard}, live}
		channel.Write(make([]byte, smuxHeader))
		if interval != kcpInterval {
			t.Errorf("KCP runs every %d ms, expected %d", interval, kcpInterval)
		}
	})
}

// While nobody uses the tunnel, KCP rests, so that it does not wake the processor all
// the time. In use, it must not, or data arrives later.
func TestIdleTunnelRests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clientConn, serverConn := net.Pipe()
		defer serverConn.Close()
		go io.Copy(io.Discard, serverConn)
		live := newLiveness()
		live.conv.Store(1)
		var interval atomic.Int64
		live.setInterval = func(ms int) { interval.Store(int64(ms)) }
		tunnel := withSettings(&Tunnel{noiseChannel: clientConn, live: live, KeepAlive: time.Second, IdleTimeout: time.Minute})
		defer tunnel.Close()
		if err := tunnel.InitiateSmuxSession(); err != nil {
			t.Fatal(err)
		}
		stream, err := tunnel.OpenStream()
		if err != nil {
			t.Fatal(err)
		}

		send := func() {
			if _, err := stream.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
		}
		receive := func(length int) {
			p := append(kcpPacket(1, 0)[:kcp.IKCP_OVERHEAD], make([]byte, length)...)
			binary.LittleEndian.PutUint32(p[20:], uint32(length))
			livePacketConn{packetReader{packet: p}, live}.ReadFrom(make([]byte, len(p)))
		}
		check := func(when string, expected int64) {
			t.Helper()
			synctest.Wait()
			if ms := interval.Load(); ms != expected {
				t.Errorf("%s, KCP runs every %d ms, expected %d", when, ms, expected)
			}
		}
		for _, use := range []struct {
			when string
			do   func()
		}{
			{"when a program sends", send},
			{"when the server sends", func() { receive(keepaliveLength + 1) }},
			{"when a program sends again", send},
		} {
			use.do()
			check(use.when, 10)
			time.Sleep(9500 * time.Millisecond)
			receive(keepaliveLength)
			check("9.5 s after that", 10)
			time.Sleep(2 * time.Second) // until after the next keepalive of the client
			receive(keepaliveLength)
			check("11.5 s after that", 50)
		}
	})
}

// newQuietSession starts an smux session with a server that says nothing.
func newQuietSession(t *testing.T, tunnel *Tunnel) {
	clientConn, serverConn := net.Pipe()
	go io.Copy(io.Discard, serverConn)
	tunnel.noiseChannel, tunnel.live, tunnel.IdleTimeout = clientConn, newLiveness(), time.Hour
	t.Cleanup(func() { tunnel.Close(); serverConn.Close() })
	if err := withSettings(tunnel).InitiateSmuxSession(); err != nil {
		t.Fatal(err)
	}
}

// The session ends when the server does not have it, unless the server is still there.
func TestServerLost(t *testing.T) {
	addr := turbotunnel.DummyAddr{}
	const conv, wait = 0x01020304, time.Second
	const lost, ack = 0, kcp.IKCP_CMD_ACK
	type packet struct {
		cmd  byte // or lost
		conv uint32
	}
	for _, test := range []struct {
		name    string
		packets []packet
		closed  bool
	}{
		{"lost", []packet{{lost, conv}}, true},
		{"another session", []packet{{lost, conv + 1}}, false},
		{"still there", []packet{{lost, conv}, {ack, conv}}, false},
		{"another one is there", []packet{{lost, conv}, {ack, conv + 1}}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			tunnel := new(Tunnel)
			newQuietSession(t, tunnel)
			tunnel.live.conv.Store(conv)
			tunnel.live.lostTime = wait
			queue := turbotunnel.NewQueuePacketConn(addr, 0, 16, "")
			defer queue.Close()
			go func() {
				for err := error(nil); err == nil; {
					_, _, err = livePacketConn{queue, tunnel.live}.ReadFrom(make([]byte, 100))
				}
			}()
			for start := time.Now(); test.closed || time.Since(start) < 2*wait; {
				for _, packet := range test.packets { // again and again
					p := binary.LittleEndian.AppendUint32(nil, packet.conv)
					if packet.cmd != lost {
						p = append(p, packet.cmd)
						p = append(p, make([]byte, kcp.IKCP_OVERHEAD-len(p))...)
					}
					queue.QueueIncoming(p, addr)
				}
				select {
				case <-tunnel.smuxSession.CloseChan():
					if d := time.Since(start); !test.closed || d < wait {
						t.Errorf("closed after %v", d)
					}
					return
				case <-time.After(wait / 4):
				}
				if time.Since(start) > 20*time.Second {
					t.Fatal("still open")
				}
			}
		})
	}
}

// The clock of Windows can stand still for 16 ms. What happens in the first moment must not
// be noted as 0, which means that the server has not lost the session, and that smux does
// not wait for data.
func TestLivenessInFirstMoment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // the clock stands still until all goroutines wait
		tunnel := new(Tunnel)
		newQuietSession(t, tunnel)
		tunnel.live.serverLost()
		tunnel.live.lost.Store(0) // as if a packet of the session had arrived
		time.Sleep(2 * tunnel.live.lostTime)
		if tunnel.smuxSession.IsClosed() {
			t.Error("closed although the server is still there")
		}

		live := newLiveness()
		local, remote := net.Pipe()
		defer remote.Close()
		go liveChannel{local, live}.Read(make([]byte, 1))
		time.Sleep(time.Minute)
		if left, _ := live.left(time.Minute, 0); left > 0 {
			t.Errorf("goes on for %v after a minute without data", left)
		}
	})
}

// A quiet session may get nothing else until the next keepalive.
func TestLostTime(t *testing.T) {
	for _, test := range []struct {
		tunnel   *Tunnel
		expected time.Duration
	}{
		{&Tunnel{}, 3 * time.Second},
		{&Tunnel{KeepAlive: 10 * time.Second}, 10 * time.Second},
		{&Tunnel{TunnelServer: TunnelServer{DnsttCompat: true}}, DnsttKeepAlive},
	} {
		newQuietSession(t, test.tunnel)
		if d := test.tunnel.live.lostTime; d != test.expected {
			t.Errorf("KeepAlive %v: %v, expected %v", test.tunnel.effectiveKeepAlive(), d, test.expected)
		}
	}

	live := newLiveness() // during the handshake, there is no session to end
	live.serverLost()
	if live.lost.Load() != 0 {
		t.Error("the end of the session was noted without a session")
	}
}
