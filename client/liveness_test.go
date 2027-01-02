package client

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math"
	"net"
	"slices"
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

// While the server does not answer any query, it may still have the session, so that goes on a
// bit longer. When it answers again, it has to show soon that it has it.
func TestOutage(t *testing.T) {
	const conv, maxSilence, clock = 7, 15 * time.Second, 5000 // the clock of KCP at the start, in ms
	addr := turbotunnel.DummyAddr{}
	segment := func(cmd byte, ts, una uint32) []byte {
		p := kcpPacket(conv, 0)
		p[4] = cmd
		binary.LittleEndian.PutUint32(p[8:], ts)
		binary.LittleEndian.PutUint32(p[16:], una)
		if cmd == kcp.IKCP_CMD_ACK {
			p = p[:kcp.IKCP_OVERHEAD]
			binary.LittleEndian.PutUint32(p[20:], 0)
		}
		return p
	}
	ack := func(sent time.Duration, una uint32) []byte { // for something sent at that time
		return segment(kcp.IKCP_CMD_ACK, clock+uint32(sent.Milliseconds()), una)
	}
	oldData := segment(kcp.IKCP_CMD_PUSH, 1<<30, 5)
	for _, test := range []struct {
		name    string
		outages []time.Duration // the server answers once a second, except until these times
		packet  []byte          // what the first answer after them has for the session
		more    time.Duration   // for how long the ones after that have it, too
		end     time.Duration   // of the session
	}{
		{"it answers all the time", nil, nil, 0, maxSilence},
		{"it does not answer any more", []time.Duration{time.Hour}, nil, 0, 20 * time.Second},
		{"short outage", []time.Duration{5 * time.Second}, nil, 0, maxSilence},
		{"nothing for the session", []time.Duration{13 * time.Second}, nil, 0, 16 * time.Second},
		{"the same earlier", []time.Duration{8 * time.Second}, nil, 0, maxSilence},
		{"the same when it is almost too late", []time.Duration{19 * time.Second}, nil, 0, 22 * time.Second},
		{"one answer, then a pause", []time.Duration{8 * time.Second, 14 * time.Second}, nil, 0, 17 * time.Second},
		{"the same, but it has the session", []time.Duration{8 * time.Second, 14 * time.Second}, ack(5*time.Second, 5), 0, 29 * time.Second},
		{"again and again", []time.Duration{6 * time.Second, 13 * time.Second, 20 * time.Second, 27 * time.Second}, nil, 0, 23 * time.Second},
		{"old data", []time.Duration{13 * time.Second}, oldData, 0, 16 * time.Second},
		{"old data earlier", []time.Duration{8 * time.Second}, oldData, 0, maxSilence},
		{"much old data", []time.Duration{13 * time.Second}, oldData, 2 * time.Second, 18 * time.Second},
		{"data goes on arriving", []time.Duration{8 * time.Second}, oldData, 5 * time.Second, 28 * time.Second},
		{"old acknowledgement", []time.Duration{13 * time.Second}, ack(500*time.Millisecond, 5), 0, 16 * time.Second},
		{"the server was started again", []time.Duration{13 * time.Second}, ack(5*time.Second, 0), 0, 16 * time.Second},
		{"it has the session", []time.Duration{13 * time.Second}, ack(5*time.Second, 5), 0, 28 * time.Second},
		{"the same with old data", []time.Duration{13 * time.Second}, slices.Concat(ack(5*time.Second, 5), oldData), 0, 28 * time.Second},
		// With patience, the session waits much longer, but only as long as there are no answers at all.
		{"patient: it answers all the time", nil, nil, 0, maxSilence},
		{"patient: it does not answer any more", []time.Duration{time.Hour}, nil, 0, 2 * time.Minute},
		{"patient: short outage", []time.Duration{5 * time.Second}, nil, 0, maxSilence},
		{"patient: nothing for the session", []time.Duration{100 * time.Second}, nil, 0, 103 * time.Second},
		{"patient: the same when it is almost too late", []time.Duration{119 * time.Second}, nil, 0, 122 * time.Second},
		{"patient: one answer, then a pause", []time.Duration{40 * time.Second, 80 * time.Second}, nil, 0, 83 * time.Second},
		{"patient: it has the session", []time.Duration{100 * time.Second}, ack(5*time.Second, 5), 0, 115 * time.Second},
		{"patient: it does not have it any more", []time.Duration{100 * time.Second}, ack(5*time.Second, 0), 0, 103 * time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				queue := turbotunnel.NewQueuePacketConn(addr, 0, 0, "")
				defer queue.Close()
				start, conn := time.Now(), livePacketConn{queue, newLiveness()}
				conn.conv.Store(conv)
				conn.quiet = 5 * time.Second
				if strings.HasPrefix(test.name, "patient") {
					conn.patience = 2 * time.Minute
				}
				conn.wait.Store(conn.now())
				conn.data.Store(conn.now())
				conn.answered()
				outages, more, due := test.outages, time.Duration(0), maxSilence // when watch calls left
				for {
					now := time.Since(start)
					if now%time.Second == 0 {
						// It begins with an acknowledgement, which has the time of the server.
						conn.WriteTo(slices.Concat(segment(kcp.IKCP_CMD_ACK, 1<<30, 5), segment(kcp.IKCP_CMD_PUSH, clock+uint32(now.Milliseconds()), 5)), addr)
						if len(outages) == 0 || now >= outages[0] {
							conn.answered()
							if len(outages) == 1 {
								more = now + test.more
							}
							outages = outages[min(1, len(outages)):]
							if len(outages) == 0 && test.packet != nil && now <= more {
								queue.QueueIncoming(test.packet, addr)
								conn.ReadFrom(make([]byte, 100))
								if test.packet[4] == kcp.IKCP_CMD_PUSH { // smux has got it, and waits for more
									conn.wait.Store(conn.now())
								}
							}
						}
					}
					if now >= due {
						left, _ := conn.left(maxSilence, 0)
						if left <= 0 {
							break
						}
						due = now + left
					}
					time.Sleep(100 * time.Millisecond)
				}
				if d := time.Since(start); d < test.end || d > test.end+100*time.Millisecond {
					t.Errorf("the session ends after %v, expected %v", d, test.end)
				}
			})
		})
	}
}

// With the default settings, a session waits for 2 minutes. A short IdleTimeout makes that shorter, and a long one longer.
func TestPatience(t *testing.T) {
	for idle, expected := range map[time.Duration]time.Duration{
		0:                2 * time.Minute,
		time.Second:      12 * time.Second,
		5 * time.Second:  time.Minute,
		20 * time.Second: 2 * time.Minute,
		time.Minute:      2 * time.Minute,
		2 * time.Minute:  4 * time.Minute,
		math.MaxInt64:    2 * 365 * 24 * time.Hour,
	} {
		if got := (&Tunnel{IdleTimeout: idle}).patience(); got != expected {
			t.Errorf("IdleTimeout %v: %v, expected %v", idle, got, expected)
		}
	}
}

// Also with short times, an outage begins before the session ends for lack of data.
func TestQuietBeforeOutage(t *testing.T) {
	for _, test := range []struct{ idle, keepAlive, expected time.Duration }{
		{0, 0, 5 * time.Second},
		{10 * time.Second, 10 * time.Second, 13 * time.Second}, // or each pause between two answers would be one
		{time.Second, 200 * time.Millisecond, 750 * time.Millisecond},
		{3 * time.Second, 2 * time.Second, 4 * time.Second},
	} {
		tunnel := &Tunnel{IdleTimeout: test.idle, KeepAlive: test.keepAlive}
		if got := tunnel.quietBeforeOutage(); got != test.expected {
			t.Errorf("%v, %v: %v, expected %v", test.idle, test.keepAlive, got, test.expected)
		}
	}
}

// An outage does not count for the time that the rest of a message may take. The outage here is longer than that.
func TestPartsAfterOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const maxSilence = 15 * time.Second
		l := newLiveness()
		l.quiet, l.patience = 5*time.Second, 2*time.Minute
		l.wait.Store(l.now())
		l.answered()
		time.Sleep(maxStall*maxSilence + 10*time.Second)
		if left, reason := l.left(maxSilence, 0); left <= 0 {
			t.Fatalf("the session ends in the outage: %s", reason)
		}
		l.answered()
		l.outage.Load().over -= int64(resumeTime + 1)
		p := kcpPacket(7, 0) // data
		l.survived(p)
		for second := range 60 { // the rest comes slowly
			l.data.Store(l.now())
			l.answered()
			if left, reason := l.left(maxSilence, 0); left <= 0 {
				t.Fatalf("the session ends %d s after the outage: %s", second, reason)
			}
			time.Sleep(time.Second)
		}
	})
}

// The server usually sends something every KeepAlive, so an outage is longer than that.
func TestOutageDependsOnKeepAlive(t *testing.T) {
	addr := turbotunnel.DummyAddr{}
	c := &DNSPacketConn{QueuePacketConn: turbotunnel.NewQueuePacketConn(addr, 0, 0, "")}
	defer c.Close()
	tunnel := withSettings(&Tunnel{KeepAlive: 4 * time.Second})
	conn, live, err := tunnel.openKCP(&transport{remoteAddr: addr, dnsPacketConn: c}, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if live.quiet != 7*time.Second || c.live.Load() != live {
		t.Errorf("an outage begins after %v, expected 7 s", live.quiet)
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

// After an outage, the client believes a server sooner that does not have the session.
func TestLostAfterOutage(t *testing.T) {
	for _, after := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			tunnel := new(Tunnel)
			newQuietSession(t, tunnel)
			wait := lostTime
			if after {
				tunnel.live.outage.Store(&outage{})
				wait = lostAfterOutage
			}
			tunnel.live.serverLost()
			time.Sleep(wait - time.Millisecond)
			if tunnel.smuxSession.IsClosed() {
				t.Errorf("after an outage: %v: closed too early", after)
			}
			time.Sleep(2 * time.Millisecond)
			if !tunnel.smuxSession.IsClosed() {
				t.Errorf("after an outage: %v: not closed after %v", after, wait)
			}
		})
	}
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

// readyPacketConn receives a value from ready when KCP has taken a packet, and at the start.
type readyPacketConn struct {
	net.PacketConn
	ready chan struct{}
}

func (c readyPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.ready <- struct{}{}
	return c.PacketConn.ReadFrom(p)
}

// After an outage, resolvers answer the queries that they could not pass on before. KCP must
// not take their age for the time that the path needs, or it waits for seconds before it
// repeats what gets lost.
func TestTimeAfterOutage(t *testing.T) {
	queue, live := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, ""), newLiveness()
	defer queue.Close()
	live.datagrams.Store(true)
	ready := make(chan struct{}, 1)
	conn, err := kcp.NewConn2(turbotunnel.DummyAddr{}, nil, 0, 0, readyPacketConn{livePacketConn{queue, live}, ready})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetNoDelay(0, 10, 0, 1)
	live.conv.Store(conn.GetConv())
	<-ready

	// ack acknowledges the next packet as if it had been sent earlier, and returns what KCP
	// expects then.
	sn := uint32(0)
	ack := func(age time.Duration) (srtt int32) {
		t.Helper()
		if _, err := conn.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		p := mustSend(t, queue.OutgoingQueue(turbotunnel.DummyAddr{}), "KCP does not send")
		for binary.LittleEndian.Uint32(p[12:]) != sn { // an older one again
			p = mustSend(t, queue.OutgoingQueue(turbotunnel.DummyAddr{}), "KCP does not send")
		}
		sn++
		p = p[:kcp.IKCP_OVERHEAD:kcp.IKCP_OVERHEAD]
		p[4] = kcp.IKCP_CMD_ACK
		binary.LittleEndian.PutUint32(p[8:], binary.LittleEndian.Uint32(p[8:])-uint32(age.Milliseconds()))
		binary.LittleEndian.PutUint32(p[16:], sn)
		binary.LittleEndian.PutUint32(p[20:], 0)
		queue.QueueIncoming(p, turbotunnel.DummyAddr{})
		select {
		case <-ready:
		case <-time.After(10 * time.Second):
			t.Fatal("KCP does not take the packet")
		}
		return conn.GetSRTT()
	}
	const long = 2 * silentTime
	silence := func() { live.last, live.resumed = live.last.Add(-long), live.resumed.Add(-long) }

	before := ack(400 * time.Millisecond)
	if before < 400 {
		t.Fatalf("%d ms, expected 400", before)
	}
	for range 2 {
		silence()
		for range 3 {
			if srtt := ack(3 * time.Second); srtt != before {
				t.Fatalf("%d ms after an answer from the time of the outage, before %d", srtt, before)
			}
		}
		time.Sleep(20 * time.Millisecond) // more than a tick of any clock
		after := ack(0)
		if after >= before {
			t.Fatalf("%d ms after a fast answer, before %d", after, before)
		}
		before = after
	}

	// A few late answers do not count at other times either.
	live.resumed = live.resumed.Add(-long)
	for range 2 {
		if srtt := ack(time.Second); srtt != before {
			t.Fatalf("%d ms after a late answer, before %d", srtt, before)
		}
	}

	// If the path has become slow, there may be a silence before every answer.
	after := before
	for range 20 {
		silence()
		after = ack(long - silentTime/2)
	}
	if after < 1000 {
		t.Errorf("%d ms after 20 slow answers", after)
	}
	// Then such a silence is not unusual any more.
	resumed := live.resumed
	silence()
	ack(long - silentTime/2)
	if expected := resumed.Add(-long); live.resumed != expected {
		t.Errorf("a silence as long as the path needs counts as an outage")
	}
}

func TestUsualAge(t *testing.T) {
	const ms = time.Millisecond
	l := newLiveness()
	for i, test := range []struct {
		n     int // so many times
		age   time.Duration
		usual bool
	}{
		{1, 2000 * ms, true}, // the path can be slow from the start
		{1, 4100 * ms, false},
		{1, 4000 * ms, true},
		{40, 100 * ms, true},
		{1, 300 * ms, true},
		{1, 301 * ms, false},
		{16, 1000 * ms, false}, // not yet more than half of the last ones
		{40, 1000 * ms, true},
		{16, 5000 * ms, false},
		{40, 5000 * ms, true},
		{40, 100 * ms, true},
		{1, 301 * ms, false},
	} {
		for j := range test.n {
			if usual := l.isUsual(test.age); usual != test.usual {
				t.Errorf("line %d, age %d of %v: usual %v", i, j, test.age, usual)
			}
		}
	}
	if len(l.ages) != lastAges {
		t.Errorf("%d ages", len(l.ages))
	}
}

func TestSkipLateTime(t *testing.T) {
	const conv, clock = 7, 100_000 // of KCP, in ms
	segment := func(cmd byte, ts, sn, una uint32) []byte {
		p := kcpPacket(conv, sn)[:kcp.IKCP_OVERHEAD]
		p[4] = cmd
		binary.LittleEndian.PutUint32(p[8:], ts)
		binary.LittleEndian.PutUint32(p[16:], una)
		binary.LittleEndian.PutUint32(p[20:], 0)
		return p
	}
	old, late := segment(kcp.IKCP_CMD_ACK, clock-3000, 9, 5), segment(kcp.IKCP_CMD_ACK, clock+10, 9, 5)
	data := segment(kcp.IKCP_CMD_PUSH, 1<<29, 0, 5)
	nothing := segment(kcp.IKCP_CMD_ACK, clock-3000+1<<30, 4, 5) // for data before 5, from the future
	for _, test := range []struct {
		name string
		p    []byte
		room int
		skip bool
	}{
		{"an old acknowledgement", old, kcp.IKCP_OVERHEAD, true},
		{"an old one before data", slices.Concat(old, data), kcp.IKCP_OVERHEAD, true},
		{"the last one is old", slices.Concat(late, old), kcp.IKCP_OVERHEAD, true},
		{"the last one is new", slices.Concat(old, late), kcp.IKCP_OVERHEAD, false},
		{"only data", data, kcp.IKCP_OVERHEAD, false},
		{"no room", old, kcp.IKCP_OVERHEAD - 1, false},
		{"KCP does not read as far as that", append(slices.Clone(old), 0), kcp.IKCP_OVERHEAD, false},
	} {
		now := time.Now()
		l := newLiveness()
		l.datagrams.Store(true)
		// What KCP sent last begins with an acknowledgement, which has a time of the server.
		l.sent = sentPacket{slices.Concat(segment(kcp.IKCP_CMD_ACK, 1<<29, 0, 1), segment(kcp.IKCP_CMD_PUSH, clock, 1, 1)), now, 0}
		l.last, l.measured = now.Add(-2*silentTime), true
		buf := append(slices.Clone(test.p), make([]byte, test.room)...)
		n := l.skipLateTime(buf, len(test.p), now)
		expected := test.p
		if test.skip {
			expected = slices.Concat(test.p, nothing)
		}
		if !bytes.Equal(buf[:n], expected) {
			t.Errorf("%s: % x, expected % x", test.name, buf[:n], expected)
		}
	}
}

// Over a connection to the resolver, high ages mean that too much waits.
func TestLateTimeOnlyOverUDP(t *testing.T) {
	addr := turbotunnel.DummyAddr{}
	queue := turbotunnel.NewQueuePacketConn(addr, 0, 0, "")
	defer queue.Close()
	for _, test := range []struct {
		conn net.PacketConn
		udp  bool
	}{
		{&UDPPacketConn{}, true}, {&net.UDPConn{}, true}, {&reopeningConn{}, true}, {&redialingConn{}, true},
		{&TLSPacketConn{}, false}, {&HTTPPacketConn{}, false}, {&resolverConn{}, false},
	} {
		tunnel := withSettings(&Tunnel{})
		conn, live, err := tunnel.openKCP(&transport{remoteAddr: addr, resolverConn: test.conn, dnsPacketConn: &DNSPacketConn{QueuePacketConn: queue}}, 100)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		now := time.Now()
		live.sent = sentPacket{kcpPacket(1, 1), now, 0}
		live.last, live.measured = now.Add(-2*silentTime), true
		ack := kcpPacket(1, 1)[:kcp.IKCP_OVERHEAD]
		ack[4] = kcp.IKCP_CMD_ACK
		binary.LittleEndian.PutUint32(ack[20:], 0)
		if skipped := live.skipLateTime(append(ack, make([]byte, 100)...), len(ack), now) != len(ack); skipped != test.udp {
			t.Errorf("%T: skipped %v", test.conn, skipped)
		}
	}
}

// A session waits for each outage, but not again and again if nothing new gets through in between.
func TestSilenceAfterSilence(t *testing.T) {
	for _, test := range []struct {
		name string
		// how far both sides get between two outages
		sent, got uint32
		delay     time.Duration // for how long the packets of the server have waited there
		ends      time.Duration
	}{
		{"both get further", 1, 1, 0, 0},
		{"nothing gets through", 0, 0, 0, 114 * time.Second}, // 20 s after the last answer before the third one
		{"only our data gets through", 1, 0, 0, 114 * time.Second},
		{"only the data of the server gets through", 0, 1, 0, 114 * time.Second},
		{"the same, a little late", 0, 1, outagePause - 1, 114 * time.Second},
		{"a download from a long queue", 0, 1, outagePause, 0},
		{"both get further twice, and then nothing gets through", 1, 1, 0, 159 * time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := newLiveness()
				l.quiet, l.patience = 5*time.Second, 2*time.Minute
				l.stuck.delay.Duration = test.delay
				start := time.Now()
				l.wait.Store(l.now())
				var ends time.Duration
				for i := range 10 {
					// 5 s in which the server answers, and 40 s in which it does not
					for range 5 {
						l.answered()
						l.outage.Store(nil) // as survived
						l.data.Store(l.now())
						l.wait.Store(l.now())
						time.Sleep(time.Second)
					}
					if i < 2 || test.ends != 159*time.Second {
						l.stuck.number += test.sent
						l.stuck.next += test.got
					}
					for range 40 {
						if left, _ := l.left(15*time.Second, 0); left <= 0 && ends == 0 {
							ends = time.Since(start)
						}
						time.Sleep(time.Second)
					}
				}
				if (ends - test.ends).Abs() > time.Second {
					t.Errorf("the session ends after %v, expected %v", ends, test.ends)
				}
			})
		})
	}
}

// How often the client asks in a silence depends on the part of the queries that came back before it.
func TestAnsweredPart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLiveness()
		l.quiet = 5 * time.Second
		check := func(what string, expected time.Duration) {
			t.Helper()
			if got := l.heldPause(); got < expected*95/100 || got > expected*105/100 {
				t.Errorf("%s: %v between two questions, expected %v", what, got, expected)
			}
		}
		n := 0
		run := func(d time.Duration, answeredOf10 int) {
			for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
				l.stuck.queries.sent.Add(1)
				if n++; n*7%10 < answeredOf10 {
					l.stuck.queries.answered.Add(1)
					l.answered()
				}
			}
		}
		for range 20 { // a few queries say little
			time.Sleep(time.Second)
			l.stuck.queries.sent.Add(1)
			l.stuck.queries.answered.Add(1)
			l.answered()
		}
		check("20 queries", leastHeldPause)
		time.Sleep(time.Minute)
		l.stuck.queries.sent.Add(40) // without any answer, before the first one
		check("at the beginning", leastHeldPause)
		run(8*time.Second, 10)
		check("after a short time", leastHeldPause)
		run(5*time.Second, 10)
		check("a good path", mostHeldPause)
		run(time.Minute, 0) // a silence
		check("in the silence", mostHeldPause)
		run(5*time.Second, 10)
		check("after it", mostHeldPause)
		run(30*time.Second, 6)
		check("with 40 % lost", mostHeldPause*6/10)
		run(40*time.Second, 2)
		check("with 80 % lost", leastHeldPause)
		run(30*time.Second, 10)
		check("good again", mostHeldPause)
	})
}
