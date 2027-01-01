package client

import (
	"bytes"
	"encoding/binary"
	"math"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/smux"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

// stuckTest feeds a stuck with packets, second by second.
type stuckTest struct {
	*stuck
	start, now time.Time
	is         time.Duration // when it was stuck, or 0
	waited     time.Duration // of the packets of the server, in its queue
}

func newStuckTest() *stuckTest {
	now := time.Now()
	t := &stuckTest{stuck: &stuck{queries: new(queryCount), last: new(atomic.Pointer[time.Time])}, start: now, now: now}
	t.get(kcp.IKCP_CMD_ACK, 0, 5, 0) // the server expects segment 5
	t.put(kcp.IKCP_CMD_ACK, 0, 7)    // and we expect 7
	return t
}

func stuckSegment(cmd byte, number, next uint32) []byte {
	p := kcpPacket(1, number)
	p[4] = cmd
	binary.LittleEndian.PutUint32(p[kcp.IKCP_SN_OFFSET+4:], next)
	if cmd != kcp.IKCP_CMD_PUSH {
		p = p[:kcp.IKCP_OVERHEAD]
		binary.LittleEndian.PutUint32(p[20:], 0)
	}
	return p
}

// put is for a packet of KCP, and get for one of the server.
func (t *stuckTest) put(cmd byte, number, next uint32) {
	t.queries.sent.Add(1)
	t.send(stuckSegment(cmd, number, next), t.now)
}

func (t *stuckTest) get(cmd byte, number, next uint32, timeout time.Duration) {
	t.queries.answered.Add(1)
	p := stuckSegment(cmd, number, next)
	// The clock of the server starts again from 0 after a while.
	binary.LittleEndian.PutUint32(p[8:], math.MaxUint32-5000+uint32((t.now.Sub(t.start)-t.waited).Milliseconds()))
	if t.receive(p, t.now, timeout) && t.is == 0 {
		t.is = t.now.Sub(t.start)
	}
}

func (t *stuckTest) sleep(d time.Duration) { t.now = t.now.Add(d) }

// A segment that is sent many times without success is stuck if other queries are answered.
func TestRefusedSegment(t *testing.T) {
	for _, test := range []struct {
		name     string
		attempts int           // in a second
		lost     int           // so many of 10 other queries in a second
		timeout  time.Duration // of KCP
		begins   time.Duration // an outage, in which nothing arrives
		outage   time.Duration // its end
		arrives  time.Duration // the segment, or 0
		is       time.Duration
	}{
		{"most of the others get lost, and an outage with answers that have nothing for the session", 1, 9, 0, 6 * time.Second, 26 * time.Second, 0, 0},
		{"it never gets through", 2, 0, 0, 0, 0, 0, 9 * time.Second}, // it is a second between two packets
		{"with fewer attempts", 1, 0, 0, 0, 0, 0, 9 * time.Second},
		{"half of the others get lost", 1, 5, 0, 0, 0, 0, 19 * time.Second},
		{"half of them, and many attempts", 5, 5, 0, 0, 0, 0, 19 * time.Second},
		{"most of the others get lost", 1, 9, 0, 0, 0, 0, 0},
		{"slow path", 1, 0, 6 * time.Second, 0, 0, 0, 14 * time.Second}, // the last 6 attempts do not count
		{"no attempts", 0, 0, 0, 0, 0, 0, 0},
		{"after an outage", 2, 0, 0, 0, 12 * time.Second, 0, 21 * time.Second},
		{"after an outage with one answer in it", 2, 0, 0, 0, 40 * time.Second, 0, 49 * time.Second},
		{"it arrives after an outage", 2, 0, 0, 0, 18 * time.Second, 19 * time.Second, 0},
		{"an outage in the middle", 2, 0, 0, 6 * time.Second, 26 * time.Second, 0, 30 * time.Second}, // without the pause of 21 s, as the first one
		{"it arrives after one in the middle", 2, 0, 0, 6 * time.Second, 26 * time.Second, 27 * time.Second, 0},
		{"it arrives", 2, 0, 0, 0, 0, 7 * time.Second, 0},
	} {
		s := newStuckTest()
		for second := range 60 {
			at := time.Duration(second) * time.Second
			next := uint32(5)
			if test.arrives > 0 && at >= test.arrives {
				next = uint32(second + 10)
			}
			for range test.attempts {
				s.put(kcp.IKCP_CMD_PUSH, next, 7)
			}
			for i := range 10 {
				s.put(kcp.IKCP_CMD_ACK, 0, 7)
				if test.lost == 9 && at >= test.begins && at < test.outage {
					s.queries.answered.Add(1)
				}
				if i >= test.lost && (at >= test.outage || at < test.begins) || i == 9 && at == 20*time.Second && test.outage > at {
					s.get(kcp.IKCP_CMD_ACK, 9, next, test.timeout)
				}
			}
			s.sleep(time.Second)
		}
		if s.is != test.is {
			t.Errorf("%s: stuck after %v, expected %v", test.name, s.is, test.is)
		}
	}
}

// Without a segment of the server, all later ones are of no use.
func TestMissingSegment(t *testing.T) {
	const second = time.Second
	for _, test := range []struct {
		name    string
		timeout time.Duration
		begins  time.Duration // a pause without any packet
		pause   time.Duration // its end
		late    time.Duration // another segment arrives so late, or 0
		arrives time.Duration // the segment, or 0
		is      time.Duration
	}{
		{"it never arrives", second / 5, 0, 0, 0, 0, 21 * second}, // it is a second between two packets
		{"slow path", second, 0, 0, 0, 0, 40 * second},
		{"others are late, too", second / 5, 0, 0, 5 * second, 0, 25 * second},
		{"outage", second / 5, 0, 15 * second, 0, 0, 36 * second},
		{"outage in the middle", second / 5, 10 * second, 40 * second, 0, 0, 52 * second},
		{"it arrives", second / 5, 0, 0, 0, 19 * second, 0},
	} {
		s := newStuckTest()
		for i := range 60 {
			at := time.Duration(i) * second
			s.put(kcp.IKCP_CMD_ACK, 0, 7)
			s.put(kcp.IKCP_CMD_PUSH, 4, 6) // an old packet does not matter
			switch {
			case i == 0:
				s.get(kcp.IKCP_CMD_PUSH, 9, 5, test.timeout) // 7 and 8 are missing
			case at >= test.begins && at < test.pause:
			case at == test.late:
				s.get(kcp.IKCP_CMD_PUSH, 8, 5, test.timeout)
			case at == test.arrives:
				s.get(kcp.IKCP_CMD_PUSH, 7, 5, test.timeout)
			default:
				s.get(kcp.IKCP_CMD_ACK, 3, 5, test.timeout)
			}
			s.sleep(second)
		}
		if s.is != test.is {
			t.Errorf("%s: stuck after %v, expected %v", test.name, s.is, test.is)
		}
	}
	s := newStuckTest()
	s.get(kcp.IKCP_CMD_PUSH, 9, 5, 0)
	s.put(kcp.IKCP_CMD_ACK, 0, 10) // KCP has all of them
	s.sleep(time.Second)
	for range 60 {
		s.get(kcp.IKCP_CMD_ACK, 3, 5, 0)
		s.sleep(time.Second)
	}
	if s.is != 0 {
		t.Errorf("stuck after %v although nothing is missing", s.is)
	}
}

// When a program does not take its data, KCP does not go on with the numbers, although the
// segments have arrived.
func TestNotStuckWithoutReader(t *testing.T) {
	s := newStuckTest()
	s.put(kcp.IKCP_CMD_PUSH, 5, 7)
	s.put(kcp.IKCP_CMD_PUSH, 5, 7)
	s.get(kcp.IKCP_CMD_ACK, 5, 5, 0)
	s.get(kcp.IKCP_CMD_PUSH, 7, 5, 0)
	for i := range uint32(60) {
		s.get(kcp.IKCP_CMD_PUSH, 9+i, 5, 0)
		s.put(kcp.IKCP_CMD_ACK, 0, 7)
		s.sleep(time.Second)
	}
	if s.is != 0 {
		t.Errorf("stuck after %v", s.is)
	}
	if _, isFirst := s.repeat(5, s.now); isFirst {
		t.Error("the client sends a segment again that the server has")
	}
}

// KCP can take long for the next attempt, so the client sends the segment itself.
func TestRepeatSegment(t *testing.T) {
	s := newStuckTest()
	for attempt := range 3 {
		if number, again := s.send(stuckSegment(kcp.IKCP_CMD_PUSH, 5, 7), s.now); number != 5 || again != (attempt == 1) {
			t.Errorf("attempt %d: %d, %v", attempt, number, again)
		}
	}
	s.sleep(repeatInterval / 4)
	if p, isFirst := s.repeat(5, s.now); p != nil || !isFirst {
		t.Errorf("too early: %x, %v", p, isFirst)
	}
	s.sleep(repeatInterval / 4)
	ack := stuckSegment(kcp.IKCP_CMD_ACK, 7, 8)
	binary.LittleEndian.PutUint16(ack[6:], 99)
	s.send(ack, s.now)
	s.sleep(repeatInterval / 2)
	p, isFirst := s.repeat(5, s.now)
	if !isFirst || p == nil {
		t.Fatalf("%x, %v", p, isFirst)
	}
	expected := stuckSegment(kcp.IKCP_CMD_PUSH, 5, 8) // what KCP expects now
	binary.LittleEndian.PutUint16(expected[6:], 99)   // and its window
	binary.LittleEndian.PutUint32(expected[8:], uint32(repeatInterval.Milliseconds()))
	if !bytes.Equal(p, expected) {
		t.Errorf("got %x, expected %x", p, expected)
	}
	s.get(kcp.IKCP_CMD_ACK, 9, 6, 0)
	if _, isFirst := s.repeat(5, s.now); isFirst {
		t.Error("still the first one after the server has it")
	}
	shortest, longest := repeatDelay(), repeatDelay()
	for range 1000 {
		delay := repeatDelay()
		shortest, longest = min(shortest, delay), max(longest, delay)
	}
	if shortest < repeatInterval/2 || longest > repeatInterval*3/2 || longest-shortest < repeatInterval/2 {
		t.Errorf("the time between two attempts is from %v to %v", shortest, longest)
	}
}

// The connection sends the segment, and ends the session.
func TestStuckConnection(t *testing.T) {
	addr := turbotunnel.DummyAddr{}
	c := &DNSPacketConn{QueuePacketConn: turbotunnel.NewQueuePacketConn(addr, 0, 0, ""), domain: testDomain(t), wireConfig: turbotunnel.WireConfig{ClientIDSize: 4}, clientID: "abcd"}
	defer c.Close()
	if c.send(new(countingTransport), nil, addr); c.queries.sent.Load() != 1 {
		t.Errorf("%d queries counted, expected 1", c.queries.sent.Load())
	}
	answer, err := (&dns.Message{Flags: 0x8400, Answer: []dns.RR{{Name: c.domain, Type: dns.RRTypeTXT, Class: dns.ClassIN, Data: dns.EncodeRDataTXT(nil)}}}).WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	c.rrType = dns.RRTypeTXT
	c.recvLoop(&responses{list: [][]byte{answer, []byte("no answer")}}, &dnsTransport{known: new(knownSession)}, nil)
	if n := c.queries.answered.Load(); n != 1 {
		t.Errorf("%d answers counted, expected 1", n)
	}
	tunnel := withSettings(&Tunnel{original: new(Tunnel)})
	kcpConn, live, err := tunnel.openKCP(&transport{remoteAddr: addr, dnsPacketConn: c}, 100)
	if err != nil {
		t.Fatal(err)
	}
	kcpConn.Close()
	if live.stuck.queries != &c.queries || live.stuck.last != &tunnel.original.lastStuck || live.timeout() <= 0 {
		t.Error("the session does not know what is counted, the last one that was stuck, or the timeout of KCP")
	}

	client, server := net.Pipe()
	defer server.Close()
	sess, err := smux.Client(client, tunnel.smuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	live.sess.Store(sess)
	queue := turbotunnel.NewQueuePacketConn(addr, 0, 0, "")
	defer queue.Close()
	conn, segment := livePacketConn{queue, live}, stuckSegment(kcp.IKCP_CMD_PUSH, 0, 0)
	for range 2 {
		conn.WriteTo(segment, addr)
	}
	for range 3 {
		p := mustSend(t, queue.OutgoingQueue(addr), "the segment is not sent again")
		binary.LittleEndian.PutUint32(p[8:], 0) // the time
		if !bytes.Equal(p, segment) {
			t.Errorf("sent %x, expected %x", p, segment)
		}
	}
	live.isStuck()
	select {
	case <-sess.CloseChan():
	case <-time.After(10 * time.Second):
		t.Fatal("the session goes on")
	}
	if last := tunnel.original.lastStuck.Load(); last == nil || live.reason() != errStuck {
		t.Errorf("noted: %v, reason: %v", last, live.reason())
	}
	// Then it does not send the segment any more, except for one that is on its way.
	time.Sleep(repeatInterval / 2)
	for len(queue.OutgoingQueue(addr)) > 0 {
		<-queue.OutgoingQueue(addr)
	}
	select {
	case p := <-queue.OutgoingQueue(addr):
		t.Errorf("sent %x after the end", p)
	case <-time.After(repeatInterval * 2):
	}
}

// During a download, what the server says can be old, because its packets wait in its queue. Then
// it may have got our segment since then.
func TestOldPackets(t *testing.T) {
	const second = time.Second
	for _, test := range []struct {
		name     string
		waited   func(at time.Duration) time.Duration
		attempts int  // in a second
		lost     int  // so many of 10 other queries in a second
		missing  bool // a segment of the server, too
		is       time.Duration
	}{
		{"they do not wait", func(at time.Duration) time.Duration { return 0 }, 1, 0, false, 9 * second},
		{"only the first one has waited", func(at time.Duration) time.Duration { return max(10*second-at*10, 0) }, 1, 0, false, 9 * second},
		{"longer and longer", func(at time.Duration) time.Duration { return at * 95 / 100 }, 1, 0, false, 0},
		{"many attempts", func(at time.Duration) time.Duration { return at / 2 }, 3, 0, false, 18 * second},
		{"many get lost", func(at time.Duration) time.Duration { return at * 7 / 10 }, 1, 5, false, 0},
		{"a missing segment", func(at time.Duration) time.Duration { return min(at, 6*second) }, 0, 0, true, 30 * second},
	} {
		s := newStuckTest()
		for i := range 60 {
			s.waited = test.waited(time.Duration(i) * second)
			for range test.attempts {
				s.put(kcp.IKCP_CMD_PUSH, 5, 7)
			}
			for i := range 10 {
				s.put(kcp.IKCP_CMD_ACK, 0, 7)
				if i >= test.lost {
					s.get(kcp.IKCP_CMD_PUSH, 3, 5, 0)
				}
			}
			if test.missing && i == 0 {
				s.get(kcp.IKCP_CMD_PUSH, 9, 5, 0)
			}
			s.sleep(second)
		}
		if s.is != test.is {
			t.Errorf("%s: stuck after %v, expected %v", test.name, s.is, test.is)
		}
	}

	// The clock of the server is slower than ours, for some weeks.
	var delay serverDelay
	p, now := stuckSegment(kcp.IKCP_CMD_PUSH, 3, 5), time.Now()
	for i := range uint32(200000) {
		binary.LittleEndian.PutUint32(p[8:], i*9998)
		delay.update(p, now)
		now = now.Add(10 * second)
	}
	if delay.Duration > second/10 {
		t.Errorf("a packet seems to have waited for %v", delay.Duration)
	}
}

// If a new session does not help, there must not be another one every few seconds.
func TestStuckInterval(t *testing.T) {
	s := newStuckTest()
	last := s.now.Add(-5 * time.Second)
	s.last.Store(&last)
	for range 60 {
		s.put(kcp.IKCP_CMD_PUSH, 5, 7)
		s.put(kcp.IKCP_CMD_PUSH, 5, 7)
		s.get(kcp.IKCP_CMD_ACK, 9, 5, 0)
		s.sleep(time.Second)
	}
	if expected := stuckInterval - 5*time.Second; s.is != expected {
		t.Errorf("stuck after %v, expected %v", s.is, expected)
	}
}
