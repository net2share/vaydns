package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"maps"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/kcpcheck"
	"github.com/net2share/vaydns/internal/line"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

// sessionsOf returns a table with these sessions, and what KCP writes to.
func sessionsOf(t *testing.T, addrs ...sessionAddr) (sessionPacketConn, []*kcp.UDPSession) {
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, "")
	t.Cleanup(func() { ttConn.Close() })
	c := sessionPacketConn{ttConn, newSessionTable(time.Minute)}
	var conns []*kcp.UDPSession
	for _, addr := range addrs {
		nobody, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		conn, err := kcp.NewConn4(addr.conv, addr, nil, 0, 0, true, nobody)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		c.sessions.add(conn)
		conns = append(conns, conn)
	}
	return c, conns
}

// KCP repeats a segment when its timeout is over, although the first copy still waits for a query. That copy must not take the place of
// new data. When something later has arrived, the segment was lost, and goes before all others.
func TestNeedlessCopies(t *testing.T) {
	addr := sessionAddr{"client", 7}
	c, _ := sessionsOf(t, addr)
	queue := c.OutgoingQueue(addr.clientID)
	resolver := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
	leave := func() {
		t.Helper()
		select {
		case p := <-queue:
			c.sessions.leaves(p, addr.clientID, resolver)
		default:
			t.Fatal("nothing waits")
		}
	}
	for sn := range uint32(8) {
		c.WriteTo(kcpSegment(7, kcp.IKCP_CMD_PUSH, sn, 0, 100), addr)
	}
	c.WriteTo(kcpSegment(7, kcp.IKCP_CMD_PUSH, 0, 0, 100), addr)
	if len(queue) != 8 {
		t.Fatalf("%d packets wait, expected 8", len(queue))
	}
	leave()
	time.Sleep(200 * time.Millisecond) // it is overtaken by far, compared with the time of the other one
	leave()
	time.Sleep(20 * time.Millisecond)
	c.QueueIncoming(kcpSegment(7, kcp.IKCP_CMD_ACK, 1, 0, 0), addr)
	c.ReadFrom(make([]byte, 1000))
	c.WriteTo(kcpSegment(7, kcp.IKCP_CMD_PUSH, 0, 0, 100), addr)
	lost := c.sessions.lostOnes(addr.clientID)
	if len(queue) != 6 || len(lost) != 1 {
		t.Fatalf("%d packets wait and %d before them, expected 6 and 1", len(queue), len(lost))
	}
	if p := <-lost; binary.LittleEndian.Uint32(p[12:]) != 0 {
		t.Error("the wrong one goes first")
	}
}

// Nothing stays of a client when its last session has ended.
func TestLinesEnd(t *testing.T) {
	first, second := sessionAddr{"client", 7}, sessionAddr{"client", 8}
	c, conns := sessionsOf(t, first, second)
	c.sessions.remove(conns[0])
	if c.sessions.line(first) != nil || c.sessions.line(second) == nil || c.sessions.lostOnes("client") == nil {
		t.Fatal("not exactly the first session has ended")
	}
	c.sessions.remove(conns[1])
	if c.sessions.line(second) != nil || c.sessions.lostOnes("client") != nil || len(c.sessions.numbers) != 0 {
		t.Error("something is left")
	}
	if _, err := c.WriteTo(kcpSegment(8, kcp.IKCP_CMD_PUSH, 0, 0, 100), second); err != nil { // a late one
		t.Error(err)
	}
	c.sessions.leaves(kcpSegment(8, kcp.IKCP_CMD_PUSH, 0, 0, 100), "client", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1)})
}

// Each network of resolvers is a way of its own, and there are not more than maxWays.
func TestWays(t *testing.T) {
	l := &sessionLine{}
	at := func(i int) net.Addr { return &net.UDPAddr{IP: net.IPv4(192, byte(i>>8), byte(i), 1), Port: 53} }
	for i := range maxWays {
		if way := l.way(at(i)); way != i {
			t.Fatalf("network %d is way %d", i, way)
		}
	}
	for _, i := range []int{5, 5, 0, maxWays - 1} {
		if way := l.way(at(i)); way != i {
			t.Errorf("network %d is way %d later", i, way)
		}
	}
	if way := l.way(at(maxWays)); way != 0 || len(l.ways) != maxWays {
		t.Errorf("one more is way %d of %d", way, len(l.ways))
	}
}

// What does not fit into the queue is lost there. It must not count as waiting, else its repetition would be needless.
func TestFullQueueAndLines(t *testing.T) {
	addr := sessionAddr{"client", 7}
	c, _ := sessionsOf(t, addr)
	queue := c.OutgoingQueue(addr.clientID)
	n := uint32(cap(queue))
	for sn := range n + 1 {
		c.WriteTo(kcpSegment(7, kcp.IKCP_CMD_PUSH, sn, 0, 10), addr)
	}
	time.Sleep(20 * time.Millisecond)
	c.sessions.leaves(<-queue, addr.clientID, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1)})
	c.WriteTo(kcpSegment(7, kcp.IKCP_CMD_PUSH, n, 0, 10), addr)
	if len(queue) != cap(queue) {
		t.Error("the segment that was lost there does not come again")
	}
}

// While the client is away, KCP repeats what waits. Those copies are needless, but they keep the queue: a session can outlive an outage of
// minutes, and nothing else comes in that time.
func TestQueueStaysInOutage(t *testing.T) {
	const timeout = 200 * time.Millisecond
	addr := sessionAddr{"client", 7}
	c, _ := sessionsOf(t, addr)
	c.QueuePacketConn = turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, timeout, 0, "")
	defer c.Close()
	for sn := range uint32(3) {
		c.WriteTo(kcpSegment(7, kcp.IKCP_CMD_PUSH, sn, 0, 100), addr)
	}
	for begin := time.Now(); time.Since(begin) < 5*timeout; time.Sleep(timeout / 10) {
		c.WriteTo(kcpSegment(7, kcp.IKCP_CMD_PUSH, 0, 0, 100), addr)
	}
	if n := len(c.OutgoingQueue(addr.clientID)); n != 3 {
		t.Errorf("%d packets wait after the outage, expected 3", n)
	}
}

// The queue of a silent client can be thrown away while its session goes on, and the stash with it. Then KCP's next copies of what was in the
// queue have to wait again, whatever waits before it, and also if another session of the client has used the new one first. What was in the
// stash or still waits before the queue needs no copies.
func TestQueueIsThrownAway(t *testing.T) {
	for _, test := range []struct {
		name    string
		timeout time.Duration
		throw   func(c sessionPacketConn)
	}{
		{"KCP makes a long pause", 200 * time.Millisecond, func(sessionPacketConn) { time.Sleep(500 * time.Millisecond) }},
		{"too many clients", time.Minute, func(c sessionPacketConn) {
			for i := range 4096 { // as many as there is room for
				c.OutgoingQueue(turbotunnel.ClientID(strconv.Itoa(i)))
			}
		}},
	} {
		for _, before := range []string{"nothing", "a lost packet", "an acknowledgement", "a lost packet of another session"} {
			t.Run(test.name+", before the queue is "+before, func(t *testing.T) {
				addr, other := sessionAddr{"client", 7}, sessionAddr{"client", 8}
				c, _ := sessionsOf(t, addr, other)
				c.QueuePacketConn = turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, test.timeout, 0, "")
				defer c.Close()
				write := func() {
					for sn := range uint32(8) {
						c.WriteTo(kcpSegment(7, kcp.IKCP_CMD_PUSH, sn, 0, 100), addr)
					}
				}
				write()
				queue, l := c.OutgoingQueue(addr.clientID), c.sessions.line(addr)
				lose := func() []byte {
					p := <-queue
					c.sessions.leaves(p, addr.clientID, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1)})
					if !l.ToFront(p) {
						t.Fatal("it does not count as lost")
					}
					return p
				}
				c.Stash(lose(), addr.clientID) // it has found no room in an answer
				switch before {
				case "a lost packet":
					l.lost <- lose()
				case "an acknowledgement":
					c.WriteTo(kcpSegment(7, kcp.IKCP_CMD_ACK, 0, 0, 0), addr)
				case "a lost packet of another session":
					l.lost <- kcpSegment(8, kcp.IKCP_CMD_PUSH, 1, 0, 100)
				}
				time.Sleep(300 * time.Millisecond) // longer than KCP's timeout, or copies are held back later
				test.throw(c)
				c.WriteTo(kcpSegment(8, kcp.IKCP_CMD_PUSH, 0, 0, 100), other)
				if queue == c.OutgoingQueue(addr.clientID) {
					t.Fatal("the queue is still there")
				}
				write()
				write() // not needed any more
				var waiting []uint32
				for _, channel := range []<-chan []byte{c.Unstash(addr.clientID), l.lost, c.OutgoingQueue(addr.clientID)} {
					for range len(channel) {
						if p := <-channel; p[0] == 7 && p[4] == kcp.IKCP_CMD_PUSH {
							waiting = append(waiting, binary.LittleEndian.Uint32(p[kcp.IKCP_SN_OFFSET:]))
						}
					}
				}
				if !slices.Equal(waiting, []uint32{0, 1, 2, 3, 4, 5, 6, 7}) {
					t.Errorf("the segments %v wait, expected each from 0 to 7 once", waiting)
				}
			})
		}
	}
}

// waitingSession has sent segments 0 and 1 through a resolver that takes 100 ms, and others wait. The first one is not confirmed.
func waitingSession(t *testing.T) (c sessionPacketConn, addr sessionAddr, conn *kcp.UDPSession, first []byte) {
	addr = sessionAddr{"client", 7}
	c, conns := sessionsOf(t, addr)
	queue := c.OutgoingQueue(addr.clientID)
	for sn := range uint32(8) {
		c.WriteTo(kcpSegment(7, kcp.IKCP_CMD_PUSH, sn, 0, 100), addr)
	}
	first = <-queue
	c.sessions.leaves(<-queue, addr.clientID, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1)})
	time.Sleep(100 * time.Millisecond)
	c.sessions.leaves(first, addr.clientID, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1)}) // later, so that it is not overtaken
	c.QueueIncoming(kcpSegment(7, kcp.IKCP_CMD_ACK, 1, 0, 0), addr)
	c.ReadFrom(make([]byte, 1000))
	return c, addr, conns[0], first
}

// A copy that is held back does not come after the end of its session: it could disturb the next one.
func TestHeldCopyOfEndedSession(t *testing.T) {
	for _, ends := range []bool{false, true} {
		c, addr, conn, first := waitingSession(t)
		c.WriteTo(first, addr)
		lost, queue := c.sessions.lostOnes(addr.clientID), c.OutgoingQueue(addr.clientID)
		if len(lost) != 0 || len(queue) != 6 {
			t.Fatal("the copy is not held back")
		}
		if ends {
			c.sessions.remove(conn)
		}
		time.Sleep(500 * time.Millisecond)
		if n := len(lost) + len(queue); (n > 6) == ends {
			t.Errorf("the session has ended: %v, and %d packets wait", ends, n)
		}
	}
}

// While a segment waits, KCP passes it on again, and that copy is dropped. If the segment then gets lost, KCP may not come back for a long
// time, so it has to go again without KCP.
func TestLostAfterWaiting(t *testing.T) {
	for _, repeated := range []bool{false, true} {
		addr := sessionAddr{"client", 7}
		c, _ := sessionsOf(t, addr)
		queue, lost := c.OutgoingQueue(addr.clientID), c.sessions.lostOnes(addr.clientID)
		segment := func(sn uint32) []byte { return kcpSegment(7, kcp.IKCP_CMD_PUSH, sn, 0, 100) }
		for sn := range uint32(3) {
			c.WriteTo(segment(sn), addr)
		}
		if repeated {
			c.WriteTo(segment(1), addr)
		}
		for range 2 {
			c.left(<-queue, addr.clientID, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1)})
		}
		time.Sleep(time.Second) // KCP says nothing in this time
		if n := len(lost); (n == 1) != repeated || n > 1 || len(queue) != 1 {
			t.Errorf("repeated while it waited: %v, and then %d packets go again, %d wait", repeated, n, len(queue))
		} else if n == 1 && binary.LittleEndian.Uint32((<-lost)[kcp.IKCP_SN_OFFSET:]) != 1 {
			t.Error("the wrong one goes again")
		}
	}
}

// If an answer goes out again, because its question has come through another resolver as well, its segments may still arrive that way.
// But that does not go on for ever.
func TestLeavesAgain(t *testing.T) {
	for _, again := range []int{0, 1, 3, 4} {
		c, addr, _, first := waitingSession(t)
		payload := append(binary.BigEndian.AppendUint16(nil, uint16(len(first))), first...)
		rec := &record{ClientID: addr.clientID, Addr: &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1)}, Answer: &answer{payload: payload}}
		for range max(again, 1) {
			time.Sleep(400 * time.Millisecond) // the confirmation is late
			if again > 0 {
				c.sessions.leavesAgain(rec)
			}
		}
		c.WriteTo(first, addr)
		if n := len(c.sessions.lostOnes(addr.clientID)); (n > 0) != (again == 0 || again > 3) {
			t.Errorf("has left again %d times, and %d copies go at once", again, n)
		}
	}
}

// While confirmations take long, a copy does not go at once, although nothing waits: the client needs a query to confirm it. And one that
// waits in the queue for lost packets counts as well.
func TestCopiesWhileNothingWaits(t *testing.T) {
	addr := sessionAddr{"client", 7}
	c, _ := sessionsOf(t, addr)
	queue, lost := c.OutgoingQueue(addr.clientID), c.sessions.lostOnes(addr.clientID)
	expect := func(n, before int, when string) {
		t.Helper()
		if len(queue) != n || len(lost) != before {
			t.Fatalf("%s: %d packets wait and %d before them, expected %d and %d", when, len(queue), len(lost), n, before)
		}
	}
	leave := func(p []byte) {
		c.sessions.leaves(p, addr.clientID, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1)})
	}
	confirm := func(sn uint32) {
		c.QueueIncoming(kcpSegment(7, kcp.IKCP_CMD_ACK, sn, sn+1, 0), addr)
		c.ReadFrom(make([]byte, 1000))
	}
	const before = 100
	for sn := range uint32(before) {
		c.WriteTo(kcpSegment(7, kcp.IKCP_CMD_PUSH, sn, 0, 100), addr)
		leave(<-queue)
		if sn == 0 {
			confirm(0)
		}
	}
	time.Sleep(150 * time.Millisecond)
	for sn := range uint32(before) {
		confirm(sn)
	}
	segment := kcpSegment(7, kcp.IKCP_CMD_PUSH, before, 0, 100)
	c.WriteTo(segment, addr)
	leave(<-queue)
	c.WriteTo(segment, addr)
	expect(0, 0, "a copy at once")
	time.Sleep(400 * time.Millisecond)
	expect(0, 1, "the same when the confirmation is late")
	c.WriteTo(segment, addr)
	expect(0, 1, "another one while it waits")
	<-lost // it is lost before it leaves
	c.WriteTo(segment, addr)
	expect(0, 1, "the next one")
	leave(<-lost)
	confirm(before)
	c.WriteTo(segment, addr)
	time.Sleep(700 * time.Millisecond)
	expect(0, 0, "a copy of confirmed data")
}

// Packets that are held back share a timer: those whose time is nearly over go with the first one, and each has the right time in it.
func TestHeldTogether(t *testing.T) {
	addr := sessionAddr{"client", 7}
	c, conns := sessionsOf(t, addr)
	queue, l := c.OutgoingQueue(addr.clientID), c.sessions.line(addr)
	synctest.Test(t, func(t *testing.T) {
		begin := time.Now()
		hold := func(sn uint32, wait time.Duration) {
			p := kcpSegment(7, kcp.IKCP_CMD_PUSH, sn, 0, 100)
			c.writeLater(p, addr, l, time.Now().Add(wait))
			clear(p) // KCP uses it again
		}
		hold(2, 400*time.Millisecond)
		hold(0, 200*time.Millisecond)
		time.Sleep(20 * time.Millisecond)
		hold(1, 200*time.Millisecond)
		for _, at := range []struct {
			ms     int
			passed uint32
			waited []uint32
		}{{199, 0, nil}, {201, 0, []uint32{200, 180}}, {399, 2, nil}, {401, 2, []uint32{400}}} {
			time.Sleep(time.Until(begin.Add(time.Duration(at.ms) * time.Millisecond)))
			synctest.Wait()
			if len(queue) != len(at.waited) {
				t.Fatalf("after %d ms, %d packets go, expected %d", at.ms, len(queue), len(at.waited))
			}
			for i, waited := range at.waited {
				p := <-queue
				sn, sent := binary.LittleEndian.Uint32(p[kcp.IKCP_SN_OFFSET:]), binary.LittleEndian.Uint32(p[8:])
				if sn != at.passed+uint32(i) || sent != waited {
					t.Errorf("after %d ms, segment %d goes with the time %d, expected %d with %d", at.ms, sn, sent, at.passed+uint32(i), waited)
				}
			}
		}
		hold(3, 100*time.Millisecond)
		c.sessions.remove(conns[0])
		time.Sleep(time.Second)
		synctest.Wait()
		if len(queue) > 0 || len(l.held) > 0 {
			t.Error("a packet of an ended session is left")
		}
	})
}

// A copy that comes to Check a little sooner than that has said, together with another packet, is not dropped.
func TestHeldCopyComesSooner(t *testing.T) {
	c, addr, _, first := waitingSession(t)
	c.WriteTo(first, addr)
	l := c.sessions.line(addr)
	l.mu.Lock()
	wait := time.Until(l.held[0].until)
	l.mu.Unlock()
	c.writeLater(kcpSegment(7, kcp.IKCP_CMD_PUSH, 8, 0, 100), addr, l, time.Now().Add(wait*15/16))
	time.Sleep(500 * time.Millisecond)
	if n := len(c.sessions.lostOnes(addr.clientID)); n != 1 {
		t.Errorf("%d copies go, expected 1", n)
	}
}

func commandsOf(p []byte) (commands []byte) {
	for seg := range kcpcheck.Segments(p) {
		commands = append(commands, seg[4])
	}
	return commands
}

// KCP puts small segments together: one that was lost, one that still waits, and a new one. The lost one goes before all others, the one that
// waits does not go twice, and the new one waits behind it.
func TestLostWithOthers(t *testing.T) {
	c, addr, _, first := waitingSession(t) // 0 and 1 have left, 1 is confirmed, 2 to 7 wait
	queue, lost := c.OutgoingQueue(addr.clientID), c.sessions.lostOnes(addr.clientID)
	time.Sleep(500 * time.Millisecond) // 0 is lost
	p := slices.Concat(first, kcpSegment(7, kcp.IKCP_CMD_PUSH, 2, 0, 100), kcpSegment(7, kcp.IKCP_CMD_PUSH, 8, 0, 100))
	c.WriteTo(p, addr)
	clear(p) // KCP uses it again
	numbers := func(from <-chan []byte) (numbers []uint32) {
		for len(from) > 0 {
			for seg := range kcpcheck.Segments(<-from) {
				numbers = append(numbers, binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:]))
			}
		}
		return numbers
	}
	if len(lost) != 1 || !bytes.Equal(<-lost, first) {
		t.Error("the lost segment does not go before the others, alone and as it was")
	}
	if got := numbers(queue); !slices.Equal(got, []uint32{2, 3, 4, 5, 6, 7, 8}) {
		t.Errorf("the segments %d wait, expected 2 to 8", got)
	}
}

// Acknowledgements do not wait behind data, also when the queue is full. If nothing waits, the packet stays as it is.
func TestAcknowledgementsFirst(t *testing.T) {
	const ack, push = kcp.IKCP_CMD_ACK, kcp.IKCP_CMD_PUSH
	addr := sessionAddr{"client", 7}
	c, _ := sessionsOf(t, addr)
	queue, lost := c.OutgoingQueue(addr.clientID), c.sessions.lostOnes(addr.clientID)
	acks := append(kcpSegment(7, ack, 3, 0, 0), kcpSegment(7, ack, 4, 0, 0)...)
	expect := func(when string, from <-chan []byte, n int, commands ...byte) {
		t.Helper()
		if len(from) != n {
			t.Fatalf("%s: %d packets, expected %d", when, len(from), n)
		}
		if got := commandsOf(<-from); !bytes.Equal(got, commands) {
			t.Errorf("%s: the segments %d, expected %d", when, got, commands)
		}
	}
	c.WriteTo(append(bytes.Clone(acks), kcpSegment(7, push, 0, 0, 100)...), addr)
	expect("nothing waits", queue, 1, ack, ack, push)
	c.WriteTo(kcpSegment(7, push, 1, 0, 100), addr)
	p := append(bytes.Clone(acks), kcpSegment(7, push, 2, 0, 100)...)
	c.WriteTo(p, addr)
	clear(p) // KCP uses it again
	expect("a packet waits", lost, 1, ack, ack)
	c.WriteTo(acks, addr)
	expect("no data", lost, 1, ack, ack)
	expect("the first in the queue", queue, 2, push)
	expect("the second one", queue, 1, push)
	for sn := uint32(3); len(queue) < cap(queue); sn++ {
		c.WriteTo(kcpSegment(7, push, sn, 0, 10), addr)
	}
	c.WriteTo(acks, addr)
	expect("the queue is full", lost, 1, ack, ack)
}

// The program behind the server writes everything and closes at once, while most of it still waits in the server, and hardly any of the
// client's queries get through: its uplink is slow, and drops what would wait too long. Every byte arrives, and then the end.
func TestDownloadOverSlowUplink(t *testing.T) {
	t.Parallel()
	const rate, longest = 8000, 300 * time.Millisecond // bytes per second, and how long a query waits at most
	data := make([]byte, 150_000)
	rand.Read(data)
	server, pubkey := newServer(t, func(conn net.Conn) { conn.Write(data) })
	var mu sync.Mutex
	var free time.Time // when the uplink is free
	var dropped atomic.Int32
	relay := newRelayBothWays(t, func() string { return server }, func(query []byte) []byte {
		mu.Lock()
		now := time.Now()
		if free.Before(now) {
			free = now
		}
		wait := free.Sub(now)
		if wait > longest {
			mu.Unlock()
			dropped.Add(1)
			return []byte("dropped")
		}
		free = free.Add(time.Duration(len(query)+28) * time.Second / rate)
		mu.Unlock()
		time.Sleep(50*time.Millisecond + wait)
		return query
	}, func(answer []byte) []byte {
		time.Sleep(50 * time.Millisecond)
		return answer
	})
	tunnel := newClient(t, relay, pubkey)
	defer tunnel.Close()
	for i := range 2 {
		conn, err := tunnel.Dial(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(time.Minute))
		if got, err := io.ReadAll(conn); err != nil || !bytes.Equal(got, data) {
			t.Errorf("download %d: %d of %d bytes, right so far: %v, %v", i, len(got), len(data), bytes.HasPrefix(data, got), err)
		}
		conn.Close()
	}
	if dropped.Load() == 0 {
		t.Error("the uplink was not slow")
	}
}

// With few queries per second, a small answer does not wait behind all of a download that KCP can take: with 10, that would be 10 seconds here,
// and more with the default window. The download goes on meanwhile.
func TestSmallAnswerBesideDownload(t *testing.T) {
	t.Parallel()
	server, pubkey := newServer(t, func(conn net.Conn) {
		request := make([]byte, 1)
		if io.ReadFull(conn, request); request[0] == 'd' {
			conn.Write(make([]byte, 10_000_000))
		} else {
			conn.Write(request)
		}
	})
	tunnel := newClient(t, server, pubkey)
	tunnel.TunnelServer.RPS = 10
	defer tunnel.Close()
	open := func(request string) net.Conn {
		t.Helper()
		conn, err := tunnel.Dial(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(time.Minute))
		if _, err := conn.Write([]byte(request)); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	download := open("d")
	defer download.Close()
	var got atomic.Int64
	go func() {
		for buf := make([]byte, 10_000); ; {
			n, err := download.Read(buf)
			if got.Add(int64(n)); err != nil {
				return
			}
		}
	}()
	waitFor(t, "a steady download", func() bool { return got.Load() > 50_000 })
	before, start := got.Load(), time.Now()
	small := open("s")
	defer small.Close()
	if _, err := io.ReadFull(small, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	d := time.Since(start)
	t.Logf("the small answer comes after %v, and %d kB of the download meanwhile", d, (got.Load()-before)/1000)
	if d > 7*time.Second {
		t.Error("that is too late")
	}
	if got.Load() == before {
		t.Error("the download stands still")
	}
}

// While the client is silent, one copy of a lost segment waits, also if the segment came together with an acknowledgement. That one goes once.
func TestCopyWithAcknowledgement(t *testing.T) {
	addr := sessionAddr{"client", 7}
	c, _ := sessionsOf(t, addr)
	lost, queue := c.sessions.lostOnes(addr.clientID), c.OutgoingQueue(addr.clientID)
	segment := kcpSegment(7, kcp.IKCP_CMD_PUSH, 0, 0, 100)
	c.WriteTo(append(kcpSegment(7, kcp.IKCP_CMD_ACK, 3, 0, 0), segment...), addr)
	c.WriteTo(segment, addr) // KCP repeats it while it waits
	p := <-queue
	for i := range 3 {
		c.left(p, addr.clientID, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1)})
		time.Sleep(2 * time.Second)
		if len(lost) != 1 || len(queue) != 0 {
			t.Fatalf("copy %d: %d and %d wait, expected 1 and 0", i, len(lost), len(queue))
		}
		p = <-lost
		if commands := commandsOf(p); !bytes.Equal(commands, []byte{kcp.IKCP_CMD_PUSH}) {
			t.Errorf("copy %d has the segments %d, expected only the data", i, commands)
		}
	}
}

// During a download, the times in our packets are those of a full line, and KCP gets its own back. See line.Stamp.
func TestClockOfFullLine(t *testing.T) {
	addr := sessionAddr{"client", 7}
	c, _ := sessionsOf(t, addr)
	l, queue := c.sessions.line(addr), c.OutgoingQueue(addr.clientID)
	c.sessions.skipOutage = func(_ turbotunnel.ClientID, p []byte, _ time.Time) []byte {
		if written := binary.LittleEndian.Uint32(p[8:]); written != 100_000 {
			t.Errorf("skipOutage gets the time %d, but KCP wrote 100000", written)
		}
		return append(p, kcpSegment(7, kcp.IKCP_CMD_ACK, 0, 0, 0)...)
	}
	l.Taken(1000)
	for number := range uint32(2) {
		segment := kcpSegment(7, kcp.IKCP_CMD_PUSH, number, 0, 100)
		binary.LittleEndian.PutUint32(segment[8:], 100_000)
		c.WriteTo(segment, addr)
		p := <-queue
		earlier := 100_000 - binary.LittleEndian.Uint32(p[8:])
		if isEarlier := earlier >= 1000 && earlier < 100_000; isEarlier != (number == 1) {
			t.Errorf("the time in segment %d is %d ms earlier", number, earlier)
		}
		c.left(p, addr.clientID, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1)})
		answer := kcpSegment(7, kcp.IKCP_CMD_ACK, number, number+1, 0)
		copy(answer[8:12], p[8:12])
		c.QueueIncoming(answer, addr)
		buf := make([]byte, 100)
		if n, _, err := c.ReadFrom(buf); err != nil || n != len(answer)+kcp.IKCP_OVERHEAD {
			t.Fatal(n, err)
		}
		if written := binary.LittleEndian.Uint32(buf[8:]); written != 100_000 {
			t.Errorf("KCP gets the time %d back for segment %d, but wrote 100000", written, number)
		}
		time.Sleep(1100 * time.Millisecond)
	}
}

// The clients see the wait that belongs to the window of the server, not to the default one.
func TestClockOfWindow(t *testing.T) {
	addr := sessionAddr{"client", 7}
	c, conns := sessionsOf(t, addr)
	nobody, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := kcp.ServeConn(nil, 0, 0, nobody)
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	acceptSessions(ln, c.sessions, nil, 1000, "", time.Second, 64) // ends at once
	c.sessions.remove(conns[0])
	c.sessions.add(conns[0])
	l := c.sessions.line(addr)
	l.Taken(1 << 20)
	start := time.Now()
	for number := range uint32(200) {
		segment, now := kcpSegment(7, kcp.IKCP_CMD_PUSH, number, 0, 100), start.Add(time.Duration(number)*time.Second/10)
		binary.LittleEndian.PutUint32(segment[8:], 100_000)
		l.Stamp(segment, now)
		earlier := 100_000 - binary.LittleEndian.Uint32(segment[8:])
		l.Check(segment, now, time.Second, false)
		l.Leaves(segment, now)
		l.Received(kcpSegment(7, kcp.IKCP_CMD_ACK, number, number+1, 0), now)
		if number == 199 && (earlier < 9400 || earlier > 9700) { // 1.5 times 64 packets
			t.Errorf("the time is %d ms earlier, expected 9500", earlier)
		}
	}
}

// A segment that goes again without KCP, see clientPaths.missing, has the time of a full line as well. Otherwise, the server would change the
// time in its confirmation, but not that in the segment.
func TestClockOfMissing(t *testing.T) {
	_, conns := sessionsOf(t, sessionAddr{missingID, 7})
	synctest.Test(t, func(t *testing.T) {
		c := newMissingTest(t)
		l := &sessionLine{Line: line.ForServer(256), conn: conns[0], lost: make(chan []byte, 8)}
		c.table.lines.Store(sessionAddr{missingID, 7}, l)
		l.Taken(1000)
		pass := func(number uint32) []byte {
			segment := kcpSegment(7, kcp.IKCP_CMD_PUSH, number, 0, 100)
			l.Stamp(segment, time.Now())
			l.Check(segment, time.Now(), time.Second, false)
			return segment
		}
		c.send(pass(0), 1)
		confirmation := kcpSegment(7, kcp.IKCP_CMD_ACK, 0, 1, 0)
		c.paths.received(missingID, confirmation, time.Now())
		l.Received(confirmation, time.Now())
		time.Sleep(20 * time.Second)
		c.send(pass(1), 2)
		data, _ := c.poll(time.Second)
		if len(data) != 1 || numberOf(data[0]) != 1 {
			t.Fatal("the segment does not go again")
		}
		if ago := int32(kcpClock.Check() - binary.LittleEndian.Uint32(data[0][2+8:])); ago < 20_000 || ago > 21_100 {
			t.Errorf("the time in it is %d ms ago, expected that of a full line, 20 s", ago)
		}
	})
}

// A copy that was held back has the time of a full line once, not twice, and the times in our acknowledgements, which are those of the client, stay.
func TestClockOfHeldCopy(t *testing.T) {
	addr := sessionAddr{"client", 7}
	c, _ := sessionsOf(t, addr)
	queue, lost, resolver := c.OutgoingQueue(addr.clientID), c.sessions.lostOnes(addr.clientID), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1)}
	clockOf := func(p []byte) uint32 { return binary.LittleEndian.Uint32(p[8:]) }
	segment := func(cmd byte, number, clock uint32, size int) []byte {
		p := kcpSegment(7, cmd, number, 0, size)
		binary.LittleEndian.PutUint32(p[8:], clock)
		return p
	}
	c.sessions.line(addr).Taken(10_000)
	c.WriteTo(segment(kcp.IKCP_CMD_PUSH, 0, 100_000, 100), addr)
	c.left(<-queue, addr.clientID, resolver)
	c.QueueIncoming(kcpSegment(7, kcp.IKCP_CMD_ACK, 0, 1, 0), addr)
	c.ReadFrom(make([]byte, 100))
	time.Sleep(1100 * time.Millisecond)

	c.WriteTo(segment(kcp.IKCP_CMD_PUSH, 1, 101_100, 100), addr)
	p := <-queue
	earlier := 101_100 - clockOf(p)
	if earlier < 1000 || earlier > 5000 {
		t.Fatalf("the time is %d ms earlier", earlier)
	}
	c.left(p, addr.clientID, resolver)
	c.WriteTo(segment(kcp.IKCP_CMD_ACK, 1, 5555, 0), addr)
	if clock := clockOf(<-queue); clock != 5555 {
		t.Errorf("an acknowledgement has the time %d, expected 5555", clock)
	}
	c.WriteTo(segment(kcp.IKCP_CMD_PUSH, 2, 101_100, 100), addr) // waits, so a copy does not go at once
	time.Sleep(50 * time.Millisecond)
	c.WriteTo(segment(kcp.IKCP_CMD_PUSH, 1, 101_100, 100), addr)
	if len(lost) > 0 {
		t.Fatal("the copy is not held back")
	}
	begin := time.Now()
	select {
	case p := <-lost:
		if d := int32(clockOf(p) + earlier - 101_100); d < 0 || d > int32(time.Since(begin).Milliseconds())+50 {
			t.Errorf("the time in the copy is %d ms after that in the first one, but it was held for %v", d, time.Since(begin))
		}
	case <-time.After(20 * time.Second):
		t.Fatal("no copy")
	}
}

// A copy that was held back says what the newest packet says about data of the client. With the old window, the client could stop.
func TestHeldCopyHasNewWindow(t *testing.T) {
	c, addr, _, first := waitingSession(t)
	c.WriteTo(first, addr) // the window is 0 in all of them
	news := kcpSegment(7, kcp.IKCP_CMD_WINS, 0, 5, 0)
	binary.LittleEndian.PutUint16(news[6:], 256)
	c.WriteTo(news, addr)
	select {
	case p := <-c.sessions.lostOnes(addr.clientID):
		if window, una := binary.LittleEndian.Uint16(p[6:]), binary.LittleEndian.Uint32(p[kcp.IKCP_SN_OFFSET+4:]); window != 256 || una != 5 {
			t.Errorf("window %d, and all before %d have arrived; expected 256 and 5", window, una)
		}
		if !bytes.Equal(p[kcp.IKCP_OVERHEAD:], first[kcp.IKCP_OVERHEAD:]) || binary.LittleEndian.Uint32(p[kcp.IKCP_SN_OFFSET:]) != 0 {
			t.Error("the copy has something else")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("no copy")
	}
}

// sendLoop takes lost packets first, and says when packets have left, also again, or are discarded.
func TestSendLoopAndLines(t *testing.T) {
	_, conns := sessionsOf(t, sessionAddr{missingID, 7})
	synctest.Test(t, func(t *testing.T) {
		c := newMissingTest(t)
		lost := make(chan []byte, 8)
		l := &sessionLine{Line: line.ForServer(256), conn: conns[0], lost: lost}
		c.table.lines.Store(sessionAddr{missingID, 7}, l)
		c.table.lost.Store(missingID, lost)
		room := sizesBelow(testDomain)[0] - 2
		segment := func(sn uint32, size int) []byte {
			return kcpSegment(7, kcp.IKCP_CMD_PUSH, sn, 0, size-kcp.IKCP_OVERHEAD)
		}
		check := func(p []byte) (time.Duration, bool) { return l.Check(p, time.Now(), time.Second, false) }

		for sn := range uint32(40) {
			check(segment(sn, room))
			c.ttConn.WriteTo(segment(sn, room), missingID)
		}
		c.poll(time.Millisecond)
		c.poll(time.Millisecond)
		if wait, useless := check(segment(0, room)); useless || wait == 0 {
			t.Errorf("a segment that has just left: wait %v, useless %v", wait, useless)
		}
		if _, useless := check(segment(20, room)); !useless {
			t.Error("a segment that waits is not useless")
		}
		for range 3 { // after that, it goes alone
			time.Sleep(time.Second)
			check(segment(0, room))
			l.ToFront(segment(0, room))
			lost <- segment(0, room)
			c.poll(time.Millisecond) // the one that did not fit into the answer before
			if data, _ := c.poll(time.Millisecond); len(data) != 1 || numberOf(data[0]) != 0 {
				t.Fatal("the lost packet does not go first")
			}
		}
		tooLarge := segment(1, room+1)
		check(tooLarge)
		l.ToFront(tooLarge)
		lost <- tooLarge
		c.poll(time.Millisecond)
		if _, useless := check(tooLarge); useless {
			t.Error("a packet that was discarded still counts as waiting")
		}
		if len(l.held) != 0 {
			t.Error("somebody looks at a segment again that KCP can repeat")
		}
		for sn := range uint32(40) {
			check(segment(sn, room)) // those that wait
		}
		c.poll(time.Millisecond)
		if len(l.held) != 1 {
			t.Errorf("%d segments to look at again, expected the one that has left", len(l.held))
		}
	})
}

// A lost packet that comes while a query waits for data goes at once, with the answer to that query.
func TestLostPacketWhileQueryWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newMissingTest(t)
		lost := make(chan []byte, 8)
		c.table.lost.Store(missingID, lost)
		time.AfterFunc(20*time.Millisecond, func() { lost <- kcpSegment(7, kcp.IKCP_CMD_PUSH, 5, 0, 100) })
		if data, _ := c.poll(30 * time.Millisecond); len(data) != 1 || numberOf(data[0]) != 5 {
			t.Errorf("%d answers with data after 30 ms, expected the lost packet", len(data))
		}
	})
}

// Something on the way may drop every response with a certain packet, for example a filter. After a few times, that packet goes alone, so
// that the others arrive.
func TestLostOftenGoesAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newMissingTest(t)
		lost := make(chan []byte, 8)
		l := &sessionLine{Line: line.ForServer(256), lost: lost}
		c.table.lines.Store(sessionAddr{missingID, 7}, l)
		c.table.lost.Store(missingID, lost)
		segment := func(sn uint32) []byte { return kcpSegment(7, kcp.IKCP_CMD_PUSH, sn, 0, 50) }
		numbers := func(answer []byte) (numbers []uint32) {
			for len(answer) >= 2 {
				n := 2 + int(binary.BigEndian.Uint16(answer))
				numbers = append(numbers, numberOf(answer[:n]))
				answer = answer[n:]
			}
			return numbers
		}
		l.Check(segment(0), time.Now(), time.Second, true)
		for i := range uint32(8) {
			// Another lost one goes before it, and a new one after it.
			other, after := 100+i, 200+i
			lost <- segment(other)
			lost <- segment(0)
			c.ttConn.WriteTo(segment(after), missingID)
			expected := [][]uint32{{other, 0, after}}
			if i >= 4 {
				expected = [][]uint32{{other}, {0}, {after}}
			}
			for _, expected := range expected {
				if data, _ := c.poll(time.Millisecond); len(data) != 1 || !slices.Equal(numbers(data[0]), expected) {
					t.Fatalf("when it has left %d times: %d answers with data, expected one with %d", i, len(data), expected)
				}
			}
		}
	})
}

// Every answer that goes out again counts, whichever way it takes through sendLoop.
func TestSendLoopLeavesAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newMissingTest(t)
		ask := func(ans *answer) {
			query, err := dns.MessageFromWireFormat(queryOfType(t, pollOf(missingID, 1), c.qtype))
			if err != nil {
				t.Fatal(err)
			}
			c.ch <- &record{Resp: &dns.Message{Flags: 0x8400, Question: query.Question}, Addr: turbotunnel.DummyAddr{}, ClientID: missingID, Answer: ans, Size: c.size}
			synctest.Wait()
		}
		expect := func(ans *answer, again int, when string) {
			t.Helper()
			synctest.Wait()
			if ans.again != again {
				t.Errorf("%s: %d times again, expected %d", when, ans.again, again)
			}
		}
		first, second := emptyAnswer(), emptyAnswer()
		ask(first)
		ask(first)
		time.Sleep(time.Minute)
		expect(first, 1, "two queries that wait for the same answer")
		ask(first)
		expect(first, 2, "one more when it is ready")
		ask(second)
		ask(first)
		expect(first, 3, "the same while another query waits")
		time.Sleep(time.Minute)
		expect(second, 0, "that other one")
	})
}

// segmentsSeen looks at each data segment in the answers, and drops some of them.
type segmentsSeen struct {
	net.PacketConn
	mu   sync.Mutex
	left map[uint32][]time.Time
	drop func(sn uint32, times int) bool
}

func (c *segmentsSeen) WriteTo(b []byte, addr net.Addr) (int, error) {
	if resp, err := dns.MessageFromWireFormat(b); err == nil && len(resp.Answer) == 1 {
		payload, _ := dns.DecodeRDataTXT(resp.Answer[0].Data)
		for len(payload) >= 2 {
			p := payload[2:min(2+int(binary.BigEndian.Uint16(payload)), len(payload))]
			payload = payload[2+len(p):]
			drops := false
			for seg := range kcpcheck.Segments(p) {
				if len(seg) < kcp.IKCP_OVERHEAD+500 || seg[4] != kcp.IKCP_CMD_PUSH { // only large ones of the transfer
					continue
				}
				sn := binary.LittleEndian.Uint32(seg[kcp.IKCP_SN_OFFSET:])
				c.mu.Lock()
				c.left[sn] = append(c.left[sn], time.Now())
				drops = drops || c.drop(sn, len(c.left[sn]))
				c.mu.Unlock()
			}
			if drops {
				return len(b), nil
			}
		}
	}
	return c.PacketConn.WriteTo(b, addr)
}

// In a download, hardly anything goes twice, except what was lost. That goes again soon, also if it is lost twice.
func TestCopiesInDownload(t *testing.T) {
	trustTestServers(t)
	const size = 600_000
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.ReadFull(conn, make([]byte, 1))
				conn.Write(make([]byte, size))
			}()
		}
	}()
	dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dnsConn.Close()
	isLost := func(sn uint32) bool { return sn > 100 && sn%40 == 0 }
	seen := &segmentsSeen{PacketConn: dnsConn, left: map[uint32][]time.Time{}, drop: func(sn uint32, times int) bool { return isLost(sn) && times <= 2 }}
	privkey, pubkey := newKey(t)
	goRun(t, dnsConn, func() {
		run(privkey, oneDomain(dns.Name{[]byte("t"), []byte("example"), []byte("com")}), upstream.Addr().String(), seen, nil, nil,
			defaultIdleTimeout, defaultKeepAlive, 512, 256, turbotunnel.QueueOverflowDrop, turbotunnel.WireConfig{})
	})
	tunnel := newClient(t, newSwitch(t, func([]byte) (time.Duration, []string) {
		return 100 * time.Millisecond, []string{dnsConn.LocalAddr().String()}
	}), pubkey)
	defer tunnel.Close()
	tunnel.TunnelServer.RPS = 200 // so that something always waits: otherwise, copies take nobody's place
	conn := mustDial(t, tunnel)
	conn.SetDeadline(time.Now().Add(time.Minute))
	conn.Write([]byte("x"))
	if n, err := io.Copy(io.Discard, conn); n != size || err != nil {
		t.Fatalf("%d bytes, %v", n, err)
	}
	seen.mu.Lock()
	defer seen.mu.Unlock()
	last := slices.Max(slices.Collect(maps.Keys(seen.left)))
	again, others, waits := 0, 0, []time.Duration{}
	for sn, times := range seen.left {
		if sn > last-40 {
			continue // the end of the session, when nothing waits any more
		}
		if isLost(sn) {
			if len(times) < 3 {
				t.Fatalf("segment %d was lost twice, and has left %d times", sn, len(times))
			}
			waits = append(waits, times[2].Sub(times[1]))
		} else if others++; len(times) > 1 {
			again++
		}
	}
	slices.Sort(waits)
	t.Logf("%d of %d others have left again; the third copies after %v", again, others, waits)
	if again > others/5 {
		t.Errorf("%d of %d segments have left again without a reason", again, others)
	}
	if middle := waits[len(waits)/2]; middle > 350*time.Millisecond {
		t.Errorf("the third copy of a segment after %v", middle)
	}
}
