package client

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/line"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

// leavingConn is a KCP whose packets leave before Write returns.
type leavingConn struct {
	net.Conn
	line *line.Line
	next uint32
}

func (c *leavingConn) WriteBuffers(v [][]byte) (n int, err error) {
	for _, p := range v {
		c.line.Leaves(dataSegment(c.next, string(p)), time.Now())
		c.next++
		n += len(p)
	}
	return n, nil
}

// dataSegment returns a packet of the conversation testConv.
func dataSegment(number uint32, data string) []byte {
	p := make([]byte, kcp.IKCP_OVERHEAD)
	binary.LittleEndian.PutUint32(p, testConv)
	p[4] = kcp.IKCP_CMD_PUSH
	binary.LittleEndian.PutUint32(p[12:], number)
	binary.LittleEndian.PutUint32(p[20:], uint32(len(data)))
	return append(p, data...)
}

// What has left during the Write must not count as waiting for ever: after some time, smux would not send anything any more.
func TestSentDuringWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := line.New(100)
		conn := kcpConn{&leavingConn{line: l}, 100, l}
		for range 10 { // each has more packets than may wait
			if _, err := conn.Write(make([]byte, 5000)); err != nil {
				t.Fatal(err)
			}
		}
		ready := make(chan struct{})
		go func() { l.Wait(t.Context().Done()); close(ready) }()
		synctest.Wait()
		select {
		case <-ready:
		default:
			t.Error("the line is full although everything has left")
		}
	})
}

// KCP does not know when a packet leaves, so it repeats what still waits, and what has just left.
func TestCopiesDoNotWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		queue := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, "")
		defer queue.Close()
		dnsConn := &DNSPacketConn{QueuePacketConn: queue}
		live := newLiveness()
		live.conv.Store(testConv)
		live.line, live.timeout = line.New(100), func() time.Duration { return 300 * time.Millisecond }
		dnsConn.live.Store(live)
		conn := livePacketConn{dnsConn, live}
		outgoing := queue.OutgoingQueue(turbotunnel.DummyAddr{})
		send := func(what string, number uint32, expected int) {
			t.Helper()
			conn.WriteTo(dataSegment(number, "data"), turbotunnel.DummyAddr{})
			if n := len(outgoing); n != expected {
				t.Errorf("%s: %d packets wait, expected %d", what, n, expected)
			}
		}
		live.line.Taken(12)
		send("the first segment", 0, 1)
		send("the second one", 1, 2)
		time.Sleep(20 * time.Millisecond) // so it is not only because KCP has just passed them on
		send("a copy of the first one", 0, 2)
		first := <-outgoing
		dnsConn.leaves(first, len(outgoing))
		send("a copy of the first one, which has left", 0, 1)
		dnsConn.leaves(<-outgoing, len(outgoing))
		time.Sleep(299 * time.Millisecond)
		synctest.Wait()
		if n := len(outgoing); n != 0 {
			t.Errorf("%d packets wait before the time is over", n)
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if n := len(outgoing); n != 1 {
			t.Fatalf("%d packets wait when the time is over, expected the copy", n)
		}
		if again := <-outgoing; !bytes.Equal(again, line.Later(first, 300*time.Millisecond)) {
			t.Errorf("the copy is %x, the first one %x", again, first)
		}
	})
}

// With few queries per second, a packet waits in the queue for many seconds, and KCP makes a copy of it again and again. That must not look as if it was
// sent and lost each time, or the client ends a session that is fine. Only what has left is an attempt.
func TestWaitingIsNotStuck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		queue := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, "")
		defer queue.Close()
		dnsConn := &DNSPacketConn{QueuePacketConn: queue}
		live := newLiveness()
		live.conv.Store(testConv)
		live.line, live.timeout = line.New(100), func() time.Duration { return 300 * time.Millisecond }
		live.stuck.queries = &dnsConn.queries
		dnsConn.live.Store(live)
		conn := livePacketConn{dnsConn, live}
		outgoing := queue.OutgoingQueue(turbotunnel.DummyAddr{})
		answer := func() bool {
			p := dataSegment(0, "")
			p[4] = kcp.IKCP_CMD_WINS
			return live.stuck.receive(p, time.Now(), live.timeout())
		}
		// second lets KCP make three copies in a second, while other queries are answered, and returns whether the session counts as stuck.
		second := func() (isStuck bool) {
			for range 3 {
				conn.WriteTo(dataSegment(0, "data"), turbotunnel.DummyAddr{})
				dnsConn.queries.sent.Add(1)
				dnsConn.queries.answered.Add(1)
				isStuck = answer() || isStuck
				time.Sleep(time.Second / 3)
			}
			return isStuck
		}
		answer() // the time before the first answer is no pause
		live.line.Taken(4)
		for i := range 60 {
			if second() {
				t.Fatalf("stuck after %d seconds, but the packet has not left yet", i)
			}
		}
		for i := range 30 { // now it leaves again and again, and never arrives
			for len(outgoing) > 0 {
				dnsConn.leaves(<-outgoing, len(outgoing))
				dnsConn.queries.sent.Add(1)
			}
			if second() {
				if i < 5 {
					t.Errorf("stuck %d seconds after it has left for the first time", i)
				}
				return
			}
		}
		t.Error("not stuck although it leaves again and again")
	})
}

// What the full queue has dropped does not wait. After an outage, KCP repeats all of it at once, and all of it must go: one packet for
// each timeout of KCP would take minutes, in which smux sends nothing.
func TestFullQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const size, lost = 32, 20
		addr := turbotunnel.DummyAddr{}
		queue := turbotunnel.NewQueuePacketConn(addr, 0, size, "")
		defer queue.Close()
		dnsConn := &DNSPacketConn{QueuePacketConn: queue, drops: true}
		live := newLiveness()
		live.conv.Store(testConv)
		live.line, live.timeout = line.New(4), func() time.Duration { return 300 * time.Millisecond }
		dnsConn.live.Store(live)
		conn, outgoing := livePacketConn{dnsConn, live}, queue.OutgoingQueue(addr)
		send := func(first, count uint32) {
			for i := range count {
				conn.WriteTo(dataSegment(first+i, "data"), addr)
			}
		}
		live.line.Taken(4 * (size + lost))
		send(0, size+lost)
		time.Sleep(time.Second)
		for len(outgoing) > 1 { // it need not be empty for that
			dnsConn.leaves(<-outgoing, len(outgoing))
		}
		send(size, lost)
		if n := len(outgoing) - 1; n != lost {
			t.Errorf("%d of %d segments go when KCP repeats them", n, lost)
		}
		send(size, lost)
		if n := len(outgoing) - 1; n != lost {
			t.Errorf("%d packets wait for %d segments", n, lost)
		}
	})
}

// Packets of the last session may still be in the queue. They say nothing about this one, which has the same numbers.
func TestLeavesOfOtherSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dnsConn, live := new(DNSPacketConn), newLiveness()
		live.conv.Store(testConv)
		live.line = line.New(100)
		dnsConn.live.Store(live)
		live.line.Taken(1600)
		ended := make(chan struct{})
		go func() { live.line.Wait(t.Context().Done()); close(ended) }()
		p := dataSegment(0, string(make([]byte, 100)))
		other := bytes.Clone(p)
		other[0]++
		dnsConn.leaves(other, 0)
		synctest.Wait()
		select {
		case <-ended:
			t.Fatal("a packet of another session has made room")
		default:
		}
		dnsConn.leaves(p, 0)
		<-ended
	})
}

// KCP and the timers of held copies write at the same time. If one place is left in the queue, only one of them may count on it.
// Otherwise, a packet is lost after it was counted, and as long as something else waits, its repetitions are useless.
func TestTwoWritersAndOnePlace(t *testing.T) {
	const size, trials = 32, 10000
	addr := turbotunnel.DummyAddr{}
	never := 0
	for range trials {
		queue := turbotunnel.NewQueuePacketConn(addr, 0, size, "")
		dnsConn := &DNSPacketConn{QueuePacketConn: queue, drops: true}
		live := newLiveness()
		live.conv.Store(1) // of kcpSegment
		live.line, live.timeout = line.New(4), func() time.Duration { return time.Millisecond }
		dnsConn.live.Store(live)
		conn, outgoing := livePacketConn{dnsConn, live}, queue.OutgoingQueue(addr)
		send := func(number uint32) { conn.WriteTo(kcpSegment(kcp.IKCP_CMD_PUSH, 0, number, 0, "data"), addr) }
		live.line.Taken(4 * (size + 1))
		for number := range uint32(size - 1) {
			send(number)
		}
		var both sync.WaitGroup
		start := make(chan struct{})
		for i := range uint32(2) {
			both.Go(func() { <-start; send(size - 1 + i) })
		}
		close(start)
		both.Wait()
		left := map[uint32]bool{}
		leave := func() {
			p := <-outgoing
			dnsConn.leaves(p, len(outgoing))
			left[binary.LittleEndian.Uint32(p[12:])] = true
		}
		for len(outgoing) > 1 {
			leave()
		}
		conn.WriteTo(kcpSegment(kcp.IKCP_CMD_ACK, 0, 0, 0, ""), addr) // the queue is not empty from now on
		leave()
		for number := range uint32(size + 1) {
			if before := len(outgoing); !left[number] {
				for range 20 {
					send(number)
				}
				if len(outgoing) == before {
					never++
				}
			}
		}
		queue.Close()
	}
	if never > 0 {
		t.Errorf("in %d of %d trials, a segment never goes again", never, trials)
	}
}

// What the server has confirmed does not go again: KCP can pass on a copy in the moment in which the confirmation arrives.
func TestConfirmedDoesNotGo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		queue := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, "")
		defer queue.Close()
		dnsConn := &DNSPacketConn{QueuePacketConn: queue}
		live := newLiveness()
		live.conv.Store(1) // of kcpSegment
		live.line, live.timeout = line.New(4), func() time.Duration { return 300 * time.Millisecond }
		dnsConn.live.Store(live)
		conn, outgoing := livePacketConn{dnsConn, live}, queue.OutgoingQueue(turbotunnel.DummyAddr{})
		live.line.Taken(12)
		for number := range uint32(3) {
			conn.WriteTo(kcpSegment(kcp.IKCP_CMD_PUSH, 0, number, 0, "data"), turbotunnel.DummyAddr{})
		}
		dnsConn.leaves(<-outgoing, len(outgoing))
		dnsConn.leaves(<-outgoing, len(outgoing))
		time.Sleep(100 * time.Millisecond)
		queue.QueueIncoming(kcpSegment(kcp.IKCP_CMD_ACK, 0, 0, 0, ""), turbotunnel.DummyAddr{})
		if _, _, err := conn.ReadFrom(make([]byte, 100)); err != nil {
			t.Fatal(err)
		}
		for number := range uint32(2) { // both have left, and the third segment still waits
			conn.WriteTo(kcpSegment(kcp.IKCP_CMD_PUSH, 0, number, 0, "data"), turbotunnel.DummyAddr{})
		}
		time.Sleep(time.Second)
		synctest.Wait()
		dnsConn.leaves(<-outgoing, len(outgoing))
		if n := len(outgoing); n != 1 {
			t.Fatalf("%d copies wait, expected only that of the segment without a confirmation", n)
		}
		if number := binary.LittleEndian.Uint32((<-outgoing)[12:]); number != 1 {
			t.Errorf("a copy of segment %d waits, expected 1", number)
		}
	})
}

// gatedConn is a blockedConn that can be closed.
type gatedConn struct {
	blockedConn
	closed chan struct{}
}

func (c gatedConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.closed
	return 0, nil, net.ErrClosed
}

func (c gatedConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case c.blockedConn <- p:
		return len(p), nil
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c gatedConn) Close() error {
	close(c.closed)
	return nil
}

// Each packet is counted when it leaves, whether it has waited for the sending loop or the other way round.
func TestEachPacketIsCounted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sent := make(blockedConn)
		transport := gatedConn{sent, make(chan struct{})}
		dnsConn := NewDNSPacketConn(transport, turbotunnel.DummyAddr{}, testDomain(t), nil, 0, 0, turbotunnel.WireConfig{ClientIDSize: 4}, nil, 0, 0, "")
		defer func() { dnsConn.Close(); transport.Close() }()
		live := newLiveness()
		live.conv.Store(1) // of kcpSegment
		live.line = line.New(4)
		dnsConn.live.Store(live)
		hasRoom := func() bool {
			closed, room := make(chan struct{}), make(chan struct{})
			go func() { live.line.Wait(closed); close(room) }()
			synctest.Wait()
			defer close(closed)
			select {
			case <-room:
				return true
			default:
				return false
			}
		}
		send := func(number uint32) {
			synctest.Wait()
			dnsConn.WriteTo(kcpSegment(kcp.IKCP_CMD_PUSH, 0, number, 0, "data"), turbotunnel.DummyAddr{})
			synctest.Wait()
		}
		live.line.Taken(17 * 4) // one more than may wait
		send(0)                 // the loop takes it at once, and waits for the transport
		send(1)
		if hasRoom() {
			t.Error("there is room although 16 packets wait")
		}
		<-sent // the loop goes on, and finds the next one
		if !hasRoom() {
			t.Error("a packet that was in the queue is not counted")
		}
		<-sent
		live.line.Taken(4)
		if hasRoom() {
			t.Error("there is room although 16 packets wait again")
		}
		send(2)
		if !hasRoom() {
			t.Error("a packet for which the loop has waited is not counted")
		}
		<-sent
	})
}

// A copy that is confirmed while it waits does not take the place of other data or of a poll. All else leaves.
func TestConfirmedInQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sent := make(blockedConn)
		transport := gatedConn{sent, make(chan struct{})}
		dnsConn := NewDNSPacketConn(transport, turbotunnel.DummyAddr{}, testDomain(t), nil, 0, 0, turbotunnel.WireConfig{ClientIDSize: 4}, nil, 0, 0, "")
		defer func() { dnsConn.Close(); transport.Close() }()
		live := newLiveness()
		live.conv.Store(1) // of kcpSegment
		live.line = line.New(4)
		dnsConn.live.Store(live)
		data := func(number uint32) []byte { return kcpSegment(kcp.IKCP_CMD_PUSH, 0, number, 0, "data") }
		ofOther := data(0)
		ofOther[0]++ // another session
		withAck := append(kcpSegment(kcp.IKCP_CMD_ACK, 0, 0, 0, ""), data(0)...)
		put := func(packets ...[]byte) {
			for _, p := range packets {
				dnsConn.WriteTo(p, turbotunnel.DummyAddr{})
			}
			synctest.Wait()
		}
		expect := func(what string, packet []byte) {
			t.Helper()
			begin := time.Now()
			if payload := packetOf(t, <-sent); !bytes.Equal(payload, packet) {
				t.Errorf("%s: %x has left, expected %x", what, payload, packet)
			}
			if d := time.Since(begin); d > 0 {
				t.Errorf("%s: that took %v", what, d)
			}
			synctest.Wait()
		}

		put(data(0)) // the loop takes it at once, and waits for the transport
		expect("the first one", data(0))
		put(data(1), data(0), data(0), withAck, ofOther, data(2), data(1)) // the loop waits with the first one
		live.line.Received(kcpSegment(kcp.IKCP_CMD_ACK, 0, 0, 0, ""), time.Now())
		expect("before the copies", data(1))
		expect("a copy with an acknowledgement", withAck)
		expect("one of another session", ofOther)
		expect("new data", data(2))
		expect("a copy that is not confirmed", data(1))

		// After Reset, a copy is there to get an answer.
		put(data(3))
		dnsConn.urgent <- data(0)
		expect("the next data", data(3))
		expect("an urgent copy", data(0))

		put(data(4), data(0), data(0))
		dnsConn.pollChan <- struct{}{}
		expect("the data before the poll", data(4))
		expect("a poll", nil)

		// The loop waits for a packet now, and there is nothing else.
		put(data(0))
		select {
		case p := <-sent:
			t.Errorf("a confirmed copy makes the loop send %x", packetOf(t, p))
		default:
		}
	})
}

// KCP writes, answers arrive and the sending loop takes packets, all at the same time. This is for the race detector.
func TestConfirmedAtTheSameTime(t *testing.T) {
	queue := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, "")
	defer queue.Close()
	dnsConn := &DNSPacketConn{QueuePacketConn: queue}
	live := newLiveness()
	live.conv.Store(1) // of kcpSegment
	live.line = line.New(4)
	dnsConn.live.Store(live)
	conn, outgoing := livePacketConn{dnsConn, live}, queue.OutgoingQueue(turbotunnel.DummyAddr{})
	const segments = 2000
	var writers, loops sync.WaitGroup
	writers.Go(func() {
		for number := range uint32(segments) {
			conn.WriteTo(kcpSegment(kcp.IKCP_CMD_PUSH, 0, number, 0, "data"), turbotunnel.DummyAddr{})
		}
	})
	writers.Go(func() {
		for number := range uint32(segments) {
			live.line.Received(kcpSegment(kcp.IKCP_CMD_ACK, 0, number, number/2, ""), time.Now())
		}
	})
	done := make(chan struct{})
	for range 2 {
		loops.Go(func() {
			for {
				select {
				case <-done:
					return
				case p := <-outgoing:
					dnsConn.leaves(p, len(outgoing))
				default:
					live.line.IsConfirmed(kcpSegment(kcp.IKCP_CMD_PUSH, 0, segments/2, 0, "data"))
				}
			}
		})
	}
	writers.Wait()
	close(done)
	loops.Wait()
}

// packetOf returns the packet in a query, or nil if it is a poll.
func packetOf(t *testing.T, query []byte) []byte {
	message, err := dns.MessageFromWireFormat(query)
	if err != nil {
		t.Fatal(err)
	}
	labels, ok := message.Question[0].Name.TrimSuffix(testDomain(t))
	if !ok {
		t.Fatal("another domain")
	}
	payload, err := base32Encoding.DecodeString(strings.ToUpper(string(bytes.Join(labels, nil))))
	if err != nil {
		t.Fatal(err)
	}
	payload = payload[4:] // the ClientID
	if len(payload) == pollNonceLen {
		return nil
	}
	if payload[0] == 0 { // filler
		payload = payload[1:]
	}
	return payload[1:][:payload[0]]
}

// In a download with few queries per second, there are more acknowledgements in the queue than anything else. Data must not have to
// wait for room as well.
func TestRoomBesideAcknowledgements(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sent := make(blockedConn)
		transport := gatedConn{sent, make(chan struct{})}
		dnsConn := NewDNSPacketConn(transport, turbotunnel.DummyAddr{}, testDomain(t), nil, 0, 0, turbotunnel.WireConfig{ClientIDSize: 4}, nil, 0, 0, "")
		defer func() { dnsConn.Close(); transport.Close() }()
		live := newLiveness()
		live.conv.Store(1) // of kcpSegment
		live.line = line.New(4)
		dnsConn.live.Store(live)
		for number := range uint32(200) {
			dnsConn.WriteTo(kcpSegment(kcp.IKCP_CMD_ACK, 0, number, 0, ""), turbotunnel.DummyAddr{})
		}
		live.line.Taken(20 * 4)
		closed, room := make(chan struct{}), make(chan struct{})
		go func() { live.line.Wait(closed); close(room) }()
		<-sent
		<-sent
		synctest.Wait()
		select {
		case <-room:
		default:
			t.Error("20 packets with data have no room beside 200 without")
		}
		close(closed)
	})
}
