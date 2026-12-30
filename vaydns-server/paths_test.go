package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

func TestClientPaths(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	start := time.Unix(1e9, 0)
	at := func(seconds float64) time.Time { return start.Add(time.Duration(seconds * float64(time.Second))) }
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
	tcp, _ := newTestTCPQueries(t, 1, time.Second)
	paths := newClientPaths(tcp)
	always := true
	small := func(id turbotunnel.ClientID, seconds float64, late, tcp bool) {
		t.Helper()
		if l, s, c := paths.small(id, addr, false, at(seconds)); l != late || s != always || c != tcp {
			t.Errorf("client %s after %v s: late %v, always small %v, can use TCP %v", id, seconds, l, s, c)
		}
	}
	small(id, 0, false, false) // TCP has not been used
	tcp.networks.Set(networkOf(addr), true, time.Minute)

	// A resolver that never accepts full-size responses has no other way.
	small(id, 0, false, true)
	small(id, 0, false, true)

	// Otherwise, a query of this client must have come over TCP in time.
	paths.full(id, at(1))
	small("cd", 2, false, true)
	always = false
	small(id, 2.9, true, false)
	small(id, 3, false, false)
	try := func(seconds float64, expected bool) {
		t.Helper()
		if got := paths.try(id, addr, at(seconds)); got != expected {
			t.Errorf("a try after %v s: %v", seconds, got)
		}
	}
	overTCP := func(seconds float64, delay time.Duration) {
		truncated := at(seconds).Add(-delay)
		paths.overTCP(id, at(seconds), &truncated)
	}
	paths.overTCP(id, at(3), nil) // the resolver does that now and then
	small(id, 3, false, false)
	try(3, true)
	try(62.9, false)
	paths.overTCP(id, at(3).Add(maxTCPDelay+1), nil)
	small(id, 4, false, false)
	try(63.2, true)
	small(id, 63.2, false, false)
	paths.overTCP(id, at(63.2).Add(maxTCPDelay), nil)
	small(id, 64, false, true)

	// Then it works until most queries take too long, or for some time.
	overTCP(123, maxTCPDelay+1)
	small(id, 123, false, true)
	overTCP(124, maxTCPDelay+1)
	small(id, 124, false, false)
	try(183, false)
	try(184, true)
	paths.overTCP(id, at(184), nil)
	paths.full(id, at(700))
	small(id, 783.9, false, true)
	small(id, 784, false, false)

	// It does not work any more when no query comes. A single one can get lost.
	paths.full(id, at(900))
	overTCP(900, maxTCPDelay)
	paths.toldToUseTCP(id, at(901))
	small(id, 910, false, true)
	small(id, 910, false, true)
	overTCP(911, maxTCPDelay)
	paths.toldToUseTCP(id, at(912))
	paths.toldToUseTCP(id, at(912.5))
	small(id, 913, false, true) // there is still time
	small(id, 913.1, false, false)
	small(id, 960, false, false) // does not put off the next try
	try(973, false)
	try(973.1, true)

	// Nor does it when many come too late or never, as with a high loss.
	for _, test := range []struct {
		inTime int
		works  bool
	}{{8, true}, {7, false}} {
		paths.full(id, at(1100))
		overTCP(1100, 0)
		for i := range 40 {
			paths.toldToUseTCP(id, at(1100+0.1*float64(i)))
			if i%10 < test.inTime {
				overTCP(1100+0.1*float64(i), 0)
			}
		}
		small(id, 1104, false, test.works)
		overTCP(1104, 0) // one that was still under way
		small(id, 1104, false, test.works)
		paths.clients.Delete(id)
		paths.recent = [numSendLoops]recentPath{}
	}

	// Queries that are still under way are not missing.
	paths.full(id, at(1200))
	overTCP(1200, 0)
	for i := range 20 {
		paths.toldToUseTCP(id, at(1200+0.01*float64(i)))
		overTCP(1200.1+0.01*float64(i), 100*time.Millisecond)
	}
	for i := range 100 { // after a pause, one every 5 ms
		paths.toldToUseTCP(id, at(1210+0.005*float64(i)))
		if i >= 20 {
			overTCP(1210+0.005*float64(i), 100*time.Millisecond)
		}
	}
	small(id, 1210.5, false, true)

	// Those for responses after the end of the count do not make up for others.
	paths.clients.Delete(id)
	paths.recent = [numSendLoops]recentPath{}
	paths.full(id, at(1300))
	overTCP(1300, 0)
	for i := range 26 {
		paths.toldToUseTCP(id, at(1300+0.1*float64(i)))
		if i < 20 {
			overTCP(1300+0.1*float64(i), 0)
		}
	}
	for i := range 5 {
		paths.toldToUseTCP(id, at(1302.51+0.01*float64(i)))
		overTCP(1302.51+0.01*float64(i), 0)
	}
	paths.toldToUseTCP(id, at(1303))
	small(id, 1303, false, false)

	// Even if TCP works, repeated queries for smaller responses are late, and new questions as
	// long as they are only a few.
	paths.clients.Delete(id)
	paths.recent = [numSendLoops]recentPath{}
	paths.full(id, at(1400))
	overTCP(1400, 0)
	count := func(n int, isFull, repeated bool) (late int) {
		for range n {
			if isFull {
				paths.full(id, at(1400))
			} else if isLate, _, canUseTCP := paths.small(id, addr, repeated, at(1400)); isLate {
				late++
			} else if !canUseTCP {
				t.Error("TCP does not work any more")
			}
		}
		return late
	}
	for range 100 { // like BIND 9.20 with a loss of 20 %
		count(8, true, false)
		if late := count(1, false, true) + count(1, false, false); late != 2 {
			t.Fatalf("%d of a repeated and a new question are late", late)
		}
	}
	if late := count(100, false, true) + count(1, false, false); late != 101 {
		t.Errorf("%d of 100 repeated questions and a new one are late", late)
	}
	if late := count(100, false, false); late == 0 || late > 10 { // like BIND 9.16 after a loss
		t.Errorf("%d of 100 new questions in a row are late", late)
	}
	if late := count(1, false, true); late != 1 {
		t.Error("a repeated question is not late after many new ones")
	}
	for range 100 { // like two resolvers in turn
		count(1, true, false)
		if late := count(1, false, false); late != 0 {
			t.Fatal("a new question is late although each second one is for a smaller response")
		}
	}
	count(50, true, false)
	if late := count(1, false, false); late != 1 {
		t.Error("a single new question is not late after many for full-size responses")
	}

	// If nobody uses TCP, there is only one try a minute for all clients.
	tcp.networks.DeleteAll()
	id2 := turbotunnel.ClientID("ef")
	if !paths.try(id2, addr, at(980)) || paths.try("gh", addr, at(980)) {
		t.Error("tries of others")
	}

	for i := range 2 * maxPaths {
		paths.full(turbotunnel.ClientID(fmt.Sprint(i)), at(2000))
	}
	if n := paths.clients.Len(); n != maxPaths {
		t.Errorf("%d clients", n)
	}
}

// A resolver that usually accepts full-size responses gets no small one with data
// when it repeats a query, so that it soon asks for full size again. It has to use
// TCP only if that is fast enough. A single query without data is for finding that out.
func TestSmallerRepeatedQueries(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	udp := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
	defer func(saved uint16) { recordType = saved }(recordType)
	const truncated = 0x0200
	for _, test := range []struct {
		name       string
		recordType uint16
		full       bool // whether the client had a query for a full-size response
		tcp        bool // whether TCP works
		delay      time.Duration
		small      float64 // the part of the new questions before that were for smaller ones
		flags      uint16  // of the response to the smaller query
	}{
		{"no TCP", dns.RRTypeTXT, true, false, 0, 0, dns.RcodeFormatError},
		{"no TCP, often small", dns.RRTypeTXT, true, false, 0, 1, dns.RcodeFormatError},
		{"always small", dns.RRTypeTXT, false, false, 0, 0, 0},
		{"one name", dns.RRTypeCNAME, true, false, 0, 0, 0},
		{"one name", dns.RRTypeNS, true, false, 0, 0, 0},
		{"one name", dns.RRTypeMX, true, false, 0, 0, 0},
		{"one name", dns.RRTypeSRV, true, false, 0, 0, 0},
		{"no TCP", dns.RRTypeAAAA, true, false, 0, 0, dns.RcodeFormatError},
		{"try TCP", dns.RRTypeTXT, true, true, 0, 0, truncated},
		{"fast TCP", dns.RRTypeTXT, true, true, 10 * time.Millisecond, 0, dns.RcodeFormatError},
		{"fast TCP, often small", dns.RRTypeTXT, true, true, 10 * time.Millisecond, 1, 0},
		{"slow TCP", dns.RRTypeTXT, true, true, time.Second, 0, dns.RcodeFormatError},
		{"slow TCP, always small", dns.RRTypeTXT, false, true, time.Second, 0, 0},
	} {
		for _, dataSize := range []int{0, 60, 700} {
			if dataSize == 700 && nameBased(test.recordType) {
				continue
			}
			recordType = test.recordType
			ask := func(n uint32, size uint16) []byte { // the OPT record is at the end
				packet := firstPacket(n)
				q := testQuery(t, append([]byte{id[0], id[1], byte(len(packet))}, packet...))
				binary.BigEndian.PutUint16(q[len(q)-8:], size)
				return q
			}
			var tcp *tcpQueries
			if test.tcp {
				tcp, _ = newTestTCPQueries(t, 1, time.Second)
				tcp.networks.Set(networkOf(udp), true, time.Minute)
			}
			paths := newClientPaths(tcp)
			ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
			conn := &messages{}
			if test.full {
				conn.queries, conn.addrs = append(conn.queries, ask(1, 4096)), append(conn.addrs, udp)
			}
			answers := newRecentAnswers()
			served := oneDomain(testDomain)
			var stats ServerStats
			ch := make(chan *record, 4)
			receive := func() {
				t.Helper()
				if err := recvLoop(served, conn, ttConn, answers, paths, newShortNames(), ch, nil, &stats, turbotunnel.WireConfig{ClientIDSize: 2}); err != io.EOF {
					t.Fatal(err)
				}
			}
			receive()
			if test.delay > 0 { // a query over TCP after a truncated response
				query := ask(2, 512)
				m, err := dns.MessageFromWireFormat(query)
				if err != nil {
					t.Fatal(err)
				}
				_, question := responseFor(&m, testDomain)
				a, _ := answers.get(served.current.Load().least[sizeGroup(recordType)], question, time.Now())
				before := time.Now().Add(-test.delay)
				a.truncated.Store(&before)
				a.ready = true
				conn.queries, conn.addrs = [][]byte{query}, []net.Addr{&tcpConn{Conn: fakeTCPConn{}, responses: make(chan []byte, 1)}}
				receive()
				paths.get(id, func(path *clientPath) { path.tried = time.Now() }) // so there is no other try
			}
			paths.get(id, func(path *clientPath) { path.small = test.small })
			ttConn.QueueIncoming([]byte("others before"), id)
			before := stats.success
			conn.queries, conn.addrs = [][]byte{ask(3, 512)}, []net.Addr{udp}
			receive()
			ttConn.QueueIncoming([]byte("others after"), id)
			packets := 0
			for buf := make([]byte, 100); ; packets++ {
				if n, _, _ := ttConn.ReadFrom(buf); string(buf[:n]) == "others after" {
					break
				} else if string(buf[:n]) == "others before" {
					packets = -1
				}
			}
			if refused := test.flags != 0; (packets == 0) != refused || (stats.success == before) != refused {
				t.Errorf("%s: KCP got %d packets, %d queries counted", test.name, packets, stats.success-before)
			}
			close(ch)
			var last *record
			for rec := range ch {
				last = rec
			}
			if dataSize > 0 {
				ttConn.WriteTo(make([]byte, dataSize), id)
			}
			ch = make(chan *record, 1)
			ch <- last
			close(ch)
			if err := sendLoop(conn, paths, ttConn, newSessionTable(time.Minute), ch); err != nil {
				t.Fatal(err)
			}
			ttConn.Close()
			resp, err := dns.MessageFromWireFormat(conn.sent[0])
			if err != nil {
				t.Fatal(err)
			}
			expected := test.flags
			if dataSize == 700 && expected == 0 { // does not fit
				expected = dns.RcodeFormatError
				if test.tcp {
					expected = truncated
				}
			}
			if resp.Flags != 0x8400|expected || (len(resp.Answer) > 0) != (expected == 0) {
				t.Errorf("%s, %d bytes: flags %x, expected %x, %d records", test.name, dataSize, resp.Flags, 0x8400|expected, len(resp.Answer))
			}
			if noted := last.Answer != nil && last.Answer.truncated.Load() != nil; noted != (expected == truncated && test.flags == 0) {
				t.Errorf("%s, %d bytes: the time of the truncated response is known: %v", test.name, dataSize, noted)
			}
			paths.get(id, func(path *clientPath) {
				if told := path.truncated > 0; told != (expected == truncated && test.flags == 0) {
					t.Errorf("%s, %d bytes: the client's path has a truncated response: %v", test.name, dataSize, told)
				}
			})
		}
	}
}

// kcpSegment returns a segment of a KCP conversation.
func kcpSegment(conv uint32, cmd byte, sn, una uint32, size int) []byte {
	p := make([]byte, kcp.IKCP_OVERHEAD+size)
	binary.LittleEndian.PutUint32(p, conv)
	p[4] = cmd
	binary.LittleEndian.PutUint32(p[12:], sn)
	binary.LittleEndian.PutUint32(p[16:], una)
	binary.LittleEndian.PutUint32(p[20:], uint32(size))
	return p
}

// The round trip is the time from the first segment to a client until it has been
// acknowledged.
func TestRoundTrip(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	const push, ack = kcp.IKCP_CMD_PUSH, kcp.IKCP_CMD_ACK
	paths := newClientPaths(nil)
	start := time.Unix(1e9, 0)
	at := func(ms int) time.Time { return start.Add(time.Duration(ms) * time.Millisecond) }
	payload := func(packets ...[]byte) (p []byte) {
		for _, packet := range packets {
			p = append(binary.BigEndian.AppendUint16(p, uint16(len(packet))), packet...)
		}
		return p
	}
	expect := func(ms int) {
		t.Helper()
		if got := paths.roundTrip(id); got != time.Duration(ms)*time.Millisecond {
			t.Errorf("round trip %v, expected %d ms", got, ms)
		}
	}
	const unknown = int(ownResponseDelay / time.Millisecond)
	expect(unknown)
	paths.received(id, kcpSegment(1, push, 0, 0, 50), at(0))
	paths.sent(id, payload(kcpSegment(1, ack, 0, 1, 0)), at(10)) // no data yet
	paths.received(id, kcpSegment(1, push, 1, 0, 50), at(15))
	// The first segment is behind an ACK, and in the second packet.
	first := append(kcpSegment(1, ack, 0, 1, 0), kcpSegment(1, push, 0, 1, 100)...)
	paths.sent(id, payload(kcpSegment(1, ack, 0, 1, 0), first), at(20))
	paths.sent(id, payload(kcpSegment(1, push, 0, 1, 100)), at(40)) // again
	paths.received(id, kcpSegment(1, push, 1, 0, 50), at(50))       // sent before
	paths.received(id, kcpSegment(2, push, 1, 7, 50), at(60))       // another conversation
	paths.received(id, []byte{1, 0, 0, 0}, at(65))
	expect(unknown)
	paths.received(id, kcpSegment(1, push, 1, 1, 50), at(100))
	expect(80)
	paths.received(id, kcpSegment(1, push, 2, 1, 50), at(200))
	paths.sent(id, payload(kcpSegment(1, push, 1, 1, 100)), at(210)) // too soon after it
	paths.received(id, kcpSegment(1, push, 2, 2, 50), at(300))
	expect(80)

	// After some time, a new segment measures it again.
	const later = 20 + int(roundTripTime/time.Millisecond)
	paths.sent(id, payload(kcpSegment(1, push, 1, 1, 100)), at(later)) // again
	paths.received(id, kcpSegment(1, push, 2, 2, 50), at(later+10))
	expect(80)
	paths.sent(id, payload(kcpSegment(1, push, 2, 1, 100)), at(later+20))
	paths.sent(id, payload(kcpSegment(1, push, 3, 1, 100)), at(later+100))
	paths.received(id, kcpSegment(1, push, 2, 2, 50), at(later+130)) // sent before
	expect(80)
	paths.received(id, kcpSegment(1, push, 2, 4, 50), at(later+220))
	expect(200)

	// The next conversation is measured from its start.
	paths.sent(id, payload(kcpSegment(2, push, 0, 1, 100)), at(later+1000))
	expect(200)
	paths.received(id, kcpSegment(2, ack, 0, 1, 0), at(later+1050))
	expect(50)
	paths.sent(id, payload(kcpSegment(3, push, 0, 1, 100)), at(later+2000))
	paths.received(id, kcpSegment(3, ack, 0, 1, 0), at(later+9000))
	expect(unknown)

	// Nothing that is cut off does any harm.
	p := payload(first)
	for n := range len(p) {
		binary.BigEndian.PutUint16(p, uint16(max(n-2, 0)))
		paths.sent("cd", p[:max(n, 2)], at(0))
	}
}

// get does not look in the table each time, but an active client stays there, and one with the same
// sendLoop is another one.
func TestRecentPaths(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const id = turbotunnel.ClientID("ab")
		other := turbotunnel.ClientID("0")
		for i := 1; sendLoopOf(other) != sendLoopOf(id); i++ {
			other = turbotunnel.ClientID(fmt.Sprint(i))
		}
		paths := newClientPaths(nil)
		for start := time.Now(); time.Since(start) < tcpWorksTime+time.Minute; time.Sleep(50 * time.Millisecond) {
			paths.query(id, 100)
		}
		paths.query(other, 50) // also removes those that have left
		if n := paths.longestName(other); n != 50 {
			t.Errorf("the longest name of another client has %d bytes", n)
		}
		if n := paths.longestName(id); n != 100 {
			t.Errorf("the longest name of an active client has %d bytes", n)
		}
	})
}
