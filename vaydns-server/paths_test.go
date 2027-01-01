package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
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
	paths.full(id, addr, at(1))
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
	paths.full(id, addr, at(700))
	small(id, 783.9, false, true)
	small(id, 784, false, false)

	// It does not work any more when no query comes. A single one can get lost.
	paths.full(id, addr, at(900))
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
		paths.full(id, addr, at(1100))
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
	paths.full(id, addr, at(1200))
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
	paths.full(id, addr, at(1300))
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
	paths.full(id, addr, at(1400))
	overTCP(1400, 0)
	count := func(n int, isFull, repeated bool) (late int) {
		for range n {
			if isFull {
				paths.full(id, addr, at(1400))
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
		paths.full(turbotunnel.ClientID(fmt.Sprint(i)), addr, at(2000))
	}
	if n := paths.clients.Len(); n != maxPaths {
		t.Errorf("%d clients", n)
	}
}

// A client can use several resolvers at the same time. What one of them accepts says nothing about
// another one, but repeated queries of the same one are still late.
func TestClientPathsOfSeveralResolvers(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	now := time.Unix(1e9, 0)
	neighbour := &net.UDPAddr{IP: net.IPv4(192, 0, 1, 200), Port: 53} // of the first one
	paths := newClientPaths(nil)
	small := func(what string, addr net.Addr, repeated, late, always bool) {
		t.Helper()
		if isLate, isSmall, _ := paths.small(id, addr, repeated, now); isLate != late || isSmall != always {
			t.Errorf("%s: late %v, always small %v, expected %v and %v", what, isLate, isSmall, late, always)
		}
	}
	paths.full(id, addrIn(1), now)
	for _, repeated := range []bool{false, true} { // also a query that the client has sent through both
		small("another resolver", addrIn(2), repeated, false, true)
		small("the same one", addrIn(1), repeated, true, false)
		small("one in the same network", neighbour, repeated, true, false)
	}
	paths.full(id, addrIn(2), now)
	small("both have asked for full-size responses", addrIn(2), true, true, false)

	// Only so many networks are remembered, those with the latest queries.
	for i := range 2 * maxNetworks {
		paths.full(id, addrIn(1), now)
		paths.full(id, addrIn(10+i), now)
	}
	small("the one that asks all the time", addrIn(1), true, true, false)
	small("the last one", addrIn(9+2*maxNetworks), true, true, false)
	small("one that has not asked for long", addrIn(10), true, false, true)
	paths = newClientPaths(nil)
	for i := range maxNetworks {
		paths.full(id, addrIn(i), now)
	}
	paths.full(id, addrIn(0), now)
	paths.full(id, addrIn(maxNetworks), now) // takes the place of the oldest one
	small("the first one, which has asked again", addrIn(0), true, true, false)
	small("the second one", addrIn(1), true, false, true)
	paths.get(id, func(path *clientPath) {
		if n := len(path.networks); n != maxNetworks {
			t.Errorf("%d networks", n)
		}
	})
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
			paths.query(id, 100, time.Now())
		}
		paths.query(other, 50, time.Now()) // also removes those that have left
		if n := paths.longestName(other); n != 50 {
			t.Errorf("the longest name of another client has %d bytes", n)
		}
		if n := paths.longestName(id); n != 100 {
			t.Errorf("the longest name of an active client has %d bytes", n)
		}
	})
}

// The time counts for each network, and one that asks all the time takes only one place.
func TestClientPathsTimesOfNetworks(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	now := time.Unix(1e9, 0)
	first, second := addrIn(1), addrIn(2)
	paths := newClientPaths(nil)
	paths.full(id, first, now)
	paths.full(id, second, now.Add(3*time.Second))
	now = now.Add(4 * time.Second)
	for addr, expected := range map[net.Addr]bool{first: false, second: true} {
		if isLate, isSmall, _ := paths.small(id, addr, true, now); isLate != expected || isSmall {
			t.Errorf("%v: late %v, always small %v", addr, isLate, isSmall)
		}
	}
	for range 2 * maxNetworks {
		paths.full(id, second, now)
	}
	if _, isSmall, _ := paths.small(id, first, true, now); isSmall {
		t.Error("the queries of one network have taken the place of another one")
	}
}

// addrIn returns an address in a network with this number.
func addrIn(network int) net.Addr {
	return &net.UDPAddr{IP: net.IPv4(192, 0, byte(network), 1), Port: 53}
}

// If another network of the client asks for full-size responses, and no query comes over TCP after truncated
// ones to a network that asks only for small ones, that one is not told to use TCP for a minute. The data can
// go through the other one. Without another one, all data needs TCP, so it is used again and again.
func TestClientPathsTCPStops(t *testing.T) {
	const id, other = turbotunnel.ClientID("ab"), turbotunnel.ClientID("cd")
	queries, _ := newTestTCPQueries(t, 10, time.Minute)
	paths := newClientPaths(queries)
	now := time.Unix(1e9, 0)
	isInUse := false // the third network, for full-size responses
	works := func(what string, id turbotunnel.ClientID, network int, expected bool) {
		t.Helper()
		if isInUse {
			askFullSize(paths, id, addrIn(3), now)
		}
		if _, isSmall, canUseTCP := paths.small(id, addrIn(network), false, now); !isSmall || canUseTCP != expected {
			t.Errorf("%s: always small %v, can use TCP %v", what, isSmall, canUseTCP)
		}
	}
	tell := func(id turbotunnel.ClientID, network int) {
		paths.toldToUseTCP(id, now)
		paths.toldNetwork(id, addrIn(network), now)
	}
	arrives := func(network int) { // as in tcpQueries.receive and recvLoop
		queries.networks.Set(networkOf(addrIn(network)), true, tcpWorksTime)
		paths.arrived(id, addrIn(network), nil)
		paths.overTCP(id, now, nil)
	}
	arrives(1)
	arrives(2)
	for range 5 {
		tell(id, 1)
		tell(id, 1)
		now = now.Add(2 * noTCPDelay)
		works("without another network", id, 1, true)
	}
	arrives(1)

	isInUse = true
	for range 5 {
		tell(id, 1)
		tell(id, 1)
		now = now.Add(noTCPDelay * 9 / 10)
		works("just after the truncated responses", id, 1, true)
		arrives(1)
		now = now.Add(time.Second)
	}
	tell(id, 1)
	now = now.Add(10 * time.Second)
	works("after a single one", id, 1, true) // it may have got lost
	tell(id, 1)
	works("without a query over TCP", id, 1, false)
	works("another network", id, 2, true)
	works("another client", other, 1, true)
	now = now.Add(clientTryTime - time.Second)
	works("almost a minute later", id, 1, false)
	now = now.Add(time.Second)
	works("a minute later", id, 1, true)
	tell(id, 1)
	tell(id, 1)
	now = now.Add(2 * noTCPDelay)
	works("again without a query over TCP", id, 1, false)
	arrives(1)
	works("after a late query over TCP", id, 1, true)

	// It is not the only one any more as soon as the other one has been silent for long.
	tell(id, 1)
	tell(id, 1)
	now = now.Add(2 * noTCPDelay)
	works("no query over TCP", id, 1, false)
	isInUse = false
	paths.get(id, func(path *clientPath) { path.of(addrIn(3)).fullSize = now.Add(-tcpWorksTime) })
	works("the other network is not in use any more", id, 1, true)
}

// A resolver can ask over TCP from another network than the one that was told to. The query counts for that one, too, but not if several
// networks were told so for the same question: some of them may belong to a resolver for which TCP does not work. And not if it comes
// from a network that never asks over UDP: that is another resolver, to which the client has sent the same question. If it asks over UDP
// later, the query counts from then on: a large resolver can use one TCP connection for all its networks.
func TestClientPathsTCPFromAnotherNetwork(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	now := time.Unix(1e9, 0)
	for _, test := range []struct {
		name   string
		told   []int // the networks that were told to use TCP for the question
		from   int   // the one that has used it
		learnt []int // for which TCP works after that
		later  []int // and when the one that has used it is told to use it as well
	}{
		{"the same one", []int{1}, 1, []int{1}, []int{1}},
		{"another one", []int{1}, 9, []int{1, 9}, []int{1, 9}},
		{"another one, which has asked only over TCP so far", []int{1}, 8, []int{8}, []int{1, 8}},
		{"told twice", []int{1, 1}, 9, []int{1, 9}, []int{1, 9}},
		{"one of two", []int{1, 2}, 2, []int{2}, []int{2}},
		{"another one than the two", []int{1, 2}, 8, []int{8}, []int{8}},
		{"another one than the two, one of them told twice", []int{1, 2, 1}, 9, []int{9}, []int{9}},
	} {
		queries, _ := newTestTCPQueries(t, 10, time.Minute)
		paths := newClientPaths(queries)
		paths.toldNetwork("cd", addrIn(9), now) // a client of the same large resolver
		ans := emptyAnswer()
		for _, network := range test.told {
			for range 2 { // the second one is for another question
				paths.toldNetwork(id, addrIn(network), now)
			}
			ans.tell(addrIn(network))
		}
		queries.works(networkOf(addrIn(test.from))) // as in tcpQueries.receive
		paths.arrived(id, addrIn(test.from), ans.told.Load())
		for _, network := range []int{1, 2, 8, 9} {
			expected := slices.Contains(test.learnt, network)
			if works := queries.worksFor(addrIn(network)); works != expected {
				t.Errorf("%s: TCP works for network %d: %v", test.name, network, works)
			}
			paths.get(id, func(path *clientPath) {
				if n := path.of(addrIn(network)); n != nil && (n.truncated == 0) != expected {
					t.Errorf("%s: network %d still waits for %d queries over TCP", test.name, network, n.truncated)
				}
			})
		}
		paths.toldNetwork("ef", addrIn(test.from), now)
		for _, network := range []int{1, 2, 8, 9} {
			if works := queries.worksFor(addrIn(network)); works != slices.Contains(test.later, network) {
				t.Errorf("%s: after a query over UDP from there, TCP works for network %d: %v", test.name, network, works)
			}
		}
	}
}

// What a network has shown that never asks over UDP takes only so much memory.
func TestTCPNetworkMemory(t *testing.T) {
	queries, _ := newTestTCPQueries(t, 10, time.Minute)
	from := networkOf(addrIn(200))
	for i := range 2 * maxTold {
		queries.proves(from, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24))
	}
	for range 3 {
		queries.proves(from, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, 0}), 24))
	}
	if n := len(queries.asker(from).told); n != maxTold {
		t.Errorf("%d networks", n)
	}
	queries.tells(from)
	if n := len(queries.asker(from).told); n != 0 {
		t.Errorf("%d networks after the first query over UDP", n)
	}
}

// askFullSize sends as many queries for full-size responses as a network needs to count as one that works.
func askFullSize(paths *clientPaths, id turbotunnel.ClientID, addr net.Addr, now time.Time) {
	for range fewFullSize {
		paths.full(id, addr, now)
	}
}

// While TCP does not work for a network, the data waits for another one. But that one has to be there: if it has failed, the
// session would end without data.
func TestClientPathsOtherNetworkFails(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	large, small := addrIn(1), addrIn(2)
	for _, test := range []struct {
		name       string
		pause      time.Duration // between two questions for smaller responses
		n          int           // how many there are
		largeEvery int           // after how many of them there is one for a full-size response, or 0
		repeated   bool          // whether the resolver repeats an old question by itself
		canUseTCP  bool          // after that
	}{
		{"both are asked", 10 * time.Millisecond, 500, 1, false, false},
		{"most go to the one with errors, because it is quick", 5 * time.Millisecond, 1000, 40, false, false},
		{"it has just stopped", 50 * time.Millisecond, 35, 0, false, false},
		{"it has failed", 100 * time.Millisecond, 25, 0, false, true},
		{"it has failed, but gets a query now and then", 100 * time.Millisecond, 45, 10, false, true},
		{"an idle client asks both", 10 * time.Second, 5, 1, false, false},
		{"a quiet client asks the other one more rarely", 2 * time.Second, 25, 3, false, false},
		{"the resolver repeats a question of an idle client", 100 * time.Millisecond, 25, 0, true, false},
		{"after an outage", 45 * time.Second, 1, 0, false, false},
	} {
		queries, _ := newTestTCPQueries(t, 10, time.Minute)
		paths := newClientPaths(queries)
		now := time.Unix(1e9, 0)
		askFullSize(paths, id, large, now)
		queries.networks.Set(networkOf(small), true, tcpWorksTime)
		paths.toldNetwork(id, small, now)
		paths.toldNetwork(id, small, now)
		now = now.Add(noTCPDelay + time.Millisecond)
		askFullSize(paths, id, large, now)
		if _, _, canUseTCP := paths.small(id, small, false, now); canUseTCP {
			t.Errorf("%s: TCP does not work, but is used", test.name)
		}
		canUseTCP := false
		for i := range test.n {
			now = now.Add(test.pause)
			if test.largeEvery > 0 && i%test.largeEvery == 0 {
				paths.full(id, large, now)
			}
			_, _, canUseTCP = paths.small(id, small, test.repeated, now)
		}
		if canUseTCP != test.canUseTCP {
			t.Errorf("%s: can use TCP %v, expected %v", test.name, canUseTCP, test.canUseTCP)
		}
		askFullSize(paths, id, large, now)
		if now.Sub(time.Unix(1e9, 0)) > clientTryTime {
			continue // time for the next try
		}
		if _, _, canUseTCP := paths.small(id, small, false, now); canUseTCP {
			t.Errorf("%s: the other network is there again, but TCP is used, which does not work", test.name)
		}
	}
}

// If a network of the client asks for full-size responses, all others that have not used TCP yet are
// tried once a minute together, and not once for each of them. If it works, the next network tries it at
// once. Without such a network, each is tried once a minute.
func TestClientPathsTryNew(t *testing.T) {
	const id, other = turbotunnel.ClientID("ab"), turbotunnel.ClientID("cd")
	queries, _ := newTestTCPQueries(t, 10, time.Minute)
	paths := newClientPaths(queries)
	now := time.Unix(1e9, 0)
	try := func(what string, id turbotunnel.ClientID, network int, expected bool) {
		t.Helper()
		if try := paths.tryNew(id, addrIn(network), now); try != expected {
			t.Errorf("%s: %v", what, try)
		}
	}
	try("the first network", id, 1, true)
	try("it again", id, 1, false)
	for range 2 * manySmall {
		paths.small(id, addrIn(1), false, now)
	}
	now = now.Add(2 * max(fullSizeGone, lastWayTryTime))
	try("it again after some seconds, without any that asks for full size", id, 1, false)
	try("the second network", id, 2, true)

	askFullSize(paths, id, addrIn(20), now)
	now = now.Add(clientTryTime)
	try("with one that asks for full size", id, 3, true)
	try("another one after it", id, 4, false)
	try("one of another client", other, 5, true)
	now = now.Add(clientTryTime - time.Second)
	try("almost a minute later", id, 4, false)
	now = now.Add(time.Second)
	try("a minute later", id, 4, true)
	try("another one after that", id, 6, false)
	paths.arrived(id, addrIn(4), nil)
	try("after a query over TCP", id, 6, true)

	// Without the one that asks for full size, each network is tried once a minute, but not more often.
	now = now.Add(2 * fullSizeGone)
	try("almost at once", id, 7, false)
	for range manySmall {
		paths.small(id, addrIn(8), false, now)
	}
	try("after the one for full size has failed", id, 7, true)
	try("it again", id, 7, false)
	for i := range 3 {
		now = now.Add(lastWayTryTime - time.Millisecond)
		try("too early, although another network has asked for it", id, 7, false)
		now = now.Add(time.Millisecond)
		try("one of the networks again", id, 7+i, true)
		try("another one after it", id, 7, false)
	}
	askFullSize(paths, id, addrIn(20), now)
	now = now.Add(lastWayTryTime)
	try("the one for full size is there again", id, 7, false)
	paths.tcp = nil
	for range manySmall {
		paths.small(id, addrIn(8), false, now.Add(2*fullSizeGone))
	}
	now = now.Add(2 * fullSizeGone)
	try("it has failed, but the server does not listen for TCP", id, 7, false)
	paths = newClientPaths(nil)
	try("the server does not listen for TCP", id, 1, false)
}
