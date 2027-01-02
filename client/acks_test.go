package client

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/kcpcheck"
	"github.com/net2share/vaydns/internal/line"
	"github.com/net2share/vaydns/turbotunnel"
)

// ackOf returns a packet of KCP with acknowledgements only. It says that all before una has arrived, and that window more may come.
func ackOf(una uint32, window uint16, numbers ...uint32) (p []byte) {
	for _, number := range numbers {
		p = append(p, withWindow(kcpSegment(kcp.IKCP_CMD_ACK, 1000+number, number, una, ""), window)...)
	}
	return p
}

func withWindow(p []byte, window uint16) []byte {
	binary.LittleEndian.PutUint16(p[6:], window)
	return p
}

// contents describes a packet: the kind and number of each segment, then una and the window.
func contents(p []byte) string {
	var parts []string
	for seg := range kcpcheck.Segments(p) {
		kind := map[byte]string{kcp.IKCP_CMD_ACK: "ack", kcp.IKCP_CMD_PUSH: "data", kcp.IKCP_CMD_WASK: "ask", kcp.IKCP_CMD_WINS: "window"}[seg[4]]
		parts = append(parts, fmt.Sprintf("%s %d una %d window %d", kind, binary.LittleEndian.Uint32(seg[12:]), binary.LittleEndian.Uint32(seg[16:]), binary.LittleEndian.Uint16(seg[6:])))
	}
	return strings.Join(parts, ", ")
}

func TestAckList(t *testing.T) {
	const mtu = 3*kcp.IKCP_OVERHEAD + 10
	data := func(una uint32, window uint16, length int) []byte {
		return withWindow(kcpSegment(kcp.IKCP_CMD_PUSH, 0, 7, una, strings.Repeat("x", length)), window)
	}
	for name, test := range map[string]struct {
		packets  [][]byte
		leaves   []byte // beside the list
		expected []string
	}{
		"nothing":                          {nil, nil, []string{""}},
		"the oldest first":                 {[][]byte{ackOf(0, 9, 1), ackOf(0, 8, 2, 3), ackOf(0, 7, 4)}, nil, []string{"ack 1 una 0 window 7, ack 2 una 0 window 7, ack 3 una 0 window 7", "ack 4 una 0 window 7", ""}},
		"needless ones":                    {[][]byte{ackOf(1, 9, 0), ackOf(2, 9, 1), ackOf(3, 9, 2)}, nil, []string{"ack 2 una 3 window 9", ""}},
		"behind a gap, all are needed":     {[][]byte{ackOf(2, 9, 1), ackOf(2, 9, 4), ackOf(2, 9, 3)}, nil, []string{"ack 4 una 2 window 9, ack 3 una 2 window 9", ""}},
		"the same segment twice":           {[][]byte{ackOf(0, 9, 5), ackOf(0, 9, 6), ackOf(0, 9, 5)}, nil, []string{"ack 6 una 0 window 9, ack 5 una 0 window 9", ""}},
		"with data, as many as fit":        {[][]byte{ackOf(0, 9, 1), ackOf(0, 9, 2), ackOf(0, 9, 3)}, data(0, 9, 10), []string{"ack 1 una 0 window 9, ack 2 una 0 window 9, data 7 una 0 window 9", "ack 3 una 0 window 9"}},
		"data without room":                {[][]byte{ackOf(3, 5, 2)}, data(1, 9, 40), []string{"data 7 una 3 window 5", "ack 2 una 3 window 5"}},
		"the newest una, not the last one": {[][]byte{ackOf(3, 5, 4), ackOf(2, 9, 5)}, nil, []string{"ack 4 una 3 window 5, ack 5 una 3 window 5"}},
	} {
		a := &ackList{mtu: mtu}
		for _, p := range test.packets {
			if a.note(p); !a.add(p) {
				t.Errorf("%s: a packet with only acknowledgements is not taken", name)
			}
		}
		p := test.leaves
		for i, expected := range test.expected {
			if got := contents(a.join(p)); got != expected {
				t.Errorf("%s: packet %d is %q, expected %q", name, i, got, expected)
			}
			p = nil
		}
	}
	// None goes a second time, also if there is room: the server would take the time until then for that of the path.
	a := &ackList{mtu: mtu}
	send := func(p []byte, expected string) {
		t.Helper()
		a.note(p)
		a.add(p)
		if got := contents(a.join(nil)); got != expected {
			t.Errorf("%q leaves, expected %q", got, expected)
		}
	}
	send(ackOf(0, 9, 1), "ack 1 una 0 window 9")
	send(ackOf(0, 9, 2), "ack 2 una 0 window 9")
	send(ackOf(4, 9, 0), "ack 0 una 4 window 9")
	a = &ackList{mtu: mtu}
	for _, p := range [][]byte{nil, data(0, 9, 1), kcpSegment(kcp.IKCP_CMD_WASK, 0, 0, 0, ""), kcpSegment(kcp.IKCP_CMD_WINS, 0, 0, 0, ""), append(ackOf(0, 9, 1), data(0, 9, 1)...)} {
		if a.add(p) || len(a.list) > 0 {
			t.Errorf("the packet %q waits as if it had only acknowledgements", contents(p))
		}
	}
	if (&ackList{}).add(ackOf(0, 9, 1)) {
		t.Error("something waits without an MTU")
	}
	if p := (*ackList)(nil).join([]byte("poll")); string(p) != "poll" {
		t.Errorf("without a list, %q leaves", p)
	}
}

// A copy that was held back can still wait when the next session begins. Its server must not take what this one says for that session.
func TestAcksOfOtherSession(t *testing.T) {
	a := &ackList{mtu: 3*kcp.IKCP_OVERHEAD + 10}
	old := kcpSegment(kcp.IKCP_CMD_PUSH, 0, 7, 3, "x")
	binary.LittleEndian.PutUint32(old, 2) // the others are of conversation 1
	unchanged := bytes.Clone(old)
	a.note(ackOf(5, 9, 6))
	a.add(ackOf(5, 9, 6))
	if p := a.join(old); !bytes.Equal(p, unchanged) {
		t.Errorf("%q leaves, expected only %q", contents(p), contents(unchanged))
	}
	if got, expected := contents(a.join(nil)), "ack 6 una 5 window 9"; got != expected {
		t.Errorf("then %q leaves, expected %q", got, expected)
	}
}

// ackTest is a DNSPacketConn with a session, whose queries wait until something is read from sent.
type ackTest struct {
	*testing.T
	conn livePacketConn
	sent blockedConn
}

func newAckTest(t *testing.T) *ackTest {
	sent := make(blockedConn)
	transport := gatedConn{sent, make(chan struct{})}
	dnsConn := NewDNSPacketConn(transport, turbotunnel.DummyAddr{}, testDomain(t), nil, 0, 0, turbotunnel.WireConfig{ClientIDSize: 4}, nil, 0, 0, "")
	t.Cleanup(func() { dnsConn.Close(); transport.Close() })
	live := newLiveness()
	live.conv.Store(1) // of kcpSegment
	live.line, live.acks.mtu, live.timeout = line.New(4), 3*kcp.IKCP_OVERHEAD+10, func() time.Duration { return 300 * time.Millisecond }
	dnsConn.live.Store(live)
	// The loop looks for the list of the session before it waits for a packet, and that can have been before Store.
	noteTaken(dnsConn.acksWait)
	synctest.Wait()
	return &ackTest{t, livePacketConn{dnsConn, live}, sent}
}

func (a *ackTest) write(packets ...[]byte) {
	for _, p := range packets {
		a.conn.WriteTo(p, turbotunnel.DummyAddr{})
	}
	synctest.Wait()
}

// next returns what the next query has.
func (a *ackTest) next() string {
	query := <-a.sent
	synctest.Wait()
	p := packetIn(a.T, query, testDomain(a.T))
	if p == nil {
		return "poll"
	}
	return contents(p)
}

// packetIn returns KCP's packet in a query, of the conversation that kcpSegment uses, or nil for a poll.
func packetIn(t *testing.T, query []byte, domain dns.Name) []byte {
	t.Helper()
	message, err := dns.MessageFromWireFormat(query)
	if err != nil {
		t.Fatal(err)
	}
	labels, _ := message.Question[0].Name.TrimSuffix(domain)
	payload, err := base32Encoding.DecodeString(strings.ToUpper(string(bytes.Join(labels, nil))))
	if err != nil {
		t.Fatal(err)
	}
	i := bytes.Index(payload, []byte{1, 0, 0, 0}) // it begins with the number of the conversation
	if i < 0 {
		return nil
	}
	return payload[i:]
}

func (a *ackTest) expect(expected ...string) {
	a.Helper()
	for i, e := range expected {
		if got := a.next(); got != e {
			a.Errorf("query %d has %q, expected %q", i, got, e)
		}
	}
}

func smallData(number, una uint32, window uint16) []byte {
	return withWindow(kcpSegment(kcp.IKCP_CMD_PUSH, 0, number, una, "data"), window)
}

// While queries are short, acknowledgements go together. They do not keep data waiting, nor does data them. What they save is sent as
// polls later.
func TestAcksGoTogether(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAckTest(t)
		a.write(smallData(0, 0, 9)) // the loop has it already
		a.write(ackOf(0, 9, 1), smallData(1, 0, 9), smallData(2, 0, 9), ackOf(0, 9, 2), ackOf(0, 9, 3), ackOf(0, 9, 4), ackOf(0, 9, 5), ackOf(0, 9, 6), ackOf(0, 9, 7), ackOf(0, 8, 8))
		const end = " una 0 window 8"
		start := time.Now()
		a.expect("data 0 una 0 window 9",
			"ack 1"+end+", ack 2"+end+", data 1"+end, // with those that fit
			"ack 3"+end+", ack 4"+end+", data 2"+end,
			"ack 5"+end+", ack 6"+end+", ack 7"+end, // nothing else waits
			"ack 8"+end,
			"poll", "poll", "poll", "poll") // 8 acknowledgements have taken only 4 queries
		if time.Since(start) > 0 {
			t.Errorf("the polls come after %v, expected them at once", time.Since(start))
		}
		start = time.Now()
		if got := a.next(); got != "poll" || time.Since(start) < initPollDelay {
			t.Errorf("%q after %v, expected a poll after %v", got, time.Since(start), initPollDelay)
		}
		start = time.Now()
		a.write(ackOf(9, 9, 8)) // nothing waits: at once
		if got := a.next(); got != "ack 8 una 9 window 9" || time.Since(start) > 0 {
			t.Errorf("%q after %v", got, time.Since(start))
		}
	})
}

// While full packets wait, every fourth one has only acknowledgements.
func TestFewAcksBesideData(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAckTest(t)
		a.write(fullData(0), fullData(1), fullData(2), fullData(3), fullData(4), fullData(5), fullData(6), ackOf(0, 9, 100, 101, 102, 103, 104, 105, 106))
		a.expect("data 0 una 0 window 9", "data 1 una 0 window 9", "data 2 una 0 window 9",
			"ack 100 una 0 window 9, ack 101 una 0 window 9, ack 102 una 0 window 9",
			"data 3 una 0 window 9", "data 4 una 0 window 9", "data 5 una 0 window 9",
			"ack 103 una 0 window 9, ack 104 una 0 window 9, ack 105 una 0 window 9",
			"data 6 una 0 window 9")
	})
}

// With short names, a packet has room for only one acknowledgement. Then it is every second one.
func TestAcksWithShortNames(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAckTest(t)
		a.conn.acks.mtu = 2*kcp.IKCP_OVERHEAD - 1
		a.write(fullData(0), fullData(1), fullData(2), ackOf(0, 9, 100, 101, 102))
		a.expect("data 0 una 0 window 9", "ack 100 una 0 window 9", "data 1 una 0 window 9", "ack 101 una 0 window 9", "data 2 una 0 window 9",
			"ack 102 una 0 window 9")
	})
}

// If something is missing, only an acknowledgement says that a later segment has arrived, so it does not wait without an end. Otherwise una
// says it, and it waits until there is room.
func TestAckBehindGapLeaves(t *testing.T) {
	const usual, short = 2 * kcp.IKCP_OVERHEAD, 2*kcp.IKCP_OVERHEAD - 1
	for name, test := range map[string]struct {
		mtu      int
		una      uint32
		expected string
	}{
		"behind a gap":              {usual, 5, "data 0, data 1, data 2, ack 7, data 3, data 4, "},
		"without one":               {usual, 8, "data 0, data 1, data 2, data 3, data 4, ack 7, "},
		"short names, behind a gap": {short, 5, "data 0, ack 7, data 1, data 2, data 3, data 4, "},
		"short names, without one":  {short, 8, "data 0, data 1, data 2, data 3, data 4, ack 7, "},
	} {
		synctest.Test(t, func(t *testing.T) {
			a := newAckTest(t)
			a.conn.acks.mtu = test.mtu
			a.conn.acks.note(ackOf(test.una, 9, 7))
			a.write(fullData(0), fullData(1), fullData(2), fullData(3), fullData(4), ackOf(test.una, 9, 7))
			got := ""
			for range 6 {
				got += strings.Replace(a.next(), fmt.Sprintf(" una %d window 9", test.una), ", ", 1)
			}
			if got != test.expected {
				t.Errorf("%s: %q leave, expected %q", name, got, test.expected)
			}
		})
	}
}

// fullData returns a packet without room for an acknowledgement.
func fullData(number uint32) []byte {
	return withWindow(kcpSegment(kcp.IKCP_CMD_PUSH, 0, number, 0, strings.Repeat("x", 58)), 9)
}

// After a long download, there are not hundreds of polls.
func TestPollsForAcksAreFew(t *testing.T) {
	a := &ackList{mtu: 1000}
	for number := range uint32(500) {
		a.add(ackOf(0, 9, number))
	}
	polls := 0
	for a.poll() {
		polls++
	}
	if polls != maxWishes {
		t.Errorf("%d polls", polls)
	}
}

// The question of KCP for the window, and the answer, need a query of their own: something waits for it.
func TestWindowProbesLeave(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAckTest(t)
		a.write(smallData(0, 0, 9))
		a.write(kcpSegment(kcp.IKCP_CMD_WASK, 0, 0, 0, ""), withWindow(kcpSegment(kcp.IKCP_CMD_WINS, 0, 0, 0, ""), 5))
		a.expect("data 0 una 0 window 9", "ask 0 una 0 window 5", "window 0 una 0 window 5")
	})
}

// A copy that was held back has the window of the time when KCP made it. If it was 0, the server would stop.
func TestOldWindowDoesNotComeBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAckTest(t)
		a.conn.line.Taken(1000)
		a.write(smallData(0, 0, 0), smallData(1, 0, 0), smallData(2, 0, 0))
		a.expect("data 0 una 0 window 0")
		time.Sleep(20 * time.Millisecond)
		a.write(smallData(0, 0, 0)) // it has left, so this copy is held back
		a.write(ackOf(0, 100, 9))
		a.expect("data 1 una 0 window 0", "ack 9 una 0 window 100, data 2 una 0 window 100") // the loop had data 1 already
		time.Sleep(300 * time.Millisecond)
		synctest.Wait()
		a.expect("data 0 una 0 window 100")
		a.write(ackOf(0, 99, 10))
		a.expect("ack 10 una 0 window 99")
	})
}

// What detects a session that cannot go on needs all that KCP says about what has arrived.
func TestStuckSeesAcks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAckTest(t)
		a.write(ackOf(5, 7, 4))
		if next, window := a.conn.stuck.next, a.conn.stuck.window; next != 5 || window != 7 {
			t.Errorf("next %d, window %d", next, window)
		}
	})
}

// Each session has a list of its own.
func TestAcksOfSession(t *testing.T) {
	queue := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, "")
	defer queue.Close()
	conn, live, err := new(Tunnel).openKCP(&transport{remoteAddr: turbotunnel.DummyAddr{}, dnsPacketConn: &DNSPacketConn{QueuePacketConn: queue}}, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	p := ackOf(0, 9, 1, 2, 3, 4, 5)
	live.acks.note(p)
	if !live.acks.add(p) {
		t.Fatal("acknowledgements do not wait")
	}
	if got := strings.Count(contents(live.acks.join(nil)), "ack"); got != 4 {
		t.Errorf("%d acknowledgements in a packet of 100 bytes", got)
	}
}
