package main

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

// missingTest is a sendLoop for one client that polls. It is for a synctest bubble.
type missingTest struct {
	*testing.T
	conn   messages
	paths  *clientPaths
	table  *sessionTable
	ttConn *turbotunnel.QueuePacketConn
	ch     chan *record
	polls  int
	size   int    // that the resolver accepts
	qtype  uint16 // of the queries
}

const missingID = turbotunnel.ClientID("abcd")

func newMissingTest(t *testing.T) *missingTest {
	c := &missingTest{T: t, paths: newClientPaths(nil), table: newSessionTable(time.Minute), ch: make(chan *record, 8), size: maxUDPPayload, qtype: recordType,
		ttConn: turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 64, "")}
	go sendLoop(&c.conn, c.paths, c.ttConn, c.table, c.ch)
	t.Cleanup(func() { close(c.ch); c.ttConn.Close() })
	return c
}

// poll sends a query and waits for d. It returns the data in the answers of that time, and the messages.
func (c *missingTest) poll(d time.Duration) (data, answers [][]byte) {
	c.Helper()
	c.polls++
	query, err := dns.MessageFromWireFormat(queryOfType(c.T, pollOf(missingID, c.polls), c.qtype))
	if err != nil {
		c.Fatal(err)
	}
	ans := &answer{space: oneDomain(testDomain).current.Load().domains[0].spaces[c.qtype]}
	before := len(c.conn.sent)
	c.ch <- &record{Resp: &dns.Message{Flags: 0x8400, Question: query.Question}, Addr: turbotunnel.DummyAddr{}, ClientID: missingID, Answer: ans, Size: c.size}
	time.Sleep(d)
	synctest.Wait()
	for _, p := range c.conn.sent[before:] {
		message, err := dns.MessageFromWireFormat(p)
		if err != nil {
			c.Fatal(err)
		}
		if len(message.Answer) == 0 {
			continue
		}
		payload, err := dns.DecodeRDataTXT(message.Answer[0].Data)
		if err != nil {
			c.Fatal(err)
		}
		if len(payload) > 0 {
			data, answers = append(data, payload), append(answers, p)
		}
	}
	return data, answers
}

// send lets KCP send a segment n times, each time in an answer of its own.
func (c *missingTest) send(segment []byte, n int) {
	c.Helper()
	for range n {
		c.ttConn.WriteTo(segment, missingID)
		if data, _ := c.poll(10 * time.Millisecond); len(data) != 1 || !bytes.Equal(data[0][2:], segment) {
			c.Fatalf("the answer has not the segment: %x", data)
		}
	}
}

func numberOf(payload []byte) uint32 { return binary.LittleEndian.Uint32(payload[2+12:]) }

// When a segment gets lost again and again, the answers that would be empty have it, with other borders
// each time, so that it arrives within 2 seconds, however long KCP waits.
func TestMissingSegment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newMissingTest(t)
		segment := kcpSegment(7, kcp.IKCP_CMD_PUSH, 0, 0, sizesBelow(testDomain)[0]-2-kcp.IKCP_OVERHEAD)
		content := segment[kcp.IKCP_OVERHEAD:]
		rand.NewChaCha8([32]byte{3}).Read(content)
		for i := range content {
			content[i] |= 0x10 // for the length of a string, see TestBordersInRow
		}
		c.send(segment, 2)
		var attempts [][]byte
		for range 100 {
			data, answers := c.poll(20 * time.Millisecond)
			for _, payload := range data {
				if !bytes.Equal(payload[2+kcp.IKCP_OVERHEAD:], content) || numberOf(payload) != 0 {
					t.Fatal("an answer has other data")
				}
			}
			attempts = append(attempts, answers...)
		}
		if n := len(attempts); n < 8 || n > 10 {
			t.Errorf("%d attempts in 2 seconds, expected one each 200 ms", n)
		}
		for at := range len(content) - 2 {
			row := content[at : at+3]
			if !slices.ContainsFunc(attempts, func(answer []byte) bool { return !bytes.Contains(answer, row) }) {
				t.Fatalf("the row at %d is in all attempts", at)
			}
		}
		attempts = nil
		for range 500 {
			_, answers := c.poll(20 * time.Millisecond)
			attempts = append(attempts, answers...)
		}
		if n := len(attempts); n < 9 || n > 14 {
			t.Errorf("%d attempts in the next 10 seconds, expected one each second", n)
		}
		c.paths.received(missingID, kcpSegment(7, kcp.IKCP_CMD_ACK, 0, 1, 0), time.Now())
		for range 100 {
			if data, _ := c.poll(20 * time.Millisecond); len(data) > 0 {
				t.Fatal("the segment is sent although it has arrived")
			}
		}
	})
}

// Without a segment that KCP has sent again, nothing changes.
func TestNothingMissing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newMissingTest(t)
		for sn := range uint32(5) {
			c.send(kcpSegment(7, kcp.IKCP_CMD_PUSH, sn, 0, 100), 1)
		}
		c.poll(0)
		sent := len(c.conn.sent)
		time.Sleep(maxResponseDelay - time.Millisecond)
		synctest.Wait()
		if len(c.conn.sent) > sent {
			t.Error("the answer does not wait for data")
		}
		for range 100 {
			if data, _ := c.poll(50 * time.Millisecond); len(data) > 0 {
				t.Fatalf("an answer has segment %d", numberOf(data[0]))
			}
		}
		// Segments that arrive late the first time are no gap, nor is one behind it.
		c.send(kcpSegment(7, kcp.IKCP_CMD_PUSH, 3, 0, 100), 1)
		for range 100 {
			if data, _ := c.poll(50 * time.Millisecond); len(data) > 0 {
				t.Fatalf("an answer has segment %d, but the first one that is missing is 0", numberOf(data[0]))
			}
		}
	})
}

func TestMissingSegments(t *testing.T) {
	next := func(c *missingTest) (payload []byte) {
		c.Helper()
		for range 50 {
			if data, _ := c.poll(10 * time.Millisecond); len(data) > 0 {
				return data[0]
			}
		}
		return nil
	}
	t.Run("one after the other", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := newMissingTest(t)
			for sn := range uint32(8) {
				c.send(kcpSegment(7, kcp.IKCP_CMD_PUSH, sn, 0, 100), 1)
			}
			for _, sn := range []uint32{5, 2} { // KCP sends them again, in any order
				c.send(kcpSegment(7, kcp.IKCP_CMD_PUSH, sn, 0, 100), 1)
			}
			for _, step := range []struct{ una, expected uint32 }{{2, 2}, {5, 5}} {
				c.paths.received(missingID, kcpSegment(7, kcp.IKCP_CMD_ACK, 7, step.una, 0), time.Now())
				if payload := next(c); payload == nil || numberOf(payload) != step.expected {
					t.Errorf("segment %d is missing, but the answers have %x", step.expected, payload)
				}
			}
			c.paths.received(missingID, kcpSegment(7, kcp.IKCP_CMD_ACK, 6, 6, 0), time.Now())
			if payload := next(c); payload != nil {
				t.Errorf("KCP has not sent segment 6 again, but the answers have %x", payload)
			}
		})
	})
	t.Run("in one packet", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := newMissingTest(t)
			packet := slices.Concat(kcpSegment(7, kcp.IKCP_CMD_ACK, 3, 0, 0), kcpSegment(7, kcp.IKCP_CMD_PUSH, 0, 0, 40), kcpSegment(7, kcp.IKCP_CMD_PUSH, 1, 0, 50))
			c.send(packet, 2)
			for sn := range uint32(2) {
				c.paths.received(missingID, kcpSegment(7, kcp.IKCP_CMD_ACK, 5, sn, 0), time.Now())
				if payload := next(c); len(payload) != 2+kcp.IKCP_OVERHEAD+40+10*int(sn) || numberOf(payload) != sn {
					t.Errorf("segment %d is missing, but the answers have %x", sn, payload)
				}
			}
		})
	})
	t.Run("other data comes first", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := newMissingTest(t)
			c.send(kcpSegment(7, kcp.IKCP_CMD_PUSH, 0, 0, 100), 2)
			time.Sleep(time.Second)
			c.send(kcpSegment(7, kcp.IKCP_CMD_PUSH, 1, 0, 100), 1)
		})
	})
	t.Run("few queries", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := newMissingTest(t)
			c.send(kcpSegment(7, kcp.IKCP_CMD_PUSH, 0, 0, 100), 2)
			if data, _ := c.poll(missingPace + 10*time.Millisecond); len(data) != 1 {
				t.Errorf("%d answers with the segment, expected one without another query", len(data))
			}
		})
	})
	// KCP measures the round trip with the time, and an old window could stop the client.
	t.Run("header", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := newMissingTest(t)
			segment := kcpSegment(7, kcp.IKCP_CMD_PUSH, 0, 3, 100)
			binary.LittleEndian.PutUint16(segment[6:], 1)
			c.send(segment, 2)
			latest := kcpSegment(7, kcp.IKCP_CMD_ACK, 9, 12, 0)
			binary.LittleEndian.PutUint16(latest[6:], 250)
			c.send(latest, 1)
			c.send(kcpSegment(8, kcp.IKCP_CMD_ACK, 9, 99, 0), 1) // of another session
			payload := next(c)
			if payload == nil {
				t.Fatal("the segment is not sent")
			}
			header := payload[2:]
			window, ts, una := binary.LittleEndian.Uint16(header[6:]), binary.LittleEndian.Uint32(header[8:]), binary.LittleEndian.Uint32(header[16:])
			if ago := int32(kcpClock.Check() - ts); window != 250 || una != 12 || ago < 0 || ago > 100 {
				t.Errorf("window %d, una %d, time %d ms ago, expected 250, 12 and now", window, una, ago)
			}
		})
	})
	// If the resolver accepts too little, or the query has another type with less room, it waits as long as
	// without a missing segment, and the answer stays empty. The segment waits for another query.
	t.Run("no room", func(t *testing.T) {
		serveAllTypes(t)
		synctest.Test(t, func(t *testing.T) {
			c := newMissingTest(t)
			c.qtype = dns.RRTypeTXT
			c.send(kcpSegment(7, kcp.IKCP_CMD_PUSH, 0, 0, 900), 2)
			for _, other := range []struct {
				size  int
				qtype uint16
			}{{512, dns.RRTypeTXT}, {65535, dns.RRTypeCNAME}} {
				c.size, c.qtype = other.size, other.qtype
				c.poll(maxResponseDelay)
				before := len(c.conn.sent)
				c.poll(maxResponseDelay - time.Millisecond)
				if len(c.conn.sent) > before {
					t.Errorf("%+v: the query did not wait", other)
				}
				for range 50 {
					c.poll(10 * time.Millisecond)
				}
				if n := len(c.conn.sent) - before; n < 49 {
					t.Errorf("%+v: %d answers to 50 queries", other, n)
				}
				for _, p := range c.conn.sent[before:] {
					message, err := dns.MessageFromWireFormat(p)
					if err != nil || message.Flags&0x020f != 0 || len(message.Answer) != 1 || len(message.Answer[0].Data) > 100 {
						t.Fatalf("%+v: not an empty answer: %+v, %v", other, message, err)
					}
				}
			}
			c.size, c.qtype = maxUDPPayload, dns.RRTypeTXT
			if next(c) == nil {
				t.Error("an answer with enough room has not the segment")
			}
		})
	})
	// A query of another client can end the wait, but does not make it longer.
	t.Run("another client", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := newMissingTest(t)
			c.send(kcpSegment(7, kcp.IKCP_CMD_PUSH, 0, 0, 100), 2)
			time.AfterFunc(10*time.Millisecond, func() { c.ch <- &record{EndWait: time.Now().Add(ownResponseDelay)} })
			if data, _ := c.poll(missingPace + 10*time.Millisecond); len(data) != 1 {
				t.Errorf("%d answers with the segment, expected one", len(data))
			}
			sent := len(c.conn.sent)
			time.AfterFunc(10*time.Millisecond, func() { c.ch <- &record{EndWait: time.Now().Add(50 * time.Millisecond)} })
			c.poll(70 * time.Millisecond)
			if n := len(c.conn.sent) - sent; n != 1 {
				t.Errorf("%d answers, expected an empty one at the end of the wait", n)
			}
		})
	})
	// The packets of a handover do not wait for the segment.
	t.Run("handover", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := newMissingTest(t)
			c.send(kcpSegment(7, kcp.IKCP_CMD_PUSH, 0, 0, 100), 2)
			packet := []byte("packet")
			c.table.handovers[missingID] = &handover{packets: [][]byte{packet}, until: time.Now().Add(time.Minute)}
			if data, _ := c.poll(time.Millisecond); len(data) != 1 || !bytes.Equal(data[0][2:], packet) {
				t.Errorf("got %q, expected the packet at once", data)
			}
		})
	})
	t.Run("a new session", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := newMissingTest(t)
			c.send(kcpSegment(7, kcp.IKCP_CMD_PUSH, 0, 0, 100), 2)
			c.paths.received(missingID, kcpSegment(8, kcp.IKCP_CMD_PUSH, 0, 5, 10), time.Now()) // says nothing about the old one
			if payload := next(c); payload == nil {
				t.Error("the segment of the old session is not sent")
			}
			c.paths.received(missingID, kcpSegment(7, kcp.IKCP_CMD_ACK, 0, 1, 0), time.Now())
			c.send(kcpSegment(8, kcp.IKCP_CMD_PUSH, 0, 0, 100), 1)
			if payload := next(c); payload != nil {
				t.Errorf("the answers go on with %x", payload)
			}
			c.send(kcpSegment(8, kcp.IKCP_CMD_PUSH, 0, 0, 100), 1)
			if next(c) == nil { // its numbers begin at 0 again
				t.Error("the segment of the new session is not sent")
			}
		})
	})
	t.Run("a late confirmation", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := newMissingTest(t)
			for _, sn := range []uint32{0, 1, 2, 3, 4, 3} {
				c.send(kcpSegment(7, kcp.IKCP_CMD_PUSH, sn, 0, 100), 1)
			}
			for _, una := range []uint32{3, 2} {
				c.paths.received(missingID, kcpSegment(7, kcp.IKCP_CMD_ACK, 4, una, 0), time.Now())
			}
			if payload := next(c); payload == nil || numberOf(payload) != 3 {
				t.Errorf("segment 3 is missing, but the answers have %x", payload)
			}
		})
	})
}

// At the end of a session, its segments are freed, but not those of a newer one of the same client.
func TestLostSegmentsFreed(t *testing.T) {
	paths, table := newClientPaths(nil), newSessionTable(time.Minute)
	table.ended = paths.ended
	lose := func(conv uint32) {
		segment := kcpSegment(conv, kcp.IKCP_CMD_PUSH, 0, 0, 10)
		for range 2 {
			paths.sent(missingID, append([]byte{0, byte(len(segment))}, segment...), time.Now())
		}
	}
	isKept := func() bool {
		p, _ := paths.missing(missingID, time.Now())
		return p != nil
	}
	lose(1)
	table.remove(newTestSession(t, sessionAddr{"dcba", 1}))
	if !isKept() {
		t.Error("freed at the end of the session of another client")
	}
	table.remove(newTestSession(t, sessionAddr{missingID, 1}))
	if isKept() {
		t.Error("not freed at the end of the session")
	}
	lose(2)
	table.remove(newTestSession(t, sessionAddr{missingID, 1}))
	if !isKept() {
		t.Error("freed at the end of an older session")
	}
}

// Clients that have left do not stay in memory until there are too many others.
func TestClientPathsExpire(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		paths := newClientPaths(nil)
		paths.roundTrip("a")
		time.Sleep(tcpWorksTime / 2)
		paths.roundTrip("b")
		for i, expected := range []uint64{0, 1, 3} {
			paths.roundTrip(turbotunnel.ClientID(rune('c' + i)))
			if n := paths.clients.Metrics().Evictions; n != expected {
				t.Errorf("%d clients removed after %v, expected %d", n, tcpWorksTime/2*time.Duration(i+1), expected)
			}
			time.Sleep(tcpWorksTime/2 + time.Second)
		}
	})
}

// Only the first segments that are missing are kept, and no late copies.
func TestKeepLost(t *testing.T) {
	path := &clientPath{una: 1<<32 - 3}
	rng := rand.New(rand.NewPCG(1, 2))
	numbers := rng.Perm(100)
	for _, i := range slices.Concat(numbers, numbers) {
		path.keep(lostSegment{sn: uint32(i) - 20})
	}
	var kept []uint32
	for _, l := range path.lost {
		kept = append(kept, l.sn)
	}
	var expected []uint32
	for i := range uint32(maxLost) {
		expected = append(expected, path.una+i)
	}
	if !slices.Equal(kept, expected) {
		t.Errorf("kept %d, expected %d", kept, expected)
	}
}
