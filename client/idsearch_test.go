package client

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/xtaci/kcp-go/v5"
)

// ackPacket returns an acknowledgement of a KCP conversation.
func ackPacket(conv uint32) []byte {
	p := make([]byte, kcp.IKCP_OVERHEAD)
	binary.LittleEndian.PutUint32(p, conv)
	p[4] = kcp.IKCP_CMD_ACK
	return p
}

// answerTo returns an answer to a query of a client with this ID, which has sent p, or has
// polled if p is empty. No two queries are the same, also not when KCP sends a packet again.
func answerTo(id turbotunnel.ClientID, p []byte) *dns.Message {
	n := binary.BigEndian.AppendUint32(nil, uint32(queries.Add(1)))
	payload := append(id.Bytes(), n...)
	if len(p) > 0 {
		payload = append(append(id.Bytes(), byte(len(p))), p...)
		copy(payload[id.Len()+1+8:], n) // the time
	}
	labels := chunks([]byte(strings.ToLower(base32Encoding.EncodeToString(payload))), 63)
	return &dns.Message{Flags: 0x8400, Question: []dns.Question{{Name: append(labels, []byte("t"), []byte("test"))}}}
}

var queries atomic.Int32

// send does what sendLoop does with p, or for a poll, and returns the answer to it.
func (s *idSearch) send(p []byte) *dns.Message {
	id, _ := s.next(p)
	return s.sendAs(id, p)
}

func (s *idSearch) sendAs(id turbotunnel.ClientID, p []byte) *dns.Message {
	resp := answerTo(id, p)
	s.sent(id, resp.Question[0].Name[0])
	return resp
}

// payloadOf returns the payload of an answer with packets.
func payloadOf(packets ...[]byte) (payload []byte) {
	for _, p := range packets {
		payload = append(binary.BigEndian.AppendUint16(payload, uint16(len(p))), p...)
	}
	return payload
}

// newTestSearch returns a search for the conversation testConv, its first packet, and the
// answer to that.
func newTestSearch(memory *idMemory) (s *idSearch, hello []byte, resp *dns.Message) {
	s = newIDSearch(memory, logrusLogger)
	s.start(testConv)
	hello = ackPacket(testConv)
	return s, hello, s.send(hello)
}

// wakes returns whether the search tells sendLoop to send something, now or soon.
func (s *idSearch) wakes() bool {
	select {
	case <-s.wake:
		return true
	case <-time.After(askAgain + 100*time.Millisecond):
		return false
	}
}

// mustWake is for when it has to, also on a very slow machine.
func (s *idSearch) mustWake(t *testing.T) {
	t.Helper()
	select {
	case <-s.wake:
	case <-time.After(20 * time.Second):
		t.Fatal("does not send anything")
	}
}

// asks fails if s does not tell sendLoop to repeat the first packet and to poll twice. It
// returns the answers.
func (s *idSearch) asks(t *testing.T, hello []byte) (resps [3]*dns.Message) {
	t.Helper()
	for i := range resps {
		start := time.Now()
		s.mustWake(t)
		// The server needs time for its reply. The clock of Windows can be 16 ms behind.
		if took := time.Since(start); i > 0 && took < askGap/3 {
			t.Errorf("query %d comes only %v after the one before", i, took)
		}
		packets, id := s.again()
		if id != s.ids[0] || len(packets) != 1 {
			t.Fatalf("sends %x with %v, expected one packet or poll", packets, id)
		}
		if p := packets[0]; i > 0 && p != nil ||
			i == 0 && (len(p) != len(hello) || !bytes.Equal(p[:8], hello[:8]) || bytes.Equal(p[8:12], hello[8:12]) || !bytes.Equal(p[12:], hello[12:])) {
			t.Fatalf("query %d has the packet %x", i, p)
		}
		resps[i] = s.sendAs(id, packets[0])
	}
	return resps
}

// tryBoth gives s empty answers until it uses both sizes.
func (s *idSearch) tryBoth(t *testing.T, hello []byte, resps ...*dns.Message) {
	t.Helper()
	for _, resp := range resps {
		s.received(resp, nil)
	}
	answers := s.asks(t, hello)
	for _, resp := range answers { // some resolvers change the case
		resp.Question[0].Name[0] = bytes.ToUpper(resp.Question[0].Name[0])
	}
	s.received(answers[0], nil)
	if s.received(answers[1], nil); !s.both {
		t.Fatal("does not try the other size")
	}
	s.mustWake(t)
}

const testConv = 0x01020304

// Only an empty answer to a query with a packet makes the client ask again, and only a packet
// of its session tells that the server understands a size.
func TestIDSearchSigns(t *testing.T) {
	hello := ackPacket(testConv)
	short := binary.LittleEndian.AppendUint32(nil, testConv) // only the number
	for _, test := range []struct {
		name        string
		sent        []byte // in the query that the server answers
		payload     []byte
		found, asks bool
	}{
		{"empty answer to a packet", hello, nil, false, true},
		{"empty answer to a poll", nil, nil, false, false},
		{"packet in the answer to a poll", nil, payloadOf(hello), true, false},
		{"packet in the answer to a packet", hello, payloadOf(ackPacket(1), hello), true, false},
		{"packet of another session", hello, payloadOf(ackPacket(1)), false, false},
		{"only the number of the session", hello, payloadOf(short), false, false},
		{"another number", hello, payloadOf([]byte{1, 2, 3, 4}), false, false},
		{"cut packet", hello, payloadOf(hello)[:20], false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			s, _, _ := newTestSearch(new(idMemory))
			if use := s.received(s.send(test.sent), test.payload); !use || s.over.Load() != test.found {
				t.Errorf("uses the answer: %v, over: %v", use, s.over.Load())
			}
			if test.asks {
				s.mustWake(t)
			} else if s.wakes() {
				t.Error("asks again")
			}
			if id, other := s.next(nil); id != s.ids[0] || other != "" {
				t.Errorf("sends with %q and %q", id, other)
			}
		})
	}
}

// A server with other clients may answer a query without data just before it has a reply. The
// client polls again. If the server has a reply then, the other size is not used.
func TestIDSearchAsksAgain(t *testing.T) {
	s, hello, resp := newTestSearch(new(idMemory))
	s.received(resp, nil)
	s.received(s.send(hello), nil) // KCP repeats the packet
	answers := s.asks(t, hello)
	s.received(answers[0], nil)
	if s.both || !s.received(answers[1], payloadOf(hello)) || !s.over.Load() {
		t.Errorf("both: %v, over: %v", s.both, s.over.Load())
	}
	s.received(s.send(nil), nil)
	if id, other := s.next(nil); id != s.ids[0] || other != "" || !s.over.Load() || s.wakes() {
		t.Errorf("sends with %q and %q, over: %v", id, other, s.over.Load())
	}
}

// The reply of the server may have been in an answer that got lost. So an empty one to a poll
// says something only if the packet before it also got one. The client asks once more when it
// has an answer to a later query, but not before: on a long way, the others may still arrive.
func TestIDSearchMissingAnswers(t *testing.T) {
	for _, test := range []struct {
		name    string
		answers string // to: p the repeated packet, a and b the polls, 1 a packet sent before, 2 one sent after them
		both    bool
		asks    bool // once more
	}{
		{"none lost", "pa", true, false},
		{"second poll first", "pba", true, false},
		{"long way", "1", false, false},
		{"low rate limit", "p", false, false}, // the poll may not even have been sent
		{"packet lost", "ab", false, true},
		{"first poll lost", "pb", false, true},
		{"both polls lost", "p2", false, true},
		{"all lost", "2", false, true},
		{"only a poll", "a", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			s, hello, resp := newTestSearch(new(idMemory))
			before := s.send(hello)
			s.received(resp, nil)
			answers := s.asks(t, hello)
			resps := map[rune]*dns.Message{'p': answers[0], 'a': answers[1], 'b': answers[2], '1': before, '2': s.send(hello)}
			for _, answer := range test.answers {
				if s.both {
					t.Errorf("tries the other size before answer %c", answer)
				}
				s.received(resps[answer], nil)
			}
			if s.both != test.both {
				t.Errorf("tries the other size: %v", s.both)
			}
			switch {
			case test.both:
			case test.asks:
				s.tryBoth(t, hello)
			case s.wakes():
				t.Error("asks again although the answers may still arrive")
			}
		})
	}
}

// With both sizes in use, the question tells which one the server has understood. From then
// on, late answers to queries with the other one are dropped.
func TestIDSearchBoth(t *testing.T) {
	for i := range 2 {
		s, first, resp := newTestSearch(new(idMemory))
		second := append(ackPacket(testConv), ackPacket(testConv)...)
		repeated := bytes.Clone(second)
		repeated[8]++ // the time
		s.tryBoth(t, first, resp, s.send(ackPacket(1)) /* of the session before */, s.send(nil), s.send(second), s.send(repeated))
		packets, id := s.again()
		if id != s.ids[1] || len(packets) != 2 || !bytes.Equal(packets[0], first) || !bytes.Equal(packets[1], repeated) {
			t.Errorf("sends %x again, with %v", packets, id)
		}
		if id, other := s.next(nil); id != s.ids[0] || other != s.ids[1] {
			t.Errorf("sends with %q and %q", id, other)
		}

		unknown := []byte("abcd") // and it must not begin with one of the two, which are random
		for unknown[0] == s.ids[0][0] || unknown[0] == s.ids[1][0] {
			unknown[0]++
		}
		if s.received(answerTo(turbotunnel.ClientID(unknown), first), payloadOf(first)) {
			t.Error("uses the answer to an unknown query")
		}
		upper := answerTo(s.ids[i], first)
		upper.Question[0].Name[0] = bytes.ToUpper(upper.Question[0].Name[0])
		if !s.received(upper, payloadOf(first)) || s.over.Load() {
			t.Errorf("answer to %v: over %v", s.ids[i], s.over.Load())
		}
		if id, other := s.next(nil); id != s.ids[i] || other != "" {
			t.Errorf("sends with %q and %q, expected %v", id, other, s.ids[i])
		}
		if packets, _ := s.again(); packets != nil {
			t.Error("sends packets again after the search")
		}
		for j := range 2 {
			if use := s.received(answerTo(s.ids[j], nil), payloadOf(first)); use != (i == j) || s.over.Load() {
				t.Errorf("late answer to %v: %v, over %v", s.ids[j], use, s.over.Load())
			}
		}
		s.foundAt = s.foundAt.Add(-lateAnswers - time.Second)
		if use := s.received(answerTo(s.ids[i], nil), nil); !use || !s.over.Load() {
			t.Errorf("not over, uses the answer: %v", use)
		}
	}
}

// A new KCP conversation begins a new search, because the server may be another one now.
// What is left of the last search does not count.
func TestIDSearchNewConversation(t *testing.T) {
	s, hello, resp := newTestSearch(new(idMemory))
	late := s.send(hello)
	s.received(resp, nil) // so it is about to ask
	s.start(testConv + 1)
	s.received(late, nil)
	if s.wakes() {
		t.Error("asks because of the last conversation")
	}
	s.wakeUp() // the same, but a moment later
	if packets, _ := s.again(); packets != nil {
		t.Errorf("sends %x because of the last conversation", packets)
	}
	<-s.wake
	next := ackPacket(testConv + 1)
	resp = s.send(next)
	if s.received(resp, payloadOf(hello)); s.over.Load() {
		t.Error("found with a packet of the last conversation")
	}
	if s.received(resp, payloadOf(next)); !s.over.Load() {
		t.Fatal("not found")
	}
	s.start(testConv)
	if s.over.Load() {
		t.Error("still over")
	}
	s.tryBoth(t, hello, s.send(hello))
	if packets, id := s.again(); id != s.ids[1] || len(packets) != 1 || !bytes.Equal(packets[0], hello) {
		t.Errorf("sends %x with %v", packets, id)
	}
}

// If a resolver leaves out the question, the name in the answer tells the size. Without both,
// an answer can only be used as long as there is one size.
func TestIDSearchWithoutQuestion(t *testing.T) {
	hello := ackPacket(testConv)
	for _, test := range []struct{ both, name, use bool }{
		{false, true, true}, {false, false, true}, {true, true, true}, {true, false, false},
	} {
		s, _, sent := newTestSearch(new(idMemory))
		expected := s.ids[0]
		if test.both {
			s.tryBoth(t, hello, sent)
			expected = s.ids[1]
		}
		resp := answerTo(expected, hello)
		if test.name {
			resp.Answer = []dns.RR{{Name: resp.Question[0].Name}}
		}
		resp.Question = nil
		if use := s.received(resp, payloadOf(hello)); use != test.use {
			t.Errorf("%+v: uses the answer: %v", test, use)
		}
		if test.use != (s.found == expected) {
			t.Errorf("%+v: found %q", test, s.found)
		}
	}
}

// The next connection begins with 2 bytes only if they have worked twice: once can be a
// mistake. The log says when the client changes the size because it had to try both.
func TestIDSearchMemory(t *testing.T) {
	level := log.GetLevel()
	defer log.SetLevel(level)
	log.SetLevel(log.DebugLevel)
	hook := logtest.NewGlobal()
	var memory idMemory
	const uses2, uses4 = "using client IDs of 2 bytes, because the server does not answer to those of 4 bytes", "using client IDs of 4 bytes, because the server does not answer to those of 2 bytes"
	for i, step := range []struct {
		first, found int // sizes
		level        log.Level
		text         string
	}{
		{4, 4, 0, ""},
		{4, 2, log.InfoLevel, uses2},
		{4, 4, 0, ""}, // it was a mistake
		{4, 2, log.InfoLevel, uses2},
		{4, 2, 0, ""},
		{2, 2, 0, ""},
		{2, 4, log.DebugLevel, uses4},
		{4, 4, 0, ""},
		{4, 4, 0, ""},
		{4, 2, log.InfoLevel, uses2}, // the two before are forgotten
		{4, 4, 0, ""},
	} {
		s, hello, resp := newTestSearch(&memory)
		if n := s.ids[0].Len(); n != step.first {
			t.Errorf("connection %d begins with %d bytes, expected %d", i, n, step.first)
		}
		id := s.ids[0]
		if step.found != step.first {
			s.tryBoth(t, hello, resp)
			id = s.ids[1]
		}
		hook.Reset()
		s.received(answerTo(id, hello), payloadOf(hello))
		entries := hook.AllEntries()
		if step.text == "" && len(entries) > 0 || step.text != "" && (len(entries) != 1 || entries[0].Level != step.level || entries[0].Message != step.text) {
			t.Errorf("connection %d logs %v, expected %q at level %v", i, entries, step.text, step.level)
		}
	}
}

// If the server answers, but not with either size, the log says so, once for the tunnel.
func TestIDSearchNeither(t *testing.T) {
	hook := logtest.NewGlobal()
	var memory idMemory
	for round := range 2 {
		s, hello, _ := newTestSearch(&memory)
		for i, expected := range []int{round, 1} { // the server may need the other size
			for range 2 * neitherAnswers {
				s.received(answerTo(s.ids[i], hello), nil)
			}
			if n := logLines(hook, "client IDs neither of 4 bytes nor of 2"); n != expected {
				t.Errorf("attempt %d: %d warnings after answers for %d sizes, expected %d", round, n, i+1, expected)
			}
		}
	}
}

// With several domains, such a server can also be another one, and the log names the domain.
func TestIDSearchNeitherWithDomains(t *testing.T) {
	hook := logtest.NewGlobal()
	s, hello, _ := newTestSearch(new(idMemory))
	s.domain = func(*dns.Message) dns.Name { return dns.Name{[]byte("b"), []byte("example")} }
	for i := range s.ids {
		for range 2 * neitherAnswers {
			s.received(answerTo(s.ids[i], hello), nil)
		}
	}
	if n, old := logLines(hook, "the server of the domain b.example answers, but not to this tunnel: the domain may lead to another server"), logLines(hook, "neither of 4 bytes"); n != 1 || old > 0 {
		t.Errorf("%d warnings with the domain, %d without", n, old)
	}
}

// With only one domain at that moment, the advice is the same as without domains.
func TestIDSearchNeitherWithOneLeft(t *testing.T) {
	hook := logtest.NewGlobal()
	s, hello, _ := newTestSearch(new(idMemory))
	s.domain = func(*dns.Message) dns.Name { return nil }
	for i := range s.ids {
		for range 2 * neitherAnswers {
			s.received(answerTo(s.ids[i], hello), nil)
		}
	}
	if n, others := logLines(hook, "client IDs neither of 4 bytes nor of 2"), logLines(hook, "may lead to another server"); n != 1 || others > 0 {
		t.Errorf("%d warnings about the size, %d about the domain", n, others)
	}
}

// countingTransport counts the queries that are sent with it.
type countingTransport struct {
	net.PacketConn
	queries int
}

func (c *countingTransport) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.queries++
	return len(p), nil
}

// After Close, the transport may be in use by the next connection.
func TestSendAsAfterClose(t *testing.T) {
	var transport countingTransport
	for i, expected := range []int{1, 1} {
		c := &DNSPacketConn{clientID: "abcd", domain: dns.Name{[]byte("t"), []byte("test")},
			QueuePacketConn: turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 1, "")}
		if i == 1 {
			c.Close()
		}
		c.sendAs("ab", &transport, ackPacket(testConv), nil)
		if transport.queries != expected || c.clientID != "abcd" {
			t.Errorf("closed %v: %d queries, expected %d; the next one is sent as %q", i == 1, transport.queries, expected, string(c.clientID))
		}
		c.Close()
	}
}

// A program that sets the size gets it, and there is no search.
func TestIDSearchOnlyIfNotSet(t *testing.T) {
	for _, test := range []struct {
		server TunnelServer
		search bool
		size   int
	}{
		{TunnelServer{}, true, 4},
		{TunnelServer{ClientIDSize: -1}, true, 4},
		{TunnelServer{ClientIDSize: 4}, false, 4},
		{TunnelServer{ClientIDSize: 2}, false, 2},
		{TunnelServer{ClientIDSize: 3}, false, 3},
		{TunnelServer{DnsttCompat: true}, false, 8},
	} {
		tunnel := withSettings(&Tunnel{TunnelServer: test.server})
		if err := tunnel.InitiateResolverConnection(); err != nil {
			t.Fatal(err)
		}
		if err := tunnel.InitiateDNSPacketConn(tunnel.TunnelServer.Addr); err != nil {
			t.Fatal(err)
		}
		conn := tunnel.dnsPacketConn
		if n := conn.LocalAddr().(turbotunnel.ClientID).Len(); (conn.search != nil) != test.search || n != test.size {
			t.Errorf("%+v: search %v, %d bytes", test.server, conn.search != nil, n)
		}
		tunnel.Close()
	}
}
