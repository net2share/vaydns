package main

import (
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// A message with more records than a query has is not parsed: it goes where
// other packets that are not DNS go.
func TestRecvLoopCountsRecords(t *testing.T) {
	message := func(questions, answers, authorities, additionals int) []byte {
		name := dns.Name{[]byte("example")}
		rr := dns.RR{Name: name, Type: dns.RRTypeTXT, Class: dns.ClassIN}
		m := &dns.Message{Flags: 0x0100}
		for range questions {
			m.Question = append(m.Question, dns.Question{Name: name, Type: dns.RRTypeTXT, Class: dns.ClassIN})
		}
		for range answers {
			m.Answer = append(m.Answer, rr)
		}
		for range authorities {
			m.Authority = append(m.Authority, rr)
		}
		for range additionals {
			m.Additional = append(m.Additional, rr)
		}
		buf, err := m.WireFormat()
		if err != nil {
			t.Fatal(err)
		}
		return buf
	}

	server, client := udpPair(t)
	fallbackServer, _ := udpPair(t)
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
	defer ttConn.Close()
	ch := make(chan *record, 8)
	fallback := NewFallbackManager(server, fallbackServer.LocalAddr())
	t.Cleanup(fallback.sessions.DeleteAll) // ends its forwarders
	goRun(t, server, func() {
		recvLoop(oneDomain(testDomain), server, ttConn, newRecentAnswers(), newClientPaths(nil), newShortNames(), ch, fallback, &ServerStats{}, turbotunnel.WireConfig{ClientIDSize: 2})
	})

	send := func(buf []byte) {
		if _, err := client.Write(buf); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range [][4]int{{9, 0, 0, 0}, {1, 8, 0, 0}, {1, 0, 8, 0}, {1, 0, 0, 8}} {
		sent := message(c[0], c[1], c[2], c[3])
		send(sent)
		buf := make([]byte, 4096)
		fallbackServer.SetReadDeadline(time.Now().Add(10 * time.Second))
		n, _, err := fallbackServer.ReadFrom(buf)
		if err != nil || string(buf[:n]) != string(sent) {
			t.Fatalf("%v records: not passed to the fallback: %v", c, err)
		}
	}
	// Up to the limit, the message is answered as before. The loop handles one
	// packet at a time, so nothing was answered for the ones above.
	send(message(1, 3, 3, 1))
	select {
	case rec := <-ch:
		if len(rec.Resp.Question) != 1 {
			t.Errorf("answered a message with %d questions", len(rec.Resp.Question))
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no answer to a message with 8 records")
	}
	if len(ch) != 0 {
		t.Error("more than one answer")
	}
}

// Without a fallback, such a message is dropped.
func TestRecvLoopDropsManyRecords(t *testing.T) {
	server, client := udpPair(t)
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
	defer ttConn.Close()
	ch := make(chan *record, 8)
	goRun(t, server, func() {
		recvLoop(oneDomain(testDomain), server, ttConn, newRecentAnswers(), newClientPaths(nil), newShortNames(), ch, nil, &ServerStats{}, turbotunnel.WireConfig{ClientIDSize: 2})
	})

	// Too short for a header.
	if _, err := client.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	many := &dns.Message{ID: 1, Question: make([]dns.Question, 9)}
	one := &dns.Message{ID: 2, Question: make([]dns.Question, 1)}
	for _, m := range []*dns.Message{many, one} {
		buf, err := m.WireFormat()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write(buf); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case rec := <-ch:
		if rec.Resp.ID != 2 {
			t.Errorf("answered message %d", rec.Resp.ID)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no answer")
	}
}

// A query with an unknown version of EDNS gets the error for that and nothing else, whatever
// else is wrong with it. The upper bits of the code are in the OPT record.
func TestRecvLoopBadVers(t *testing.T) {
	server, client := udpPair(t)
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
	defer ttConn.Close()
	ch := make(chan *record, 8)
	goRun(t, server, func() {
		recvLoop(oneDomain(testDomain), server, ttConn, newRecentAnswers(), newClientPaths(nil), newShortNames(), ch, nil, &ServerStats{}, turbotunnel.WireConfig{})
	})
	question := dns.Question{Type: recordType, Class: dns.ClassIN}
	for name, questions := range map[string]int{"tunnel": -1, "another name": 1, "no question": 0, "two questions": 2} {
		query, err := dns.MessageFromWireFormat(queryWith(t, []byte("abcd1234")))
		if err != nil {
			t.Fatal(err)
		}
		query.Additional[0].TTL = 1 << 16 // the version
		if questions >= 0 {
			query.Question = []dns.Question{question, question}[:questions]
		}
		buf, err := query.WireFormat()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write(buf); err != nil {
			t.Fatal(err)
		}
		select {
		case rec := <-ch:
			resp := rec.Resp
			if code := resp.Additional[0].TTL>>24<<4 | uint32(resp.Rcode()); code != dns.ExtendedRcodeBadVers || len(resp.Answer) > 0 || rec.Answer != nil {
				t.Errorf("%s: code %d and the answers %v, expected code %d", name, code, resp.Answer, dns.ExtendedRcodeBadVers)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: no answer", name)
		}
	}
}
