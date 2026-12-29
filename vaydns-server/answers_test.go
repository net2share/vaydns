package main

import (
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

func TestRecentAnswers(t *testing.T) {
	answers := newRecentAnswers()
	start := time.Now()
	if answers.has(nil, []byte("a")) {
		t.Error("a question has been asked before the first query")
	}
	first, repeated := answers.get(nil, []byte("a"), start)
	if !answers.has(nil, []byte("a")) || answers.has(nil, []byte("b")) {
		t.Error("not only the question that has been asked is known")
	}
	if repeated {
		t.Error("the first query counts as repeated")
	}
	if b, repeated := answers.get(nil, []byte("b"), start); repeated || b == first {
		t.Error("another question has the same answer")
	}
	if a, repeated := answers.get(nil, []byte("a"), start.Add(recentTime)); !repeated || a != first {
		t.Error("the repeated question has no answer")
	}
	if a, repeated := answers.get(nil, []byte("a"), start.Add(recentTime+1)); repeated || a == first {
		t.Error("the answer is still there after its time")
	}

	// There is a limit, and the oldest answers go first.
	for i := range 2 * maxRecent {
		answers.get(nil, []byte(fmt.Sprint(i)), start.Add(2*recentTime))
	}
	if len(answers.answers[nil]) != maxRecent || len(answers.queue) != maxRecent {
		t.Errorf("%d answers, %d in the queue", len(answers.answers[nil]), len(answers.queue))
	}
	for _, i := range []int{maxRecent, 2*maxRecent - 1, maxRecent - 1} {
		if _, repeated := answers.get(nil, []byte(fmt.Sprint(i)), start.Add(2*recentTime)); repeated != (i >= maxRecent) {
			t.Errorf("answer %d of %d is there: %t", i, 2*maxRecent, repeated)
		}
	}

	// Nothing stays of a domain that has no questions any more.
	other := new(tunnelDomain)
	answers.get(other, []byte("a"), start.Add(4*recentTime))
	if len(answers.answers) != 1 || len(answers.answers[other]) != 1 {
		t.Errorf("answers of %d domains", len(answers.answers))
	}
}

// A resolver that repeats a query may accept only the answer to the last one. So
// all of them get the same packets, and KCP gets those of the query only once.
func TestRepeatedQueries(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	server, client := udpPair(t)
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 64, "")
	defer ttConn.Close()
	ch := make(chan *record, 100)
	goRun(t, server, func() {
		recvLoop(oneDomain(testDomain), server, ttConn, newRecentAnswers(), newClientPaths(nil), newShortNames(), ch, nil, &ServerStats{}, turbotunnel.WireConfig{ClientIDSize: 2})
	})
	go sendLoop(server, newClientPaths(nil), ttConn, newSessionTable(time.Minute), ch)

	// ask sends a query, and leaves the server some time to receive it.
	from := id
	askType := func(queryID uint16, question uint32, qtype uint16, pause time.Duration) {
		t.Helper()
		packet := firstPacket(question)
		query := testQuery(t, append([]byte{from[0], from[1], byte(len(packet))}, packet...))
		binary.BigEndian.PutUint16(query, queryID)
		binary.BigEndian.PutUint16(query[len(query)-15:], qtype) // before the class and the OPT record
		if _, err := client.Write(query); err != nil {
			t.Fatal(err)
		}
		time.Sleep(pause)
	}
	ask := func(queryID uint16, question uint32) {
		t.Helper()
		askType(queryID, question, recordType, 20*time.Millisecond)
	}
	// expect reads one response for each query. All must hold packet and no other.
	expect := func(packet string, queryIDs ...uint16) {
		t.Helper()
		missing := make(map[uint16]bool)
		for _, queryID := range queryIDs {
			missing[queryID] = true
		}
		for len(missing) > 0 {
			buf := make([]byte, 4096)
			client.SetReadDeadline(time.Now().Add(20 * time.Second))
			n, err := client.Read(buf)
			if err != nil {
				t.Fatalf("%v, no response to %v", err, missing)
			}
			resp, err := dns.MessageFromWireFormat(buf[:n])
			if err == nil && resp.Rcode() == dns.RcodeNameError && missing[resp.ID] && packet == "NXDOMAIN" {
				delete(missing, resp.ID)
				continue
			}
			if err != nil || len(resp.Answer) != 1 {
				t.Fatalf("response %v, %v", resp, err)
			}
			payload, err := dns.DecodeRDataTXT(resp.Answer[0].Data)
			if err != nil {
				t.Fatal(err)
			}
			if got := string(payload); !missing[resp.ID] || got != packet && got != "\x00"+string(rune(len(packet)))+packet {
				t.Fatalf("response to query %d: %q, expected %q for %v", resp.ID, got, packet, missing)
			}
			delete(missing, resp.ID)
		}
	}
	send := func(packet string) { ttConn.WriteTo([]byte(packet), id) }
	// sendTo sends data to a query that has waited since start.
	sendTo := func(start time.Time, packet string) {
		t.Helper()
		send(packet)
		if time.Since(start) >= maxResponseDelay {
			t.Skip("this machine is too slow: the query may have got its answer already")
		}
	}

	// The repeated query does not end the wait for data.
	start := time.Now()
	ask(1, 101)
	ask(2, 101)
	sendTo(start, "first")
	expect("first", 1, 2)

	// It does not take data that another one can carry.
	send("second")
	ask(3, 101)
	expect("first", 3)
	ask(4, 102)
	expect("second", 4)

	// It does not end the wait of another query.
	start = time.Now()
	ask(5, 103)
	ask(6, 102)
	expect("second", 6)
	sendTo(start, "third")
	expect("third", 5)

	// An empty answer is repeated as well.
	ask(7, 104)
	expect("", 7)
	send("fourth")
	ask(8, 104)
	expect("", 8)
	ask(9, 105)
	expect("fourth", 9)

	// All other queries end the wait.
	ask(10, 106)
	askType(11, 106, dns.RRTypeA, 0)
	expect("", 10)
	expect("NXDOMAIN", 11)

	// Another client that asks the same gets its own answer.
	from = "cd"
	ask(12, 106)
	send("fifth")
	from = id
	ask(13, 107)
	expect("", 12)
	expect("fifth", 13)

	// Repeated queries do not prolong the wait.
	start = time.Now()
	ask(14, 108)
	time.Sleep(maxResponseDelay * 2 / 5)
	ask(15, 108)
	time.Sleep(maxResponseDelay * 2 / 5)
	ask(16, 108)
	asked := time.Since(start)
	expect("", 14, 15, 16)
	if took := time.Since(start); asked < maxResponseDelay && took > maxResponseDelay*5/4 {
		t.Errorf("the response took %v", took)
	}

	// Only so many wait. Try again in case that this machine is slow.
	question := uint32(109)
	for ; ; question++ {
		var queryIDs []uint16
		start := time.Now()
		for queryID := uint16(20); queryID <= 20+maxRepeated; queryID++ {
			askType(queryID, question, recordType, 0)
			queryIDs = append(queryIDs, queryID)
		}
		expect("", queryIDs...)
		if took := time.Since(start); took < maxResponseDelay/2 {
			break
		} else if question == 112 {
			t.Errorf("%d queries waited for %v", len(queryIDs), took)
			break
		}
	}

	// KCP has got the packet of each question once, and of 106 from both clients.
	questions := []uint32{101, 102, 103, 104, 105, 106, 106, 107, 108}
	for q := uint32(109); q <= question; q++ {
		questions = append(questions, q)
	}
	for _, expected := range questions {
		var buf [100]byte
		n, _, err := ttConn.ReadFrom(buf[:])
		if got := binary.LittleEndian.Uint32(buf[:]); err != nil || n < 4 || got != expected {
			t.Fatalf("packet %d, %v, expected %d", got, err, expected)
		}
	}
}
