package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

// sentResponses is a net.PacketConn that only sends.
type sentResponses struct {
	net.PacketConn
	ch  chan sentResponse
	err error
}

type sentResponse struct {
	id      uint16
	rcode   uint16
	payload string
	time    time.Time
}

func (c *sentResponses) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	resp, err := dns.MessageFromWireFormat(p)
	if err != nil {
		return 0, err
	}
	sent := sentResponse{id: resp.ID, rcode: resp.Rcode(), time: time.Now()}
	if len(resp.Answer) > 0 {
		payload, err := dns.DecodeRDataTXT(resp.Answer[0].Data)
		if err != nil {
			return 0, err
		}
		sent.payload = string(payload)
	}
	c.ch <- sent
	return len(p), nil
}

// The queries of a client wait for data, and other clients do not end the wait
// too soon.
func TestSendLoops(t *testing.T) {
	conn := &sentResponses{ch: make(chan sentResponse, 100)}
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 64, "")
	defer ttConn.Close()
	paths := newClientPaths(nil)
	ch := make(chan *record, 100)
	done := make(chan error, 1)
	go func() {
		done <- sendLoops(conn, paths, ttConn, newSessionTable(time.Minute), ch, newPayloadSizes(testDomain), testDomain)
	}()

	// These clients have different sendLoops. The last one has that of queries
	// without a ClientID, which get an error response.
	var clients []turbotunnel.ClientID
	used := make(map[int]bool)
	for i := 0; len(clients) < 4; i++ {
		id := turbotunnel.ClientID(fmt.Sprint(i))
		if loop := sendLoopOf(id); !used[loop] && (loop == sendLoopOf("")) == (len(clients) == 3) {
			used[loop] = true
			clients = append(clients, id)
		}
	}
	const roundTrip = 100 * time.Millisecond
	const own = ownResponseDelay - roundTrip
	for _, id := range clients {
		paths.get(id, func(path *clientPath) { path.roundTrip = roundTrip })
	}
	// ask sends a query of a client over a resolver, or one with an error. If repeats
	// is not 0, that is the ID of an earlier query with the same question.
	answers := make(map[uint16]*answer)
	ask := func(queryID uint16, client int, resolver string, repeats uint16) {
		t.Helper()
		query, err := dns.MessageFromWireFormat(testQuery(t, []byte("ab")))
		if err != nil {
			t.Fatal(err)
		}
		resp, _ := responseFor(&query, testDomain)
		resp.ID = queryID
		rec := &record{Resp: resp, Addr: net.UDPAddrFromAddrPort(netip.MustParseAddrPort(resolver)), Size: maxUDPPayload}
		if client < 0 {
			resp.Flags |= dns.RcodeNameError
		} else {
			answers[queryID] = &answer{}
			if repeats != 0 {
				answers[queryID] = answers[repeats]
			}
			rec.ClientID, rec.Answer, rec.Repeated = clients[client], answers[queryID], repeats != 0
		}
		ch <- rec
	}
	next := func() sentResponse {
		t.Helper()
		select {
		case sent := <-conn.ch:
			return sent
		case <-time.After(20 * time.Second):
			t.Fatal("no response")
			panic("unreachable")
		}
	}

	// try returns what went wrong.
	try := func() error {
		start := time.Now()
		ask(1, 0, "192.0.2.1:1001", 0)
		ask(2, 1, "192.0.2.1:1002", 0)
		ask(3, 2, "192.0.2.2:1003", 0)
		time.Sleep(20 * time.Millisecond)
		ttConn.WriteTo([]byte("data"), clients[0])
		sent := []sentResponse{next()}

		// The query before the last one of a client no longer waits. An error
		// response ends the wait of queries from the same resolver.
		ask(4, 1, "192.0.2.1:1004", 0)
		sent = append(sent, next())
		ask(5, 3, "192.0.2.1:1005", 0)
		start6 := time.Now()
		ask(6, 3, "192.0.2.2:1006", 0)
		sent = append(sent, next())
		time.Sleep(20 * time.Millisecond)
		ask(7, -1, "[::ffff:192.0.2.1]:1007", 0)
		sent = append(sent, next(), next())
		if sent[3].id == 4 {
			sent[3], sent[4] = sent[4], sent[3]
		}

		// After some time, the queries of the others end the wait, without another
		// one. A repeated query does not prolong that time.
		time.Sleep(own / 2)
		early := len(conn.ch)
		ask(8, 3, "192.0.2.2:1008", 6)
		start14 := time.Now()
		ask(14, 0, "192.0.2.3:1014", 0)
		sent = append(sent, next(), next(), next())
		if sent[7].id == 6 {
			sent[6], sent[7] = sent[7], sent[6]
		}

		// Repeated queries end no wait, also those of others, and of older questions.
		start9 := time.Now()
		ask(9, 1, "192.0.2.3:1009", 0)
		time.Sleep(own / 2)
		ask(10, 1, "192.0.2.3:1010", 9)
		time.Sleep(own/2 + 20*time.Millisecond)
		ask(11, 1, "192.0.2.3:1011", 9)
		ask(12, 1, "192.0.2.3:1012", 4)
		ask(13, 3, "192.0.2.3:1013", 6)
		sent = append(sent, next(), next(), next())
		if sent[10].id == 12 {
			sent[9], sent[10] = sent[10], sent[9]
		}
		sent = append(sent, next(), next(), next())

		for i, expected := range []sentResponse{
			{id: 1, payload: "\x00\x04data"},
			{id: 2},
			{id: 5},
			{id: 7, rcode: dns.RcodeNameError},
			{id: 4},
			{id: 3},
			{id: 6},
			{id: 8},
			{id: 14},
			{id: 12},
			{id: 13},
			{id: 9},
			{id: 10},
			{id: 11},
		} {
			expected.time = sent[i].time
			if sent[i] != expected {
				return fmt.Errorf("response %d: %+v, expected %+v", i, sent[i], expected)
			}
		}
		if early > 0 {
			return fmt.Errorf("query 6 did not wait")
		}
		// Clients up to v0.2.9 wait 500 ms.
		for i, start := range map[int]time.Time{5: start, 6: start6, 8: start14} {
			if took := sent[i].time.Sub(start); took < 250*time.Millisecond || took > 500*time.Millisecond-roundTrip {
				return fmt.Errorf("others ended the wait of query %d after %v", sent[i].id, took)
			}
		}
		if took := sent[11].time.Sub(start9); took < maxResponseDelay || took > maxResponseDelay+200*time.Millisecond {
			return fmt.Errorf("the last query waited %v", took)
		}
		return nil
	}
	err := try()
	for i := 0; i < 10 && err != nil; i++ { // this machine may be slow
		err = try()
	}
	if err != nil {
		t.Error(err)
	}

	// If the round trip takes long, or is not known, any query ends the wait at once.
	for i, rtt := range []time.Duration{ownResponseDelay, ownResponseDelay - 1} {
		paths.get(clients[0], func(path *clientPath) { path.roundTrip = rtt })
		start := time.Now()
		ask(20, 0, "192.0.2.1:1020", 0)
		time.Sleep(time.Millisecond)
		ask(21, 1, "192.0.2.2:1021", 0)
		if sent := next(); sent.id != 20 || sent.time.Sub(start) > maxResponseDelay*3/4 {
			t.Errorf("%d: response %+v after %v", i, sent, sent.time.Sub(start))
		}
		next()
	}

	// The end does not wait.
	start := time.Now()
	ask(30, 0, "192.0.2.1:1030", 0)
	close(ch)
	if err := <-done; err != nil {
		t.Error(err)
	}
	if sent := next(); sent.id != 30 || sent.time.Sub(start) > maxResponseDelay/2 {
		t.Errorf("response %+v after %v", sent, sent.time.Sub(start))
	}
}

// The first segment to a client and its acknowledgement measure the round trip.
func TestSendLoopsRoundTrip(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	const roundTrip = 30 * time.Millisecond
	server, client := udpPair(t)
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
	defer ttConn.Close()
	paths := newClientPaths(nil)
	ch := make(chan *record, 8)
	go func() {
		defer close(ch)
		recvLoop(testDomain, server, ttConn, newRecentAnswers(), paths, newShortNames(), ch, nil, &ServerStats{}, turbotunnel.WireConfig{ClientIDSize: 2})
	}()
	go sendLoops(server, paths, ttConn, newSessionTable(time.Minute), ch, newPayloadSizes(testDomain), testDomain)
	ttConn.WriteTo(kcpSegment(7, kcp.IKCP_CMD_PUSH, 0, 0, 10), id)
	for una := range uint32(2) {
		packet := kcpSegment(7, kcp.IKCP_CMD_PUSH, una, una, 10)
		client.Write(testQuery(t, append([]byte{id[0], id[1], byte(len(packet))}, packet...)))
		if una == 0 {
			client.SetReadDeadline(time.Now().Add(20 * time.Second))
			if _, err := client.Read(make([]byte, 4096)); err != nil {
				t.Fatal(err)
			}
			time.Sleep(roundTrip)
		}
	}
	for start := time.Now(); ; time.Sleep(time.Millisecond) {
		if rtt := paths.roundTrip(id); rtt >= roundTrip && rtt < ownResponseDelay {
			break
		} else if time.Since(start) > 20*time.Second {
			t.Fatalf("round trip %v, expected about %v", rtt, roundTrip)
		}
	}
}

// A response with data goes out at once, also when the query of another client comes
// at the same moment.
func TestEndWaitAfterData(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	query, err := dns.MessageFromWireFormat(testQuery(t, []byte("ab")))
	if err != nil {
		t.Fatal(err)
	}
	for range 40 { // which one comes first is random
		conn := &sentResponses{ch: make(chan sentResponse, 1)}
		ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
		ttConn.WriteTo([]byte("data"), id)
		resp, _ := responseFor(&query, testDomain)
		ch := make(chan *record, 2)
		ch <- &record{Resp: resp, Addr: &net.UDPAddr{}, Size: maxUDPPayload, ClientID: id, Answer: &answer{}}
		ch <- &record{EndWait: time.Now().Add(time.Hour)}
		go sendLoop(conn, newClientPaths(nil), ttConn, newSessionTable(time.Minute), ch, newPayloadSizes(testDomain), testDomain)
		select {
		case sent := <-conn.ch:
			if sent.payload != "\x00\x04data" {
				t.Errorf("payload %q", sent.payload)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the response waits")
		}
		close(ch)
		ttConn.Close()
	}
}

// recvLoop says which queries came before.
func TestRepeatedRecords(t *testing.T) {
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
	defer ttConn.Close()
	conn := &messages{}
	for _, question := range []string{"ab0", "ab0", "ab1", "cd1", "ab0"} {
		conn.queries, conn.addrs = append(conn.queries, testQuery(t, []byte(question))), append(conn.addrs, &net.UDPAddr{})
	}
	ch := make(chan *record, 5)
	recvLoop(testDomain, conn, ttConn, newRecentAnswers(), newClientPaths(nil), newShortNames(), ch, nil, &ServerStats{}, turbotunnel.WireConfig{ClientIDSize: 2})
	for i, repeated := range []bool{false, true, false, false, true} {
		if rec := <-ch; rec.Repeated != repeated {
			t.Errorf("query %d: repeated %v", i, rec.Repeated)
		}
	}
}

func TestSendLoopsClosed(t *testing.T) {
	for _, ans := range []*answer{nil, {ready: true}} {
		conn := &sentResponses{err: &net.OpError{Op: "write", Err: net.ErrClosed}}
		ch := make(chan *record, 1)
		query, err := dns.MessageFromWireFormat(testQuery(t, []byte("ab")))
		if err != nil {
			t.Fatal(err)
		}
		resp, _ := responseFor(&query, testDomain)
		ch <- &record{Resp: resp, Addr: &net.UDPAddr{}, Answer: ans, Size: maxUDPPayload}
		timeout := time.AfterFunc(20*time.Second, func() { close(ch) })
		if err := sendLoops(conn, newClientPaths(nil), nil, newSessionTable(time.Minute), ch, newPayloadSizes(testDomain), testDomain); !errors.Is(err, net.ErrClosed) {
			t.Errorf("after the connection was closed: %v", err)
		}
		timeout.Stop()
	}
}
