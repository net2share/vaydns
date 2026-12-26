package main

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// queryWithSize is a query for a name that holds payload, from a resolver that
// announces size.
func queryWithSize(t *testing.T, payload []byte, size uint16) *dns.Message {
	t.Helper()
	encoded := strings.ToLower(base32Encoding.EncodeToString(payload))
	var labels [][]byte
	for len(encoded) > 0 {
		n := min(63, len(encoded))
		labels = append(labels, []byte(encoded[:n]))
		encoded = encoded[n:]
	}
	name, err := dns.NewName(append(labels, testDomain...))
	if err != nil {
		t.Fatal(err)
	}
	return &dns.Message{
		Flags:      0x0100,
		Question:   []dns.Question{{Name: name, Type: recordType, Class: dns.ClassIN}},
		Additional: []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: size}},
	}
}

// response is what recvLoop makes of query, which it gets from conn.
func response(t *testing.T, conn net.Conn, ch <-chan *record, query *dns.Message) *dns.Message {
	t.Helper()
	buf, err := query.WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(buf); err != nil {
		t.Fatal(err)
	}
	select {
	case rec := <-ch:
		return rec.Resp
	case <-time.After(20 * time.Second):
		t.Fatal("no response")
		return nil
	}
}

// Answers that hold one name are small. They work with resolvers that announce
// less than -mtu, but never exceed what was announced.
func TestNameBasedAnswersWithSmallPayloadSize(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	defer func(t uint16, mtu int) { recordType, maxUDPPayload = t, mtu }(recordType, maxUDPPayload)
	for _, test := range []struct {
		recordType uint16
		long       bool
		mtu        int
		size       uint16
		answered   bool
	}{
		{dns.RRTypeCNAME, false, 1232, 512, true},
		{dns.RRTypeNS, false, 1232, 512, true},
		{dns.RRTypeMX, false, 1232, 512, true},
		{dns.RRTypeSRV, false, 1232, 512, true},
		{dns.RRTypeSRV, false, 1232, 0, true}, // as good as 512
		{dns.RRTypeSRV, true, 1232, 512, false},
		{dns.RRTypeSRV, true, 1232, 553, false}, // up to 554 bytes
		{dns.RRTypeSRV, true, 1232, 554, true},
		{dns.RRTypeSRV, true, 512, 512, true}, // the server cuts a longer answer
		{dns.RRTypeTXT, false, 1232, 1231, false},
		{dns.RRTypeTXT, false, 1232, 1232, true},
		{dns.RRTypeNULL, false, 1232, 1231, false},
		{dns.RRTypeCAA, false, 1232, 1231, false},
		{dns.RRTypeA, false, 1232, 1231, false},
		{dns.RRTypeAAAA, false, 1232, 1231, false},
	} {
		recordType, maxUDPPayload = test.recordType, test.mtu
		payload := []byte(id)
		if test.long {
			payload = append(payload, make([]byte, 149)...)
		}
		resp, _ := responseFor(queryWithSize(t, payload, test.size), testDomain)
		if answered := resp.Rcode() == dns.RcodeNoError; answered != test.answered {
			t.Errorf("%+v: RCODE %d", test, resp.Rcode())
		}
		if !test.answered || test.mtu < 1232 {
			continue
		}

		// Send an answer that is as full as possible.
		server, client := udpPair(t)
		ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
		capacity := computeMaxEncodedPayloadNameBased(testDomain)
		if recordType == dns.RRTypeTXT {
			capacity = computeMaxEncodedPayload(maxUDPPayload, dns.EncodeRDataTXT)
		}
		ttConn.WriteTo(make([]byte, capacity-2), id)
		ch := make(chan *record, 1)
		ch <- &record{resp, client.LocalAddr(), id}
		close(ch)
		if err := sendLoop(server, ttConn, newSessionTable(time.Minute), ch, capacity, testDomain); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4096)
		client.SetReadDeadline(time.Now().Add(20 * time.Second))
		n, err := client.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := dns.MessageFromWireFormat(buf[:n])
		if err != nil || len(answer.Answer) != 1 || answer.Flags&0x0200 != 0 {
			t.Fatalf("%+v: %v, %v", test, answer, err)
		}
		if n > max(512, int(test.size)) {
			t.Errorf("%+v: the response has %d bytes", test, n)
		}
		ttConn.Close()
	}
}

// A resolver such as BIND announces less when it repeats a query. The client may
// not wait for that any more, so packets would be lost in the response. The
// packets in the query are old.
func TestRecvLoopRepeatedQuery(t *testing.T) {
	defer func(saved uint16) { recordType = saved }(recordType)
	recordType = dns.RRTypeSRV
	server, client := udpPair(t)
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
	defer ttConn.Close()
	ch := make(chan *record, 1)
	go recvLoop(testDomain, server, ttConn, ch, nil, &ServerStats{}, turbotunnel.WireConfig{ClientIDSize: 2})
	refused := func(id turbotunnel.ClientID, size uint16, packet byte) bool {
		t.Helper()
		p := firstPacket(uint32(packet))
		query := queryWithSize(t, append([]byte(id), append([]byte{byte(len(p))}, p...)...), size)
		return response(t, client, ch, query).Rcode() == dns.RcodeFormatError
	}

	if refused("ab", 512, 1) {
		t.Error("client with small queries refused")
	}
	start := time.Now()
	if refused("ab", uint16(maxUDPPayload), 2) {
		t.Error("full-size query refused")
	}
	time.Sleep(time.Second) // BIND takes 0.8 seconds
	if !refused("ab", 512, 3) && time.Since(start) < 3*time.Second/2 {
		t.Error("repeated query answered")
	}
	if refused("cd", 512, 4) {
		t.Error("another client refused")
	}
	var buf [100]byte
	for _, expected := range []byte{1, 2, 4} {
		if n, _, err := ttConn.ReadFrom(buf[:]); err != nil || n == 0 || buf[0] != expected {
			t.Fatalf("packet %d, %v, expected %d", buf[0], err, expected)
		}
	}
	// The resolver may have changed its mind for good.
	for refused("ab", 512, 5) {
		if time.Since(start) > 20*time.Second {
			t.Fatal("client with small queries still refused")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if d := time.Since(start); d < fullSizeTime {
		t.Errorf("query answered %v after a full-size one", d)
	}
}
