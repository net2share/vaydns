package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

var testDomain = dns.Name{[]byte("t"), []byte("test")}

// oneDomain returns the domains of a server that has only this one. The sizes are for the present
// values of maxUDPPayload and recordType.
func oneDomain(name dns.Name) *domains {
	if recordType == allTypes {
		d, err := newDomains([]dns.Name{name})
		if err != nil {
			panic(err)
		}
		return d
	}
	// This works also if there is too little room.
	space, form := &answerSpace{name, sizesBelow(name)}, formOf(recordType)
	d := new(domains)
	d.current.Store(&domainList{[]*tunnelDomain{{name, map[uint16]*answerSpace{form: space}}}, map[uint16]*answerSpace{sizeGroup(form): space}})
	return d
}

// sizesBelow returns the sizes of a server with only the present recordType.
func sizesBelow(domain dns.Name) *payloadSizes { return newPayloadSizes([]uint16{recordType}, domain) }

// emptyAnswer returns an answer without data to a question below testDomain.
func emptyAnswer() *answer {
	return &answer{space: oneDomain(testDomain).current.Load().least[sizeGroup(recordType)]}
}

// testQuery is a query with payload in a name of the full length.
func testQuery(t *testing.T, payload []byte) []byte {
	t.Helper()
	return queryWith(t, append(payload, bytes.Repeat([]byte{0xff}, 151-len(payload))...)) // no packet
}

// queryWith is a query with payload and nothing else.
func queryWith(t *testing.T, payload []byte) []byte {
	t.Helper()
	return queryOfType(t, payload, recordType)
}

func queryOfType(t *testing.T, payload []byte, qtype uint16) []byte {
	t.Helper()
	encoded := []byte(strings.ToLower(base32Encoding.EncodeToString(payload)))
	var labels [][]byte
	for len(encoded) > 0 {
		n := min(63, len(encoded))
		labels = append(labels, encoded[:n])
		encoded = encoded[n:]
	}
	name, err := dns.NewName(append(labels, testDomain...))
	if err != nil {
		t.Fatal(err)
	}
	query := &dns.Message{
		Flags:      0x0100,
		Question:   []dns.Question{{Name: name, Type: qtype, Class: dns.ClassIN}},
		Additional: []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 4096}},
	}
	buf, err := query.WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	return buf
}

func udpPair(t *testing.T) (server net.PacketConn, client net.Conn) {
	t.Helper()
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	client, err = net.Dial("udp", server.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close(); client.Close() })
	return server, client
}

// The packets in queries go to the session of their ClientID and conversation.
func TestRecvLoopTellsSessionsApart(t *testing.T) {
	server, client := udpPair(t)
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
	defer ttConn.Close()
	ch := make(chan *record, 8)
	goRun(t, server, func() {
		recvLoop(oneDomain(testDomain), server, ttConn, newRecentAnswers(), newClientPaths(nil), newShortNames(), ch, nil, &ServerStats{}, turbotunnel.WireConfig{ClientIDSize: 2})
	})
	for _, conv := range []uint32{7, 8} {
		packet := firstPacket(conv)
		if _, err := client.Write(testQuery(t, append([]byte{'a', 'b', byte(len(packet))}, packet...))); err != nil {
			t.Fatal(err)
		}
		time.AfterFunc(10*time.Second, func() { ttConn.Close() })
		p := make([]byte, 100)
		n, addr, err := ttConn.ReadFrom(p)
		if err != nil || addr != net.Addr(sessionAddr{"ab", conv}) || !bytes.Equal(p[:n], packet) {
			t.Errorf("conversation %d: got %x from %v, %v", conv, p[:n], addr, err)
		}
		if rec := <-ch; rec.ClientID != "ab" {
			t.Errorf("the response is for %v", rec.ClientID)
		}
	}
}

// recvLoop reads all queries into the same buffer. Those that wait for their answer keep nothing of it.
func TestQueriesKeepTheirBytes(t *testing.T) {
	server, client := udpPair(t)
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
	defer ttConn.Close()
	ch := make(chan *record, 8)
	goRun(t, server, func() {
		recvLoop(oneDomain(testDomain), server, ttConn, newRecentAnswers(), newClientPaths(nil), newShortNames(), ch, nil, &ServerStats{}, turbotunnel.WireConfig{ClientIDSize: 2})
	})
	var queries [][]byte
	var records []*record
	for conv := range uint32(3) {
		packet := firstPacket(conv + 7)
		packet[len(packet)-1] = byte('x' + conv)
		query := testQuery(t, append([]byte{'a', byte('b' + conv), byte(len(packet))}, packet...))
		if _, err := client.Write(query); err != nil {
			t.Fatal(err)
		}
		queries, records = append(queries, query), append(records, <-ch)
	}
	for i, rec := range records {
		sent, err := dns.MessageFromWireFormat(queries[i])
		if err != nil {
			t.Fatal(err)
		}
		if name := rec.Resp.Question[0].Name.String(); name != sent.Question[0].Name.String() || rec.ClientID != turbotunnel.ClientID([]byte{'a', byte('b' + i)}) {
			t.Errorf("query %d: %v from %q", i, name, rec.ClientID)
		}
		p := make([]byte, 100)
		if n, _, err := ttConn.ReadFrom(p); err != nil || p[n-1] != byte('x'+i) {
			t.Errorf("packet %d: %x, %v", i, p[:n], err)
		}
	}
}

// A packet that was cut for a type with more room can never go out with this one. It does not hold up those
// behind it, and does not come with a later query.
func TestSendLoopDropsTooLarge(t *testing.T) {
	serveAllTypes(t)
	const id = turbotunnel.ClientID("abcd")
	server, client := udpPair(t)
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 64, "")
	defer ttConn.Close()
	ch := make(chan *record, 8)
	defer close(ch)
	go sendLoop(server, newClientPaths(nil), ttConn, newSessionTable(time.Minute), ch)
	spaces := oneDomain(testDomain).current.Load().domains[0].spaces
	for i, qtype := range []uint16{dns.RRTypeA, dns.RRTypeAAAA, dns.RRTypeCNAME, dns.RRTypeTXT} {
		space := spaces[qtype]
		tooLarge := bytes.Repeat([]byte{'l'}, space.sizes[0]-1) // with its length, one byte more than ever fits
		small := fmt.Sprintf("packet %d", i)
		ttConn.WriteTo(tooLarge, id)
		ttConn.WriteTo([]byte(small), id)
		query, err := dns.MessageFromWireFormat(queryOfType(t, pollOf(id, i), qtype))
		if err != nil {
			t.Fatal(err)
		}
		resp, _ := responseFor(&query, testDomain)
		ch <- &record{Resp: resp, Addr: client.LocalAddr(), ClientID: id, Answer: &answer{space: space}, Size: maxUDPPayload}
		buf := make([]byte, 4096)
		client.SetReadDeadline(time.Now().Add(20 * time.Second))
		n, err := client.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		m, err := dns.MessageFromWireFormat(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		payload, err := payloadOf(&m, testDomain)
		if expected := string(rune(0)) + string(rune(len(small))) + small; err != nil || string(payload) != expected {
			t.Errorf("type %d: %.60q, %v, expected %q", qtype, payload, err, expected)
		}
	}
}

// During a handover, every other response starts with the repeated packets, the latest
// ones that fit. It still holds no more than fits, and nothing else is lost.
func TestSendLoopRepeats(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	server, client := udpPair(t)
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 64, "")
	defer ttConn.Close()
	sessions := newSessionTable(time.Minute)
	repeated := bytes.Repeat([]byte{'r'}, 90)
	sizes := sizesBelow(testDomain)
	// The oldest one would fit beside a shorter name.
	tooLarge := make([]byte, sizes[maxNameLen]-2*(2+len(repeated)))
	sessions.handovers[id] = &handover{packets: [][]byte{tooLarge, repeated, repeated}, until: time.Now().Add(time.Minute)}
	ch := make(chan *record, 8)
	defer close(ch)
	go sendLoop(server, newClientPaths(nil), ttConn, sessions, ch)

	// ask returns the packets of one response, and how long it took.
	ask := func() (packets []string, took time.Duration) {
		t.Helper()
		query, err := dns.MessageFromWireFormat(testQuery(t, []byte(id)))
		if err != nil {
			t.Fatal(err)
		}
		resp, _ := responseFor(&query, testDomain)
		start := time.Now()
		ch <- &record{Resp: resp, Addr: client.LocalAddr(), ClientID: id, Answer: emptyAnswer(), Size: maxUDPPayload}
		buf := make([]byte, 4096)
		client.SetReadDeadline(time.Now().Add(20 * time.Second))
		n, err := client.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		took = time.Since(start)
		answer, err := dns.MessageFromWireFormat(buf[:n])
		if err != nil || answer.Flags&0x0200 != 0 || n > maxUDPPayload {
			t.Fatalf("a response of %d bytes, flags %04x, %v", n, answer.Flags, err)
		}
		payload, err := dns.DecodeRDataTXT(answer.Answer[0].Data)
		if err != nil {
			t.Fatal(err)
		}
		for len(payload) > 0 {
			n := int(binary.BigEndian.Uint16(payload))
			packets = append(packets, string(payload[2:2+n]))
			payload = payload[2+n:]
		}
		return packets, took
	}

	const queued = 40
	for i := range queued {
		ttConn.WriteTo([]byte(fmt.Sprintf("%0100d", i)), id)
	}
	next := 0
	for i := 0; next < queued; i++ {
		packets, _ := ask()
		if i%2 == 0 {
			if len(packets) < 3 || packets[0] != string(repeated) || packets[1] != string(repeated) {
				t.Fatalf("response %d does not start with the repeated packets: %.5q", i, packets)
			}
			packets = packets[2:]
		}
		for _, p := range packets {
			if p != fmt.Sprintf("%0100d", next) {
				t.Fatalf("response %d: got %.120q, want packet %d", i, p, next)
			}
			next++
		}
		if len(packets) == 0 {
			t.Fatalf("response %d is empty", i)
		}
	}

	// With nothing else to send, a response with repeats does not wait.
	for range 2 {
		if packets, took := ask(); len(packets) > 0 && took > maxResponseDelay/2 {
			t.Errorf("the repeats took %v", took)
		}
	}
}
