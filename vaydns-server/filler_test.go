package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

// wordFilter drops all queries with a certain word in their names, in capital or small letters,
// as some networks do.
type wordFilter struct {
	find func(query int, letters string) string // for the word, which is empty at first

	mu      sync.Mutex
	queries int
	packets int // the queries with a packet, not only polls
	word    string
	dropped int
}

func (f *wordFilter) drops(query []byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries++
	var letters string
	for name := query[12:]; name[0] > 0; name = name[1+name[0]:] {
		letters += strings.ToLower(string(name[1 : 1+name[0]]))
	}
	if len(letters) > 50 { // with the domain; a poll has about 25
		f.packets++
	}
	if f.word == "" {
		f.word = f.find(f.queries, letters)
	}
	if f.word == "" || !strings.Contains(letters, f.word) {
		return false
	}
	f.dropped++
	return true
}

type filteredQueries struct {
	net.Conn
	filter *wordFilter
}

func (c filteredQueries) Write(p []byte) (int, error) {
	if c.filter.drops(p) {
		return len(p), nil
	}
	return c.Conn.Write(p)
}

// newFilteredClient returns a client whose queries go through filter.
func newFilteredClient(t *testing.T, resolverAddr, pubkey string, filter *wordFilter) *client.Tunnel {
	t.Helper()
	tunnel := newClient(t, resolverAddr, pubkey)
	t.Cleanup(func() { tunnel.Close() })
	tunnel.Resolver.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := new(net.Dialer).DialContext(ctx, network, address)
		return filteredQueries{conn, filter}, err
	}
	return tunnel
}

// at returns a function that finds a word at this place in the first packet without a filler. With
// less than six letters, it would now and then be in a packet with a filler as well.
func at(idSize, from, to int) func(int, string) string {
	return func(_ int, letters string) string {
		start, err := base32Encoding.DecodeString(strings.ToUpper(letters[:16]))
		if err != nil || start[idSize] == 0 {
			return ""
		}
		return letters[from:to]
	}
}

// A tunnel works when a filter drops all queries whose names have a word that is in the data of a
// full packet, or in what all packets of the session have in common.
func TestWordFilter(t *testing.T) {
	const fullPacket = 80 // letters, at least
	for name, test := range map[string]struct {
		idSize int
		find   func(query int, letters string) string
		most   float64 // the part of the queries that may get lost; half would without a decision
	}{
		"data": {4, func(query int, letters string) string {
			if query < 20 || len(letters) < fullPacket || strings.Contains(letters[70:76], "aa") { // as in headers
				return ""
			}
			return letters[70:76]
		}, 0.1},
		// The number of the conversation is in all packets, and with the command only in those with data.
		"conversation, 4 bytes":             {4, at(4, 8, 14), 0.3},
		"conversation, 2 bytes":             {2, at(2, 5, 11), 0.3},
		"conversation and command, 4 bytes": {4, at(4, 9, 16), 0.3},
		"conversation and command, 2 bytes": {2, at(2, 6, 13), 0.3},
	} {
		t.Run(name, func(t *testing.T) {
			resolverAddr, pubkey := newEchoServer(t)
			filter := wordFilter{find: test.find}
			tunnel := newFilteredClient(t, resolverAddr, pubkey, &filter)
			tunnel.TunnelServer.ClientIDSize = test.idSize
			stream := connectTunnel(t, tunnel)
			defer stream.Close()
			err := roundTrip(stream, 5000)
			filter.mu.Lock()
			defer filter.mu.Unlock()
			if share := float64(filter.dropped) / float64(filter.queries); err != nil || filter.dropped == 0 || share > test.most {
				t.Errorf("%v; %d of %d queries had the word %q", err, filter.dropped, filter.queries, filter.word)
			}
		})
	}
}

// The same for a session that only downloads: most of its packets have no data.
func TestWordFilterDownload(t *testing.T) {
	const size = 300_000
	resolverAddr, pubkey := newServer(t, func(conn net.Conn) { conn.Write(make([]byte, size)) })
	filter := wordFilter{find: at(4, 8, 14)}
	tunnel := newFilteredClient(t, resolverAddr, pubkey, &filter)
	tunnel.TunnelServer.ClientIDSize = 4
	stream := connectTunnel(t, tunnel)
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(40 * time.Second))
	_, err := io.ReadFull(stream, make([]byte, size))
	filter.mu.Lock()
	defer filter.mu.Unlock()
	// Packets with two acknowledgements have no room for a filler.
	if share := float64(filter.dropped) / float64(filter.packets); err != nil || filter.dropped == 0 || share > 0.75 {
		t.Errorf("%v; %d of %d packets had the word %q", err, filter.dropped, filter.packets, filter.word)
	}
}

// Full packets with data leave room for a filler, however the client connects.
func TestClientLeavesRoom(t *testing.T) {
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	const idSize = 4
	capacity := client.DNSNameCapacity(domain, client.DefaultMaxQnameLen, 0)
	for name, connect := range map[string]func(*testing.T, *client.Tunnel) net.Conn{
		"steps": connectTunnel,
		"Dial": func(t *testing.T, tunnel *client.Tunnel) net.Conn {
			conn, err := tunnel.Dial(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			return conn
		},
	} {
		resolverAddr, pubkey := newEchoServer(t)
		full, noRoom, largest := 0, 0, 0
		filter := wordFilter{find: func(_ int, letters string) string {
			query, err := base32Encoding.DecodeString(strings.ToUpper(strings.TrimSuffix(letters, "texamplecom")))
			if err != nil || len(query) < idSize+2+kcp.IKCP_OVERHEAD {
				return ""
			}
			largest = max(largest, len(query))
			p, hasFiller := query[idSize:], query[idSize] == 0
			if hasFiller {
				p = p[1:]
			}
			if p[1+4] == kcp.IKCP_CMD_PUSH && len(p)-1 >= capacity-idSize-2 {
				full++
				if len(query) == capacity && !hasFiller {
					noRoom++
				}
			}
			return ""
		}}
		tunnel := newFilteredClient(t, resolverAddr, pubkey, &filter)
		tunnel.TunnelServer.ClientIDSize = idSize
		stream := connect(t, tunnel)
		if err := roundTrip(stream, 3000); err != nil {
			t.Fatal(err)
		}
		stream.Close()
		filter.mu.Lock()
		if full < 100 || noRoom > 0 || largest != capacity {
			t.Errorf("%s: %d of %d full packets have no room; the largest query has %d of %d bytes", name, noRoom, full, largest, capacity)
		}
		filter.mu.Unlock()
	}
}

// The packets of the server leave room for a filler in answers whose data is in letters, both
// before and after it knows how long the client's names are.
func TestServerLeavesRoom(t *testing.T) {
	saved := recordType
	recordType = dns.RRTypeCNAME
	t.Cleanup(func() { recordType = saved }) // after the end of the server
	const size = 5000
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	most := maxPayload(recordType, 0, 0, domain)
	resolverAddr, pubkey := newServer(t, func(conn net.Conn) { conn.Write(make([]byte, size)) })
	// With the longest names, the handshake of the client is not a full packet. So the server does not
	// know how long its names are.
	for _, maxQnameLen := range []int{client.DefaultMaxQnameLen, 253} {
		tunnel := newClient(t, resolverAddr, pubkey)
		defer tunnel.Close()
		tunnel.TunnelServer.MaxQnameLen, tunnel.TunnelServer.RecordType = maxQnameLen, "cname"
		var mu sync.Mutex
		var largest int
		tunnel.Resolver.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := new(net.Dialer).DialContext(ctx, network, address)
			return readConn{conn, func(answer []byte) {
				message, err := dns.MessageFromWireFormat(answer)
				if err != nil || len(message.Answer) == 0 {
					return
				}
				payload, err := dns.DecodeRDataCNAME(message.Answer[0].Data, domain)
				if err != nil || len(payload) < 2 {
					return
				}
				mu.Lock()
				defer mu.Unlock()
				largest = max(largest, 2+int(binary.BigEndian.Uint16(payload)))
			}}, err
		}
		stream := connectTunnel(t, tunnel)
		stream.SetDeadline(time.Now().Add(40 * time.Second))
		if _, err := io.ReadFull(stream, make([]byte, size)); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		if largest != most-fillerLen {
			t.Errorf("names of %d octets: the largest packet needs %d bytes, expected %d of %d", maxQnameLen, largest, most-fillerLen, most)
		}
		mu.Unlock()
	}
}

// readConn calls read with all that it gets.
type readConn struct {
	net.Conn
	read func([]byte)
}

func (c readConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err == nil {
		c.read(p[:n])
	}
	return n, err
}

// The segment that was sent most often decides about the filler.
func TestSentBefore(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	paths := newClientPaths(nil)
	payload := func(numbers ...uint32) (p []byte) {
		for _, number := range numbers {
			packet := kcpSegment(1, kcp.IKCP_CMD_PUSH, number, 0, 10)
			p = append(binary.BigEndian.AppendUint16(p, uint16(len(packet))), packet...)
		}
		return p
	}
	for i, test := range []struct {
		numbers  []uint32
		expected int
	}{
		{nil, 0}, {[]uint32{0, 1, 2}, 0}, {[]uint32{0}, 1}, {[]uint32{0, 3}, 2}, {[]uint32{1}, 1}, {[]uint32{0, 1, 2}, 3}, {[]uint32{2, 0}, 4}, {[]uint32{4}, 0},
	} {
		if got := paths.sent(id, payload(test.numbers...), time.Now()); got != test.expected {
			t.Errorf("payload %d: sent %d times before, expected %d", i, got, test.expected)
		}
	}
}

// When data is sent again, every second answer whose data is in letters has other ones, and with A and AAAA, the
// data is cut at other places in some answers. A full packet has room for that.
func TestRepeatedAnswers(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	defer func(saved uint16) { recordType = saved }(recordType)
	for _, test := range recordTypes {
		var err error
		if recordType, err = dns.ParseRecordType(test.name); err != nil {
			t.Fatal(err)
		}
		ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
		defer ttConn.Close()
		paths, answers, sizes := newClientPaths(nil), newRecentAnswers(), sizesBelow(testDomain)
		var before []byte
		for i, number := range []uint32{0, 0, 0, 1, 0, 256, 256} {
			fillers := map[uint16][]int{dns.RRTypeA: {0, 0, 1, 0, 0, 0, 0}, dns.RRTypeAAAA: {0, 0, 1, 0, 0, 0, 0}}[recordType]
			if nameBased(recordType) {
				fillers = []int{0, 1, 0, 0, 1, 0, 1}
			}
			packet := kcpSegment(1, kcp.IKCP_CMD_PUSH, number, 0, min(sizes.mtu(105)-roomForFiller(recordType), 140)-kcp.IKCP_OVERHEAD)
			rand.NewChaCha8([32]byte{byte(number)}).Read(packet[kcp.IKCP_OVERHEAD:])
			ttConn.WriteTo(packet, id)
			question := dns.Question{Name: queryWithName(t, nil, 105).Question[0].Name, Type: recordType, Class: dns.ClassIN}
			answer, _ := answers.get(&answerSpace{testDomain, sizes}, []byte{byte(i)}, time.Now())
			ch := make(chan *record, 1)
			ch <- &record{Resp: &dns.Message{Flags: 0x8400, Question: []dns.Question{question}}, Addr: turbotunnel.DummyAddr{}, ClientID: id, Answer: answer, Size: maxUDPPayload}
			close(ch)
			var conn messages
			if err := sendLoop(&conn, paths, ttConn, newSessionTable(time.Minute), ch); err != nil {
				t.Fatal(err)
			}
			if len(conn.sent) != 1 {
				t.Fatalf("%s: %d responses", test.name, len(conn.sent))
			}
			response, err := dns.MessageFromWireFormat(conn.sent[0])
			if err != nil {
				t.Fatal(err)
			}
			expected := append(binary.BigEndian.AppendUint16(nil, uint16(len(packet))), packet...)
			if fillers != nil {
				expected = append(make([]byte, 2*fillers[i]), expected...)
			}
			if got, err := test.decode(response.Answer); err != nil || !bytes.Equal(got, expected) {
				t.Errorf("%s: response %d has %x, expected %x, %v", test.name, i, got, expected, err)
			}
			if data := response.Answer[0].Data; i == 1 && nameBased(recordType) {
				same := 0
				for j := 40; j < min(len(data), len(before))-len(testDomain.WireFormat())-4; j++ {
					if bytes.Equal(data[j:j+4], before[j:j+4]) && string(data[j:j+4]) != "aaaa" {
						same++
					}
				}
				if same > 0 {
					t.Errorf("%s: a word is at the same place in both answers", test.name)
				}
			} else {
				before = data
			}
		}
	}
}

// cutsTest sends the same packets again and again in answers with A or AAAA.
type cutsTest struct {
	t       *testing.T
	ttConn  *turbotunnel.QueuePacketConn
	paths   *clientPaths
	answers *recentAnswers
	sizes   *payloadSizes
	asked   byte
}

func newCutsTest(t *testing.T, rrType uint16, mtu int) *cutsTest {
	savedType, savedSize := recordType, maxUDPPayload
	t.Cleanup(func() { recordType, maxUDPPayload = savedType, savedSize })
	recordType, maxUDPPayload = rrType, mtu
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
	t.Cleanup(func() { ttConn.Close() })
	return &cutsTest{t, ttConn, newClientPaths(nil), newRecentAnswers(), sizesBelow(testDomain), 0}
}

// packets returns the packets in an answer as they are in it, without the fillers, and how many of these there are.
func (c *cutsTest) packets(response []byte) (packets []byte, fillers int) {
	c.t.Helper()
	message, err := dns.MessageFromWireFormat(response)
	if err != nil || len(message.Answer) == 0 || message.Flags&0x0200 != 0 {
		return nil, 0
	}
	if packets, err = payloadOf(&message, testDomain); err != nil {
		c.t.Fatal(err)
	}
	for len(packets) >= 2 && packets[0] == 0 && packets[1] == 0 {
		packets, fillers = packets[2:], fillers+1
	}
	return packets, fillers
}

// send returns the responses to one question that comes at the same time from resolvers which accept these sizes, and then once more from
// one that accepts copySize, if that is not 0. The answer gets these packets.
func (c *cutsTest) send(nameLen int, packets [][]byte, copySize int, sizes ...int) (responses [][]byte) {
	c.t.Helper()
	const id = turbotunnel.ClientID("ab")
	for _, p := range packets {
		c.ttConn.WriteTo(p, id)
	}
	question := dns.Question{Name: queryWithName(c.t, nil, nameLen).Question[0].Name, Type: recordType, Class: dns.ClassIN}
	answer, _ := c.answers.get(&answerSpace{testDomain, c.sizes}, []byte{c.asked}, time.Now())
	c.asked++
	newRecord := func(size int) *record {
		resp := &dns.Message{Flags: 0x8400, Question: []dns.Question{question}, Additional: []dns.RR{{Type: dns.RRTypeOPT, Class: 4096}}} // see responseFor
		return &record{Resp: resp, Addr: turbotunnel.DummyAddr{}, ClientID: id, Answer: answer, Size: size}
	}
	send := func(sizes ...int) {
		ch := make(chan *record, len(sizes))
		for _, size := range sizes {
			ch <- newRecord(size)
		}
		close(ch)
		var conn messages
		if err := sendLoop(&conn, c.paths, c.ttConn, newSessionTable(time.Minute), ch); err != nil {
			c.t.Fatal(err)
		}
		responses = append(responses, conn.sent...)
	}
	send(sizes...)
	if copySize > 0 {
		send(copySize)
	}
	return responses
}

func randomSegment(size int) []byte {
	data := make([]byte, size)
	rand.NewChaCha8([32]byte{1}).Read(data)
	return append(kcpSegment(1, kcp.IKCP_CMD_PUSH, 0, 0, size)[:kcp.IKCP_OVERHEAD], data...)
}

// A row of three bytes that a filter drops is in one record with A and AAAA only for some repetitions, wherever it is. These answers
// have at most one record more than the first one, and only every second one does, or later three of four. Only few rows can also be made by a cut: those that
// end like the name before the next record begins, and those that begin with the number of a record.
func TestOtherCuts(t *testing.T) {
	for _, test := range []struct {
		rrType            uint16
		mtu               int
		longest, repeated int // names of the client, and those of the queries that get the data again
		attempts          int // after so many, each row was broken; 0 if there is no room for more than the first answer
	}{
		{dns.RRTypeA, 1232, 105, 105, 4},
		{dns.RRTypeA, 1232, 105, 38, 4},
		{dns.RRTypeAAAA, 1232, 105, 105, 11},
		{dns.RRTypeAAAA, 1232, 227, 227, 11},
		{dns.RRTypeAAAA, 512, 105, 38, 11}, // polls have shorter names
		{dns.RRTypeAAAA, 512, 105, 105, 0},
		{dns.RRTypeAAAA, 1232, 255, 255, 0},
		{dns.RRTypeAAAA, 4096, 105, 105, 0}, // there can be 100 records at most
		{dns.RRTypeA, 1900, 105, 38, 0},
	} {
		c := newCutsTest(t, test.rrType, test.mtu)
		packet := randomSegment(c.sizes.mtu(test.longest) - kcp.IKCP_OVERHEAD)
		data := packet[kcp.IKCP_OVERHEAD:]
		size := map[uint16]int{dns.RRTypeA: 4, dns.RRTypeAAAA: 16}[test.rrType] // of the data in a record
		first := c.send(test.longest, [][]byte{packet}, 0, test.mtu)[0]
		var responses [][]byte
		for i := range 43 {
			response := c.send(test.repeated, [][]byte{packet}, 0, test.mtu)[0]
			got, fillers := c.packets(response)
			if !bytes.Equal(got[2:], packet) {
				t.Fatalf("%+v: repetition %d has %x", test, i+1, got)
			}
			usual := len(first) - test.longest + test.repeated
			expected := append([]int{0, 1, 0, 2, 0, 3, 4, 5, 0, 6, 7, 1, 0, 2, 3, 4, 0, 5, 6, 7, 0, 1}, slices.Repeat([]int{-1}, 43)...)[i]
			if test.attempts == 0 {
				expected = 0
			} else if test.rrType == dns.RRTypeA {
				expected = min(expected, 1)
			}
			isLarger := len(response) == usual+12+size
			if len(response) > test.mtu || len(response) != usual && !isLarger || isLarger != (fillers > 0) || expected >= 0 && fillers != expected {
				t.Errorf("%+v: repetition %d has %d bytes and %d fillers, expected %d, the first answer has %d bytes", test, i+1, len(response), fillers, expected, usual)
			}
			responses = append(responses, response)
		}
		if test.attempts == 0 {
			continue
		}
		rows := 0
		for at := range len(data) - 2 {
			row, last := data[at:at+3], -1
			number := append([]byte{0, byte(size)}, row...) // after the length of a record
			if bytes.LastIndex(data, row) != at || row[2] == 0xc0 || slices.ContainsFunc(responses, func(r []byte) bool { return bytes.Contains(r, number) }) {
				continue
			}
			rows++
			for i, response := range responses {
				if !bytes.Contains(response, row) {
					last = i
				} else if i-last >= test.attempts {
					t.Fatalf("%+v: the row %x at %d is in %d answers one after the other", test, row, at, i-last)
				}
			}
		}
		if most := len(data) - 2; rows < most*9/10 {
			t.Errorf("%+v: only %d of %d rows count", test, rows, most)
		}
	}
}

// Whatever a resolver accepts, it gets the packets of an answer again with A and AAAA if it got them the first time, and is not told to
// ask over TCP only because of the fillers. That is also so if another one with more room asks at the same time, and for a copy later. No
// answer is larger than -mtu, also over TCP.
func TestOtherCutsFit(t *testing.T) {
	const tcp = math.MaxUint16
	for _, rrType := range []uint16{dns.RRTypeA, dns.RRTypeAAAA} {
		plain, larger := 0, 0
		fit := func(mtu, nameLen, step int, sizes ...int) {
			for length := kcp.IKCP_OVERHEAD + 1; length <= 491; length += step {
				for _, several := range []bool{false, true} {
					for _, copySize := range []int{0, 512, 700, 1060, 1232} {
						c := newCutsTest(t, rrType, mtu)
						packets := [][]byte{randomSegment(length - kcp.IKCP_OVERHEAD)}
						if several {
							packets = append(packets, kcpSegment(1, kcp.IKCP_CMD_ACK, 0, 0, 0), kcpSegment(1, kcp.IKCP_CMD_ACK, 1, 0, 0))
						}
						if length > c.sizes.mtu(nameLen) || several && length+2*(2+kcp.IKCP_OVERHEAD) > c.sizes.mtu(nameLen) {
							break
						}
						first := c.send(nameLen, packets, copySize, sizes...)
						for i := range 4 {
							for j, response := range c.send(nameLen, packets, copySize, sizes...) {
								accepted := append(slices.Clone(sizes), copySize)[j]
								before, _ := c.packets(first[j])
								got, fillers := c.packets(response)
								// With several packets, those that had no room the first time can take the place of others.
								isSame := bytes.Equal(got, before) || several && len(got) > 0
								if !isSame || len(response) > min(accepted, mtu) {
									t.Fatalf("type %d, a packet of %d bytes (several: %v), resolvers for %v, a copy for %d: repetition %d for %d has %d bytes and %x, the first one %x", rrType, length, several, sizes, copySize, i+1, accepted, len(response), got, before)
								}
								if fillers > 0 {
									larger++
								} else if len(got) > 0 {
									plain++
								}
							}
						}
					}
				}
			}
		}
		for _, sizes := range [][]int{{512}, {700}, {1000}, {1060}, {1232}, {tcp}, {1232, 512}, {1232, 700}, {700, 1232}, {1232, 1060}, {1060, tcp}} {
			fit(1232, 105, 13, sizes...)
		}
		fit(1232, 255, 5, tcp)
		if rrType == dns.RRTypeAAAA {
			fit(512, 105, 5, tcp)
		}
		if plain < 1000 || larger < 1000 {
			t.Errorf("type %d: %d answers without fillers, %d with some", rrType, plain, larger)
		}
	}
}

// If there is no room for a filler, the data is sent as it is, also over TCP, where a response may be
// of any size but a name may not.
func TestNoRoomForFiller(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	defer func(saved uint16) { recordType = saved }(recordType)
	recordType = dns.RRTypeCNAME
	sizes := sizesBelow(testDomain)
	for _, size := range []int{maxUDPPayload, math.MaxUint16} {
		for less := range fillerLen + 1 {
			ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
			defer ttConn.Close()
			paths, answers := newClientPaths(nil), newRecentAnswers()
			packet := kcpSegment(1, kcp.IKCP_CMD_PUSH, 0, 0, sizes.mtu(105)-less-kcp.IKCP_OVERHEAD)
			for i := range 2 {
				ttConn.WriteTo(packet, id)
				question := dns.Question{Name: queryWithName(t, nil, 105).Question[0].Name, Type: recordType, Class: dns.ClassIN}
				answer, _ := answers.get(&answerSpace{testDomain, sizes}, []byte{byte(i)}, time.Now())
				ch := make(chan *record, 1)
				ch <- &record{Resp: &dns.Message{Flags: 0x8400, Question: []dns.Question{question}}, Addr: turbotunnel.DummyAddr{}, ClientID: id, Answer: answer, Size: size}
				close(ch)
				var conn messages
				if err := sendLoop(&conn, paths, ttConn, newSessionTable(time.Minute), ch); err != nil {
					t.Fatal(err)
				}
				if len(conn.sent) != 1 {
					t.Fatalf("%d bytes less than there is room for: %d responses", less, len(conn.sent))
				}
				response, err := dns.MessageFromWireFormat(conn.sent[0])
				if err != nil || len(response.Answer) != 1 {
					t.Fatalf("%+v, %v", response, err)
				}
				got, err := dns.DecodeRDataCNAME(response.Answer[0].Data, testDomain)
				hasFiller := i == 1 && less == fillerLen
				if err != nil || !bytes.HasSuffix(got, packet) || (len(got) == fillerLen+2+len(packet)) != hasFiller {
					t.Errorf("%d bytes less than there is room for, try %d: %d bytes for a packet of %d, %v", less, i, len(got), len(packet), err)
				}
			}
		}
	}
}
