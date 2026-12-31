package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

// sendAgain returns the responses to queries with names of these lengths, which all get the same
// segment with data. The first one is the usual one.
func sendAgain(t *testing.T, data []byte, sizes *payloadSizes, nameLens ...int) (responses [][]byte) {
	t.Helper()
	const id = turbotunnel.ClientID("ab")
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
	defer ttConn.Close()
	paths, answers := newClientPaths(nil), newRecentAnswers()
	packet := kcpSegment(1, kcp.IKCP_CMD_PUSH, 0, 0, len(data))
	copy(packet[kcp.IKCP_OVERHEAD:], data)
	for i, nameLen := range nameLens {
		ttConn.WriteTo(packet, id)
		resp, _ := responseFor(queryWithName(t, nil, nameLen), testDomain)
		answer, _ := answers.get(&answerSpace{testDomain, sizes}, []byte{byte(i)}, time.Now())
		ch := make(chan *record, 1)
		ch <- &record{Resp: resp, Addr: turbotunnel.DummyAddr{}, ClientID: id, Answer: answer, Size: maxUDPPayload}
		close(ch)
		var conn messages
		if err := sendLoop(&conn, paths, ttConn, newSessionTable(time.Minute), ch); err != nil {
			t.Fatal(err)
		}
		message, err := dns.MessageFromWireFormat(conn.sent[0])
		if err != nil || len(message.Answer) != 1 {
			t.Fatalf("%+v, %v", message, err)
		}
		if got, err := dns.DecodeRDataTXT(message.Answer[0].Data); err != nil || !bytes.Equal(got[2:], packet) {
			t.Fatalf("response %d for a packet of %d bytes has %d, %v", i, len(packet), len(got), err)
		}
		responses = append(responses, conn.sent[0])
	}
	return responses
}

// If a filter drops all messages with three certain bytes in a row, a response without them comes
// soon, wherever they are, and also when one gets lost. No response is larger than -mtu, and only
// some are larger than one with new data can be.
func TestOtherBorders(t *testing.T) {
	larger := []int{2, 4, 6, 7, 8, 10, 11, 12, 14, 15, 16, 18, 19, 20, 22, 23, 24, 26, 27, 28}
	for _, test := range []struct {
		nameLen, otherLen int
		less              int // than a full packet
		first, again      int // after how many repetitions there is one at the latest, and then another one
	}{
		{30, 30, 0, 6, 8},    // polls
		{102, 102, 0, 6, 8},  // queries with data
		{102, 30, 0, 6, 8},   // in turns
		{30, 102, 0, 6, 8},   //
		{102, 30, 34, 6, 8},  // the distance would be odd beside a query with data
		{30, 102, 34, 6, 8},  //
		{120, 120, 0, 7, 10}, // a border after every 8 bytes
		{102, 102, 300, 2, 2},
		{102, 102, 800, 1, 1},
	} {
		sizes := sizesBelow(testDomain)
		data := make([]byte, sizes[test.nameLen]-2-kcp.IKCP_OVERHEAD-test.less)
		rand.NewChaCha8([32]byte{1}).Read(data)
		for i := range data {
			data[i] |= 0x10 // for the length of a string, see TestBordersInRow
		}
		var nameLens []int
		for i := range 30 {
			nameLens = append(nameLens, []int{test.nameLen, test.otherLen}[i%2])
		}
		responses := sendAgain(t, data, sizes, nameLens...)
		for i, response := range responses {
			message, _ := dns.MessageFromWireFormat(response)
			usual := len(response) - len(message.Answer[0].Data) + len(dns.EncodeRDataTXT(make([]byte, sizes[nameLens[i]])))
			isLarger, expected := len(response) > usual, slices.Contains(larger, i)
			if len(response) > maxUDPPayload || isLarger && !expected || !isLarger && expected && test.less < 100 {
				t.Errorf("%+v: response %d has %d bytes, new data gives at most %d", test, i, len(response), usual)
			}
		}
		for at := range len(data) - 2 {
			row, last, limit := data[at:at+3], 0, test.first
			if bytes.Index(data, row) != at || bytes.LastIndex(data, row) != at {
				continue // both would have to be broken at once
			}
			for i := 1; i < len(responses); i++ {
				if !bytes.Contains(responses[i], row) {
					last, limit = i, test.again
				} else if i-last >= limit {
					t.Fatalf("%+v: the row %d, %x, was last broken in response %d, now is %d", test, at, row, last, i)
				}
			}
		}
	}
}

// A row can also have the length of the strings as its first or last byte, so that a border before
// or after the other two makes it.
func TestBordersInRow(t *testing.T) {
	sizes := sizesBelow(testDomain)
	for _, size := range []int{100, sizes[102] - 2 - kcp.IKCP_OVERHEAD} {
		data := make([]byte, size)
		rand.NewChaCha8([32]byte{2}).Read(data)
		responses := sendAgain(t, data, sizes, slices.Repeat([]int{102}, 30)...)
		for at := range len(data) - 1 {
			for _, length := range []byte{2, 6} {
				for _, row := range [][]byte{{length, data[at], data[at+1]}, {data[at], data[at+1], length}} {
					if bytes.Contains(responses[0], row) {
						continue
					}
					n := slices.IndexFunc(responses[1:], func(response []byte) bool { return !bytes.Contains(response, row) })
					if n < 0 || n > 8 {
						t.Fatalf("%d bytes: only %d responses without the row %x", size, n, row)
					}
				}
			}
		}
	}
}

// The response fits, whatever the resolver accepts and however much data there is.
func TestOtherBordersFit(t *testing.T) {
	sizes := sizesBelow(testDomain)
	for _, limit := range []int{700, 1000, 1100, maxUDPPayload, 4096} {
		for n := 300; n <= sizes[102]; n++ {
			for _, before := range []int{1, 2, 3, 4, 6, 7} {
				resp, _ := responseFor(queryWithName(t, nil, 102), testDomain)
				rec := &record{Resp: resp, Size: limit, Answer: &answer{space: &answerSpace{testDomain, sizes}, payload: make([]byte, n), before: before}}
				usual, err := rec.response(rec.Answer.payload, testDomain)
				if err != nil {
					t.Fatal(err)
				}
				buf, err := rec.otherBorders(usual)
				if most := max(min(limit, maxUDPPayload), len(usual)); err != nil || len(buf) > most {
					t.Fatalf("limit %d, %d bytes, sent %d times before: a response of %d bytes, expected at most %d, %v", limit, n, before, len(buf), most, err)
				}
			}
		}
	}
}

// byteFilter passes on the queries of a client to a server, and drops all answers with three
// certain bytes in a row, as some networks do. They are from the data of a full answer.
type byteFilter struct {
	net.Conn
	mu      *sync.Mutex
	row     *[]byte
	dropped *int
}

// rowOf returns three bytes in a row from the middle of the data of a large segment, or nil if the
// answer does not begin with one. Headers have bytes that are in every answer.
func rowOf(answer []byte) []byte {
	message, err := dns.MessageFromWireFormat(answer)
	if err != nil || len(message.Answer) == 0 {
		return nil
	}
	message.Question = []dns.Question{{Type: message.Answer[0].Type}}
	payload, err := payloadOf(&message, nil)
	least := map[uint16]uint32{dns.RRTypeTXT: 700, dns.RRTypeAAAA: 400, dns.RRTypeA: 130}[message.Answer[0].Type]
	if err != nil || len(payload) < 2+kcp.IKCP_OVERHEAD || payload[2+4] != kcp.IKCP_CMD_PUSH || binary.LittleEndian.Uint32(payload[2+20:]) < least {
		return nil
	}
	middle := message.Answer[len(message.Answer)/2].Data
	if message.Answer[0].Type == dns.RRTypeTXT {
		return bytes.Clone(payload[400:403])
	}
	row := bytes.Clone(middle[len(middle)/2-1:][:3]) // in one record
	if row[0] < 0x80 || row[2] == 0xc0 {             // a cut can make the same row again, see TestOtherCuts
		return nil
	}
	return row
}

func (f byteFilter) Read(p []byte) (int, error) {
	for {
		n, err := f.Conn.Read(p)
		f.mu.Lock()
		if *f.row == nil && err == nil {
			*f.row = rowOf(p[:n])
		}
		drop := *f.row != nil && bytes.Contains(p[:n], *f.row)
		if drop {
			*f.dropped++
		}
		f.mu.Unlock()
		if err != nil || !drop {
			return n, err
		}
	}
}

// A download goes on when a filter drops all answers with bytes that are in the data.
func TestByteFilter(t *testing.T) {
	serveAllTypes(t)
	for _, rrType := range []string{"txt", "aaaa", "a"} {
		t.Run(rrType, func(t *testing.T) {
			resolverAddr, pubkey := newEchoServer(t)
			tunnel := newClient(t, resolverAddr, pubkey)
			defer tunnel.Close()
			tunnel.TunnelServer.RecordType = rrType
			var mu sync.Mutex
			var row []byte
			var dropped int
			tunnel.Resolver.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				conn, err := new(net.Dialer).DialContext(ctx, network, address)
				return byteFilter{conn, &mu, &row, &dropped}, err
			}
			stream := connectTunnel(t, tunnel)
			defer stream.Close()
			err := roundTrip(stream, 20_000)
			mu.Lock()
			defer mu.Unlock()
			if err != nil || dropped == 0 {
				t.Errorf("%v; %d answers with %x were dropped", err, dropped, row)
			}
		})
	}
}
