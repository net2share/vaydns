package client

import (
	"net"
	"strings"
	"testing"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

// sentTransport keeps the names of the queries.
type sentTransport struct {
	net.PacketConn
	names []string
}

func (t *sentTransport) WriteTo(p []byte, _ net.Addr) (int, error) {
	query, err := dns.MessageFromWireFormat(p)
	if err != nil {
		return 0, err
	}
	t.names = append(t.names, query.Question[0].Name.String())
	return len(p), nil
}

// Over UDP, queries with a packet are as long as they may be, and the server still reads the same packet.
func TestFilledQueries(t *testing.T) {
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	ack := make([]byte, kcp.IKCP_OVERHEAD) // as short as a confirmation
	ack[4] = kcp.IKCP_CMD_ACK
	for _, test := range []struct {
		name   string
		idSize int
		rrType uint16
		tries  bool
		other  net.PacketConn
		filled bool
	}{
		{"UDP", 4, dns.RRTypeTXT, true, nil, true},
		{"no answers missing", 4, dns.RRTypeTXT, false, nil, false},
		{"another size of the ClientID", 2, dns.RRTypeTXT, true, nil, false},
		{"another type", 4, dns.RRTypeCNAME, true, nil, false},
		{"DoH", 4, dns.RRTypeTXT, true, &HTTPPacketConn{}, false},
		{"DoT", 4, dns.RRTypeTXT, true, &TLSPacketConn{}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := &TunnelServer{ClientIDSize: test.idSize}
			tr := new(sentTransport)
			c := &DNSPacketConn{clientID: turbotunnel.NewClientID(test.idSize), domain: domain, maxQnameLen: 101, rrType: test.rrType, wireConfig: server.wireConfig(domain)}
			over := &dnsTransport{PacketConn: tr}
			over.filling.on = test.tries
			if test.other != nil {
				over.PacketConn = test.other
				if c.fills(over) {
					t.Error("fills queries")
				}
				return
			}
			for _, p := range [][]byte{nil, ack, ack} {
				if err := c.send(over, p, nil); err != nil {
					t.Fatal(err)
				}
			}
			for i, name := range tr.names {
				if isLong := len(name) >= 99 && len(name) <= 101; isLong != (test.filled && i > 0) { // the first one is a poll
					t.Errorf("query %d has a name of %d characters: %s", i, len(name), name)
				}
			}
			if test.filled && tr.names[1] == tr.names[2] {
				t.Error("the same name twice")
			}
			if test.filled {
				payload, err := base32Encoding.DecodeString(strings.ToUpper(strings.ReplaceAll(strings.TrimSuffix(tr.names[1], ".t.example.com"), ".", "")))
				if n := test.idSize; err != nil || int(payload[n]) != len(ack) || string(payload[n+1:n+1+len(ack)]) != string(ack) || int(payload[n+1+len(ack)]) != 255 {
					t.Errorf("payload %x: %v", payload, err)
				}
			}
		})
	}
}

// The answers of a transport decide for its own queries.
func TestFillingForEachTransport(t *testing.T) {
	c := &DNSPacketConn{clientID: turbotunnel.NewClientID(4), domain: dns.Name{[]byte("example"), []byte("com")}, rrType: dns.RRTypeTXT, wireConfig: turbotunnel.WireConfig{ClientIDSize: 4}}
	good, bad := &dnsTransport{PacketConn: new(sentTransport)}, &dnsTransport{PacketConn: new(sentTransport)}
	for i := range 2 * fillRound {
		for _, tr := range []*dnsTransport{good, bad} {
			if err := c.send(tr, nil, nil); err != nil {
				t.Fatal(err)
			}
		}
		good.answers.Add(1)
		if i%5 != 0 {
			bad.answers.Add(1)
		}
	}
	if good.filling.on || !bad.filling.on {
		t.Errorf("all answered: %v, four of five: %v", good.filling.on, bad.filling.on)
	}
}

// fillers still learns from filled queries which way gets answers.
func TestFillersWithFilledQueries(t *testing.T) {
	const size, capacity = 4, 60
	for _, way := range []int{0, 1} {
		for _, isFull := range []bool{false, true} { // whether there was room for a filler
			var f fillers
			f.conv.Store(7)
			length := kcp.IKCP_OVERHEAD
			if isFull {
				length = capacity - size - 1 - way
			}
			packet := make([]byte, length)
			packet[0], packet[4] = 7, kcp.IKCP_CMD_ACK
			query := append(make([]byte, size+way), byte(length))
			query = append(query, packet...)
			if n := capacity - len(query); n > 0 {
				query = append(append(query, fillMark), make([]byte, n-1)...)
			}
			if n := len(query) - size - way - 1 - length; n > 0 { // something else than what fill adds
				other := append([]byte(nil), query...)
				other[len(other)-n] = 0
				f.answered(other, capacity, false, 2, size)
				if f.without[0].Load() != 0 || f.without[1].Load() != 0 {
					t.Errorf("way %d: counts a query that is not from fill", way)
				}
			}
			f.answered(query, capacity, false, 2, size)
			expected := int32(1)
			if isFull && way == 0 {
				expected = 0
			}
			// An answer to the one way counts for the other one, see ways.
			if n := f.without[1-way].Load(); n != expected || f.without[way].Load() != 0 {
				t.Errorf("way %d, full %v: counted %d, expected %d", way, isFull, n, expected)
			}
		}
	}
}

// The client fills its queries when many answers are missing, for as long as that helps and is needed.
func TestFilling(t *testing.T) {
	var f filling
	var answers int64
	round := 0
	next := func(rounds, missing int, expected bool) { // rounds in which so many percent of the answers are missing
		t.Helper()
		for range rounds {
			round++
			for i := range fillRound {
				if i%100 >= missing {
					answers++
				}
				f.sent(answers)
			}
			if f.on != expected {
				t.Fatalf("round %d: %v, expected %v", round, f.on, expected)
			}
		}
	}
	next(10, 9, false)
	next(1, 20, false)
	next(1, 0, false)
	next(10, 60, false) // an outage
	next(1, 20, false)
	next(1, 60, false)
	next(1, 20, false)
	next(1, 20, true)
	next(fillSettle, 20, true) // it need not help at once
	next(fillCheck-fillSettle-1, 13, true)

	// The checks show that it is still needed. They come after twice as many rounds each time.
	for every := fillCheck; every < fillMost; {
		next(3, 5, false)
		next(1, 20, true)
		every = min(2*every, fillMost)
		next(fillSettle, 0, true)
		next(1, 20, true) // one is not enough to stop
		next(every-fillSettle-2, 0, true)
	}
	next(3, 0, false)
	next(1, 20, true)
	next(fillMost-1, 0, true)

	// This one shows that it is not. The next time, the first check comes soon again.
	next(fillCheck, 0, false)
	next(1, 20, false)
	next(1, 0, false)
	next(1, 20, false)
	next(1, 20, true)
	next(fillCheck-1, 0, true)
	next(1, 0, false)
	next(fillCheck, 0, false)

	// It does not help, so there is a pause, and the first check comes soon again.
	next(1, 20, false)
	next(1, 20, true)
	next(fillSettle, 20, true)
	next(1, 20, true)
	next(1, 20, false)
	next(fillPause+1, 20, false)
	next(1, 20, true)
	next(fillCheck-1, 0, true)
	next(1, 0, false)
}
