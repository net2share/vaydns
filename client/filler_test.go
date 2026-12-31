package client

import (
	"bytes"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/line"
	"github.com/net2share/vaydns/turbotunnel"
)

// otherSession returns a packet of another conversation than kcpSegment.
func otherSession(number uint32) []byte {
	p := kcpSegment(kcp.IKCP_CMD_PUSH, 0, number, 0, "data")
	p[0] = 2
	return p
}

// Every second new packet has a filler, and so has every second one without data. Each repetition is
// different from the try before.
func TestFillers(t *testing.T) {
	const push, ack = kcp.IKCP_CMD_PUSH, kcp.IKCP_CMD_ACK
	data := func(number uint32) []byte { return kcpSegment(push, 0, number, 0, "data") }
	type step struct {
		p      []byte
		filler bool
	}
	for name, steps := range map[string][]step{
		"new data":        {{data(0), false}, {data(1), true}, {data(2), false}, {data(3), true}},
		"repeated":        {{data(0), false}, {data(0), true}, {data(0), false}, {data(0), true}},
		"several at once": {{data(0), false}, {data(1), true}, {data(0), true}, {data(1), false}, {data(0), false}, {data(2), false}, {data(1), true}, {data(2), true}},
		"no data":         {{kcpSegment(ack, 0, 3, 0, ""), false}, {data(5), true}, {nil, false}, {kcpSegment(ack, 0, 3, 0, ""), true}, {nil, false}, {kcpSegment(kcp.IKCP_CMD_WASK, 0, 1, 0, ""), false}, {kcpSegment(kcp.IKCP_CMD_WINS, 0, 1, 0, ""), true}},
		"two segments":    {{data(0), false}, {slices.Concat(kcpSegment(ack, 0, 0, 0, ""), data(1)), true}, {slices.Concat(data(1), data(2)), false}, {data(1), true}, {data(2), true}},
		"next session":    {{data(7), true}, {otherSession(0), false}, {otherSession(0), true}, {otherSession(1), true}},
		"same place":      {{data(1), true}, {data(1), false}, {data(256), false}, {data(256), true}, {data(257), true}},
		"highest numbers": {{data(math.MaxInt32), true}, {data(math.MaxUint32), true}, {data(0), false}, {data(math.MaxUint32), false}, {data(0), true}},
		"cut off":         {{data(0), false}, {data(0)[:kcp.IKCP_OVERHEAD-1], false}, {data(0)[:kcp.IKCP_OVERHEAD], true}, {data(0)[:kcp.IKCP_OVERHEAD+1], false}},
	} {
		var fillers fillers
		for i, step := range steps {
			if got := fillers.use(step.p); got != step.filler {
				t.Errorf("%s: packet %d: %v", name, i, got)
			}
		}
	}
}

// queryOf returns what a client with this ID sends for a packet, with or without a filler.
func queryOf(t *testing.T, id turbotunnel.ClientID, isDnstt bool, p []byte, filler bool) []byte {
	t.Helper()
	c := &DNSPacketConn{clientID: id, wireConfig: turbotunnel.WireConfig{ClientIDSize: id.Len(), Compat: isDnstt}, domain: dns.Name{[]byte("t")}, filler: filler}
	var sent sentQuery
	if err := c.send(&sent, p, nil); err != nil {
		t.Fatal(err)
	}
	message, err := dns.MessageFromWireFormat(sent.message)
	if err != nil {
		t.Fatal(err)
	}
	labels, _ := message.Question[0].Name.TrimSuffix(c.domain)
	query, err := base32Encoding.DecodeString(strings.ToUpper(string(bytes.Join(labels, nil))))
	if err != nil {
		t.Fatal(err)
	}
	return query
}

// As long as only one way gets answers, nearly everything goes that way, also packets without data.
func TestOnlyWay(t *testing.T) {
	const id = turbotunnel.ClientID("abcd")
	type answers map[bool]bool // whether queries without and with a filler get one
	for name, test := range map[string]struct {
		phases   []answers // each for 128 packets
		repeats  bool      // whether KCP repeats everything, also what has an answer
		expected []int     // how many of the last 64 new packets of each phase have a filler
	}{
		"both":                 {[]answers{{false: true, true: true}}, false, []int{32}},
		"only with a filler":   {[]answers{{true: true}}, false, []int{63}},
		"only without":         {[]answers{{false: true}}, false, []int{1}},
		"with useless repeats": {[]answers{{true: true}}, true, []int{63}},
		"none":                 {[]answers{{}}, false, []int{32}},
		"it changes":           {[]answers{{false: true, true: true}, {true: true}, {false: true, true: true}, {false: true}}, false, []int{32, 63, 32, 1}},
	} {
		for _, cmd := range []byte{kcp.IKCP_CMD_PUSH, kcp.IKCP_CMD_ACK, kcp.IKCP_CMD_WASK} {
			var f fillers
			number := uint32(0)
			for i, answers := range test.phases {
				with := 0
				for range 128 {
					p := kcpSegment(cmd, 0, number, 0, "")
					both := make(map[bool]bool)
					for try, answered := 0, false; try < 5 && (!answered || test.repeats); try++ {
						filler := f.use(p)
						both[filler] = true
						if try == 0 && number%128 >= 64 && filler {
							with++
						}
						if answers[filler] {
							f.answered(queryOf(t, id, false, p, filler), 100, false, 4)
							answered = true
						}
						if cmd != kcp.IKCP_CMD_PUSH {
							break // KCP does not repeat these
						}
					}
					if cmd == kcp.IKCP_CMD_PUSH && (len(answers) == 0 || test.repeats) && len(both) != 2 {
						t.Errorf("%s: packet %d goes only one way", name, number)
					}
					number++
				}
				if with != test.expected[i] {
					t.Errorf("%s, command %d, phase %d: %d of 64 packets have a filler, expected %d", name, cmd, i, with, test.expected[i])
				}
			}
			f.use(otherSession(0))
			if f.use(otherSession(1)) == f.use(otherSession(2)) {
				t.Errorf("%s: the next session does not begin with both", name)
			}
		}
	}
}

// If only packets with data do not get through without a filler, all others still take turns.
func TestFillersForEachKind(t *testing.T) {
	const id = "abcd"
	var f fillers
	with := make(map[uint8]int)
	for number := range uint32(128) {
		for _, cmd := range []uint8{kcp.IKCP_CMD_PUSH, kcp.IKCP_CMD_ACK} {
			p := kcpSegment(cmd, 0, number, 0, "")
			filler := f.use(p)
			if filler || cmd == kcp.IKCP_CMD_ACK {
				f.answered(queryOf(t, id, false, p, filler), 100, false, 4)
			}
			if number >= 64 && filler {
				with[cmd]++
			}
		}
	}
	if with[kcp.IKCP_CMD_PUSH] != 63 || with[kcp.IKCP_CMD_ACK] != 32 {
		t.Errorf("%d of 64 packets with data have a filler and %d of 64 others, expected 63 and 32", with[kcp.IKCP_CMD_PUSH], with[kcp.IKCP_CMD_ACK])
	}
}

// A query shows whether there was a filler, for every size of the ClientID. Only packets of this
// session count, whatever is in them, and only those that had room for a filler.
func TestAnswered(t *testing.T) {
	const push, ack = kcp.IKCP_CMD_PUSH, kcp.IKCP_CMD_ACK
	data := kcpSegment(push, 0, 0, 0, "data")
	for _, test := range []struct {
		id      turbotunnel.ClientID
		isDnstt bool
		sizes   []int
		p       []byte
		counts  bool
		data    bool
	}{
		{"abcd", false, []int{4}, data, true, true},
		{"abc\x00", false, []int{4}, data, true, true},
		{"abcd", false, []int{4, 2}, data, true, true},
		{"ab", false, []int{4, 2}, data, true, true},
		{"abc", false, []int{3}, data, true, true},
		{"abcdefgh", true, []int{8}, data, true, true},
		{"abcd", false, []int{4}, append(slices.Clone(data), kcpSegment(push, 0, 1, 0, "more")...), true, true},
		{"abcd", false, []int{4}, append(kcpSegment(ack, 0, 0, 0, ""), data...), true, true},
		{"abcd", false, []int{4}, kcpSegment(ack, 0, 0, 0, ""), true, false},
		{"abcd", false, []int{4}, kcpSegment(kcp.IKCP_CMD_WASK, 0, 0, 0, ""), true, false},
		{"abcdefgh", true, []int{8}, kcpSegment(ack, 0, 0, 0, ""), true, false},
		{"abcd", false, []int{4}, otherSession(0), false, true},
		{"abcd", false, []int{4}, nil, false, false},
		{"abcdefgh", true, []int{8}, nil, false, false},
	} {
		for way, filler := range []bool{false, true} {
			query := queryOf(t, test.id, test.isDnstt, test.p, filler)
			for _, capacity := range []int{len(query), len(query) + 1} {
				var f fillers
				f.use(data)
				for i := range 2 {
					f.withData[i].Store(5)
					f.without[i].Store(5)
				}
				ways, other := &f.withData, &f.without
				if !test.data {
					ways, other = other, ways
				}
				f.answered(query, capacity, test.isDnstt, test.sizes...)
				expected := [2]int32{5, 5}
				if test.counts && (filler || test.isDnstt || capacity > len(query)) {
					expected[way], expected[1-way] = 0, 6
				}
				if got := [2]int32{ways[0].Load(), ways[1].Load()}; got != expected || other[0].Load() != 5 || other[1].Load() != 5 {
					t.Errorf("%+v, filler %v, capacity %d for %d bytes: %v, expected %v", test, filler, capacity, len(query), got, expected)
				}
			}
			var f fillers
			f.use(data)
			for n := range query { // from anybody
				f.answered(query[:n], 100, test.isDnstt, test.sizes...)
			}
			if f.withData[0].Load()+f.withData[1].Load()+f.without[0].Load()+f.without[1].Load() != 0 {
				t.Errorf("%+v, filler %v: a part of the query counts", test, filler)
			}
		}
	}
}

// The client counts only answers of the tunnel server.
func TestAnsweredByServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resolver, tr := openRecorded(TunnelServer{})
		conn := tr.dnsPacketConn
		defer close(resolver.answers)
		defer conn.Close()
		conn.search.start(1)
		conn.search.both = true
		conn.WriteTo(kcpSegment(kcp.IKCP_CMD_PUSH, 0, 0, 0, "data"), tr.remoteAddr)
		synctest.Wait()
		if len(resolver.queries) != 2 { // one for each size of the ClientID
			t.Fatalf("%d queries", len(resolver.queries))
		}
		question := resolver.queries[0].Question
		other := resolver.queries[1].Question
		txt := dns.RR{Name: question[0].Name, Type: dns.RRTypeTXT, Class: dns.ClassIN, Data: dns.EncodeRDataTXT(nil)}
		for i, resp := range []*dns.Message{
			{Flags: 0x8183, Question: question},
			{Flags: 0x8180, Question: question},
			{Flags: 0x8380, Question: question},
			{Flags: 0x8180, Question: question, Answer: []dns.RR{{Name: question[0].Name, Type: dns.RRTypeA, Class: dns.ClassIN, Data: []byte{10, 10, 34, 34}}}},
			{Flags: 0x8180, Question: question, Answer: []dns.RR{txt}},
			{Flags: 0x8180, Answer: []dns.RR{txt}}, // without a question
			{Flags: 0x8180, Question: other, Answer: []dns.RR{txt}},
			{Flags: 0x8180, Question: []dns.Question{{Name: dns.Name{[]byte("not-base32"), []byte("t"), []byte("example")}}}, Answer: []dns.RR{txt}},
			{Flags: 0x8180, Question: []dns.Question{{Name: dns.Name{[]byte("other")}}}, Answer: []dns.RR{txt}},
		} {
			answer, err := resp.WireFormat()
			if err != nil {
				t.Fatal(err)
			}
			resolver.answers <- answer
			synctest.Wait()
			if got, expected := int(conn.fillers.withData[1].Load()), min(max(i-3, 0), 3); got != expected {
				t.Errorf("%d answers count after answer %d, expected %d", got, i, expected)
			}
		}
	})
}

// With a filler, the same data has other letters everywhere behind the ClientID, and the name
// stays within the limits. A full packet has room for it, except if there is only little data.
func TestFillerLetters(t *testing.T) {
	for _, test := range []struct {
		domain                    string
		maxQnameLen, maxNumLabels int
		wireConfig                turbotunnel.WireConfig
		full                      bool // whether a full packet can have a filler
	}{
		{"t.example.com", 0, 0, turbotunnel.WireConfig{ClientIDSize: 4}, true},
		{"t.example.com", 0, 0, turbotunnel.WireConfig{ClientIDSize: 2}, true},
		{"tunnel.example.com", 0, 0, turbotunnel.WireConfig{ClientIDSize: 4}, true},
		{"t.example.com", 80, 0, turbotunnel.WireConfig{ClientIDSize: 4}, true},
		{"t.example.com", 253, 0, turbotunnel.WireConfig{ClientIDSize: 4}, true},
		{"t.example.com", 253, 2, turbotunnel.WireConfig{ClientIDSize: 4}, true},
		{"t.example.com", 0, 1, turbotunnel.WireConfig{ClientIDSize: 4}, true},
		{"t.test", 61, 0, turbotunnel.WireConfig{ClientIDSize: 4}, false},
		{"t.example.com", 61, 0, turbotunnel.WireConfig{ClientIDSize: 1}, false},
		{"t.example.com", 0, 0, turbotunnel.WireConfig{ClientIDSize: 8, Compat: true}, true},
	} {
		domain, err := dns.ParseName(test.domain)
		if err != nil {
			t.Fatal(err)
		}
		tunnel := withSettings(new(Tunnel))
		tunnel.TunnelServer.ClientIDSize, tunnel.TunnelServer.DnsttCompat = test.wireConfig.ClientIDSize, test.wireConfig.Compat
		tunnel.TunnelServer.MaxQnameLen, tunnel.TunnelServer.MaxNumLabels = test.maxQnameLen, test.maxNumLabels
		mtu, err := tunnel.mtu(domain, 0)
		if err != nil {
			t.Fatal(err)
		}
		limit := tunnel.TunnelServer.effectiveMaxQnameLen()
		c := &DNSPacketConn{clientID: turbotunnel.NewClientID(test.wireConfig.ClientIDSize), wireConfig: test.wireConfig, domain: domain,
			rrType: dns.RRTypeTXT, maxQnameLen: limit, maxNumLabels: test.maxNumLabels}
		maxData := tunnel.maxData(domain, mtu)
		if less := mtu - kcp.IKCP_OVERHEAD - maxData; (less == 1) != (test.full && !test.wireConfig.Compat) || less > 1 {
			t.Errorf("%+v: %d bytes of data in packets of %d", test, maxData, mtu)
		}
		data := make([]byte, maxData)
		rand.NewChaCha8([32]byte{1}).Read(data)
		for n := 1; n <= maxData; n++ {
			p := kcpSegment(kcp.IKCP_CMD_PUSH, 1, 2, 3, string(data[:n]))
			var letters [2]string
			for i := range letters {
				c.filler = i == 1
				var sent sentQuery
				if err := c.send(&sent, p, nil); err != nil {
					t.Fatal(err)
				}
				query, err := dns.MessageFromWireFormat(sent.message)
				if err != nil {
					t.Fatal(err)
				}
				name := query.Question[0].Name
				labels, _ := name.TrimSuffix(domain)
				letters[i] = string(bytes.Join(labels, nil))
				data, err := base32Encoding.DecodeString(strings.ToUpper(letters[i]))
				if err != nil || !bytes.HasSuffix(data, append([]byte{byte(len(p))}, p...)) {
					t.Fatalf("%+v: the data is not complete in %v: %v", test, name, err)
				}
				if length := len(name.WireFormat()) - 1; length > limit || test.maxNumLabels > 0 && len(labels) > test.maxNumLabels {
					t.Errorf("%+v: a name of %d octets and %d labels", test, length, len(labels))
				}
			}
			fits := test.full || n < maxData
			if differ := letters[0] != letters[1]; differ != fits {
				t.Errorf("%+v, %d bytes of data: other letters: %v", test, n, differ)
			}
			// No four letters in a row are the same at the same place, except for zeros.
			for i := 8*test.wireConfig.ClientIDSize/5 + 1; fits && i+4 <= min(len(letters[0]), len(letters[1])); i++ {
				if word := letters[0][i : i+4]; word == letters[1][i:i+4] && word != "aaaa" {
					t.Errorf("%+v, %d bytes of data: %s at the place %d in both ways", test, n, word, i)
				}
			}
		}
	}
}

// Whatever the format is, KCP packets that are repeated get other letters, polls and packets
// without data do not change, and the search for the size of the ClientID understands answers to
// all of them.
func TestFillerInQueries(t *testing.T) {
	domain := dns.Name{[]byte("t"), []byte("example")}
	for name, server := range map[string]TunnelServer{
		"default": {}, "2 bytes": {ClientIDSize: 2}, "4 bytes": {ClientIDSize: 4}, "dnstt": {DnsttCompat: true}, "both sizes": {},
	} {
		synctest.Test(t, func(t *testing.T) {
			resolver, tr := openRecorded(server)
			conn := tr.dnsPacketConn
			defer close(resolver.answers)
			defer conn.Close()
			copies := 1
			if name == "both sizes" {
				conn.search.start(1)
				conn.search.both, copies = true, 2
			}
			first := kcpSegment(kcp.IKCP_CMD_PUSH, 0, 0, 0, "some data to send")
			second := kcpSegment(kcp.IKCP_CMD_PUSH, 0, 1, 0, "more data to send")
			for i, p := range [][]byte{first, first, first, second, second} {
				before := len(resolver.queries)
				conn.WriteTo(p, tr.remoteAddr)
				synctest.Wait()
				if len(resolver.queries) != before+copies {
					t.Fatalf("%s: %d queries, expected %d", name, len(resolver.queries)-before, copies)
				}
				for j, query := range resolver.queries[before:] {
					labels, ok := query.Question[0].Name.TrimSuffix(domain)
					data, err := base32Encoding.DecodeString(strings.ToUpper(string(bytes.Join(labels, nil))))
					if !ok || err != nil || !bytes.HasSuffix(data, append([]byte{byte(len(p))}, p...)) {
						t.Errorf("%s: %v does not have the packet: %v", name, query.Question[0].Name, err)
					}
					size := map[string]int{"default": 4, "2 bytes": 2, "4 bytes": 4, "dnstt": 8 + 1 + 3, "both sizes": 2 + 2*j}[name]
					if name == "both sizes" { // the copy comes first
						size = 6 - conn.search.ids[j].Len()
					}
					expected := size + 1 + len(p)
					if hasFiller := i == 1 || i == 3; hasFiller && server.DnsttCompat {
						expected--
					} else if hasFiller {
						expected++
					}
					if len(data) != expected {
						t.Errorf("%s: query %d has %d bytes, expected %d", name, i, len(data), expected)
					}
				}
			}
		})
	}
}

// KCP does not fill up the packets with data, which leave room for a filler, when more data is
// waiting. Its own limit stays the same, so that as many acknowledgements as before fit.
func TestDataLeavesRoom(t *testing.T) {
	packetConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 100, "")
	defer packetConn.Close()
	tunnel := withSettings(new(Tunnel))
	domain := tunnel.TunnelServer.Addr
	mtu, err := tunnel.mtu(domain, 0)
	if err != nil {
		t.Fatal(err)
	}
	conn, _, err := tunnel.openKCP(&transport{resolverConn: packetConn, remoteAddr: turbotunnel.DummyAddr{},
		dnsPacketConn: &DNSPacketConn{domain: domain, QueuePacketConn: packetConn}}, mtu)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	maxData := tunnel.maxData(domain, mtu)
	c := kcpConn{conn, maxData, line.New(0)}
	var received []byte
	for _, n := range []int{7, 100, 193} {
		if written, err := c.Write(bytes.Repeat([]byte{byte(n)}, n)); written != n || err != nil {
			t.Fatalf("%d of %d bytes, %v", written, n, err)
		}
		received = append(received, bytes.Repeat([]byte{byte(n)}, n)...)
	}
	for number := uint32(0); len(received) > 0; {
		p := mustSend(t, packetConn.OutgoingQueue(turbotunnel.DummyAddr{}), "not all data is sent")
		if len(p) > mtu-1 {
			t.Errorf("a packet of %d bytes, although KCP has %d", len(p), mtu)
		}
		if p[12] == byte(number) { // not repeated
			number++
			data := p[kcp.IKCP_OVERHEAD:]
			if !bytes.HasPrefix(received, data) || len(data) > maxData {
				t.Fatalf("packet %d has other data: %x", number, data)
			}
			received = received[len(data):]
		}
	}
	if mtu != 48 || maxData != mtu-kcp.IKCP_OVERHEAD-1 {
		t.Errorf("%d bytes of data in packets of %d", maxData, mtu)
	}
}
