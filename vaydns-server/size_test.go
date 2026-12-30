package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
	log "github.com/sirupsen/logrus"
	"github.com/xtaci/kcp-go/v5"
)

// queryWithName returns a query like those of a client, with a name of n octets that
// begins with payload.
func queryWithName(t *testing.T, payload []byte, n int) *dns.Message {
	t.Helper()
	encoded := strings.ToLower(base32Encoding.EncodeToString(append(payload, bytes.Repeat([]byte{0xff}, 160)...)))
	var name dns.Name
	for left := n - nameLen(testDomain); left > 0; left = n - nameLen(testDomain) - nameLen(name) + 1 {
		size := min(left-1, 63)
		if left-1-size == 1 {
			size-- // for the next label
		}
		name = append(name, []byte(encoded[:size]))
		encoded = encoded[size:]
	}
	name, err := dns.NewName(append(name, testDomain...))
	if err != nil || nameLen(name) != n || len(name.WireFormat()) != n {
		t.Fatalf("a name of %d octets, expected %d, %v", nameLen(name), n, err)
	}
	return &dns.Message{Flags: 0x0100, Question: []dns.Question{{Name: name, Type: recordType, Class: dns.ClassIN}},
		Additional: []dns.RR{{Type: dns.RRTypeOPT, Class: 4096}}}
}

// recordTypes are all that there are, each with how to get the data out of the answers.
var recordTypes = []struct {
	name   string
	decode func([]dns.RR) ([]byte, error)
}{
	{"txt", func(rr []dns.RR) ([]byte, error) { return dns.DecodeRDataTXT(rr[0].Data) }},
	{"null", func(rr []dns.RR) ([]byte, error) { return dns.DecodeRDataNULL(rr[0].Data) }},
	{"caa", func(rr []dns.RR) ([]byte, error) { return dns.DecodeRDataCAA(rr[0].Data) }},
	{"a", func(rr []dns.RR) ([]byte, error) { return dns.DecodeRDataA(rdata(rr)) }},
	{"aaaa", func(rr []dns.RR) ([]byte, error) { return dns.DecodeRDataAAAA(rdata(rr)) }},
	{"cname", func(rr []dns.RR) ([]byte, error) { return dns.DecodeRDataCNAME(rr[0].Data, testDomain) }},
	{"ns", func(rr []dns.RR) ([]byte, error) { return dns.DecodeRDataNS(rr[0].Data, testDomain) }},
	{"mx", func(rr []dns.RR) ([]byte, error) { return dns.DecodeRDataMX(rr[0].Data, testDomain) }},
	{"srv", func(rr []dns.RR) ([]byte, error) { return dns.DecodeRDataSRV(rr[0].Data, testDomain) }},
	{"private", func(rr []dns.RR) ([]byte, error) { return dns.DecodeRDataNULL(rr[0].Data) }},
	{"https", func(rr []dns.RR) ([]byte, error) { return dns.DecodeRDataHTTPS(rr[0].Data) }},
	{"ptr", func(rr []dns.RR) ([]byte, error) { return dns.DecodeRDataCNAME(rr[0].Data, testDomain) }},
}

// The log says how much room for data there is, and warns if a smaller -mtu has more.
func TestLogSizes(t *testing.T) {
	defer func(mtu int, rrType uint16) { maxUDPPayload, recordType = mtu, rrType }(maxUDPPayload, recordType)
	hook := recordLog(t, log.InfoLevel)
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		rrType uint16
		mtu    int
		size   string
		warns  bool
	}{
		{dns.RRTypeTXT, 1232, "effective MTU 932", false},
		{dns.RRTypeTXT, 512, "effective MTU 215, and 367 for clients with the default -max-qname-len", false},
		{dns.RRTypeTXT, 513, "effective MTU 216", true},
		{dns.RRTypeTXT, 660, "effective MTU 362", true},
		{dns.RRTypeTXT, 670, "effective MTU 372", false},
		{dns.RRTypeCNAME, 600, "effective MTU 145", false}, // -mtu does not matter
		{dns.RRTypeA, 730, "effective MTU 80", false},      // 512 is too small
	} {
		hook.Reset()
		recordType, maxUDPPayload = test.rrType, test.mtu
		sizesBelow(domain).log([]uint16{recordType}, domain)
		var sizes []string // without what is left of other tests
		for _, entry := range hook.AllEntries() {
			if strings.HasPrefix(entry.Message, "effective MTU") {
				sizes = append(sizes, entry.Message)
			}
		}
		if len(sizes) != 1 || sizes[0] != test.size {
			t.Errorf("type %d, -mtu %d: %q, expected %q", test.rrType, test.mtu, sizes, test.size)
		}
		if n := logged(hook, "there is more room"); (n == 1) != test.warns {
			t.Errorf("type %d, -mtu %d: %d warnings", test.rrType, test.mtu, n)
		}
	}
}

// A server for all types says how large the packets are for each, and which types have too little room.
func TestLogSizesOfAllTypes(t *testing.T) {
	defer func(mtu int, rrType uint16) { maxUDPPayload, recordType = mtu, rrType }(maxUDPPayload, recordType)
	recordType = allTypes
	hook := recordLog(t, log.InfoLevel)
	long := strings.Repeat("abcdefg.", 14) + "abcdefg" // 119 characters
	const names = "145 with cname, ns, mx, srv, ptr"
	for _, test := range []struct {
		mtu      int
		domains  []string
		expected []string
	}{
		{1232, []string{"t.example.com"}, []string{"effective MTU 929", "effective MTU with other record types: 491 with aaaa; 173 with a; " + names}},
		{4096, []string{"t.example.com"}, []string{"effective MTU 3785", "effective MTU with other record types: 1496 with aaaa; 296 with a; " + names}},
		{729, []string{"t.example.com"}, []string{"effective MTU 426", "effective MTU with other record types: 221 with aaaa; " + names, "clients cannot use the record type a, which needs a -mtu of at least 730"}},
		{377, []string{"t.example.com"}, []string{"effective MTU 80, and 233 for clients with the default -max-qname-len", "effective MTU with other record types: " + names,
			"clients cannot use the record type caa, which needs a -mtu of at least 383", "clients cannot use the record type https, which needs a -mtu of at least 383",
			"clients cannot use the record type aaaa, which needs a -mtu of at least 450", "clients cannot use the record type a, which needs a -mtu of at least 730"}},
		{1232, []string{"t.example.com", long}, []string{"effective MTU 929", "effective MTU with other record types: 491 with aaaa; 173 with a; " + names,
			long + ": the domain is too long for the record types with the data in a name, such as cname: they need one of at most 118 characters"}},
	} {
		maxUDPPayload = test.mtu
		d, err := newDomains(mustParseNames(t, test.domains...))
		if err != nil {
			t.Fatal(err)
		}
		hook.Reset()
		d.current.Load().logSizes()
		var got []string
		for _, entry := range hook.AllEntries() {
			got = append(got, entry.Message)
		}
		if !slices.Equal(got, test.expected) {
			t.Errorf("-mtu %d, %q:\n%s\nexpected:\n%s", test.mtu, test.domains, strings.Join(got, "\n"), strings.Join(test.expected, "\n"))
		}
	}
	maxUDPPayload = 376
	if _, err := newDomains(mustParseNames(t, "t.example.com")); err == nil || !strings.HasPrefix(err.Error(), "-mtu must be at least 377") {
		t.Errorf("-mtu 376: %v", err)
	}
}

// The computed room is what a response really has: the data arrives whole, and with one
// more byte the response is too large or cannot be built.
func TestPayloadSizes(t *testing.T) {
	defer func(saved uint16) { recordType = saved }(recordType)
	for _, test := range recordTypes {
		var err error
		if recordType, err = dns.ParseRecordType(test.name); err != nil {
			t.Fatal(err)
		}
		for _, limit := range []int{512, 1231, 1232, 1400, 4096} {
			previous := 1 << 16
			for n := 20; n <= maxNameLen; n++ {
				size := maxPayload(recordType, limit, n, testDomain)
				if size > previous {
					t.Errorf("%s, %d bytes: a name of %d octets leaves more room than a shorter one", test.name, limit, n)
				}
				previous = size
				resp, _ := responseFor(queryWithName(t, nil, n), testDomain)
				rec := &record{Resp: resp}
				data := bytes.Repeat([]byte("0123456789"), size/10+1)
				if buf, err := rec.response(data[:size+1], testDomain); err == nil && len(buf) <= limit {
					t.Errorf("%s, %d bytes, a name of %d octets: more than %d bytes of data fit", test.name, limit, n, size)
				}
				buf, err := rec.response(data[:size], testDomain)
				if err != nil || len(buf) > limit && !nameBased(recordType) {
					t.Fatalf("%s, a name of %d octets: a response of %d bytes, expected at most %d, %v", test.name, n, len(buf), limit, err)
				}
				m, err := dns.MessageFromWireFormat(buf)
				if err != nil {
					t.Fatal(err)
				}
				if got, err := test.decode(m.Answer); err != nil || !bytes.Equal(got, data[:size]) {
					t.Errorf("%s, a name of %d octets: %d of %d bytes arrive, %v", test.name, n, len(got), size, err)
				}
			}
		}
	}
}

// With the types that hold the data in a name, the length of the domain decides.
func TestPayloadSizesOfDomains(t *testing.T) {
	defer func(saved uint16) { recordType = saved }(recordType)
	for _, recordType = range []uint16{dns.RRTypeCNAME, dns.RRTypeNS, dns.RRTypeMX, dns.RRTypeSRV, dns.RRTypePTR} {
		rec := &record{Resp: &dns.Message{Question: []dns.Question{{Name: testDomain, Type: recordType, Class: dns.ClassIN}}}}
		for n := 3; n <= maxNameLen; n++ {
			domain := nameOf(n)
			size := maxPayload(recordType, maxUDPPayload, maxNameLen, domain)
			if _, err := rec.response(make([]byte, size), domain); err != nil {
				t.Errorf("type %d, a domain of %d octets: %d bytes of data do not fit: %v", recordType, n, size, err)
			}
			if _, err := rec.response(make([]byte, size+1), domain); err == nil {
				t.Errorf("type %d, a domain of %d octets: more than %d bytes of data fit", recordType, n, size)
			}
		}
	}
}

// The largest packet for a name arrives in one response, and with one more byte it does
// not go out. That is the same in both wire formats.
func TestLargestPackets(t *testing.T) {
	defer func(saved int, savedType uint16) { maxUDPPayload, recordType = saved, savedType }(maxUDPPayload, recordType)
	for _, test := range recordTypes {
		recordType, _ = dns.ParseRecordType(test.name)
		for _, wireConfig := range []turbotunnel.WireConfig{{ClientIDSize: 4}, {ClientIDSize: 8, Compat: true}} {
			for _, maxUDPPayload = range []int{600, 1232, 1400, 4096} {
				sizes := sizesBelow(testDomain)
				for _, n := range []int{29, 64, 105, 160, 254, 255} {
					for more := range 2 {
						buf, err := queryWithName(t, []byte("clientid"), n).WireFormat()
						if err != nil {
							t.Fatal(err)
						}
						conn := &messages{queries: [][]byte{buf}, addrs: []net.Addr{&net.UDPAddr{}}}
						ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
						paths, ch := newClientPaths(nil), make(chan *record, 1)
						if err := recvLoop(oneDomain(testDomain), conn, ttConn, newRecentAnswers(), paths, newShortNames(), ch, nil, &ServerStats{}, wireConfig); err != io.EOF {
							t.Fatal(err)
						}
						close(ch)
						packet := bytes.Repeat([]byte{'p'}, sizes.mtu(n)+more)
						ttConn.WriteTo(packet, turbotunnel.ClientID("clientid"[:wireConfig.ClientIDSize]))
						if err := sendLoop(conn, paths, ttConn, newSessionTable(time.Minute), ch); err != nil {
							t.Fatal(err)
						}
						ttConn.Close()
						var expected []byte
						if more == 0 {
							expected = append(binary.BigEndian.AppendUint16(nil, uint16(len(packet))), packet...)
						}
						m, err := dns.MessageFromWireFormat(conn.sent[0])
						if err != nil || m.Rcode() != dns.RcodeNoError || len(m.Answer) == 0 {
							t.Fatalf("%s, -mtu %d, a name of %d octets: response %v, %v", test.name, maxUDPPayload, n, m, err)
						}
						if data, err := test.decode(m.Answer); err != nil || !bytes.Equal(data, expected) {
							t.Errorf("%s, %+v, -mtu %d, a name of %d octets: a packet of %d bytes gives %d bytes of data, expected %d, %v", test.name, wireConfig, maxUDPPayload, n, len(packet), len(data), len(expected), err)
						}
					}
				}
			}
		}
	}
}

func rdata(rrs []dns.RR) (data [][]byte) {
	for _, rr := range rrs {
		data = append(data, rr.Data)
	}
	return data
}

// The server knows the longest name of each client, whatever the size of the responses is that
// a query allows.
func TestLongestName(t *testing.T) {
	const id, other = turbotunnel.ClientID("ab"), turbotunnel.ClientID("cd")
	server, conn := udpPair(t)
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
	defer ttConn.Close()
	ch := make(chan *record, 1)
	paths := newClientPaths(nil)
	goRun(t, server, func() {
		recvLoop(oneDomain(testDomain), server, ttConn, newRecentAnswers(), paths, newShortNames(), ch, nil, &ServerStats{}, turbotunnel.WireConfig{ClientIDSize: 2})
	})
	for i, test := range []struct {
		id              turbotunnel.ClientID
		nameLen, size   int
		expected, other int
	}{
		{id, 40, 512, 40, 255}, // nothing is known about the other one
		{id, 61, 1220, 61, 255},
		{id, 60, 1220, 61, 255},
		{id, 105, 4096, 105, 255},
		{id, 105, 1220, 105, 255}, // late, see TestLateQuerySize
		{other, 200, 4096, 105, 200},
		{id, 30, 4096, 105, 200},
		{id, 30, 512, 105, 200},
	} {
		query := queryWithName(t, []byte{test.id[0], test.id[1], 0xff, byte(i)}, test.nameLen)
		query.Additional[0].Class = uint16(test.size)
		buf, err := query.WireFormat()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(buf); err != nil {
			t.Fatal(err)
		}
		<-ch
		if a, b := paths.longestName(id), paths.longestName(other); a != test.expected || b != test.other {
			t.Errorf("query %d: names of up to %d and %d octets, expected %d and %d", i, a, b, test.expected, test.other)
		}
	}
}

// BIND 9.16 repeats a query that got no response with the size of the largest one so
// far. The server has to see that it is late, whatever that response held, and the
// packets of the session stay as large as they are.
func TestLateQuerySize(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	udp := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
	defer func(saved uint16) { recordType = saved }(recordType)
	for _, name := range []string{"txt", "null", "caa", "a", "aaaa", "private", "https"} {
		var err error
		if recordType, err = dns.ParseRecordType(name); err != nil {
			t.Fatal(err)
		}
		sizes := sizesBelow(testDomain)
		for _, n := range []int{30, 105, 160, 254} { // with 255, it is as large as -mtu, and cannot count as late
			paths, answers, served := newClientPaths(nil), newRecentAnswers(), oneDomain(testDomain)
			ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
			conn := &messages{}
			ask := func(size int) *record {
				t.Helper()
				query := queryWithName(t, []byte{id[0], id[1], 0xff}, n)
				query.Additional[0].Class = uint16(size)
				buf, err := query.WireFormat()
				if err != nil {
					t.Fatal(err)
				}
				conn.queries, conn.addrs = [][]byte{buf}, []net.Addr{udp}
				ch := make(chan *record, 1)
				if err := recvLoop(served, conn, ttConn, answers, paths, newShortNames(), ch, nil, &ServerStats{}, turbotunnel.WireConfig{ClientIDSize: 2}); err != io.EOF {
					t.Fatal(err)
				}
				return <-ch
			}
			ch := make(chan *record, 1)
			ch <- ask(4096)
			close(ch)
			ttConn.WriteTo(make([]byte, sizes.mtu(n)), id)
			if err := sendLoop(conn, paths, ttConn, newSessionTable(time.Minute), ch); err != nil {
				t.Fatal(err)
			}
			ttConn.Close()
			largest := len(conn.sent[0])
			if largest <= sizes.mtu(n) {
				t.Fatalf("%s: a response of %d bytes has no data", name, largest)
			}
			if rec := ask(largest); rec.Answer != nil || rec.Size != 0 {
				t.Errorf("%s, a name of %d octets: the repeated query for %d bytes does not count as late", name, n, largest)
			}
		}
	}
}

// A resolver can use a full and a smaller size in turns. If it can use TCP for what does
// not fit, the server answers the smaller queries. But repeated ones are late, and so are
// those with new questions if there are only a few.
func TestSizesInTurns(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	udp := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
	for _, small := range []float64{0.5, 0} { // the part of the new questions before
		paths, answers, served := newClientPaths(nil), newRecentAnswers(), oneDomain(testDomain)
		paths.get(id, func(path *clientPath) { path.overTCP, path.small = time.Now(), small })
		ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
		defer ttConn.Close()
		asked := make(map[byte]bool)
		for i, test := range []struct {
			question byte
			size     int
		}{{1, 4096}, {1, 1100}, {2, 4096}, {3, 1220}, {4, 4096}, {4, 1100}, {5, 1100}} {
			query := queryWithName(t, []byte{id[0], id[1], 0xff, test.question}, 105)
			query.Additional[0].Class = uint16(test.size)
			buf, err := query.WireFormat()
			if err != nil {
				t.Fatal(err)
			}
			conn := &messages{queries: [][]byte{buf}, addrs: []net.Addr{udp}}
			ch := make(chan *record, 1)
			if err := recvLoop(served, conn, ttConn, answers, paths, newShortNames(), ch, nil, &ServerStats{}, turbotunnel.WireConfig{ClientIDSize: 2}); err != io.EOF {
				t.Fatal(err)
			}
			size := min(test.size, maxUDPPayload)
			isLate := asked[test.question] || small == 0 && size < maxUDPPayload
			if isLate {
				size = 0
			}
			asked[test.question] = true
			if rec := <-ch; (rec.Answer == nil) != isLate || rec.Size != size {
				t.Errorf("small %v, query %d: late %v, for %d bytes, expected %v, %d", small, i, rec.Answer == nil, rec.Size, isLate, size)
			}
		}
	}
}

// No response is larger than one of the server v0.2.9 with the same settings, because some
// networks lose larger ones without an error. An -mtu of up to 512 is the exception.
func TestResponsesAsSmallAsBefore(t *testing.T) {
	defer func(saved int, savedType uint16) { maxUDPPayload, recordType = saved, savedType }(maxUDPPayload, recordType)
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	// largest returns the size of the largest response to a name of nameLen octets, and what
	// it would be with one more byte of data, or 0 if that is not possible.
	largest := func(sizes *payloadSizes, nameLen int) (size, more int) {
		t.Helper()
		resp, _ := responseFor(queryWithName(t, nil, nameLen), testDomain)
		rec := &record{Resp: resp}
		buf, err := rec.response(make([]byte, sizes[nameLen]), domain)
		if err != nil {
			t.Fatal(err)
		}
		if buf, err := rec.response(make([]byte, sizes[nameLen]+1), domain); err == nil {
			more = len(buf)
		}
		return len(buf), more
	}

	// These are from v0.2.9, for this domain and names of 101 octets.
	mtus := []int{600, 730, 1000, 1232, 1400, 4096}
	for name, expected := range map[string][]int{
		"txt":   {446, 576, 846, 1078, 1246, 3942},
		"null":  {446, 576, 846, 1078, 1246, 3942},
		"caa":   {446, 576, 846, 1078, 1246, 3942},
		"a":     {432, 576, 832, 1072, 1232, 3936},
		"aaaa":  {436, 576, 828, 1052, 1220, 3936},
		"cname": {395, 395, 395, 395, 395, 395},
		"ns":    {395, 395, 395, 395, 395, 395},
		"mx":    {397, 397, 397, 397, 397, 397},
		"srv":   {401, 401, 401, 401, 401, 401},
	} {
		recordType, _ = dns.ParseRecordType(name)
		for i, mtu := range mtus {
			maxUDPPayload = mtu
			size, _ := largest(sizesBelow(domain), 101)
			if multi := recordType == dns.RRTypeA || recordType == dns.RRTypeAAAA; size > expected[i] || size < expected[i] && !(multi && mtu > 1232) {
				t.Errorf("-mtu %d, %s: a response of %d bytes, expected %d", mtu, name, size, expected[i])
			}
		}
	}

	// It was as much below -mtu as the name was shorter than the longest one.
	for _, test := range recordTypes {
		recordType, _ = dns.ParseRecordType(test.name)
		for _, maxUDPPayload = range []int{513, 600, 1232, 1233, 1400, 4096} {
			sizes := sizesBelow(domain)
			for n := 20; n <= maxNameLen; n++ {
				if size, _ := largest(sizes, n); sizes[n] != sizes[maxNameLen] || !nameBased(recordType) && size > maxUDPPayload-(maxNameLen-n) {
					t.Errorf("-mtu %d, %s, a name of %d octets: a response of %d bytes with %d of data, which is %d for the longest name", maxUDPPayload, test.name, n, size, sizes[n], sizes[maxNameLen])
				}
			}
		}
		for _, maxUDPPayload = range []int{400, 450, 512} {
			sizes := sizesBelow(domain)
			for n := 20; n <= maxNameLen; n++ {
				if sizes[n] == 0 {
					continue // even an empty response is too large
				}
				if size, more := largest(sizes, n); !nameBased(recordType) && (size > maxUDPPayload || more <= maxUDPPayload) {
					t.Errorf("-mtu %d, %s, a name of %d octets: a response of %d bytes, and %d with one more byte of data", maxUDPPayload, test.name, n, size, more)
				}
			}
		}
	}
}

// packetLengths returns the lengths of the packets in a TXT response.
func packetLengths(t *testing.T, m *dns.Message) (lengths []int) {
	payload, err := dns.DecodeRDataTXT(m.Answer[0].Data)
	if err != nil {
		t.Error(err)
	}
	for len(payload) >= 2 {
		n := int(binary.BigEndian.Uint16(payload))
		if n > len(payload)-2 {
			t.Errorf("a packet of %d bytes is cut off after %d", n, len(payload)-2)
			break
		}
		lengths, payload = append(lengths, n), payload[2+n:]
	}
	return lengths
}

// With a -mtu of 512, responses use the room beside the name in their query. A packet that
// has been made for shorter names waits for one, and the query with a longer name gets an
// empty response instead of an error.
func TestSendLoopNameLengths(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	defer func(saved int) { maxUDPPayload = saved }(maxUDPPayload)
	maxUDPPayload = 512
	server, conn := udpPair(t)
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 64, "")
	defer ttConn.Close()
	ch, done := make(chan *record), make(chan struct{})
	defer func() { close(ch); <-done }()
	sizes := sizesBelow(testDomain)
	go func() {
		defer close(done)
		sendLoop(server, newClientPaths(nil), ttConn, newSessionTable(time.Minute), ch)
	}()
	// ask returns the lengths of the packets in the response, and its size.
	ask := func(nameLen, size int) ([]int, int) {
		t.Helper()
		resp, _ := responseFor(queryWithName(t, []byte(id), nameLen), testDomain)
		ch <- &record{Resp: resp, Addr: conn.LocalAddr(), ClientID: id, Answer: emptyAnswer(), Size: size}
		buf := make([]byte, 4096)
		conn.SetReadDeadline(time.Now().Add(20 * time.Second))
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		m, err := dns.MessageFromWireFormat(buf[:n])
		if err != nil || m.Flags != 0x8400 || len(m.Answer) != 1 || n > size {
			t.Fatalf("a name of %d octets: a response of %d bytes, flags %04x, %v", nameLen, n, m.Flags, err)
		}
		return packetLengths(t, &m), n
	}
	expect := func(nameLen, size int, total int, packets ...int) {
		t.Helper()
		if got, n := ask(nameLen, size); fmt.Sprint(got) != fmt.Sprint(packets) || total > 0 && n != total {
			t.Errorf("a name of %d octets: packets %v in %d bytes, expected %v in %d", nameLen, got, n, packets, total)
		}
	}
	send := func(lengths ...int) {
		for _, n := range lengths {
			ttConn.WriteTo(make([]byte, n), id)
		}
	}

	// One packet of the full size for each length.
	full := maxUDPPayload
	for _, n := range []int{105, 160, 254, 255} {
		send(sizes.mtu(n))
		expect(n, maxUDPPayload, full, sizes.mtu(n))
	}
	// It goes with a shorter name as well, but not with a longer one.
	large := sizes.mtu(105)
	send(large, large, 10)
	expect(106, maxUDPPayload, 0)
	expect(254, maxUDPPayload, 0)
	expect(30, maxUDPPayload, 0, large)
	expect(105, maxUDPPayload, full, large)
	expect(254, maxUDPPayload, 0, 10)
	// Several packets fill the room.
	rest := sizes[105] - 3*102
	send(100, 100, 100, rest-2, 1)
	expect(105, maxUDPPayload, full, 100, 100, 100, rest-2)
	send(100, 100, 100, rest-3)
	expect(106, maxUDPPayload, 0, 1, 100, 100, 100)
	expect(106, maxUDPPayload, 0, rest-3)
}

// sizedConn is a client that records the largest packet with new data from the server.
type sizedConn struct {
	*clientConn
	mu      sync.Mutex
	largest int
	next    uint32 // the number after the highest one of the segments
}

func (c *sizedConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.clientConn.ReadFrom(p)
	c.mu.Lock()
	defer c.mu.Unlock()
	for q := p[:n]; len(q) >= kcp.IKCP_OVERHEAD; q = q[kcp.IKCP_OVERHEAD+binary.LittleEndian.Uint32(q[20:]):] {
		if sn := binary.LittleEndian.Uint32(q[12:]); q[4] == kcp.IKCP_CMD_PUSH && sn >= c.next {
			c.next, c.largest = sn+1, max(c.largest, n)
		}
	}
	return n, addr, err
}

// A session has larger packets once its client has sent a full one, because its names
// do not get longer then. If there is a longer one after all, they get smaller.
func TestSessionMTU(t *testing.T) {
	const first, large, small = testFastMTU, testFastMTU + 200, 300
	for _, test := range []struct {
		name      string
		clientMTU int
		anyName   bool
		before    int // the largest packet after a small request
	}{
		{"default names", 50, false, large}, // the handshake message needs two packets
		{"long names", 133, false, first},
		{"names do not matter", 133, true, large},
	} {
		t.Run(test.name, func(t *testing.T) {
			var mtu, types atomic.Int64
			mtu.Store(large)
			sessions := newSessionTable(time.Minute)
			sessions.mtu = func(_ turbotunnel.ClientID, namesAreKnown bool) (size, basis int) {
				if test.anyName || types.Load() > 0 {
					return int(mtu.Load()), int(types.Load())
				}
				if !namesAreKnown {
					return first, 0
				}
				return int(mtu.Load()), 1
			}
			srv := startServer(t, time.Minute, sessions, func(conn socketConn) {
				request := make([]byte, 200)
				if _, err := io.ReadFull(conn, request[:1]); err == nil {
					io.ReadFull(conn, request[1:request[0]])
					conn.Write(make([]byte, 20000))
				}
			})
			c := &sizedConn{clientConn: newClientConn(t, srv, "ab")}
			conn, err := kcp.NewConn2(turbotunnel.DummyAddr{}, nil, 0, 0, c)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { conn.Close() })
			conn.SetStreamMode(true)
			conn.SetNoDelay(1, 10, 2, 1)
			conn.SetWindowSize(256, 256)
			conn.SetMtu(test.clientMTU)
			rw, err := noise.NewClient(conn, srv.pubkey)
			if err != nil {
				t.Fatal(err)
			}
			sess := session(t, rw)
			// download gets data with a request of n bytes.
			download := func(n byte, expected int) {
				t.Helper()
				c.mu.Lock()
				c.largest = 0
				c.mu.Unlock()
				stream, err := sess.OpenStream()
				if err != nil {
					t.Fatal(err)
				}
				defer stream.Close()
				stream.SetDeadline(time.Now().Add(2 * time.Minute)) // for a very busy machine
				if _, err := stream.Write(append([]byte{n}, make([]byte, n-1)...)); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(stream, make([]byte, 20000)); err != nil {
					t.Fatal(err)
				}
				c.mu.Lock()
				defer c.mu.Unlock()
				if c.largest != expected {
					t.Errorf("after a request of %d bytes, the largest packet has %d bytes, expected %d", n, c.largest, expected)
				}
			}
			download(1, test.before)
			download(200, large)
			mtu.Store(large + 50) // the longest name may have been forgotten
			download(1, large)
			mtu.Store(small)
			download(1, small)
			mtu.Store(large)
			download(1, small)
			types.Store(4) // the client has another type than it seemed
			download(1, large)
			types.Store(2) // or the other way round
			mtu.Store(small)
			download(1, small)
			mtu.Store(0) // nothing is known at the moment
			download(1, small)
		})
	}
}

// Clients with names of different lengths, at the same time, all get the packets of the
// longest name, so that no response is larger than one of v0.2.9. With a -mtu of 512, they
// get packets that are as large as their names allow. No response is too large for the
// resolver.
func TestResponsesToClients(t *testing.T) {
	const mtuName = "VAYDNS_TEST_MTU"
	if mtu := os.Getenv(mtuName); mtu != "" {
		var err error
		if maxUDPPayload, err = strconv.Atoi(mtu); err != nil {
			t.Fatal(err)
		}
	} else {
		// In a process of its own, because the servers of other tests may still use it.
		cmd := exec.Command(os.Args[0], "-test.run=^TestResponsesToClients$", "-test.v")
		cmd.Env = append(os.Environ(), mtuName+"=512")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("-mtu 512: %v\n%s", err, out)
		}
	}
	serverAddr, pubkey := newServer(t, func(conn net.Conn) {
		if _, err := io.ReadFull(conn, make([]byte, 100)); err == nil {
			conn.Write(make([]byte, 200_000))
		}
	})
	for _, test := range []struct {
		maxQnameLen int
		size        int // what the resolver accepts
	}{
		{0, 1232}, // the default
		{0, 1220},
		{0, 1100},
		{80, 4096},
		{160, 1232}, // the handshake message fits into one query
		{253, 1232},
	} {
		t.Run(fmt.Sprintf("names of %d octets, responses of %d", test.maxQnameLen, test.size), func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			largest := 0         // packet
			var longest dns.Name // in a query
			relayAddr := newRelayBothWays(t, func() string { return serverAddr }, func(query []byte) []byte {
				if m, err := dns.MessageFromWireFormat(query); err == nil {
					mu.Lock()
					defer mu.Unlock()
					if name := m.Question[0].Name; nameLen(name) > nameLen(longest) {
						longest = name
					}
				}
				binary.BigEndian.PutUint16(query[len(query)-8:], uint16(test.size)) // in the OPT record
				return query
			}, func(response []byte) []byte {
				m, err := dns.MessageFromWireFormat(response)
				limit := min(test.size, maxUDPPayload)
				if err == nil && maxUDPPayload > classicSize && !hasOtherBorders(&m) {
					limit = min(limit, maxUDPPayload-(maxNameLen-nameLen(m.Question[0].Name)))
				}
				if err != nil || m.Flags != 0x8400 || len(response) > limit {
					t.Errorf("a response of %d bytes, expected at most %d, flags %04x, %v", len(response), limit, m.Flags, err)
					return nil
				}
				mu.Lock()
				defer mu.Unlock()
				for _, n := range packetLengths(t, &m) {
					largest = max(largest, n)
				}
				return response
			})
			tunnel := newClient(t, relayAddr, pubkey)
			tunnel.TunnelServer.MaxQnameLen = test.maxQnameLen
			defer tunnel.Close()
			startTunnel(t, tunnel)
			stream, err := tunnel.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			stream.SetDeadline(time.Now().Add(2 * time.Minute)) // for a very busy machine
			if _, err := stream.Write(make([]byte, 100)); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(stream, make([]byte, 200_000)); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			defer mu.Unlock()
			sizes := sizesBelow(testDomain)
			expected := sizes.mtu(nameLen(longest))
			// The first full packet of the client may have no filler, which adds up to two letters to the
			// name. Until the first one with a filler, the packets are a little larger. They are not lost:
			// they go with a query that has a shorter name, such as a poll.
			most := sizes.mtu(nameLen(longest) - 2)
			if isDefault := maxUDPPayload > classicSize; largest < expected || largest > most || isDefault != (expected == sizes.mtu(maxNameLen)) && test.maxQnameLen != 253 {
				t.Errorf("names of up to %d octets: the largest packet has %d bytes, expected %d", nameLen(longest), largest, expected)
			}
		})
	}
}

// hasOtherBorders says whether a response has data that was sent before, so that it may be larger,
// see otherBorders.
func hasOtherBorders(m *dns.Message) bool {
	if len(m.Answer) == 0 {
		return false
	}
	data, err := dns.DecodeRDataTXT(m.Answer[0].Data)
	return err == nil && !bytes.Equal(dns.EncodeRDataTXT(data), m.Answer[0].Data)
}

// A tunnel works with each of the record types that came in v0.4.0, with data in both directions.
func TestTunnelNewRecordTypes(t *testing.T) {
	for _, name := range []string{"private", "https", "ptr"} {
		t.Run(name, func(t *testing.T) {
			saved := recordType
			t.Cleanup(func() { recordType = saved }) // after the end of the server
			var err error
			if recordType, err = dns.ParseRecordType(name); err != nil {
				t.Fatal(err)
			}
			serverAddr, pubkey := newEchoServer(t)
			tunnel := newClient(t, serverAddr, pubkey)
			defer tunnel.Close()
			tunnel.TunnelServer.RecordType = name
			if err := roundTrip(connectTunnel(t, tunnel), 20_000); err != nil {
				t.Error(err)
			}
		})
	}
}
