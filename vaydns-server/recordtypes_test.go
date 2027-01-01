package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/xtaci/kcp-go/v5"
)

// serveAllTypes makes the server answer all types until the end of the test, also after that of a server
// which the test starts later.
func serveAllTypes(t *testing.T) {
	saved := recordType
	t.Cleanup(func() { recordType = saved })
	recordType = allTypes
}

// The size of the largest packet with new data for each type, with the default -mtu and t.example.com.
// Those with raw data all have the least size among them, so that a session can go from one to another:
// KCP never cuts a packet again. Where the data is in a name, there is room for a filler.
var largestPackets = map[string]int{"txt": 929, "null": 929, "caa": 929, "https": 929, "private": 929, "65280": 929, "65400": 929, "65534": 929, "aaaa": 491, "a": 173, "cname": 145 - fillerLen, "ns": 145 - fillerLen, "ptr": 145 - fillerLen}

// payloadOf returns the data in an answer. It has to have the type of the question.
func payloadOf(m *dns.Message, domain dns.Name) ([]byte, error) {
	if len(m.Answer) == 0 {
		return nil, fmt.Errorf("no record, flags %04x", m.Flags)
	}
	qtype := m.Question[0].Type
	var chunks [][]byte
	for _, rr := range m.Answer {
		if rr.Type != qtype {
			return nil, fmt.Errorf("a record of type %d for a question of type %d", rr.Type, qtype)
		}
		chunks = append(chunks, rr.Data)
	}
	switch formOf(qtype) {
	case dns.RRTypePRIVATE:
		return dns.DecodeRDataNULL(chunks[0])
	case dns.RRTypeA:
		return dns.DecodeRDataA(chunks)
	case dns.RRTypeAAAA:
		return dns.DecodeRDataAAAA(chunks)
	case dns.RRTypeNULL:
		return dns.DecodeRDataNULL(chunks[0])
	case dns.RRTypeHTTPS:
		return dns.DecodeRDataHTTPS(chunks[0])
	case dns.RRTypeCAA:
		return dns.DecodeRDataCAA(chunks[0])
	case dns.RRTypeCNAME, dns.RRTypeNS, dns.RRTypePTR:
		return dns.DecodeRDataCNAME(chunks[0], domain)
	}
	return dns.DecodeRDataTXT(chunks[0])
}

// newPackets finds the largest packet with data that was not sent before.
type newPackets struct {
	next    uint32 // the number after the highest one of the segments
	largest int
}

func (p *newPackets) add(payload []byte) {
	for len(payload) >= 2 {
		n := 2 + int(binary.BigEndian.Uint16(payload))
		for q := payload[2:n]; len(q) >= kcp.IKCP_OVERHEAD; q = q[kcp.IKCP_OVERHEAD+binary.LittleEndian.Uint32(q[20:]):] {
			if sn := binary.LittleEndian.Uint32(q[12:]); q[4] == kcp.IKCP_CMD_PUSH && sn >= p.next {
				p.next, p.largest = sn+1, max(p.largest, n-2)
			}
		}
		payload = payload[n:]
	}
}

// busyResolver is a resolver that sends queries by itself, as real ones do. For each query of a client,
// it first asks for the whole name with another type, and for the end of a longer name.
type busyResolver struct {
	server string
	first  uint16  // the type for the whole name, or 0
	ends   uint16  // the type for the ends of names, or 0
	after  bool    // whether it asks for A and AAAA of the whole name after each answer
	lost   float64 // the part of all queries that do not reach the server
	domain dns.Name

	mu       sync.Mutex
	rand     *rand.Rand
	own      int // answers to its own queries for whole names
	mistakes []string
	packets  newPackets // in the answers for the client
}

// start returns the address of the resolver.
func (r *busyResolver) start(t *testing.T) string {
	r.domain, r.rand = mustParseNames(t, "t.example.com")[0], rand.New(rand.NewPCG(5, 6))
	front, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() { front.Close(); wg.Wait() })
	wg.Go(func() {
		for {
			buf := make([]byte, maxQuery)
			n, addr, err := front.ReadFrom(buf)
			if err != nil {
				return
			}
			query, err := dns.MessageFromWireFormat(buf[:n])
			if err != nil || query.Flags&0x8000 != 0 {
				continue
			}
			wg.Go(func() {
				if response := r.resolve(t, &query); response != nil {
					front.WriteTo(response, addr)
				}
			})
		}
	})
	return front.LocalAddr().String()
}

// resolve returns the answer to the query of a client.
func (r *busyResolver) resolve(t *testing.T, query *dns.Message) []byte {
	question := query.Question[0]
	if prefix, _ := question.Name.TrimSuffix(r.domain); r.ends != 0 && len(prefix) > 1 {
		m, _ := r.ask(t, query, dns.Question{Name: question.Name[1:], Type: r.ends, Class: dns.ClassIN})
		if m != nil && len(m.Answer) > 0 {
			r.mistake("the end of a name has an answer with data")
		}
	}
	if r.first != 0 && r.first != question.Type {
		r.askByItself(t, query, r.first)
	}
	m, response := r.ask(t, query, question)
	if m != nil && len(m.Answer) > 0 {
		payload, err := payloadOf(m, r.domain)
		if err != nil {
			r.mistake(err.Error())
		}
		r.mu.Lock()
		r.packets.add(payload)
		r.mu.Unlock()
		if r.after {
			r.askByItself(t, query, dns.RRTypeA)
			r.askByItself(t, query, dns.RRTypeAAAA)
		}
	}
	return response
}

// askByItself asks for the whole name with another type, for no client.
func (r *busyResolver) askByItself(t *testing.T, query *dns.Message, qtype uint16) {
	m, _ := r.ask(t, query, dns.Question{Name: query.Question[0].Name, Type: qtype, Class: dns.ClassIN})
	if m == nil {
		return
	}
	// Some resolvers do not go on after an error, and an answer with data would be lost.
	if m.Rcode() != dns.RcodeNoError || len(m.Answer) > 0 {
		r.mistake(fmt.Sprintf("the query of the resolver itself has the answer %04x with %d records", m.Flags, len(m.Answer)))
	}
	r.mu.Lock()
	r.own++
	r.mu.Unlock()
}

func (r *busyResolver) mistake(what string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.mistakes = append(r.mistakes, what)
}

// ask sends a query with this question to the server. There is no answer if it gets lost.
func (r *busyResolver) ask(t *testing.T, query *dns.Message, question dns.Question) (*dns.Message, []byte) {
	r.mu.Lock()
	isLost := r.rand.Float64() < r.lost
	r.mu.Unlock()
	if isLost {
		return nil, nil
	}
	own := *query
	own.Question = []dns.Question{question}
	sent, err := own.WireFormat()
	if err != nil {
		t.Error(err)
		return nil, nil
	}
	conn, err := net.Dial("udp", r.server)
	if err != nil { // Windows can be out of buffers for a moment; then the query is lost
		t.Log(err)
		return nil, nil
	}
	defer conn.Close()
	defer context.AfterFunc(t.Context(), func() { conn.Close() })()
	conn.Write(sent)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for buf := make([]byte, 1<<16); ; {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, nil
		}
		if isAnswerTo(buf[:n], sent) {
			m, err := dns.MessageFromWireFormat(buf[:n])
			if err != nil {
				t.Error(err)
				return nil, nil
			}
			return &m, buf[:n]
		}
	}
}

// Many resolvers send queries by themselves before each one of a client. On a server for all types, a
// client works behind them with its own type: these queries get an answer without data at once, take no
// data away from it and do not make its packets smaller. That is so too when queries get lost.
func TestBusyResolvers(t *testing.T) {
	serveAllTypes(t)
	const a, ns = dns.RRTypeA, dns.RRTypeNS
	for _, resolver := range []struct {
		name        string
		first, ends uint16
		lost        float64
	}{
		{"nothing of its own", 0, 0, 0},
		{"whole names with A", a, 0, 0},       // Unbound does it for short names
		{"both with A", a, a, 0},              // Begzar, a public resolver in Iran
		{"both with A, with loss", a, a, 0.2}, // sometimes only one of the two queries arrives
		{"ends with NS", 0, ns, 0},            // BIND, OpenDNS
		{"ends with A", 0, a, 0},              // Cloudflare
	} {
		for _, name := range []string{"txt", "https", "65400", "aaaa", "cname", "ns", "a"} {
			t.Run(resolver.name+", "+name, func(t *testing.T) {
				t.Parallel()
				const size = 20_000 // at once, so that some packets are full
				serverAddr, pubkey := newServer(t, func(conn net.Conn) { conn.Write(make([]byte, size)) })
				r := &busyResolver{server: serverAddr, first: resolver.first, ends: resolver.ends, lost: resolver.lost}
				tunnel := newClient(t, r.start(t), pubkey)
				defer tunnel.Close()
				tunnel.TunnelServer.RecordType = name
				start := time.Now()
				stream := connectTunnel(t, tunnel)
				t.Logf("connected after %v", time.Since(start).Round(time.Millisecond))
				stream.SetDeadline(time.Now().Add(40 * time.Second))
				if _, err := io.ReadFull(stream, make([]byte, size)); err != nil {
					t.Fatal(err)
				}
				r.mu.Lock()
				defer r.mu.Unlock()
				if len(r.mistakes) > 0 {
					t.Errorf("%d times, such as: %s", len(r.mistakes), r.mistakes[0])
				}
				if r.own == 0 && r.first != 0 && name != "a" {
					t.Error("the queries of the resolver itself have no answer")
				}
				if expected := largestPackets[name]; r.packets.largest != expected {
					t.Errorf("the largest packet has %d bytes, expected %d", r.packets.largest, expected)
				}
			})
		}
	}
}

// Somebody who sees the queries of a client repeats them with other types. After a few, nothing is different.
// After a second in which every query comes with all types, the client goes on within some seconds, and then
// its packets have their full size again.
func TestForeignQueriesInTunnel(t *testing.T) {
	serveAllTypes(t)
	const size = 40_000
	serverAddr, pubkey := newServer(t, func(conn net.Conn) { conn.Write(make([]byte, size)) })
	domain := mustParseNames(t, "t.example.com")[0]
	types := []uint16{dns.RRTypeMX, dns.RRTypeTXT, dns.RRTypeAAAA, dns.RRTypeA, dns.RRTypeNS}
	for _, name := range []string{"txt", "https", "aaaa", "cname", "ns", "a"} {
		for _, all := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, all %v", name, all), func(t *testing.T) {
				t.Parallel()
				own, err := dns.ParseRecordType(name)
				if err != nil {
					t.Fatal(err)
				}
				other, err := net.Dial("udp", serverAddr) // of somebody else
				if err != nil {
					t.Fatal(err)
				}
				defer other.Close()
				var mu sync.Mutex
				var packets newPackets
				foreign := 0 // how many queries are repeated from now on
				relayAddr := newRelayBothWays(t, func() string { return serverAddr }, func(query []byte) []byte {
					mu.Lock()
					defer mu.Unlock()
					if foreign == 0 {
						return query
					}
					foreign--
					for _, qtype := range types {
						if m, err := dns.MessageFromWireFormat(query); err == nil && qtype != own {
							m.Question[0].Type = qtype
							if query, err := m.WireFormat(); err == nil {
								other.Write(query)
							}
						}
					}
					return query
				}, func(response []byte) []byte {
					if m, err := dns.MessageFromWireFormat(response); err == nil {
						if payload, err := payloadOf(&m, domain); err == nil {
							mu.Lock()
							packets.add(payload)
							mu.Unlock()
						}
					}
					return response
				})
				tunnel := newClient(t, relayAddr, pubkey)
				defer tunnel.Close()
				tunnel.TunnelServer.RecordType = name
				connectTunnel(t, tunnel).Close()
				download := func(what string) {
					t.Helper()
					mu.Lock()
					packets.largest = 0
					mu.Unlock()
					start := time.Now()
					stream, err := tunnel.OpenStream()
					if err != nil {
						t.Fatal(err)
					}
					defer stream.Close()
					stream.SetDeadline(start.Add(40 * time.Second))
					if n, err := io.ReadFull(stream, make([]byte, size)); err != nil {
						t.Fatalf("%s: %d bytes, %v", what, n, err)
					}
					mu.Lock()
					defer mu.Unlock()
					t.Logf("%s: %v, packets of %d bytes", what, time.Since(start).Round(time.Millisecond), packets.largest)
				}
				repeat := func(n int) {
					mu.Lock()
					defer mu.Unlock()
					foreign = n
				}
				download("before")
				if all {
					repeat(1 << 30)
					time.AfterFunc(time.Second, func() { repeat(0) })
					for start := time.Now(); time.Since(start) < time.Second; {
						download("with the other queries")
					}
					time.Sleep(sizeTime)
				} else {
					repeat(2)
				}
				download("after them")
				mu.Lock()
				defer mu.Unlock()
				if packets.largest != largestPackets[name] {
					t.Errorf("packets of %d bytes, expected %d", packets.largest, largestPackets[name])
				}
			})
		}
	}
}

// For an HTTPS record, a resolver may look up the addresses of its target, which is the name itself.
// These queries come after the client's own, so they never count.
func TestResolverLooksUpTarget(t *testing.T) {
	serveAllTypes(t)
	const size = 20_000 // at once, so that some packets are full
	serverAddr, pubkey := newServer(t, func(conn net.Conn) { conn.Write(make([]byte, size)) })
	r := &busyResolver{server: serverAddr, after: true}
	tunnel := newClient(t, r.start(t), pubkey)
	defer tunnel.Close()
	tunnel.TunnelServer.RecordType = "https"
	stream := connectTunnel(t, tunnel)
	stream.SetDeadline(time.Now().Add(40 * time.Second))
	if _, err := io.ReadFull(stream, make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.own == 0 || len(r.mistakes) > 0 || r.packets.largest != largestPackets["https"] {
		t.Errorf("%d answers for the resolver, %d mistakes, packets of %d bytes", r.own, len(r.mistakes), r.packets.largest)
	}
}

// Clients of all types can use one server at the same time.
func TestAllTypesAtOnce(t *testing.T) {
	serveAllTypes(t)
	serverAddr, pubkey := newEchoServer(t)
	for _, name := range []string{"txt", "null", "caa", "private", "https", "aaaa", "a", "cname", "ns", "mx", "srv", "ptr", "65280", "65400", "65534"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tunnel := newClient(t, serverAddr, pubkey)
			defer tunnel.Close()
			tunnel.TunnelServer.RecordType = name
			if err := roundTrip(connectTunnel(t, tunnel), 20_000); err != nil {
				t.Error(err)
			}
		})
	}
}

// One session can use several types with raw data, one after another or at the same time: its packets
// fit into the answers of all, and each query gets an answer of its own type. The relay changes the types
// on the way, because clients use only one.
func TestSessionWithSeveralTypes(t *testing.T) {
	serveAllTypes(t)
	const size = 20_000
	serverAddr, pubkey := newServer(t, func(conn net.Conn) { conn.Write(make([]byte, size)) })
	domain := mustParseNames(t, "t.example.com")[0]
	txt, null, caa := uint16(dns.RRTypeTXT), uint16(dns.RRTypeNULL), uint16(dns.RRTypeCAA)
	var mu sync.Mutex
	types := []uint16{txt} // in use
	withData := make(map[uint16]int)
	var packets newPackets
	relayAddr := newRelayBothWays(t, func() string { return serverAddr }, func(query []byte) []byte {
		m, err := dns.MessageFromWireFormat(query)
		if err != nil {
			t.Error(err)
			return query
		}
		mu.Lock()
		defer mu.Unlock()
		h := fnv.New32a() // a repeated question has the same type again
		h.Write(m.Question[0].Name.WireFormat())
		m.Question[0].Type = types[h.Sum32()%uint32(len(types))]
		if query, err = m.WireFormat(); err != nil {
			t.Error(err)
		}
		return query
	}, func(response []byte) []byte {
		m, err := dns.MessageFromWireFormat(response)
		if err != nil {
			t.Error(err)
			return nil
		}
		payload, err := payloadOf(&m, domain)
		if err != nil {
			t.Errorf("type %d: %v", m.Question[0].Type, err)
			return nil
		}
		mu.Lock()
		defer mu.Unlock()
		packets.add(payload)
		if len(payload) > 100 {
			withData[m.Question[0].Type]++
		}
		m.Question[0].Type, m.Answer[0].Type, m.Answer[0].Data = txt, txt, dns.EncodeRDataTXT(payload)
		if response, err = m.WireFormat(); err != nil {
			t.Error(err)
		}
		return response
	})
	tunnel := newClient(t, relayAddr, pubkey)
	defer tunnel.Close()
	connectTunnel(t, tunnel).Close()
	for i, inUse := range [][]uint16{{txt}, {null}, {caa}, {txt}, {txt, null, caa}} {
		mu.Lock()
		types, packets.largest = inUse, 0
		clear(withData)
		mu.Unlock()
		// Queries that are under way still have the types from before, and the size of a packet that another
		// one overtakes does not count. So it can take several streams until all is seen.
		for try := 1; ; try++ {
			stream, err := tunnel.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			stream.SetDeadline(time.Now().Add(40 * time.Second))
			if _, err := io.ReadFull(stream, make([]byte, size)); err != nil {
				t.Fatalf("step %d: %v", i, err)
			}
			stream.Close()
			mu.Lock()
			largest, seen := packets.largest, maps.Clone(withData)
			mu.Unlock()
			expected := largestPackets["caa"]
			without := slices.IndexFunc(inUse, func(qtype uint16) bool { return seen[qtype] == 0 })
			if largest == expected && without < 0 {
				break
			}
			if largest > expected || try == 10 {
				t.Errorf("step %d, types %d: the largest packet has %d bytes, expected %d; answers with data: %v", i, inUse, largest, expected, seen)
				break
			}
		}
	}
}

// The same question with two types, for example through two resolvers, is two questions: each gets an
// answer of its type. With one whose packets have less room, it is not from the client.
func TestSameQuestionWithTwoTypes(t *testing.T) {
	serveAllTypes(t)
	serverAddr, _ := newEchoServer(t)
	domain := mustParseNames(t, "t.example.com")[0]
	conn, err := net.Dial("udp", serverAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Minute))
	types := []uint16{dns.RRTypeTXT, dns.RRTypeNULL, 65280, 65534, dns.RRTypeHTTPS, dns.RRTypeA, dns.RRTypeCNAME, dns.RRTypeNS, dns.RRTypeAAAA, dns.RRTypeTXT}
	for i, qtype := range types {
		m, err := dns.MessageFromWireFormat(queryOfType(t, pollOf("abcd", 1), qtype))
		if err != nil {
			t.Fatal(err)
		}
		m.ID = uint16(i)
		if _, err := conn.Write(otherSuffix(t, &m, testDomain, domain)); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, 4096)
	for range types {
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		m, err := dns.MessageFromWireFormat(buf[:n])
		if err != nil || int(m.ID) >= len(types) || m.Question[0].Type != types[m.ID] || m.Flags != 0x8400 {
			t.Fatalf("%+v, %v", m, err)
		}
		if qtype := types[m.ID]; classOf(qtype) != classLarge {
			if len(m.Answer) > 0 {
				t.Errorf("type %d: %d records", qtype, len(m.Answer))
			}
		} else if payload, err := payloadOf(&m, domain); err != nil || len(payload) > 0 {
			t.Errorf("type %d: %q, %v", qtype, payload, err)
		}
	}
}
