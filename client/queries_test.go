package client

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// recordingResolver is a connection to a resolver that keeps the queries and when they came.
// It returns only the answers of the test.
type recordingResolver struct {
	net.PacketConn
	answers chan []byte

	mu      sync.Mutex
	queries []*dns.Message
	times   []time.Time
}

func newRecordingResolver() *recordingResolver {
	return &recordingResolver{answers: make(chan []byte)}
}

func (r *recordingResolver) WriteTo(p []byte, _ net.Addr) (int, error) {
	query, err := dns.MessageFromWireFormat(p)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queries = append(r.queries, &query)
	r.times = append(r.times, time.Now())
	return len(p), err
}

func (r *recordingResolver) ReadFrom(p []byte) (int, net.Addr, error) {
	answer, ok := <-r.answers
	if !ok {
		return 0, nil, net.ErrClosed
	}
	return copy(p, answer), turbotunnel.DummyAddr{}, nil
}

// sentSince returns how long after start the queries were sent.
func (r *recordingResolver) sentSince(start time.Time) (times []time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, at := range r.times {
		times = append(times, at.Sub(start))
	}
	return times
}

// The released servers, and with DnsttCompat those of dnstt, take these queries. If the format
// changes here and in the server at once, a test with both does not show it.
func TestQueryFormat(t *testing.T) {
	domain := dns.Name{[]byte("t"), []byte("example")}
	const packet, times = "packet", 3 // how often each query is sent, to see what is random in it
	for _, test := range []struct {
		wireConfig                turbotunnel.WireConfig
		payload                   string
		beforeRandom, afterRandom string // after the client ID
		randomBytes               int
	}{
		{turbotunnel.WireConfig{ClientIDSize: 4}, packet, "\x06packet", "", 0},
		{turbotunnel.WireConfig{ClientIDSize: 4}, "", "", "", 4},
		{turbotunnel.WireConfig{ClientIDSize: 8, Compat: true}, packet, "\xe3", "\x06packet", 3},
		{turbotunnel.WireConfig{ClientIDSize: 8, Compat: true}, "", "\xe8", "", 8},
	} {
		t.Run(fmt.Sprintf("dnstt %v, %d bytes", test.wireConfig.Compat, len(test.payload)), func(t *testing.T) {
			resolver := newRecordingResolver()
			c := &DNSPacketConn{clientID: turbotunnel.NewClientID(test.wireConfig.ClientIDSize), wireConfig: test.wireConfig, domain: domain, rrType: dns.RRTypeNULL}
			ids, randoms := make(map[uint16]bool), make(map[string]bool)
			for range times {
				if err := c.send(resolver, []byte(test.payload), nil); err != nil {
					t.Fatal(err)
				}
			}
			for _, query := range resolver.queries {
				ids[query.ID] = true
				// Without RD (0x0100), a resolver does not ask the server.
				if query.Flags != 0x0100 || len(query.Question) != 1 || len(query.Answer)+len(query.Authority) != 0 {
					t.Fatalf("not a usual query: %+v", query)
				}
				question := query.Question[0]
				if question.Type != dns.RRTypeNULL || question.Class != dns.ClassIN {
					t.Errorf("type %d, class %d", question.Type, question.Class)
				}
				// With less than 4096 bytes, answers would be smaller.
				if len(query.Additional) != 1 || query.Additional[0].Type != dns.RRTypeOPT || query.Additional[0].Class != 4096 || query.Additional[0].TTL != 0 {
					t.Errorf("EDNS: %+v", query.Additional)
				}
				labels, ok := question.Name.TrimSuffix(domain)
				data, err := base32Encoding.DecodeString(strings.ToUpper(string(bytes.Join(labels, nil))))
				if !ok || err != nil {
					t.Fatalf("%v: %v", question.Name, err)
				}
				rest, ok1 := bytes.CutPrefix(data, append(c.clientID.Bytes(), test.beforeRandom...))
				rest, ok2 := bytes.CutSuffix(rest, []byte(test.afterRandom))
				if !ok1 || !ok2 || len(rest) != test.randomBytes {
					t.Fatalf("client %v sent %x", c.clientID, data)
				}
				randoms[string(rest)] = true
			}
			if len(ids) == 1 {
				t.Error("all queries have the same ID")
			}
			// Resolvers have the answer to a query that they know in their cache.
			if test.randomBytes > 0 && len(randoms) != times {
				t.Error("some queries are equal")
			}
		})
	}
}

// openRecorded returns the layer of DNS that a tunnel puts on top of a recordingResolver.
func openRecorded(server TunnelServer) (*recordingResolver, *transport) {
	resolver := newRecordingResolver()
	tr := &transport{resolverConn: resolver, remoteAddr: turbotunnel.DummyAddr{}, isAnswer: new(answerFilter)}
	(&Tunnel{TunnelServer: server}).openDNS(tr, dns.Name{[]byte("t"), []byte("example")}, nil)
	return resolver, tr
}

// Every connection has a client ID of its own, also in one program. The server would send the
// data of clients with the same ID to any of them.
func TestClientIDsDiffer(t *testing.T) {
	for _, server := range []TunnelServer{{}, {ClientIDSize: 4}, {DnsttCompat: true}} {
		synctest.Test(t, func(t *testing.T) {
			ids := make(map[string]bool)
			for range 3 {
				resolver, tr := openRecorded(server)
				tr.dnsPacketConn.WriteTo([]byte("packet"), tr.remoteAddr)
				synctest.Wait()
				ids[string(resolver.queries[0].Question[0].Name[0][:6])] = true // 30 bits of the ID
				tr.dnsPacketConn.Close()
				close(resolver.answers)
			}
			if len(ids) != 3 {
				t.Errorf("%+v: 3 connections have %d client IDs", server, len(ids))
			}
		})
	}
}

// Without anything to send, the client asks for data after 0.5 s, and then less often, but
// at least every 10 s, or the resolver and the server would forget it. After a packet or an
// answer with data, it begins from the start.
func TestPollTimes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		domain := dns.Name{[]byte("t"), []byte("example")}
		resolver := newRecordingResolver()
		c := NewDNSPacketConn(resolver, turbotunnel.DummyAddr{}, domain, nil, 0, 0, turbotunnel.WireConfig{ClientIDSize: 4}, nil, 0, 0, "")
		const ms = time.Millisecond
		queriesAfter := func(what string, event func(), expected ...time.Duration) {
			t.Helper()
			synctest.Wait()
			resolver.mu.Lock()
			resolver.times = nil
			resolver.mu.Unlock()
			start := time.Now()
			event()
			time.Sleep(expected[len(expected)-1] + ms)
			if times := resolver.sentSince(start); !slices.Equal(times, expected) {
				t.Errorf("%s: queries after %v, expected %v", what, times, expected)
			}
		}
		queriesAfter("nothing", func() {}, 500*ms, 1500*ms, 3500*ms, 7500*ms, 15500*ms, 25500*ms, 35500*ms)
		queriesAfter("a packet", func() { c.WriteTo([]byte("packet"), turbotunnel.DummyAddr{}) }, 0, 500*ms, 1500*ms)

		answer := &dns.Message{Flags: 0x8400, Answer: []dns.RR{{Name: domain, Type: dns.RRTypeTXT, Class: dns.ClassIN, Data: dns.EncodeRDataTXT([]byte("\x00\x04data"))}}}
		p, err := answer.WireFormat()
		if err != nil {
			t.Fatal(err)
		}
		queriesAfter("an answer", func() { resolver.answers <- p }, 0, 500*ms, 1500*ms)

		c.Close()
		close(resolver.answers)
	})
}

// With RPS, the client sends no more queries than that in a second, and everything in the end.
func TestRPS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resolver, tr := openRecorded(TunnelServer{ClientIDSize: 4, RPS: 5})
		start := time.Now()
		for range 20 {
			tr.dnsPacketConn.WriteTo([]byte("packet"), tr.remoteAddr)
		}
		time.Sleep(10 * time.Second)
		times := resolver.sentSince(start)
		if len(times) < 20 {
			t.Fatalf("only %d queries", len(times))
		}
		// At the start, those of one second can go at once.
		for i, at := range times {
			if least := time.Duration(i-5) * time.Second / 5; at < least {
				t.Fatalf("query %d after %v, expected at least %v", i, at, least)
			}
		}
		tr.dnsPacketConn.Close()
		close(resolver.answers)
	})
}

// blockedResolver is a connection to a resolver that takes no query.
type blockedResolver struct {
	*recordingResolver
	release chan struct{}
}

func (r blockedResolver) WriteTo(p []byte, _ net.Addr) (int, error) {
	<-r.release
	return len(p), nil
}

// With QueueOverflowBlock, KCP waits when the queue to the resolver is full.
func TestQueueOverflowSetting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resolver := blockedResolver{newRecordingResolver(), make(chan struct{})}
		tunnel := &Tunnel{TunnelServer: TunnelServer{ClientIDSize: 4}, PacketQueueSize: 3, QueueOverflowMode: turbotunnel.QueueOverflowBlock}
		tr := &transport{resolverConn: resolver, remoteAddr: turbotunnel.DummyAddr{}, isAnswer: new(answerFilter)}
		tunnel.openDNS(tr, dns.Name{[]byte("t"), []byte("example")}, nil)
		packet := []byte("packet")
		tr.dnsPacketConn.WriteTo(packet, tr.remoteAddr)
		synctest.Wait() // it has left the queue
		sent := 0
		go func() {
			for range 10 {
				tr.dnsPacketConn.WriteTo(packet, tr.remoteAddr)
				sent++
			}
		}()
		synctest.Wait()
		if sent != 3 {
			t.Errorf("%d packets are sent to a queue for 3", sent)
		}
		tr.dnsPacketConn.Close()
		close(resolver.release)
		close(resolver.answers)
	})
}

// Every packet of KCP tells the server how much the client takes at once.
func TestKCPWindowSize(t *testing.T) {
	queue := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, "")
	defer queue.Close()
	tunnel := &Tunnel{KCPWindowSize: 77}
	conn, _, err := tunnel.openKCP(&transport{remoteAddr: turbotunnel.DummyAddr{}, dnsPacketConn: &DNSPacketConn{QueuePacketConn: queue}}, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	p := mustSend(t, queue.OutgoingQueue(turbotunnel.DummyAddr{}), "no packet")
	if n := binary.LittleEndian.Uint16(p[6:]); n != 77 {
		t.Errorf("a window of %d packets, expected 77", n)
	}
}
