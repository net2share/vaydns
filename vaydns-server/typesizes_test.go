package main

import (
	"encoding/binary"
	"io"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// typedClient is a client of which the server knows the types, without a tunnel.
type typedClient struct {
	paths  *clientPaths
	id     turbotunnel.ClientID
	now    time.Time
	number int    // of questions
	next   uint32 // the segment that the server sends next
	una    uint32 // the segments that the client has
}

func newTypedClient() *typedClient {
	return &typedClient{paths: newClientPaths(nil), id: "abcd", now: time.Unix(1e9, 0)}
}

// ask sends a query, and returns whether it counts.
func (c *typedClient) ask(qtype uint16) bool {
	c.number++
	c.now = c.now.Add(50 * time.Millisecond)
	packet := kcpSegment(7, kcp.IKCP_CMD_ACK, uint32(c.number), c.una, 0)
	question := append(append([]byte(c.id), byte(len(packet))), packet...)
	return c.paths.whoAsks(question, 4, qtype, c.now) == fromClient
}

// answer sends the next segment in an answer of a type, and arrives says whether the client gets it.
func (c *typedClient) answer(qtype uint16, arrives bool) {
	packet := kcpSegment(7, kcp.IKCP_CMD_PUSH, c.next, 0, 10)
	payload := append(binary.BigEndian.AppendUint16(nil, uint16(len(packet))), packet...)
	c.paths.sentAs(c.id, qtype, payload)
	c.paths.sent(c.id, payload, c.now)
	if arrives {
		c.next++
		c.una = c.next
	}
}

func (c *typedClient) sizes() []uint16 {
	groups, _ := c.paths.typesOf(c.id, c.now)
	return groups
}

// Once answers of a type have reached a client, its queries with it count and its packets fit it,
// whatever other queries come for the same client, and also after a silence.
func TestConfirmedType(t *testing.T) {
	const txt = dns.RRTypeTXT
	for _, own := range []uint16{dns.RRTypeA, dns.RRTypeNS, dns.RRTypeAAAA, dns.RRTypeCNAME} {
		c := newTypedClient()
		for !c.ask(own) {
		}
		c.answer(own, true)
		c.ask(own) // with the acknowledgement
		for i := range 2000 {
			for range 10 {
				c.ask(txt)
			}
			c.answer(txt, false) // to somebody else
			if !c.ask(own) {
				t.Fatalf("type %d: query %d does not count", own, i)
			}
		}
		c.now = c.now.Add(2 * sizeTime)
		c.ask(txt)
		if !slices.Contains(c.sizes(), sizeGroup(own)) {
			t.Errorf("type %d: sizes for %d after a silence", own, c.sizes())
		}
	}
}

// A type whose answers never reach the client is forgotten as before, however long only its queries
// have come. So is one that the client has changed.
func TestUnconfirmedType(t *testing.T) {
	const a, txt = dns.RRTypeA, dns.RRTypeTXT
	for name, change := range map[string]bool{"of a resolver": false, "changed": true} {
		c := newTypedClient()
		for range 200 { // only these arrive for a while
			c.ask(a)
			c.answer(a, change)
		}
		for range 1000 {
			c.ask(txt)
			c.answer(txt, true)
			c.ask(a)
		}
		if groups := c.sizes(); !slices.Equal(groups, []uint16{txt}) {
			t.Errorf("%s: sizes for %d", name, groups)
		}
	}
}

// A segment that was sent again confirms no type: it may have arrived with the other one.
func TestResentSegment(t *testing.T) {
	const a, txt = dns.RRTypeA, dns.RRTypeTXT
	c := newTypedClient()
	for range 20 {
		c.ask(a)
	}
	c.answer(a, false)
	c.answer(txt, true) // the same segment
	c.ask(txt)          // with the acknowledgement
	for range 300 {     // 15 s
		c.ask(txt)
	}
	if groups := c.sizes(); !slices.Equal(groups, []uint16{txt}) {
		t.Errorf("sizes for %d", groups)
	}
}

// A session goes on when, after its beginning, each of its queries also comes with TXT, and gets its
// data with its own type.
func TestSessionWithSecondType(t *testing.T) {
	serveAllTypes(t)
	const size = 20_000
	serverAddr, pubkey := newServer(t, func(conn net.Conn) { conn.Write(make([]byte, size)) })
	for _, name := range []string{"a", "ns", "aaaa", "cname"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			other, err := net.Dial("udp", serverAddr)
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			var second atomic.Bool
			relayAddr := newRelayBothWays(t, func() string { return serverAddr }, func(query []byte) []byte {
				if m, err := dns.MessageFromWireFormat(query); err == nil && second.Load() {
					m.Question[0].Type = dns.RRTypeTXT
					if query, err := m.WireFormat(); err == nil {
						other.Write(query)
					}
				}
				return query
			}, func(response []byte) []byte { return response })
			tunnel := newClient(t, relayAddr, pubkey)
			defer tunnel.Close()
			tunnel.TunnelServer.RecordType = name
			connectTunnel(t, tunnel).Close()
			for _, what := range []string{"before", "with both types", "then"} {
				stream, err := tunnel.OpenStream()
				if err != nil {
					t.Fatal(err)
				}
				stream.SetDeadline(time.Now().Add(40 * time.Second))
				if n, err := io.ReadFull(stream, make([]byte, size)); err != nil {
					t.Fatalf("%s: %d bytes, %v", what, n, err)
				}
				stream.Close()
				second.Store(true)
			}
		})
	}
}
