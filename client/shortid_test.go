package client

import (
	"strings"
	"testing"

	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/dns"
)

// The client begins with 2 bytes only if a query has room for less than 6 bytes of data with 4. With the default names, that takes a
// domain of more than 43 characters.
func TestShortIDMTU(t *testing.T) {
	for _, test := range []struct {
		server      TunnelServer
		least, most int // characters in the domain for which it does, or 0 if never
	}{
		{TunnelServer{}, 44, 51},
		{TunnelServer{MaxQnameLen: 80}, 23, 30},
		{TunnelServer{MaxQnameLen: shortQnameLen}, 4, 11},
		{TunnelServer{MaxQnameLen: 253}, 196, 203},
		{TunnelServer{MaxQnameLen: shortQnameLen, ClientIDSize: 4}, 0, 0}, // it is set
		{TunnelServer{MaxQnameLen: shortQnameLen, ClientIDSize: 2}, 0, 0},
		{TunnelServer{MaxQnameLen: shortQnameLen, DnsttCompat: true}, 0, 0},
		{TunnelServer{MaxQnameLen: shortQnameLen, MTU: 25}, 0, 0}, // a shorter ID leaves no more room
	} {
		for n := 3; n <= 220; n++ {
			domain, err := dns.ParseName(strings.Repeat("a.", 110)[:(n-1)/2*2] + strings.Repeat("a", 2-n%2))
			if err != nil {
				t.Fatal(err)
			}
			if len(domain.String()) != n {
				t.Fatal(domain)
			}
			ts := test.server
			ts.Addr = domain
			tunnel := &Tunnel{TunnelServer: ts}
			long, _ := tunnel.mtu(domain, 0)
			short := tunnel.shortIDMTU(domain)
			if expected := test.most > 0 && test.least <= n && n <= test.most; (short > 0) != expected {
				t.Errorf("%+v, %d characters: %d, and with a longer ID %d", test.server, n, short, long)
			}
			if short > 0 && (short <= long || short > long+2 || long-kcp.IKCP_OVERHEAD >= 6) {
				t.Errorf("%+v, %d characters: %d instead of %d", test.server, n, short, long)
			}
			if short >= 2*kcp.IKCP_OVERHEAD { // else a packet would have room for two acknowledgements only with the shorter ID, see ackList.isDue
				t.Errorf("%+v, %d characters: %d", test.server, n, short)
			}
			tunnel.idMemory.refuse.Store(true)
			if short := tunnel.shortIDMTU(domain); short > 0 {
				t.Errorf("%+v, %d characters: %d, although the server does not understand it", test.server, n, short)
			}
		}
	}
}

// A search that begins with 2 bytes never sends a longer ID. The same signs as in the others end it, once, and the next conversation is as
// always.
func TestIDSearchShort(t *testing.T) {
	hello := ackPacket(testConv)
	var memory idMemory
	s, _, _ := newTestSearch(&memory)
	refused := 0
	s.beginShort(func() { refused++ })
	s.start(testConv)
	if id, other := s.next(hello); id.Len() != 2 || other != "" {
		t.Fatalf("sends with %x and %x", id, other)
	}
	s.received(s.send(hello), nil)
	for _, resp := range s.asks(t, hello) {
		if refused > 0 || memory.refuse.Load() {
			t.Fatal("refused too soon")
		}
		s.received(resp, nil)
		if s.both {
			t.Fatal("tries both, but the packets do not fit")
		}
		if refused > 0 {
			break
		}
	}
	if refused != 1 || !memory.refuse.Load() || s.wakes() {
		t.Errorf("refused %d times", refused)
	}
	s.start(testConv + 1)
	if id, other := s.next(hello); id.Len() != 4 || other != "" {
		t.Errorf("the next conversation begins with %x and %x", id, other)
	}

	// With an answer, it goes on, and says nothing about the default.
	memory = idMemory{}
	for range 2 {
		s, _, _ = newTestSearch(&memory)
		s.beginShort(func() { t.Error("refused") })
		s.start(testConv)
		if s.received(s.send(hello), payloadOf(hello)); !s.over.Load() || s.found.Len() != 2 {
			t.Errorf("found %x", s.found)
		}
	}
	if s = newIDSearch(&memory, s.log); s.ids[0].Len() != 4 || memory.refuse.Load() {
		t.Errorf("without beginShort, the next one begins with %d bytes", s.ids[0].Len())
	}
}
