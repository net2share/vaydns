package client

import (
	"net"
	"strings"
	"testing"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

func TestDefaultClientIDSize(t *testing.T) {
	for _, test := range []struct {
		server     TunnelServer
		wireConfig turbotunnel.WireConfig
		hint       string
	}{
		{TunnelServer{}, turbotunnel.WireConfig{ClientIDSize: 4}, "client ID size 4 (or 2, as before v0.3.0; the client tries both)"},
		{TunnelServer{Addr: dns.Name{[]byte(strings.Repeat("a", 52))}}, turbotunnel.WireConfig{ClientIDSize: 2}, "client ID size 2 (the domain is too long for 4)"},
		{TunnelServer{ClientIDSize: 4}, turbotunnel.WireConfig{ClientIDSize: 4}, "client ID size 4 (the default is 4,"},
		{TunnelServer{ClientIDSize: 2}, turbotunnel.WireConfig{ClientIDSize: 2}, "client ID size 2 "},
		{TunnelServer{ClientIDSize: 2, DnsttCompat: true}, turbotunnel.WireConfig{ClientIDSize: 8, Compat: true}, "dnstt"},
	} {
		if wireConfig := test.server.wireConfig(test.server.Addr); wireConfig != test.wireConfig {
			t.Errorf("%+v, expected %+v", wireConfig, test.wireConfig)
		}
		if hint := test.server.whatToCheck(); !strings.Contains(hint, test.hint) {
			t.Errorf("%q does not contain %q", hint, test.hint)
		}
	}
}

// A client without a size works with all domains with which it has worked before v0.3.0. If the
// domain is too long for 4 bytes, it uses 2 and does not look for another size.
func TestClientIDSizeForLongDomains(t *testing.T) {
	for _, test := range []struct {
		server TunnelServer
		most4  int // characters in the domain for ClientIDs of 4 bytes
		most2  int
	}{
		{TunnelServer{}, 51, 54},
		{TunnelServer{MaxQnameLen: 80}, 30, 33},
		{TunnelServer{MaxQnameLen: shortQnameLen}, 11, 14},
		{TunnelServer{MaxQnameLen: 253}, 200, 200}, // longer than those here
		{TunnelServer{MaxNumLabels: 1}, 51, 54},
	} {
		for n := 5; n <= 190; n++ {
			domain, err := dns.ParseName(strings.Repeat("a.", 100)[:n/2*2] + strings.Repeat("a", 1+n%2))
			if err != nil {
				t.Fatal(err)
			}
			n := len(domain.String())
			ts := test.server
			ts.Addr = domain
			tunnel := &Tunnel{TunnelServer: ts}
			size, finds := ts.wireConfig(domain).ClientIDSize, ts.findsIDSize(domain)
			if want := n <= test.most4; finds != want || (size == 4) != want || !want && size != 2 {
				t.Errorf("%+v, %d characters: size %d, finds it: %v", test.server, n, size, finds)
			}
			if _, err := tunnel.mtu(domain, 0); (err == nil) != (n <= test.most2) {
				t.Errorf("%+v, %d characters: %v", test.server, n, err)
			}
			// A size that is set is not changed.
			ts.ClientIDSize = 4
			if size := ts.wireConfig(domain).ClientIDSize; size != 4 || ts.findsIDSize(domain) {
				t.Errorf("%+v, %d characters: size %d", ts, n, size)
			}
		}
	}
}

// The deprecated steps can have a domain of their own. Then its length counts, not that of Addr.
func TestClientIDSizeForDomainOfSteps(t *testing.T) {
	name := func(n int) dns.Name {
		domain, err := dns.ParseName(strings.Repeat("a", n-4) + ".com")
		if err != nil {
			t.Fatal(err)
		}
		return domain
	}
	const most4, most2 = 51, 54
	for _, addr := range []int{8, most4, most4 + 1, most2} {
		for _, own := range []int{8, most4, most4 + 1, most2} {
			resolver, err := NewResolver(ResolverTypeUDP, "127.0.0.1:9")
			if err != nil {
				t.Fatal(err)
			}
			tunnel := &Tunnel{Resolver: resolver, TunnelServer: TunnelServer{Addr: name(addr), PubKey: strings.Repeat("01", 32)}}
			defer tunnel.Close()
			if err := tunnel.InitiateResolverConnection(); err != nil {
				t.Fatal(err)
			}
			if err := tunnel.InitiateDNSPacketConn(name(own)); err != nil {
				t.Fatal(err)
			}
			if err := tunnel.InitiateKCPConn(0); err != nil {
				t.Fatalf("Addr with %d characters, domain with %d: %v", addr, own, err)
			}
			c, size := tunnel.dnsPacketConn, DefaultClientIDSize
			if own > most4 {
				size = oldClientIDSize
			}
			room := DNSNameCapacity(name(own), DefaultMaxQnameLen, 0) - c.wireConfig.DataOverhead()
			if c.wireConfig.ClientIDSize != size || c.clientID.Len() != size || (c.search != nil) != (own <= most4) || tunnel.TunnelServer.MTU != room {
				t.Errorf("Addr with %d characters, domain with %d: size %d, ID %d, search: %v, MTU %d instead of %d",
					addr, own, c.wireConfig.ClientIDSize, c.clientID.Len(), c.search != nil, tunnel.TunnelServer.MTU, room)
			}
		}
	}
}

// If nothing gets through, the resolver may drop long names. The hint names a length that works
// with the strictest resolvers that we know, but only settings that fit the domain.
func TestHintAboutLongNames(t *testing.T) {
	const length = "try a maximum QNAME length of 61"
	for _, test := range []struct {
		domain string
		server TunnelServer
		want   string // at the end
	}{
		{"t.ex.com", TunnelServer{}, length},
		{"abc.defg.hi", TunnelServer{}, length},  // 11 characters
		{"abcd.efgh.ij", TunnelServer{}, length}, // with 2 bytes by itself
		{"abcd.efgh.ij", TunnelServer{ClientIDSize: 4}, length + " with client ID size 2, if the server accepts it"},
		{"abcd.efgh.ij", TunnelServer{ClientIDSize: 2}, length},
		{"ab.cdefgh.ijkl", TunnelServer{MaxQnameLen: 80}, length}, // 14
		{"abc.cdefgh.ijkl", TunnelServer{}, "try a tunnel with a shorter domain"},
		{"abc.cdefgh.ijkl", TunnelServer{ClientIDSize: 2}, "try a tunnel with a shorter domain"},
		{"t.ex.com", TunnelServer{MaxQnameLen: shortQnameLen}, "no dnstt compatibility"},
		{"t.ex.com", TunnelServer{DnsttCompat: true}, "dnstt compatibility"}, // does not fit into such names
	} {
		domain, err := dns.ParseName(test.domain)
		if err != nil {
			t.Fatal(err)
		}
		test.server.Addr = domain
		if hint := test.server.whatToCheck(); !strings.HasSuffix(hint, test.want) {
			t.Errorf("%s, %+v: %q", test.domain, test.server, hint)
		}
	}
}

// Many resolvers drop queries whose names have more than 101 characters, without the dot at the
// end. A client with longer ones does not work at all there. So with the default settings, a name
// has at most 100, as before v0.3.0, whatever the domain and the size of the ClientID.
func TestDefaultNameLength(t *testing.T) {
	const limit = 100
	for n := 1; n <= 63; n++ {
		for _, size := range []int{oldClientIDSize, DefaultClientIDSize} {
			tunnel := withSettings(new(Tunnel))
			tunnel.TunnelServer.ClientIDSize = size
			domain, err := dns.ParseName(strings.Repeat("a", n) + ".example.com")
			if err != nil {
				t.Fatal(err)
			}
			tunnel.TunnelServer.Addr = domain
			mtu, err := tunnel.mtu(domain, 0)
			if err != nil { // the domain is too long
				if n < 25 {
					t.Errorf("%v: %v", domain, err)
				}
				continue
			}
			var transport nameRecorder
			c := &DNSPacketConn{clientID: turbotunnel.NewClientID(size), wireConfig: tunnel.TunnelServer.wireConfig(domain), domain: domain,
				rrType: dns.RRTypeTXT, maxQnameLen: tunnel.TunnelServer.effectiveMaxQnameLen()}
			for _, packet := range [][]byte{nil, make([]byte, mtu)} {
				if err := c.send(&transport, packet, nil); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range transport.names {
				if len(name) > limit {
					t.Errorf("a name of %d characters: %s", len(name), name)
				}
			}
			// Nothing of the largest packet has been cut off.
			if last := transport.names[1]; base32Encoding.DecodedLen(len(strings.ReplaceAll(strings.TrimSuffix(last, "."+domain.String()), ".", ""))) != size+1+mtu {
				t.Errorf("%v: a packet of %d bytes does not fit into %s", domain, mtu, last)
			}
		}
	}
}

// nameRecorder keeps the names of the queries that are sent with it.
type nameRecorder struct {
	net.PacketConn // its other methods are not used
	names          []string
}

func (r *nameRecorder) WriteTo(p []byte, _ net.Addr) (int, error) {
	query, err := dns.MessageFromWireFormat(p)
	if err != nil {
		return 0, err
	}
	r.names = append(r.names, query.Question[0].Name.String())
	return len(p), nil
}
