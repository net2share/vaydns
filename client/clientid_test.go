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
		{TunnelServer{ClientIDSize: 4}, turbotunnel.WireConfig{ClientIDSize: 4}, "client ID size 4 (the default is 4,"},
		{TunnelServer{ClientIDSize: 2}, turbotunnel.WireConfig{ClientIDSize: 2}, "client ID size 2 "},
		{TunnelServer{ClientIDSize: 2, DnsttCompat: true}, turbotunnel.WireConfig{ClientIDSize: 8, Compat: true}, "dnstt"},
	} {
		if wireConfig := test.server.wireConfig(); wireConfig != test.wireConfig {
			t.Errorf("%+v, expected %+v", wireConfig, test.wireConfig)
		}
		if hint := test.server.whatToCheck(); !strings.Contains(hint, test.hint) {
			t.Errorf("%q does not contain %q", hint, test.hint)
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
		{"abc.defg.hi", TunnelServer{}, length}, // 11 characters
		{"abcd.efgh.ij", TunnelServer{}, length + " with client ID size 2, if the server accepts it"},
		{"abcd.efgh.ij", TunnelServer{ClientIDSize: 2}, length},
		{"ab.cdefgh.ijkl", TunnelServer{MaxQnameLen: 80}, length + " with client ID size 2, if the server accepts it"}, // 14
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
			c := &DNSPacketConn{clientID: turbotunnel.NewClientID(size), wireConfig: tunnel.TunnelServer.wireConfig(), domain: domain,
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
