package client

import (
	"strings"
	"testing"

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

// The longer ClientID must not take room from the data, whatever the domain.
func TestDefaultMTU(t *testing.T) {
	for n := 1; n <= 63; n++ {
		server, err := NewTunnelServer(strings.Repeat("a", n)+".example.com", strings.Repeat("01", 32))
		if err != nil {
			t.Fatal(err)
		}
		mtu := DNSNameCapacity(server.Addr, server.effectiveMaxQnameLen(), 0) - server.wireConfig().DataOverhead()
		if before := DNSNameCapacity(server.Addr, 101, 0) - 3; mtu < before {
			t.Errorf("%v: MTU %d, before %d", server.Addr, mtu, before)
		}
	}
}
