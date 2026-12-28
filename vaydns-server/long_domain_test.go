package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// The server warns if and only if a client with the default settings does not start with the
// domain, or only with a size of the ClientID that the server does not accept.
func TestLongDomain(t *testing.T) {
	starts := func(domain dns.Name, size int) bool {
		resolver, err := client.NewResolver(client.ResolverTypeUDP, "127.0.0.1:9")
		if err != nil {
			t.Fatal(err)
		}
		server, err := client.NewTunnelServer(domain.String(), strings.Repeat("01", 32))
		if err != nil {
			t.Fatal(err)
		}
		server.ClientIDSize = size
		tunnel, err := client.NewTunnel(resolver, server)
		if err != nil {
			return false
		}
		defer tunnel.Close()
		return tunnel.InitiateResolverConnection() == nil && tunnel.InitiateDNSPacketConn(domain) == nil && tunnel.InitiateKCPConn(0) == nil
	}
	for n := 4; n <= 80; n++ {
		for _, name := range []string{strings.Repeat("a", min(n-4, 63)) + ".com", strings.Repeat("a.", n/2) + strings.Repeat("b", 1+n%2)} {
			domain, err := dns.ParseName(strings.TrimPrefix(name, "."))
			if err != nil {
				t.Fatal(err)
			}
			for _, size := range []int{0, 1, 2, 3, 4, 8} {
				got := longDomain(domain, turbotunnel.WireConfig{ClientIDSize: size})
				if (got == "") != starts(domain, size) {
					t.Errorf("%d characters, size %d: %q", len(domain.String()), size, got)
				}
				if got != "" && strings.Contains(got, "leave out -clientid-size") != starts(domain, 0) {
					t.Errorf("%d characters, size %d: %q", len(domain.String()), size, got)
				}
				// A domain with the length that the warning names is right.
				if _, after, found := strings.Cut(got, "at most "); found {
					var longest int
					fmt.Sscan(after, &longest)
					for n, want := range map[int]bool{longest: true, longest + 1: false} {
						if starts(dns.Name{[]byte(strings.Repeat("a", n))}, size) != want {
							t.Errorf("size %d, %d characters: %v", size, n, !want)
						}
					}
				}
			}
			if got := longDomain(domain, turbotunnel.WireConfig{ClientIDSize: 8, Compat: true}); got != "" {
				t.Errorf("%d characters, dnstt: %q", len(domain.String()), got)
			}
		}
	}
}
