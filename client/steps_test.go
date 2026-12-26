package client

import (
	"strings"
	"testing"

	"github.com/net2share/vaydns/dns"
)

// Every setup step needs the one before it.
func TestStepsWithoutPreviousStep(t *testing.T) {
	resolver, err := NewResolver(ResolverTypeUDP, "127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewTunnelServer("t.example.com", strings.Repeat("01", 32))
	if err != nil {
		t.Fatal(err)
	}
	tunnel, err := NewTunnel(resolver, server)
	if err != nil {
		t.Fatal(err)
	}
	for name, step := range map[string]func() error{
		"InitiateDNSPacketConn": func() error { return tunnel.InitiateDNSPacketConn(server.Addr) },
		"InitiateKCPConn":       func() error { return tunnel.InitiateKCPConn(0) },
		"InitiateNoiseChannel":  tunnel.InitiateNoiseChannel,
		"InitiateSmuxSession":   tunnel.InitiateSmuxSession,
		"OpenStream": func() error {
			_, err := tunnel.OpenStream()
			return err
		},
	} {
		if err := step(); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if err := tunnel.Close(); err != nil {
		t.Error(err)
	}
}

func TestOutboundWithoutServers(t *testing.T) {
	resolvers := []Resolver{{ResolverType: ResolverTypeUDP, ResolverAddr: "127.0.0.1:9"}}
	servers := []TunnelServer{{Addr: dns.Name{[]byte("t")}}}
	for _, outbound := range []*Outbound{
		NewOutbound(nil, nil),
		NewOutbound(resolvers, nil),
		NewOutbound(nil, servers),
	} {
		if err := outbound.Start("127.0.0.1:0"); err == nil {
			t.Error("no error")
		}
	}
}
