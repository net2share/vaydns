package client

import (
	"net/http"
	"strings"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func TestResolverCheckAddr(t *testing.T) {
	for _, test := range []struct {
		resolverType ResolverType
		addr         string
		ok           bool
	}{
		{ResolverTypeUDP, "192.0.2.1:53", true},
		{ResolverTypeUDP, "[2001:db8::1]:53", true},
		{ResolverTypeUDP, "resolver.example:53", true},
		{ResolverTypeUDP, "resolver.example:domain", true},
		{ResolverTypeUDP, ":53", true},
		{ResolverTypeUDP, "", false},
		{ResolverTypeUDP, "192.0.2.1", false},
		{ResolverTypeUDP, "192.0.2.1:", false},
		{ResolverTypeUDP, "192.0.2.1:0", false},
		{ResolverTypeUDP, "192.0.2.1:99999", false},
		{ResolverTypeUDP, "192.0.2.1:nonsense", false},
		{ResolverTypeUDP, "2001:db8::1:53", false},
		{ResolverTypeTCP, "192.0.2.1:53", true},
		{ResolverTypeTCP, "[2001:db8::1]:53", true},
		{ResolverTypeTCP, "resolver.example:domain", true},
		{ResolverTypeTCP, ":53", true},
		{ResolverTypeTCP, "", false},
		{ResolverTypeTCP, "192.0.2.1", false},
		{ResolverTypeTCP, "192.0.2.1:0", false},
		{ResolverTypeTCP, "2001:db8::1:53", false},
		{ResolverTypeTCP, "https://user:secret@resolver.example/dns-query", false},
		{ResolverTypeDOT, "resolver.example:853", true},
		{ResolverTypeDOT, "resolver.example", false},
		{ResolverTypeDOT, "resolver.example:", false},
		{ResolverTypeDOT, ":853", false},
		{ResolverTypeDOT, "https://user:secret@resolver.example/dns-query", false},
		{ResolverTypeDOH, "https://resolver.example/dns-query", true},
		{ResolverTypeDOH, "HTTPS://resolver.example:8443/", true},
		{ResolverTypeDOH, "https://[2001:db8::1]/dns-query", true},
		{ResolverTypeDOH, "https://user:secret@resolver.example/dns-query", true},
		{ResolverTypeDOH, "http://127.0.0.1:8080/dns-query", true},
		{ResolverTypeDOH, "http://:8080/dns-query", true},
		// Without brackets: the last part is the port. Go 1.26 refuses
		// these unless go.mod names an older version.
		{ResolverTypeDOH, "https://2001:db8::1:443/dns-query", true},
		{ResolverTypeDOH, "http://::/dns-query", true}, // this computer, port 80
		{ResolverTypeDOH, "http:///dns-query", false},
		{ResolverTypeDOH, "", false},
		{ResolverTypeDOH, "resolver.example", false},
		{ResolverTypeDOH, "resolver.example/dns-query", false},
		{ResolverTypeDOH, "192.0.2.1:443/dns-query", false},
		{ResolverTypeDOH, "https:///dns-query", false},
		{ResolverTypeDOH, "https://:443/dns-query", false},
		{ResolverTypeDOH, "https://resolver.example:99999/", false},
		{ResolverTypeDOH, "https://user:secret@resolver.example:99999/", false},
		{ResolverTypeDOH, "https://user:secret@resolver.example:port/", false},
		{ResolverTypeDOH, "https://user:secret#1@resolver.example/", false},
		{ResolverTypeDOH, "https:user:secret@resolver.example/", false},
		{ResolverTypeDOH, "user:secret@resolver.example/dns-query", false},
		{ResolverTypeDOH, "https://2001:db8::1/dns-query", false},
		{ResolverTypeDOH, "https://2001:db8::/dns-query", false},
		{ResolverTypeDOH, "https://2001::/dns-query", false},
		{ResolverTypeDOH, "https://2001:db8::1:/dns-query", false},
		{ResolverTypeDOH, "ftp://resolver.example/", false},
	} {
		resolver, err := NewResolver(test.resolverType, test.addr)
		if err != nil {
			t.Fatal(err)
		}
		if err := resolver.checkAddr(); (err == nil) != test.ok {
			t.Errorf("%s %+q: got error %v", test.resolverType, test.addr, err)
		} else if err != nil && strings.Contains(err.Error(), "secret") {
			t.Errorf("the password is in the message %q", err)
		}
	}

	// A RoundTripper may support other URLs.
	resolver := Resolver{ResolverType: ResolverTypeDOH, ResolverAddr: "other:resolver", RoundTripper: http.DefaultTransport}
	if err := resolver.checkAddr(); err != nil {
		t.Error(err)
	}
	resolver.ResolverAddr = "https://resolver.example:port/"
	if err := resolver.checkAddr(); err == nil {
		t.Error("no error for something that is not a URL")
	}
}

func TestListenAndServeInvalidResolver(t *testing.T) {
	resolver, err := NewResolver(ResolverTypeUDP, "192.0.2.1")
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
	result := make(chan error, 1)
	go func() { result <- tunnel.ListenAndServe("127.0.0.1:0") }()
	select {
	case err := <-result:
		if err == nil || !strings.Contains(err.Error(), "192.0.2.1") {
			t.Errorf("got error %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Error("no error for a resolver address without a port")
	}
}

func TestSampleUTLSDistribution(t *testing.T) {
	for _, spec := range []string{"", `\`, `Firefox\`, "0*Firefox", "0*Firefox,0*none", "Unknown"} {
		if id, err := SampleUTLSDistribution(spec); err == nil {
			t.Errorf("%+q: got %v and no error", spec, id)
		}
	}
	for spec, expected := range map[string]string{"Firefox": "Firefox", "0*none,Firefox": "Firefox", "3*Firefox,0*Chrome": "Firefox"} {
		id, err := SampleUTLSDistribution(spec)
		if err != nil {
			t.Errorf("%+q: %v", spec, err)
		} else if id == nil || id.Client != expected {
			t.Errorf("%+q: got %v", spec, id)
		}
	}
	if id, err := SampleUTLSDistribution("none,0*Firefox"); id == nil || *id != utls.HelloGolang || err != nil {
		t.Errorf("none: got %v, %v", id, err)
	}
}
