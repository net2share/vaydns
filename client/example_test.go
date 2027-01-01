package client_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
)

// These are the examples of docs/client-library.md. They are compiled, but not run.

var (
	listenAddr = "127.0.0.1:7000"
	server     client.TunnelServer
)

// protect is VpnService.protect of an Android app.
func protect(fd int) bool { return true }

func ExampleResolver_dialerControl() {
	resolver := client.Resolver{
		ResolverType: client.ResolverTypeDOT,
		ResolverAddr: "1.1.1.1:853", // a name would be looked up without protection
		DialerControl: func(network, address string, c syscall.RawConn) error {
			protected := false
			if err := c.Control(func(fd uintptr) { protected = protect(int(fd)) }); err != nil {
				return err
			}
			if !protected {
				return errors.New("the socket is not protected")
			}
			return nil
		},
	}
	tunnel := &client.Tunnel{Resolver: resolver, TunnelServer: server}
	tunnel.ListenAndServe(listenAddr)
}

// core is another program that opens connections, such as a proxy core.
var core interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

func ExampleResolver_dialContext() {
	resolver := client.Resolver{
		ResolverType: client.ResolverTypeDOH,
		ResolverAddr: "https://dns.google/dns-query",
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			// network is "tcp" and address is "dns.google:443".
			return core.DialContext(ctx, network, address)
		},
	}
	tunnel := &client.Tunnel{Resolver: resolver, TunnelServer: server}
	tunnel.ListenAndServe(listenAddr)
}

// newPool returns a transport of the program.
func newPool(ctx context.Context) (net.PacketConn, error) { return nil, errors.New("not implemented") }

func ExampleResolver_open() {
	resolver := client.Resolver{
		Open: func(ctx context.Context) (net.PacketConn, error) {
			return newPool(ctx) // your code
		},
	}
	tunnel := &client.Tunnel{Resolver: resolver, TunnelServer: server}
	tunnel.ListenAndServe(listenAddr)
}

func ExampleResolver_PacketConn() {
	dot := client.Resolver{ResolverType: client.ResolverTypeDOT, ResolverAddr: "1.1.1.1:853"}
	resolver := client.Resolver{
		Open: func(ctx context.Context) (net.PacketConn, error) {
			conn, err := dot.PacketConn(ctx) // dot is another Resolver
			if err != nil {
				return nil, err
			}
			return &countingConn{PacketConn: conn}, nil
		},
	}
	tunnel := &client.Tunnel{Resolver: resolver, TunnelServer: server}
	tunnel.ListenAndServe(listenAddr)
}

// countingConn counts the queries.
type countingConn struct {
	net.PacketConn
	queries atomic.Int64
}

func (c *countingConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.queries.Add(1)
	return c.PacketConn.WriteTo(p, addr)
}

func ExampleTunnel_resolvers() {
	tunnel := &client.Tunnel{
		TunnelServer: server,
		Resolvers: []client.Resolver{ // instead of Resolver
			{ResolverType: client.ResolverTypeUDP, ResolverAddr: "8.8.8.8:53"},
			{ResolverType: client.ResolverTypeDOT, ResolverAddr: "1.1.1.1:853"},
		},
	}
	tunnel.ListenAndServe(listenAddr)
}

func ExampleTunnel_SetResolvers() {
	change := func() error {
		list := []client.Resolver{
			{ResolverType: client.ResolverTypeUDP, ResolverAddr: "8.8.8.8:53"},
			{ResolverType: client.ResolverTypeDOT, ResolverAddr: "1.1.1.1:853"},
		}
		tunnel := &client.Tunnel{TunnelServer: server, Resolvers: list}

		// Later, the app has found another one.
		list = append(list, client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: "9.9.9.9:53"})
		if err := tunnel.SetResolvers(list); err != nil {
			return err // a setting can never work, and nothing has changed
		}

		// And the user does not want the first one any more.
		list = list[1:]
		if err := tunnel.SetResolvers(list); err != nil {
			return err
		}
		return nil
	}
	if err := change(); err != nil {
		return
	}
}

func ExampleTunnel_SetDomains() {
	connect := func(publicKey string, resolvers []client.Resolver, third dns.Name) error {
		server, err := client.NewTunnelServer("t.example.com", publicKey)
		if err != nil {
			return err
		}
		second, err := dns.ParseName("t.example.net") // of github.com/net2share/vaydns/dns
		if err != nil {
			return err
		}
		server.Addr, server.Domains = nil, []dns.Name{server.Addr, second}
		tunnel := &client.Tunnel{TunnelServer: server, Resolvers: resolvers}

		if err := tunnel.SetDomains([]dns.Name{second, third}); err != nil {
			return err // a domain can never work, and nothing has changed
		}
		return nil
	}
	if err := connect("", nil, nil); err != nil {
		return
	}
}

func ExampleTunnel_ResolverStatus() {
	var tunnel client.Tunnel

	for _, s := range tunnel.ResolverStatus() {
		fmt.Println(s.Resolver.ResolverAddr, s.State, s.RoundTrip, s.Answered) // 8.8.8.8:53 in use 31ms 0.97
	}
}

func ExampleTunnel_ResolverStatus_replace() {
	var tunnel client.Tunnel
	var list, spare []client.Resolver

	for range time.Tick(10 * time.Second) {
		states, changed := tunnel.ResolverStatus(), false
		works := slices.ContainsFunc(states, func(s client.ResolverStatus) bool { return s.State == client.ResolverInUse })
		for i, r := range list {
			fails := !slices.ContainsFunc(states, func(s client.ResolverStatus) bool { // for all domains, if there are several
				isOfR := s.Resolver.ResolverType == r.ResolverType && s.Resolver.ResolverAddr == r.ResolverAddr
				isSilent := s.State == client.ResolverResting && time.Since(s.SilentSince) >= time.Minute
				return isOfR && s.State != client.ResolverUnusable && !isSilent
			})
			if works && fails && len(spare) > 0 { // without any that works, it is most likely the network
				list[i], spare, changed = spare[0], append(spare[1:], r), true
			}
		}
		if changed {
			if err := tunnel.SetResolvers(list); err != nil {
				fmt.Println(err)
			}
		}
	}
}
