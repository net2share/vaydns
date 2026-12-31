package client_test

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"syscall"

	"github.com/net2share/vaydns/client"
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
	tunnel, err := client.NewTunnel(resolver, server)
	if err != nil {
		return
	}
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
	tunnel, err := client.NewTunnel(resolver, server)
	if err != nil {
		return
	}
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
	tunnel, err := client.NewTunnel(resolver, server)
	if err != nil {
		return
	}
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
	tunnel, err := client.NewTunnel(resolver, server)
	if err != nil {
		return
	}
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
