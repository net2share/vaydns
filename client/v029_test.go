package client_test

import (
	"context"
	"net"
	"net/http"
	"syscall"
	"time"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
	utls "github.com/refraction-networking/utls"
)

// All that programs could use in v0.2.9. As long as this compiles, so do they. A name can go
// one release after it has been marked as deprecated.
var (
	_ func(client.ResolverType, string) (client.Resolver, error)                                                                                                                             = client.NewResolver
	_ func(string, string) (client.TunnelServer, error)                                                                                                                                      = client.NewTunnelServer
	_ func(client.Resolver, client.TunnelServer) (*client.Tunnel, error)                                                                                                                     = client.NewTunnel
	_ func([]client.Resolver, []client.TunnelServer) *client.Outbound                                                                                                                        = client.NewOutbound
	_ func(dns.Name, int, int) int                                                                                                                                                           = client.DNSNameCapacity
	_ func(string) (*utls.ClientHelloID, error)                                                                                                                                              = client.SampleUTLSDistribution
	_ func(string) *utls.ClientHelloID                                                                                                                                                       = client.UTLSLookup
	_ func(context.Context, string, string, *utls.Config, *utls.ClientHelloID) (*utls.UConn, error)                                                                                          = client.UTLSDialContext
	_ func(float64) *client.RateLimiter                                                                                                                                                      = client.NewRateLimiter
	_ func(http.RoundTripper, string, int, int, turbotunnel.QueueOverflowMode) (*client.HTTPPacketConn, error)                                                                               = client.NewHTTPPacketConn
	_ func(string, dialFunc, int, turbotunnel.QueueOverflowMode) (*client.TLSPacketConn, error)                                                                                              = client.NewTLSPacketConn
	_ func(net.Addr, controlFunc, int, time.Duration, bool, int, turbotunnel.QueueOverflowMode) (*client.UDPPacketConn, *client.ForgedStats, error)                                          = client.NewUDPPacketConn
	_ func(net.PacketConn, net.Addr, dns.Name, *client.RateLimiter, int, int, turbotunnel.WireConfig, *client.ForgedStats, uint16, int, turbotunnel.QueueOverflowMode) *client.DNSPacketConn = client.NewDNSPacketConn

	_ = func() http.RoundTripper { return client.NewUTLSRoundTripper(nil, nil) }
	_ = func() (string, *utls.ClientHelloID) {
		entry := client.UTLSClientHelloIDMap()[0]
		return entry.Label, entry.ID
	}
)

type (
	dialFunc    = func(ctx context.Context, network, addr string) (net.Conn, error)
	controlFunc = func(network, address string, c syscall.RawConn) error
)

var _ interface {
	InitiateResolverConnection() error
	InitiateDNSPacketConn(dns.Name) error
	InitiateKCPConn(int) error
	InitiateNoiseChannel() error
	InitiateSmuxSession() error
	OpenStream() (net.Conn, error)
	Handle(*net.TCPConn) error
	ListenAndServe(string) error
	Close() error
} = (*client.Tunnel)(nil)

var (
	_ interface{ Start(string) error }            = (*client.Outbound)(nil)
	_ interface{ Wait() }                         = (*client.RateLimiter)(nil)
	_ interface{ Record(uint16) }                 = (*client.ForgedStats)(nil)
	_ interface{ TransportErrors() <-chan error } = (*client.DNSPacketConn)(nil)
	_ []net.PacketConn                            = []net.PacketConn{(*client.HTTPPacketConn)(nil), (*client.TLSPacketConn)(nil), (*client.UDPPacketConn)(nil), (*client.DNSPacketConn)(nil)}
)

var _ = client.Tunnel{
	Resolver: client.Resolver{
		ResolverType:      client.ResolverTypeUDP + client.ResolverTypeDOT + client.ResolverTypeDOH,
		ResolverAddr:      "",
		UTLSClientHelloID: (*utls.ClientHelloID)(nil),
		RoundTripper:      http.RoundTripper(nil),
		DialerControl:     controlFunc(nil),
		UDPWorkers:        client.DefaultUDPWorkers,
		UDPSharedSocket:   false,
		UDPTimeout:        client.DefaultUDPResponseTimeout,
		UDPAcceptErrors:   false,
	},
	TunnelServer: client.TunnelServer{
		Addr:         dns.Name(nil),
		PubKey:       "",
		MTU:          int(0),
		DnsttCompat:  false,
		ClientIDSize: int(0),
		MaxQnameLen:  int(0),
		MaxNumLabels: int(0),
		RPS:          float64(0),
		RecordType:   "",
	},
	IdleTimeout:          client.DefaultIdleTimeout + client.DnsttIdleTimeout,
	KeepAlive:            client.DefaultKeepAlive + client.DnsttKeepAlive,
	OpenStreamTimeout:    client.DefaultOpenStreamTimeout,
	MaxStreams:           client.DefaultMaxStreams,
	ReconnectMinDelay:    client.DefaultReconnectDelay,
	ReconnectMaxDelay:    client.DefaultReconnectMaxDelay,
	SessionCheckInterval: client.DefaultSessionCheckInterval,
	HandshakeTimeout:     client.DefaultHandshakeTimeout,
	PacketQueueSize:      int(0),
	KCPWindowSize:        int(0),
	QueueOverflowMode:    turbotunnel.QueueOverflowMode(""),
}

var (
	_ = client.Outbound{Resolvers: []client.Resolver(nil), TunnelServers: []client.TunnelServer(nil)}
	_ = client.ForgedStats{Total: uint64(0), SERVFAIL: uint64(0), NXDOMAIN: uint64(0), Other: uint64(0)}
	_ = client.HTTPPacketConn{QueuePacketConn: (*turbotunnel.QueuePacketConn)(nil)}
	_ = client.DNSPacketConn{QueuePacketConn: (*turbotunnel.QueuePacketConn)(nil)}
)
