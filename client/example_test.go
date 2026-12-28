package client_test

import (
	"context"
	"errors"
	"net"
	"sync"
	"syscall"
	"time"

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
	resolvers := []client.Resolver{
		{ResolverType: client.ResolverTypeUDP, ResolverAddr: "8.8.8.8:53"},
		{ResolverType: client.ResolverTypeDOT, ResolverAddr: "1.1.1.1:853"},
	}
	resolver := client.Resolver{
		Open: func(ctx context.Context) (net.PacketConn, error) { return openAll(ctx, resolvers) },
	}
	tunnel, err := client.NewTunnel(resolver, server)
	if err != nil {
		return
	}
	tunnel.ListenAndServe(listenAddr)
}

// roundRobin sends every query to the next resolver. One that does not answer gets only
// a few.
type roundRobin struct {
	net.PacketConn // for the other methods, which the tunnel does not use
	ctx            context.Context
	cancel         context.CancelFunc // ends all goroutines and connections
	answers        chan []byte

	mu    sync.Mutex
	conns []*member
	next  int
}

type member struct {
	net.PacketConn
	unanswered int // queries since the last answer
}

// openAll returns as soon as one resolver is connected. The others are added when they are.
func openAll(ctx context.Context, resolvers []client.Resolver) (net.PacketConn, error) {
	c := &roundRobin{answers: make(chan []byte)}
	c.ctx, c.cancel = context.WithCancel(ctx) // with what PacketConn needs from the tunnel
	connected := make(chan net.PacketConn, len(resolvers))
	for _, r := range resolvers {
		go c.use(r, connected)
	}
	select {
	case c.PacketConn = <-connected:
		return c, nil
	case <-ctx.Done():
	case <-time.After(10 * time.Second):
	}
	c.cancel()
	return nil, errors.New("no resolver can be reached")
}

// use connects to a resolver, sooner or later, and passes on its answers.
func (c *roundRobin) use(r client.Resolver, connected chan<- net.PacketConn) {
	conn, err := r.PacketConn(c.ctx)
	for err != nil {
		select {
		case <-c.ctx.Done():
			return
		case <-time.After(5 * time.Second):
			conn, err = r.PacketConn(c.ctx)
		}
	}
	context.AfterFunc(c.ctx, func() { conn.Close() }) // also ends ReadFrom
	m := &member{PacketConn: conn}
	c.mu.Lock()
	c.conns = append(c.conns, m)
	c.mu.Unlock()
	connected <- conn
	for {
		p := make([]byte, 4096)
		n, _, err := conn.ReadFrom(p)
		if err != nil {
			return
		}
		c.mu.Lock()
		m.unanswered = 0
		c.mu.Unlock()
		select {
		case c.answers <- p[:n]:
		case <-c.ctx.Done():
			return
		}
	}
}

func (c *roundRobin) WriteTo(p []byte, addr net.Addr) (int, error) {
	var m *member
	c.mu.Lock()
	for range c.conns {
		c.next = (c.next + 1) % len(c.conns)
		m = c.conns[c.next]
		m.unanswered++
		if m.unanswered < 50 || m.unanswered%20 == 0 {
			break
		}
	}
	c.mu.Unlock()
	return m.WriteTo(p, addr)
}

func (c *roundRobin) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case answer := <-c.answers:
		return copy(p, answer), nil, nil
	case <-c.ctx.Done():
		return 0, nil, net.ErrClosed
	}
}

func (c *roundRobin) Close() error {
	c.cancel()
	return nil
}
