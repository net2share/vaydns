package client_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
	"golang.org/x/net/proxy"
)

// These examples are in docs/client-library.md as well. TestGuide checks that.

const publicKey = "0000111122223333444455556666777788889999aaaabbbbccccddddeeeeffff"

// Requests over HTTP through a SOCKS5 proxy behind the tunnel server.
func ExampleTunnel_Dial() {
	server, err := client.NewTunnelServer("t.example.com", publicKey)
	if err != nil {
		log.Fatal(err)
	}
	tunnel := &client.Tunnel{
		Resolver:     client.Resolver{ResolverType: client.ResolverTypeDOH, ResolverAddr: "https://8.8.8.8/dns-query"},
		TunnelServer: server,
	}
	defer tunnel.Close()

	// Every connection of the HTTP client is a stream of the tunnel. It connects by itself.
	socks, err := proxy.SOCKS5("tcp", "behind the tunnel", nil, tunnelDialer{tunnel})
	if err != nil {
		log.Fatal(err)
	}
	browser := http.Client{Transport: &http.Transport{DialContext: socks.(proxy.ContextDialer).DialContext}}
	resp, err := browser.Get("https://example.com/")
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	io.Copy(os.Stdout, resp.Body)
}

// tunnelDialer opens a stream for each connection. All of them end at the same program behind
// the server, so there is no address.
type tunnelDialer struct{ tunnel *client.Tunnel }

func (d tunnelDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	return d.tunnel.Dial(ctx)
}

func (d tunnelDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

// dialAgain is like Dial, but it does not give up when the network or the resolver fails. An
// error is about a setting, the end of the tunnel or that of ctx.
func dialAgain(ctx context.Context, tunnel *client.Tunnel) (net.Conn, error) {
	for {
		conn, err := tunnel.Dial(ctx)
		var failed *client.ConnectError
		if err == nil || ctx.Err() != nil || !errors.As(err, &failed) {
			return conn, err
		}
		select {
		case <-time.After(time.Second): // Dial has a pause of its own, but then returns at once
		case <-ctx.Done():
		}
	}
}

// A local port that forwards to the program behind the server, until Ctrl-C.
func ExampleTunnel_Serve() {
	server, err := client.NewTunnelServer("t.example.com", publicKey)
	if err != nil {
		log.Fatal(err)
	}
	tunnel := &client.Tunnel{
		Resolver:     client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: "8.8.8.8:53"},
		TunnelServer: server,
	}
	defer tunnel.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ln, err := net.Listen("tcp", "127.0.0.1:0") // 0 means any free port
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Set the proxy of your browser to", ln.Addr())
	err = tunnel.Serve(ctx, ln)
	if err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
}

// The first of several resolvers that works.
func ExampleTunnel_Connect() {
	server, err := client.NewTunnelServer("t.example.com", publicKey)
	if err != nil {
		log.Fatal(err)
	}
	for _, addr := range []string{"8.8.8.8:53", "1.1.1.1:53", "9.9.9.9:53"} {
		if err := testResolver(server, addr); err != nil {
			fmt.Printf("%s: %v\n", addr, err)
			continue
		}
		fmt.Println(addr, "works")
		break
	}
}

func testResolver(server client.TunnelServer, addr string) error {
	tunnel := &client.Tunnel{
		Resolver:     client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: addr, UDPWorkers: 16},
		TunnelServer: server,
		Logger:       slog.New(slog.DiscardHandler),
	}
	defer tunnel.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return tunnel.Connect(ctx)
}

// What an app can tell its user.
func ExampleConnectError() {
	tunnel := &client.Tunnel{
		Resolver:     client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: "8.8.8.8:53"},
		TunnelServer: server,
	}
	defer tunnel.Close()
	err := tunnel.Connect(context.Background())
	var failed *client.ConnectError
	switch {
	case err == nil:
		fmt.Println("connected")
	case !errors.As(err, &failed):
		fmt.Println("wrong settings, or the tunnel was closed:", err)
	case failed.Acknowledged:
		fmt.Println("check the public key, or try again on a better network")
	case failed.Answers > 0:
		fmt.Println("check the client ID size and the dnstt mode of the server, or the server is v0.5 or later, which needs a newer client")
	case failed.NXDOMAIN > 0:
		fmt.Println("check the domain and the record type")
	default:
		fmt.Println("try another resolver:", err)
	}
}

// An app that shows whether the tunnel works, and takes the next resolver after three
// failures.
func ExampleTunnel_onState() {
	var resolvers []client.Resolver
	findResolvers := func() []client.Resolver { return resolvers }

	failures, worked := 0, resolvers
	tunnel := &client.Tunnel{TunnelServer: server, Resolvers: resolvers}
	tunnel.OnState = func(state client.State, err error) {
		fmt.Println("the tunnel is", state, err)
		if err == nil {
			failures, worked = 0, resolvers
		} else if failures++; failures%3 == 0 {
			resolvers = findResolvers() // your function
			if err := tunnel.SetResolvers(slices.Concat(resolvers, worked)); err != nil {
				fmt.Println(err)
			}
		}
	}
	defer tunnel.Close()
	fmt.Println(tunnel.ListenAndServe("127.0.0.1:7000"))
}

func ExampleTunnel_logger() {
	tunnel := &client.Tunnel{TunnelServer: server}

	// To a file of the app, with more details:
	file, err := os.Create("tunnel.log")
	if err != nil {
		log.Fatal(err)
	}
	tunnel.Logger = slog.New(slog.NewTextHandler(file, &slog.HandlerOptions{Level: slog.LevelDebug}))

	// Nowhere:
	tunnel.Logger = slog.New(slog.DiscardHandler)
}

// A program on a computer that goes on when the network changes, or after a sleep.
func ExampleTunnel_Reset() {
	server, err := client.NewTunnelServer("t.example.com", publicKey)
	if err != nil {
		log.Fatal(err)
	}
	tunnel := &client.Tunnel{
		Resolver:     client.Resolver{ResolverType: client.ResolverTypeDOH, ResolverAddr: "https://8.8.8.8/dns-query"},
		TunnelServer: server,
	}
	defer tunnel.Close()
	go watchNetwork(context.Background(), tunnel)
	fmt.Println(tunnel.ListenAndServe("127.0.0.1:7000"))
}

// watchNetwork calls Reset when the addresses of the computer have changed, or when it was
// asleep.
func watchNetwork(ctx context.Context, tunnel *client.Tunnel) {
	look := func() (addresses string, now time.Time) {
		all, _ := net.InterfaceAddrs()
		return fmt.Sprint(all), time.Now().Round(0) // the time of the day: the other clock can stop in a sleep
	}
	last, lastTime := look()
	for ctx.Err() == nil {
		time.Sleep(time.Second)
		addresses, now := look()
		if addresses != last || now.Sub(lastTime) > 5*time.Second {
			tunnel.Reset()
		}
		last, lastTime = addresses, now
	}
}

func ExampleResolver_fingerprints() {
	r := client.Resolver{ResolverType: client.ResolverTypeDOH, ResolverAddr: "https://8.8.8.8/dns-query"}
	r.Fingerprints = "3*Chrome,2*Firefox"
	(&client.Tunnel{Resolver: r, TunnelServer: server}).ListenAndServe(listenAddr)
}

func ExampleResolver_roundTripper() {
	resolver := client.Resolver{ResolverType: client.ResolverTypeDOH, ResolverAddr: "https://dns.google/dns-query"}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ForceAttemptHTTP2 = true
	transport.HTTP2 = &http.HTTP2Config{SendPingTimeout: 5 * time.Second, PingTimeout: 5 * time.Second}
	transport.MaxResponseHeaderBytes = 256 << 10 // as the client's own, to limit what it keeps in memory
	resolver.RoundTripper = transport
}

// Phone is a wrapper for apps that use gomobile.
type Phone struct {
	mu     sync.Mutex
	tunnel *client.Tunnel
	port   int
}

// Callbacks are implemented by the app, in Kotlin or Swift.
type Callbacks interface {
	Protect(fd int) bool // VpnService.protect; always true where it is not needed
	State(connected bool, reason string)
	Log(line string)
}

// Start opens a local port and connects, instead of an earlier tunnel. It returns an error if a
// setting is wrong; then an earlier tunnel goes on. Everything else, the app learns with State.
func (p *Phone) Start(resolver, domain, publicKey string, app Callbacks) error {
	server, err := client.NewTunnelServer(domain, publicKey)
	if err != nil {
		return err
	}
	tunnel := &client.Tunnel{
		TunnelServer: server,
		Resolver: client.Resolver{
			ResolverType: client.ResolverTypeDOT,
			ResolverAddr: resolver, // an IP address and a port
			DialerControl: func(_, _ string, c syscall.RawConn) error {
				protected := false
				if err := c.Control(func(fd uintptr) { protected = app.Protect(int(fd)) }); err != nil {
					return err
				}
				if !protected {
					return errors.New("the socket is not protected")
				}
				return nil
			},
		},
		MaxSessionBuffer: 4 << 20, // a phone gives a VPN app only little memory

		Logger: slog.New(slog.NewTextHandler(logLines{app}, nil)),
		OnState: func(state client.State, err error) {
			reason := ""
			if err != nil {
				reason = err.Error()
			}
			app.State(state == client.StateConnected, reason)
		},
	}
	if err := tunnel.Check(); err != nil { // a wrong setting
		return err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stop()
	p.tunnel, p.port = tunnel, ln.Addr().(*net.TCPAddr).Port
	go func() {
		if err := tunnel.Serve(context.Background(), ln); !errors.Is(err, net.ErrClosed) {
			app.State(false, err.Error()) // the system has taken the port away
		}
	}()
	return nil
}

// Port returns the port on 127.0.0.1 that leads to the program behind the server.
func (p *Phone) Port() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.port
}

// NetworkChanged tells the tunnel that the phone has another network, or was asleep.
func (p *Phone) NetworkChanged() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.tunnel != nil {
		p.tunnel.Reset()
	}
}

// Stop ends the tunnel, if there is one.
func (p *Phone) Stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stop()
}

func (p *Phone) stop() {
	if p.tunnel != nil {
		p.tunnel.Close()
		p.tunnel = nil
	}
}

type logLines struct{ app Callbacks }

func (l logLines) Write(p []byte) (int, error) {
	l.app.Log(string(p))
	return len(p), nil
}

var (
	customTransport http.RoundTripper
	socketControl   func(network, address string, c syscall.RawConn) error
	dialFunction    func(ctx context.Context, network, address string) (net.Conn, error)
	stateFunc       func(state client.State, err error)
	resolverFunc    func(status client.ResolverStatus)
	logger          *slog.Logger
)

func ExampleTunnel_settings() {
	var r client.Resolver
	var ts client.TunnelServer
	var t client.Tunnel
	var domains []dns.Name

	// Resolver options
	r.Fingerprints = "Firefox"            // TLS fingerprints for DoT and DoH, see "TLS fingerprint"
	r.RoundTripper = customTransport      // custom HTTP transport for DoH (then Fingerprints has no effect)
	r.DialerControl = socketControl       // called for every socket to the resolver (SO_MARK, SO_BINDTODEVICE, etc.)
	r.DialContext = dialFunction          // opens every connection to the resolver, instead of DialerControl
	r.UDPWorkers = 50                     // concurrent UDP workers (0 = 100), see "Speed, traffic and memory"
	r.UDPSharedSocket = true              // single socket mode
	r.UDPQueriesPerSocket = 10            // queries from one socket and source port (0 = 5, -1 = keep the socket)
	r.UDPTimeout = 500 * time.Millisecond // per-query timeout
	r.RPS = 700                           // most queries per second to this resolver (0 = no limit of its own), see "Several resolvers"
	r.UDPAcceptErrors = true              // accept the first response, also an error or an empty one (disables forged filtering)

	// Tunnel server options
	ts.Addr, ts.Domains = nil, domains // several domains of the same server instead of one, see "Several domains"

	ts.DnsttCompat = true   // deprecated: original dnstt wire format; the record type is then always txt
	ts.ClientIDSize = 3     // deprecated, but works as before in v0.4: must be the same as on the server; leave it 0 (the default) unless the server uses another size than 4, or 2 as before v0.3.0: the client finds out which of these two it is, and prefers 2 if a query has almost no room for data
	ts.MaxQnameLen = 80     // QNAME length constraint, for resolvers that need shorter names than the default; v0.5 has MaxNameLength instead
	ts.MaxNumLabels = 2     // label count constraint
	ts.RPS = 200            // limit of queries/second, for all resolvers together
	ts.MTU = 40             // deprecated: most data in a query (at least 25); leave it 0 (as much as fits), and use MaxQnameLen for shorter queries
	ts.RecordType = "cname" // DNS record type for downstream data: txt, null, cname, a, aaaa, mx, ns, srv, caa, private, https, ptr, or 65280 to 65534 (default: "txt")

	// Session options
	t.IdleTimeout = 10 * time.Second // the same as on the server
	t.KeepAlive = 2 * time.Second    // the same as on the server, see below
	t.HandshakeTimeout = 15 * time.Second
	t.OpenStreamTimeout = 30 * time.Second
	t.MaxStreams = 256                              // open at the same time; more have to wait
	t.ReconnectMinDelay = 1 * time.Second           // the pause after the first failure
	t.ReconnectMaxDelay = 30 * time.Second          // the longest pause, at least ReconnectMinDelay
	t.SessionCheckInterval = 500 * time.Millisecond // deprecated: leave it 0; the pause of Serve after a temporary error of the listener
	t.OnState = stateFunc                           // see "States"
	t.OnResolverState = resolverFunc                // see "Several resolvers"
	t.Logger = logger                               // see "Logging"

	// Transport queue options
	t.PacketQueueSize = 512                             // deprecated: leave it 0 (512), the default is best
	t.KCPWindowSize = 256                               // deprecated: leave it 0 (half of PacketQueueSize), the default is best
	t.QueueOverflowMode = turbotunnel.QueueOverflowDrop // deprecated: leave it empty ("drop"), the default is best

	// Memory for programs that do not read, see "Speed, traffic and memory"
	t.MaxSessionBuffer = 4 << 20  // bytes of all connections together
	t.MaxStreamBuffer = 256 << 10 // bytes of each

	t.Resolver, t.TunnelServer = r, ts
}

func waits(err error) (until time.Time, ok bool) {
	var silent *client.SilentError
	if !errors.As(err, &silent) {
		return time.Time{}, false // the session is gone
	}
	return silent.Until, true
}
