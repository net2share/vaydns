# Client Library

The `client` package provides a reusable Go library for building DNS tunnel clients.

## Import

```go
import "github.com/net2share/vaydns/client"
```

## Usage

There are two ways to use the library:

### Step-by-step API

For embedding in frameworks like xray-core where you need control over each layer:

```go
r, err := client.NewResolver(client.ResolverTypeUDP, "8.8.8.8:53")
if err != nil {
	return err
}
ts, err := client.NewTunnelServer("t.example.com", "pubkey-hex")
if err != nil {
	return err
}
t, err := client.NewTunnel(r, ts)
if err != nil {
	return err
}
defer t.Close() // also needed when a step below fails

if err := t.InitiateResolverConnection(); err != nil {
	return err
}
if err := t.InitiateDNSPacketConn(ts.Addr); err != nil {
	return err
}
if err := t.InitiateKCPConn(ts.MTU); err != nil {
	return err
}
if err := t.InitiateNoiseChannel(); err != nil { // the first step that needs the server
	return err
}
if err := t.InitiateSmuxSession(); err != nil {
	return err
}

stream, err := t.OpenStream()
if err != nil {
	return err
}
return useStream(stream) // your code; stream is a net.Conn
```

Each `Initiate*` method sets up one layer of the protocol stack, and returns an error if the layer below is missing. `OpenStream()` returns a `net.Conn`. Unlike a TCP connection, it has no `CloseWrite`, so one direction cannot be closed alone. `t.Handle(conn)` forwards a local `*net.TCPConn` through a new stream, and returns when both are done. It does not close `conn`.

The addresses of a stream are only names: `RemoteAddr()` is the tunnel domain with port 0, and `LocalAddr()` the session and the number of the stream, as in the log. Errors are like those of a TCP connection:

- `net.ErrClosed`: the stream or the tunnel was closed, or the session is lost. `Read` returns `io.EOF` only when the server has closed the stream; `Write` returns it then, too.
- `os.ErrDeadlineExceeded`: a deadline has passed. Close the stream if it was a `Write`: a part of the data may still be sent, and the returned number of bytes does not count it.

Test for them with `errors.Is`. The text of an error contains the tunnel domain; remove it if your users share their logs.

To connect again, for example when the session has ended, call the steps again on the same tunnel, from `InitiateResolverConnection` on. To keep the connection to the resolver, begin with `InitiateKCPConn` instead. If the handshake fails, begin again with `InitiateKCPConn` or an earlier step. `InitiateResolverConnection`, `InitiateDNSPacketConn` and `InitiateKCPConn` close the layer that they replace and those above it, so all streams of the old session end, even if the handshake fails later. If one of these three returns an error, it has closed nothing. The other two replace nothing: a second `InitiateNoiseChannel` or `InitiateSmuxSession` on the same connection returns an error, and the session goes on.

### Managed API

For standalone clients that need automatic session management and reconnection:

```go
r, err := client.NewResolver(client.ResolverTypeUDP, "8.8.8.8:53")
if err != nil {
	return err
}
ts, err := client.NewTunnelServer("t.example.com", "pubkey-hex")
if err != nil {
	return err
}
t, err := client.NewTunnel(r, ts)
if err != nil {
	return err
}

return t.ListenAndServe("127.0.0.1:7000") // blocks, handles reconnection
```

`ListenAndServe` opens a local TCP listener, creates tunnel sessions with automatic reconnection on failure, and forwards connections through the tunnel. The address must not be empty; `:7000` listens on all networks.

To stop it, call `t.Close()` from another goroutine: it closes the listener and all connections, and `ListenAndServe` returns an error that wraps `net.ErrClosed`. Or use `ListenAndServeContext`, which also ends when its context is done. Data that a slow program has not taken yet is lost then. A closed tunnel can be started again; change its settings only after `ListenAndServe` has returned. Do not mix `ListenAndServe` with the single steps on one tunnel: each has a session of its own.

## Key types

| Type | Description |
|------|-------------|
| `Resolver` | DNS transport configuration (UDP, TCP, DoT, or DoH) |
| `TunnelServer` | Server domain + public key + wire protocol settings |
| `Tunnel` | Main tunnel connection with session and timeout configuration |
| `Outbound` | High-level API that takes lists of resolvers and servers, but uses only the first of each for now |

## Resolver types

```go
client.ResolverTypeUDP  // plaintext UDP DNS
client.ResolverTypeTCP  // plaintext DNS over TCP (RFC 7766), address such as "8.8.8.8:53"
client.ResolverTypeDOT  // DNS over TLS (RFC 7858)
client.ResolverTypeDOH  // DNS over HTTPS (RFC 8484)
```

`ResolverTypeTCP` is for networks where UDP to port 53 does not work and DoT and DoH are blocked. It works like DoT, but without encryption, so it is as easy to recognise and to block as UDP. See the [README](../README.md#transport-pick-one) for which one to choose.

## TLS fingerprint

`Resolver.Fingerprints` says what connections to a DoT or DoH resolver look like. It takes the same text as `-utls` of the command-line client:

| Value | Meaning |
|-------|---------|
| empty | `client.DefaultFingerprints`, the default list of the command-line client |
| `Firefox` | one fingerprint, always the same |
| `3*Chrome,2*Firefox` | one of them at random, with weights; another one when a TLS handshake fails |
| `none` | the TLS of Go, which observers can tell apart from that of a browser |

```go
r.Fingerprints = "3*Chrome,2*Firefox"
```

`client.FingerprintNames()` returns all names, for example to let a user choose. An unknown name is an error when the tunnel connects.

With a fingerprint, so also by default, DoH does not use `http.DefaultTransport`: neither the proxy from the environment variable `HTTPS_PROXY`, nor a `DialContext` or certificate authorities that your program has set there. `Fingerprints = "none"` or a `RoundTripper` of your own brings them back.

Programs for v0.2.9 set a single fingerprint in `UTLSClientHelloID`. That still works if `Fingerprints` is empty, but a tunnel with neither of them now looks like a browser and not like a Go program, and DoH no longer uses `http.DefaultTransport`, as described above. `SampleUTLSDistribution("none")` returns `&utls.HelloGolang`, which means the same as `none`. `UTLSLookup` still returns nil for `none` and for unknown names, which now means the default list, so use `Fingerprints` instead.

Over DoT, the list of HTTP versions that browsers send is left out, because some resolvers, such as Knot Resolver, refuse it.

## VPN apps and other cores

By default, the library opens its own sockets to the resolver. An app that is a VPN itself, or a part of a larger program, often has to change that. There are three ways. With each of them, the client reconnects and ignores forged answers as usual.

| Field of `Resolver` | For | What stays the same |
|---|---|---|
| `DialerControl` | changing a socket before it is used: `VpnService.protect`, `SO_MARK`, `SO_BINDTODEVICE` | everything |
| `DialContext` | opening the connections yourself: through a proxy, or the network of another core | TLS fingerprints, TCP, DoT and DoH with their pauses and up to 4 connections, UDP workers |
| `Open` | a transport of your own, or several resolvers | the session on top of it |

Only one of them can be set, and a field that would then have no effect is an error when the tunnel connects. For example, `Open` replaces the whole resolver, so use `client.Resolver{Open: ...}` and not `NewResolver`. The exception is `DialerControl` with a `RoundTripper` of your own: that opens its own sockets, and `DialerControl` is not called.

### DialerControl

Without it, the sockets of a VPN app go into its own tunnel. On Android:

```go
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
```

It is called for every socket for UDP, TCP, DoT and DoH, after it is created and before it is connected, also for each address of a resolver that has several, and for the connection to a proxy from the environment, which only DoH with `Fingerprints = "none"` uses. If it returns an error, the socket is not used, and the client tries again later. Calls can overlap, so it has to be safe for parallel use. For TCP, DoT and DoH, `address` is that of the resolver. For UDP it is the local one, `:0`, because these sockets are not connected.

By default, it is called for every UDP query, because each has a new socket. With `UDPQueriesPerSocket`, there are fewer. With `UDPSharedSocket`, it is called when the client connects or reconnects, and when sending fails, for example after a change of the network, up to once a second.

**Host names:** the system looks up a name such as `dns.google`, with sockets of its own. `DialerControl` is not called for them, so in a VPN app the lookup goes into the tunnel, which does not work yet. Use an IP address, such as `https://8.8.8.8/dns-query`, or `DialContext`.

### DialContext

It has the form of `net.Dialer.DialContext`, and opens every connection: for `"udp"`, or for `"tcp"` with the other types, also below TLS and HTTP.

```go
resolver := client.Resolver{
	ResolverType: client.ResolverTypeDOH,
	ResolverAddr: "https://dns.google/dns-query",
	DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		// network is "tcp" and address is "dns.google:443".
		return core.DialContext(ctx, network, address)
	},
}
```

- `address` is the one from `ResolverAddr`. A host name is not looked up, so you can do that, or connect to any address that you know for it. The name is still the one in the TLS certificate. `net.Dialer.DialContext` looks a name up in every call, and so for every UDP query: with UDP, better use an IP address, or keep the result.
- `ctx` is only for opening the connection. It ends after 30 seconds, or 10 for `"udp"`, and when the tunnel is closed. `DialContext` must return then. **`ctx` is also cancelled as soon as `DialContext` has returned**, so do not tie the connection to it.
- The library closes the connection. It can have any type, and need not support deadlines. For `"udp"`, each `Write` has to send one message and each `Read` has to return one. A `Write` must not wait for long: with `UDPSharedSocket`, it holds up the whole tunnel. An error ends the connection, and the client opens another one after a pause. Only an ICMP message does not, if it comes as a `syscall.Errno` such as `ECONNREFUSED`, as from the sockets of Go. If those of your core have errors of their own, ignore them in `Read`.
- A connected UDP socket only gets answers from the address that it is connected to. A few resolvers answer from another one. The sockets of the library take such answers, too.
- Calls can overlap. By default, every UDP query needs a new connection. That is up to 100 at the same time (`UDPWorkers`), and up to 200 more that still wait for a late answer. If opening one is slow or expensive, for example with a SOCKS5 proxy, set `UDPQueriesPerSocket` to 10. That is better than `UDPSharedSocket`: when the proxy forgets a connection, only a few queries are lost. A shared connection is replaced when it returns an error, or after 5 seconds without any answer.
- The proxy from the environment is not used.

### Open

Here the tunnel only exchanges DNS messages with a `net.PacketConn` of yours. All other fields of the `Resolver` stay empty.

```go
resolver := client.Resolver{
	Open: func(ctx context.Context) (net.PacketConn, error) {
		return newPool(ctx) // your code
	},
}
```

- `WriteTo` gets a DNS query. It should send it to a resolver and return without waiting for the answer. `ReadFrom` returns the next answer, in any order. Neither address means anything, so ignore the one of `WriteTo`. The tunnel does not use deadlines. This also means that a plain socket is not enough: wrap one from `net.ListenPacket` so that `WriteTo` sends to your resolver, and one from `net.DialUDP` so that it calls `Write`.
- Lost messages are sent again. Pass on all answers: the tunnel ignores those with an error, and those that are not from its server, and waits for the right one.
- `Open` is called when the tunnel connects, and again when it reconnects. Return a new connection each time, because the tunnel closes the old one. `Close` must end a `ReadFrom` that waits.
- An error of `ReadFrom` or `WriteTo` ends the session, and `ListenAndServe` then opens a new one. With the single steps, the streams end after 1.5 times `IdleTimeout`. An error that can pass only costs the message: a timeout, or a `syscall.Errno` such as `ENETUNREACH`. A core that has other errors for this should not return them.
- `ctx` ends when the tunnel is closed. `Open` must return then. Unlike that of `DialContext`, it does not end when `Open` returns, so you can keep it to open a replacement later.

### Connect: several resolvers

`Resolver.Connect` opens one of the transports of the library alone. With `Open`, this makes a tunnel over several resolvers:

```go
resolvers := []client.Resolver{
	{ResolverType: client.ResolverTypeUDP, ResolverAddr: "8.8.8.8:53"},
	{ResolverType: client.ResolverTypeDOT, ResolverAddr: "1.1.1.1:853"},
}
resolver := client.Resolver{
	Open: func(ctx context.Context) (net.PacketConn, error) { return openAll(ctx, resolvers) },
}
```

```go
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
	c.ctx, c.cancel = context.WithCancel(ctx) // with what Connect needs from the tunnel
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
	conn, err := r.Connect(c.ctx)
	for err != nil {
		select {
		case <-c.ctx.Done():
			return
		case <-time.After(5 * time.Second):
			conn, err = r.Connect(c.ctx)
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
```

`Connect` returns a connection to the resolver, not a tunnel: the tunnel server is not asked. Give it the context of `Open`, as here, also when you replace a connection later. The context carries `PacketQueueSize` and `QueueOverflowMode` of the tunnel, its domain and record type for the filter against forged answers, and what also counts after a reconnect: the time that a DoH resolver has told the client to wait, and the TLS fingerprint that has worked.

`Connect` returns an error for a TCP or DoT resolver that cannot be reached, so `openAll` tries again later. UDP and DoH open their connections only when there is something to send. The connection recovers from failures by itself, so a resolver that is gone just does not answer. Only with `UDPSharedSocket` and without `DialContext`, `ReadFrom` and `WriteTo` can return an error of the network. With UDP, it ignores answers that cannot be from the tunnel server, unless `UDPAcceptErrors` is set, so ordinary DNS queries may get no answer. Use a connection for one tunnel at a time: two would take the answers of each other. Close it when you no longer need it.

## Configuration

All configuration is done through struct fields. Set them before the first `Initiate*` step or `ListenAndServe`. `NewTunnel` copies the `Resolver` and the `TunnelServer`; after that, change `t.Resolver` and `t.TunnelServer`.

0 or an empty text always means the default, so leave out what you do not need. `ListenAndServe` checks the settings before anything is sent, and returns an error with the name of the field if one can never work, such as an unknown name, a `KeepAlive` longer than `IdleTimeout`, or a resolver address without a port. Each `Initiate*` step checks those that it uses itself. A setting that has no effect, or a bad one, is logged as a warning.

This example shows all fields, not values to copy:

```go
// Resolver options
r.Fingerprints = "Firefox"                      // TLS fingerprints for DoT and DoH, see above
r.RoundTripper = customTransport                // custom HTTP transport for DoH (then Fingerprints has no effect)
r.DialerControl = controlFunc                   // called for every socket to the resolver (SO_MARK, SO_BINDTODEVICE, etc.)
r.DialContext = dialFunc                        // opens every connection to the resolver, instead of DialerControl
r.UDPWorkers = 200                              // concurrent UDP workers, see "Speed and traffic"
r.UDPSharedSocket = true                        // single socket mode
r.UDPQueriesPerSocket = 10                      // queries from one socket and source port (0 = 1, -1 = keep the socket)
r.UDPTimeout = 500 * time.Millisecond           // per-query timeout
r.UDPAcceptErrors = true                        // accept the first response, also an error or an empty one (disables forged filtering)

// Tunnel server options
ts.DnsttCompat = true    // original dnstt wire format; the record type is then always txt
ts.ClientIDSize = 2      // must be the same as on the server; leave it 0 (the default, 4) unless the server uses another size, such as 2 before v0.3.0
ts.MaxQnameLen = 105     // QNAME length constraint; leave it 0 for the default
ts.MaxNumLabels = 2      // label count constraint
ts.RPS = 200             // rate limit queries/second
ts.MTU = 40              // most data in a query, if less than fits (at least 25)
ts.RecordType = "cname"  // DNS record type for downstream data: txt, null, cname, a, aaaa, mx, ns, srv, caa (default: "txt")

// Session options
t.IdleTimeout = 10 * time.Second // the same as on the server
t.KeepAlive = 2 * time.Second    // the same as on the server, see below
t.OpenStreamTimeout = 10 * time.Second
t.HandshakeTimeout = 15 * time.Second

// Only for ListenAndServe, without effect on the steps
t.MaxStreams = 256
t.SessionCheckInterval = 500 * time.Millisecond
t.ReconnectMinDelay = 1 * time.Second
t.ReconnectMaxDelay = 30 * time.Second // at least ReconnectMinDelay

// Transport queue options
t.PacketQueueSize = 512                                // queue capacity
t.KCPWindowSize = 256                                  // KCP window, at most PacketQueueSize (0 = half of it)
t.QueueOverflowMode = turbotunnel.QueueOverflowDrop    // "drop" or "block"
```

The defaults are constants, such as `client.DefaultClientIDSize`, `client.DefaultMaxQnameLen` and `client.DefaultKeepAlive`. Do not copy the numbers: they can change with a new version.

`IdleTimeout` and `KeepAlive` have to fit the server, which by default has 10 s and 2 s. A server ends a session when it has heard nothing for its own idle timeout (since v0.3.0, for twice as long). So on a server of v0.2.9 with default settings, a client with a `KeepAlive` of 10 s can lose its session when it is idle, and with more than 10 s it does lose it, and does not notice at first. For longer times, change both sides.

For `DialerControl` and `DialContext`, and for `client.Resolver{Open: ...}`, which replaces all of these options of a `Resolver`, see [VPN apps and other cores](#vpn-apps-and-other-cores).

By default each UDP query is sent from a new socket. With `UDPQueriesPerSocket = 10`, a worker keeps its socket for ten queries: fewer connections for home routers and old devices to remember (keep it small: on some networks a flow to a resolver goes silent after about 15 queries). With `-1` each worker keeps its socket until the socket fails, for a resolver on the same computer such as a pool on `127.0.0.1`. Use it only there: a worker then does not pause after a query without answer, so when a public resolver stops answering, the client goes on with about 200 queries per second (100 workers, 500 ms). `UDPSharedSocket` is something else: a single socket for everything. Fewer source ports make forged answers easier and the traffic easier to recognise and to block.

For DoH over HTTP/2, the client opens up to 4 connections when it is busy, because some resolvers limit the rate of each. Each one has an HTTP transport of its own, and a new one after a reconnect or when it gets no answer any more. With `Fingerprints = "none"`, that is a copy of `http.DefaultTransport`, if this is an `*http.Transport`. Protocols that were added with `RegisterProtocol` and settings that were made through `http2.ConfigureTransports` are not copied; use the `HTTP2` field of `http.Transport` for the latter. With `DialContext` or `DialerControl`, the functions of `http.DefaultTransport` that open connections are not used. Set `RoundTripper` to use a single transport of your own.

See the [README](../README.md) for the flags of the command-line client. Except for `-listen`, `-pubkey-file`, `-log-level` and `-v`, each is a field with the same default.

## Speed and traffic

**UDP workers.** Over UDP, a worker waits for the answer to its query before it sends the next one, so `UDPWorkers` limits the speed. With a resolver of Google (`8.8.8.8`), `UDPWorkers = 200` is about 70 % faster than the default of 100. Other resolvers limit the number of queries, and gain nothing: Quad9 stopped answering for a while. Try it with your resolver before you change the default.

**An idle tunnel.** With the defaults, an open tunnel that nobody uses needs about 95 MB a day over UDP. With a `KeepAlive` of 5 s on both sides (`-keepalive 5s` on the server), it is about 45 MB. In return, the first request after a pause takes 0.2 to 0.4 s longer, and messages that the server sends by itself arrive later.
