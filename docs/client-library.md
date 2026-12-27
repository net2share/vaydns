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
| `Resolver` | DNS transport configuration (UDP, DoT, or DoH) |
| `TunnelServer` | Server domain + public key + wire protocol settings |
| `Tunnel` | Main tunnel connection with session and timeout configuration |
| `Outbound` | High-level API that takes lists of resolvers and servers, but uses only the first of each for now |

## Resolver types

```go
client.ResolverTypeUDP  // plaintext UDP DNS
client.ResolverTypeDOT  // DNS over TLS (RFC 7858)
client.ResolverTypeDOH  // DNS over HTTPS (RFC 8484)
```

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

## Configuration

All configuration is done through struct fields. Set them before the first `Initiate*` step or `ListenAndServe`. `NewTunnel` copies the `Resolver` and the `TunnelServer`; after that, change `t.Resolver` and `t.TunnelServer`.

0 or an empty text always means the default, so leave out what you do not need. `ListenAndServe` checks the settings before anything is sent, and returns an error with the name of the field if one can never work, such as an unknown name, a `KeepAlive` longer than `IdleTimeout`, or a resolver address without a port. Each `Initiate*` step checks those that it uses itself. A setting that has no effect, or a bad one, is logged as a warning.

This example shows all fields, not values to copy:

```go
// Resolver options
r.Fingerprints = "Firefox"                      // TLS fingerprints for DoT and DoH, see above
r.RoundTripper = customTransport                // custom HTTP transport for DoH (then Fingerprints has no effect)
r.DialerControl = controlFunc                   // socket options callback for UDP (SO_MARK, SO_BINDTODEVICE, etc.)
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

`DialerControl` is only for UDP: DoT and DoH do not call it. By default, it is called for every query, because each has a new socket. With `UDPSharedSocket`, it is called when the client connects or reconnects, and when sending fails, for example after a change of the network, up to once a second. Calls can overlap, so it has to be safe for parallel use.

By default each UDP query is sent from a new socket. With `UDPQueriesPerSocket = 10`, a worker keeps its socket for ten queries: fewer connections for home routers and old devices to remember (keep it small: on some networks a flow to a resolver goes silent after about 15 queries). With `-1` each worker keeps its socket until the socket fails, for a resolver on the same computer such as a pool on `127.0.0.1`. Use it only there: a worker then does not pause after a query without answer, so when a public resolver stops answering, the client goes on with about 200 queries per second (100 workers, 500 ms). `UDPSharedSocket` is something else: a single socket for everything. Fewer source ports make forged answers easier and the traffic easier to recognise and to block. `DialerControl` is called once for each socket.

For DoH over HTTP/2, the client opens up to 4 connections when it is busy, because some resolvers limit the rate of each. Each one has an HTTP transport of its own, and a new one after a reconnect or when it gets no answer any more. With `Fingerprints = "none"`, that is a copy of `http.DefaultTransport`, if this is an `*http.Transport`. Protocols that were added with `RegisterProtocol` and settings that were made through `http2.ConfigureTransports` are not copied; use the `HTTP2` field of `http.Transport` for the latter. Set `RoundTripper` to use a single transport of your own.

See the [README](../README.md) for the flags of the command-line client. Except for `-listen`, `-pubkey-file`, `-log-level` and `-v`, each is a field with the same default.

## Speed and traffic

**UDP workers.** Over UDP, a worker waits for the answer to its query before it sends the next one, so `UDPWorkers` limits the speed. With a resolver of Google (`8.8.8.8`), `UDPWorkers = 200` is about 70 % faster than the default of 100. Other resolvers limit the number of queries, and gain nothing: Quad9 stopped answering for a while. Try it with your resolver before you change the default.

**An idle tunnel.** With the defaults, an open tunnel that nobody uses needs about 95 MB a day over UDP. With a `KeepAlive` of 5 s on both sides (`-keepalive 5s` on the server), it is about 45 MB. In return, the first request after a pause takes 0.2 to 0.4 s longer, and messages that the server sends by itself arrive later.
