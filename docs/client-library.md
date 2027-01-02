# Client Library

The `client` package connects a Go program to a VayDNS server: through a DNS resolver to the server, and from there to the program behind it, such as a proxy.

```go
import "github.com/net2share/vaydns/client"
```

It needs Go 1.27 or later.

Keep the version of `github.com/xtaci/kcp-go/v5` that our `go.mod` has. `go get -u` raises it to 5.7.x. The tunnel then still connects, but uploads get much slower, and the large packets that servers up to v0.2.9 send with a high `-mtu` are cut.

## Which call for which need

| You want | Use |
|---|---|
| connections inside your program, as in a proxy core | [`Dial`](#dial-connections-inside-your-program) |
| a local port that other programs connect to | [`Serve`](#serve-a-local-port), or its short form `ListenAndServe` |
| to know whether a resolver, a key or a domain works | [`Connect`](#connect-try-a-resolver) |
| to show the state of the tunnel, or to change the resolver after failures | [`OnState`](#states) |
| to show how each of several resolvers is doing, or to replace one that fails | [`ResolverStatus` and `OnResolverState`](#how-each-one-is-doing) |
| to use several domains of one server together, or to change them | [`TunnelServer.Domains` and `SetDomains`](#several-domains) |
| connections that go on when the network changes, or after a sleep | [`Reset`](#a-changed-network) |
| to protect or open the sockets yourself, as in a VPN app | [`DialerControl`, `DialContext` or `Open`](#vpn-apps-and-other-cores) |
| an app for Android or iOS | [a small wrapper](#phone-apps-with-gomobile) |

A `Tunnel` works like an `http.Server`: set its fields, then call a method. All of them connect by themselves. They can be used together and from several goroutines, and share one session. Call `Close` when you do not need the tunnel any more.

The tunnel carries connections like those of TCP, to the one program behind the server. It is no SOCKS or HTTP proxy, does not look up names for your app, and carries no UDP. The library also reads no `dnst://` links: your app fills in the fields.

## Dial: connections inside your program

This program gets a web page through a SOCKS5 proxy behind the server. `proxy` is the package `golang.org/x/net/proxy`:

```go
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
```

```go
// tunnelDialer opens a stream for each connection. All of them end at the same program behind
// the server, so there is no address.
type tunnelDialer struct{ tunnel *client.Tunnel }

func (d tunnelDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	return d.tunnel.Dial(ctx)
}

func (d tunnelDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}
```

`Dial` returns a `net.Conn` to the program behind the server.

- It connects first if there is no session, and again when the last one is lost.
- It makes one attempt, which all callers share. If that fails, all get its error, a [`*client.ConnectError`](#errors). During the pause after a failure, `Dial` returns the same error at once, so it is safe to call it for every request. The pause begins with `ReconnectMinDelay` (1 s), doubles, and is at most 5 seconds.
- `ctx` is only for opening. A caller that gives up does not end the attempt for the others, and the stream lives on without `ctx`.
- Give `ctx` a time limit. Without one, an attempt over UDP or DoH takes up to `HandshakeTimeout` (15 s). Over TCP or DoT, connecting to the resolver comes on top: up to 30 seconds. If a session is lost while `Dial` uses it, that can come twice, together more than a minute.
- In an open session, `Dial` waits up to `OpenStreamTimeout` (30 s, also the most) until the connection gets through, for example beside uploads on a slow path.
- With `MaxStreams`, `Dial` waits for a free place until `ctx` is done.
- A server since v0.4.0 allows 2048 connections in a session. Above that, `Dial` still succeeds, but `Read` returns `io.EOF` at once. Set `MaxStreams` to 2048 or less if your program can open so many.

A program that wants to wait for a better network calls it again:

```go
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
```

Always close the connection. `Close` can take up to 30 seconds when nothing gets through and data is still waiting, also that of other connections. Unlike one over TCP, it has no `CloseWrite`, so one direction cannot be closed alone. Its addresses are only names: `RemoteAddr()` is the tunnel domain, or the first one of several, with port 0, and `LocalAddr()` the session and the number of the stream, as in the log.

**When a session is lost**, the connections that were opened before fail, and `Dial` makes a new one. With the default settings, the tunnel notices it after this time:

| What has happened | Time |
|---|---|
| The server answers, but has no data for the session any more. | 15 seconds (1.5 times `IdleTimeout`) |
| The server does not answer anything at all, for example because the network or the resolver has failed. | 2 minutes (12 times `IdleTimeout`, but at most 2 minutes, and at least twice `IdleTimeout`), and up to 3 seconds more if answers come again at the end of that. So open connections survive an outage: they stand still, and go on when answers come again, unless the program at the other end has closed them meanwhile. With a server before v0.4.1, they survive only about 17 seconds. |
| The server was started again. | 3 to 5 seconds, or 15 with servers up to v0.2.9 |
| One packet never gets through although others do, for example because of a filter. | about 10 to 25 seconds, or later on a path that is slow or loses a lot. With the new keys of a new session, the same data has other bytes. |

If your program learns that the network has changed, [`Reset`](#a-changed-network) saves that time and the connections. If the server has been silent for 2.5 times `KeepAlive` (5 seconds), `Dial` and `Connect` wait for a sign of life, or for a new session, before they return. For a sign of life, they wait at most `OpenStreamTimeout` (30 s), and then return an error that matches `os.ErrDeadlineExceeded`. With `Serve`, the connection of a program waits until the outage is over. `Dial` does not wait for so long, because your program may have another way and can choose it after the error.

## Serve: a local port

```go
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
```

`Serve` accepts connections from any `net.Listener`, also from a Unix socket or one of your own, and forwards each to the program behind the server. It connects at once, and reconnects by itself until `ctx` is done, the listener is closed or the tunnel is closed. Then it closes the listener and all its connections, and returns the reason. After `Close`, that always matches `net.ErrClosed`.

- Connections that arrive during an outage wait until it is over. Those that programs give up in the meantime are dropped.
- The pause between two attempts grows from `ReconnectMinDelay` (1 s) to `ReconnectMaxDelay` (30 s). While a connection waits, it is at most 5 seconds. A new call of `Serve` does not take over a long pause: it connects at once, or, if the last attempt has just failed, `ReconnectMinDelay` after that began.
- With `MaxStreams`, more connections wait until one of the others ends. The log says so.
- When the session is lost during a transfer, or the tunnel is closed, the program gets what has arrived and then an error, `connection reset by peer`. So it does not take a part of a download for all of it. This is only so over TCP: a Unix socket just ends. If you wrap the connections of your listener, for example to count bytes, give them the methods `NetConn() net.Conn`, which returns the TCP connection, `CloseRead` and `CloseWrite`. Without `NetConn`, the program cannot tell a lost session from the end of a download.

Every program on the device can connect to this port. If only your app should use the tunnel, use [`Dial`](#dial-connections-inside-your-program), which needs no port, or ask for a login at the proxy behind the server.

`tunnel.ListenAndServe("127.0.0.1:7000")` does the same with a port of its own, until `Close`. The address must not be empty; `:7000` listens on all networks. It is older than `Serve`: without a `Logger`, it logs with [logrus](https://github.com/sirupsen/logrus), until [v0.5](#what-else-changes-in-v05).

## Connect: try a resolver

`Connect` makes one attempt, and returns why it has failed:

```go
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
```

```go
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
```

If the tunnel works, go on using it with `Dial` or `Serve` instead of closing it: `Connect` has already opened the session. Without `Close`, it stays open.

`nil` means that the handshake got through. It says nothing about the speed, about limits that a resolver has only under load, or about the program behind the server. To know that, load something with `Dial`.

Every call makes an attempt. The pause of `Dial` after a failure does not count here, so wait a bit yourself before you call `Connect` again.

**For tests without a domain of your own,** run the server on your computer, with a program of your own after `-upstream`:

```sh
vaydns-server -udp 127.0.0.1:5300 -domain t.example.com -upstream 127.0.0.1:8000
```

Use `ResolverTypeUDP` with `127.0.0.1:5300`, the same domain, and the public key from the line `pubkey` in its log. Without a key file, it is another one at each start. Failures are easy to get as well: a wrong key, or a port in `ResolverAddr` on which nothing listens.

## Errors

| Error of `Dial` or `Connect` | Meaning |
|---|---|
| `*client.ConnectError` | An attempt to connect has failed. Another one can work. |
| matches `net.ErrClosed` | The tunnel was closed. |
| the cause of `ctx` | It is done. That is `ctx.Err()`, or what `context.Cause(ctx)` returns if the program has given a cause. If it was during an attempt, it is wrapped in a `ConnectError`, which says what is known so far. |
| a text with the name of a field, such as `KeepAlive` | This setting can never work. Nothing was sent. The next call reads the settings again. |

Look for a `ConnectError` first: it wraps its causes, for example an error of your `DialContext`, and one of them can match `net.ErrClosed` as well. It is a `net.Error`, so `Timeout()` says whether the time was over, also that of `ctx` unless the program has given a cause of its own.

A `ConnectError` counts what came back:

| What the client sees | Most likely reason |
|---|---|
| nothing | The resolver cannot be reached, or does not answer. `ResolverErr` may say more. |
| `SERVFAIL` | The resolver gets no answer from the tunnel server: it is down, or a network in between blocks it, or the domain is wrong. |
| `NXDOMAIN` | The domain is wrong, or the server does not answer the record type: it has another `-record-type`, or it is older than v0.4.0. A censor can also forge such answers. |
| `REFUSED` | The resolver does not work for you, or not for this domain. |
| `Other` | The answers do not come from the tunnel server: they are forged, or the resolver does not support the record type. With `a` and `aaaa`, the server can also be older than v0.3.0. |
| `HTTPErrors` | The DoH resolver answers, but not with a DNS message: 403 or 429 if it refuses you or so many requests, 502 or 504 if it gets no answer from the server. With 404 or a web page, there is no resolver at this address, or the network wants its users to log in first. `ResolverErr` has the last one. |
| `Answers`, not `Acknowledged` | The server answers, but does not understand the client: the dnstt mode is different, or the client ID size (with `ClientIDSize` 0, the client understands servers with 4 and with 2 bytes, but only with 2 if the domain is too long for 4), or the server is v0.5 or later, which needs a newer client. Or many packets are lost, or the resolver drops long names (see `MaxQnameLen`). |
| `Acknowledged` | The server has received the handshake, but its answer has not arrived: the public key is wrong, or many packets are lost, or the resolver drops long names (see `MaxQnameLen`). |

```go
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
```

Connections from `Dial` have the errors of package `net`:

- `net.ErrClosed`: the connection or the tunnel was closed, or the session is lost. `Read` returns `io.EOF` only when the server has closed the connection; `Write` returns it then, too. So `io.EOF` means that no session was lost, but not that you have got everything: the server also closes the connection when the program behind it has failed. As over TCP, only the protocol of that program can say whether a download is complete.
- `os.ErrDeadlineExceeded`: a deadline has passed. You can set a new one and go on. If it was a `Write`, the returned number of bytes is what is sent, so go on with the rest of the data.

The texts can contain the tunnel domain and the address of the resolver, but only the host of a DoH resolver. Remove them if your users share their logs.

## States

`OnState` learns when a session begins, when it is lost, when the server is silent, and of every attempt that has failed.

**`StateDisconnected` does not always mean the end of the session.** With a `*client.SilentError` in the error, the server has not answered anything for 20 seconds (twice `IdleTimeout`), but the session still waits, and open connections may go on. So do not close them. Without this error, there is no session, and all open connections are gone. It is new in v0.4.1: before, a session was lost after about 20 seconds of silence, and `StateDisconnected` always meant that.

```go
func waits(err error) (until time.Time, ok bool) {
	var silent *client.SilentError
	if !errors.As(err, &silent) {
		return time.Time{}, false // the session is gone
	}
	return silent.Until, true
}
```

`Since` is when the last answer came, and `Until` when the session ends if none comes, 2 minutes later with the default settings. `Err` has a `*client.ConnectError` with what the resolver says, as after a failed attempt. `OnState` gets this error again after each further `HandshakeTimeout`. With an `IdleTimeout` of 1 minute or more, as with `DnsttCompat`, the session does not wait any longer than twice that, so there is no such error.

In `OnState`, look for the `*client.SilentError` first. It contains a `*client.ConnectError`, so `errors.As` finds that one in it, too, and a silence would look like a failed attempt.

The next call without a `*client.SilentError` says how it has ended: `StateConnected` when the server answers again and the same session goes on, or `StateDisconnected` with the reason when the session is lost.

This tunnel asks the app for other resolvers after three failures. With a resolver that does not answer, each takes as long as `HandshakeTimeout` (15 s), so a shorter one makes the change faster:

```go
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
```

- `err` is nil when there is a session that works, and only then. Later versions may have more states, so count the errors, as here, and not everything that is not `StateConnected`.
- A silence counts as a failure here, too. If the function then gives other resolvers, the session goes on over them, and so do open connections, unless the other end has closed them. The resolvers from before the failures stay in the list as well: they get few queries while they do not answer, and with several domains, the client can need them, see [Changing the list](#changing-the-list). With `Open`, the tunnel calls it again and again in a silence, at least every 10 seconds.
- A program that calls `Connect` in a loop does not need `OnState` for that: it can count the errors of `Connect` instead.
- The calls come one after another and in the right order, from a goroutine of their own. So the function may take long, and it may use the tunnel, also `Close`.
- `Dial` and `Connect` connect only when they are called. So after `disconnected` without a `*client.SilentError`, nothing happens until the next call. Only after [`Reset`](#a-changed-network), the tunnel connects once by itself. `Serve` and `ListenAndServe` always try again.
- When the last `Serve` returns, the session ends, and `OnState` gets the reason. After the end of a context, that is its cause.
- There is no method that returns the state, so keep the last one. Nothing is reported when an attempt begins: until the first call, show "connecting" yourself. The library does not count bytes either.
- `Close` is not reported. One call can still be running when it returns, and then no more follow.

## A changed network

When a phone goes from Wi-Fi to mobile data, a VPN goes on or off, or a computer wakes up, old connections often die without an error. Over TCP and DoT, nothing works for about 2 seconds then, and over DoH for about 5. `Tunnel.Reset` shortens that to about a second: it connects to the resolver again and keeps the session, so the streams go on.

A phone tells its apps about a change: [When to call NetworkChanged](#when-to-call-networkchanged) has the details. A program on a computer can look at the addresses, and at the clock for a sleep:

```go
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
```

- A call too many does no harm up to a round trip of a second: downloads go on, several calls within a short time count as one, and if the calls do not stop, they take effect less and less often. So call `Reset` for every change rather than find out what exactly has happened, but not in a loop without a reason: over a very slow DoH path (a round trip of 2 seconds), no connection would have the time to work.
- Call it when the new network is there. A call when the old address goes is harmless, but there has to be another one then. If a call comes up to half a second too early, the tunnel tries again after about 3 seconds. An earlier one does not help, so call it again when the new network is there.
- If the server does not know the session any more, for example after a long sleep, the open streams are lost, and there is a new session after about 2.5 seconds.
- Without a session, for example after an outage, `Reset` ends the pause before the next attempt, or lets one that hangs begin again.
- If a DoH resolver has asked for a pause, `Reset` does not shorten that. Only another resolver helps.
- The tunnel forgets how much a TCP or DoT resolver or the last network allowed on each connection, and begins with one connection again. It also forgets that a DoH resolver has refused queries. Without `Reset`, it then sends only 8 at a time for 10 minutes or more.
- `Reset` cannot replace the connections of a `RoundTripper` of your own. Let its `RoundTrip` use an `atomic.Pointer[http.Transport]`, and store a new `http.Transport` there before you call `Reset`.

## Logging

By default, `Connect`, `Dial` and `Serve` log to `slog.Default()`. Set `Logger` for something else, also for `ListenAndServe`:

```go
tunnel := &client.Tunnel{TunnelServer: server}

// To a file of the app, with more details:
file, err := os.Create("tunnel.log")
if err != nil {
	log.Fatal(err)
}
tunnel.Logger = slog.New(slog.NewTextHandler(file, &slog.HandlerOptions{Level: slog.LevelDebug}))

// Nowhere:
tunnel.Logger = slog.New(slog.DiscardHandler)
```

Each message has the attribute `tunnel` with the tunnel domain, or the first one of several. Use `Logger.With` to add more, for example if you have several tunnels for one domain.

| Level | What |
|---|---|
| Error | only a panic: in your `OnState` or `OnResolverState`, or a mistake in this library when it reads an answer, which is dropped then |
| Warn | the tunnel does not work at the moment, or a setting is bad |
| Info | a session begins, or something else that happens seldom |
| Debug | single connections, errors that `Connect` or `Dial` return, and all settings |

Keys and passwords are not in the log, and of the URL of a DoH resolver only the host, because the rest can identify a user. `ListenAndServe` without a `Logger`, the old functions, and those for a single layer such as `NewDNSPacketConn` log to the standard logger of logrus. With `logrus.SetOutput(io.Discard)` you turn only these off.

## Close

`Close` ends everything, and all calls that are running: they return `net.ErrClosed`. It can be called at any time and more than once. After it, `Dial`, `Connect` and `Serve` return `net.ErrClosed` as well; make a new `Tunnel` to go on. Only `ListenAndServe` and the [old functions](#from-the-old-functions-to-the-new-ones) can start a closed tunnel again.

`Close` does not wait for its last goroutines. For a moment, `Logger` can still get a few messages at the level Debug, and your `DialerControl`, `DialContext` or `Open` some calls. The latter two have to return when their `ctx` is done: `Close` returns without them, but their goroutine stays until then. A request to a DoH resolver that does not answer ends after up to a minute.

The session of a tunnel that has only been used with `Serve` or `ListenAndServe` also ends with the last of these calls.

## Settings

All settings are fields. 0 or an empty text always means the default, so leave out what you do not need. A tunnel needs only `Resolver` and `TunnelServer`.

`NewTunnelServer` makes a `TunnelServer` from the domain and the public key: the 64 hex digits that `vaydns-server -gen-key` prints, or that are in its file for the public key, without the line break at the end (`strings.TrimSpace`). A `Resolver` needs a type and an address:

| `ResolverType` | | Example of `ResolverAddr` |
|---|---|---|
| `client.ResolverTypeUDP` | plain DNS | `8.8.8.8:53` |
| `client.ResolverTypeTCP` | plain DNS over TCP (RFC 7766) | `8.8.8.8:53` |
| `client.ResolverTypeDOT` | DNS over TLS (RFC 7858) | `1.1.1.1:853` |
| `client.ResolverTypeDOH` | DNS over HTTPS (RFC 8484) | `https://dns.google/dns-query` |

`ResolverTypeTCP` is for networks where UDP to port 53 does not work and DoT and DoH are blocked. It works like DoT, but without encryption, so it is as easy to recognise and to block as UDP. See [Transport](client-flags.md#transport) for which one to choose.

The first call of `Connect`, `Dial` or `Serve` checks them and makes a copy. Changes after that have no effect; make a new `Tunnel` for other settings. Before anything is sent, a setting that can never work is an error with the name of the field, such as an unknown name, a `KeepAlive` longer than `IdleTimeout`, or a resolver address without a port. A setting that has no effect, or a bad one, is logged as a warning. `Check` returns the same error without connecting, for example for a form that a user fills in.

This example shows all fields, not values to copy:

```go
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
```

The defaults are constants, such as `client.DefaultUDPWorkers`, `client.DefaultMaxQnameLen` and `client.DefaultKeepAlive`. Do not copy the numbers: they can change with a new version.

Servers since v0.4.0 answer every record type, so a program can try another one without a change on the server. Older servers, and those with a `-record-type` of their own, answer only one, and `RecordType` must be the same. The types `a` and `aaaa` need v0.3.0 or later on both sides, and `private`, `https`, `ptr` and the numbers v0.4.0 or later. A number, such as `"65400"`, is another type for private use, in case a network blocks `private`, which is 65399. For the size of the client ID, see [Client IDs](upgrading.md#client-ids).

`IdleTimeout` and `KeepAlive` have to fit the server, which by default has 10 s and 2 s. A server ends a session when it has heard nothing for its own idle timeout (since v0.3.0, for twice as long, and since v0.4.1, for up to 2 minutes with an open connection). So on a server of v0.2.9 with default settings, a client with a `KeepAlive` of 10 s can lose its session when it is idle, and with more than 10 s it does lose it, and does not notice at first. For longer times, change both sides.

For `DialerControl` and `DialContext`, and for `client.Resolver{Open: ...}`, which replaces all of these options of a `Resolver`, see [VPN apps and other cores](#vpn-apps-and-other-cores).

By default, a worker sends at most 5 UDP queries from one socket, for at most 1.5 seconds, and then opens a new one, so that home routers and firewalls have fewer connections to remember when the tunnel is busy. Do not set `UDPQueriesPerSocket` above 10: on some networks a flow to a resolver goes silent after 11 to 31 queries. With `UDPQueriesPerSocket = 1` each query has a new socket. With `-1` each worker keeps its socket until the socket fails, for a resolver on the same computer such as a pool on `127.0.0.1`. Use it only there: a worker then does not pause after a query without answer, so when a public resolver stops answering, the client goes on with about 200 queries per second (100 workers, 500 ms). `UDPSharedSocket` is something else: a single socket for everything. Fewer source ports make forged answers easier and the traffic easier to recognise and to block.

For TCP and DoT, the client uses more than one connection only if the resolver or the network allows too little on it, see [Transport](client-flags.md#transport). For DoH over HTTP/2, it opens up to 4 connections when it is busy, because some resolvers limit the rate of each. Each one has an HTTP transport of its own, and a new one after a reconnect or when it gets no answer any more. With `Fingerprints = "none"`, that is a copy of `http.DefaultTransport`, if this is an `*http.Transport`. Protocols that were added with `RegisterProtocol` and settings that were made through `http2.ConfigureTransports` are not copied; use the `HTTP2` field of `http.Transport` for the latter. With `DialContext` or `DialerControl`, the functions of `http.DefaultTransport` that open connections are not used. Set `RoundTripper` to use a single transport of your own.

A connection can die without a reset, for example when a phone changes from Wi-Fi to mobile data. When nothing answers any more, the client tries a new one, and the session goes on: over TCP and DoT after about 2 seconds, over DoH after 4, and after up to 11 if answers take long. It cannot do that for a `RoundTripper` of yours: over HTTP/2, that would use the dead connection again, even after a reconnect. So let it look for dead connections itself:

```go
transport := http.DefaultTransport.(*http.Transport).Clone()
transport.ForceAttemptHTTP2 = true
transport.HTTP2 = &http.HTTP2Config{SendPingTimeout: 5 * time.Second, PingTimeout: 5 * time.Second}
transport.MaxResponseHeaderBytes = 256 << 10 // as the client's own, to limit what it keeps in memory
resolver.RoundTripper = transport
```

It then sends a ping whenever nothing has arrived for 5 seconds. That does not happen while a tunnel with the default `KeepAlive` is open, but with a longer one, and after the tunnel is closed until the transport closes its idle connection.

See [Client flags](client-flags.md) for the flags of the command-line client. Except for `-listen`, `-pubkey-file`, `-log-level` and `-v`, each is a field with the same default.

## Several resolvers

```go
tunnel := &client.Tunnel{
	TunnelServer: server,
	Resolvers: []client.Resolver{ // instead of Resolver
		{ResolverType: client.ResolverTypeUDP, ResolverAddr: "8.8.8.8:53"},
		{ResolverType: client.ResolverTypeDOT, ResolverAddr: "1.1.1.1:853"},
	},
}
```

The tunnel uses all of them together, for one session. It connects if any one of them works, and when one fails, the streams stay open. [Resolvers](resolvers.md#several-resolvers) says how the queries are divided, and what happens with a bad one. All other settings of a `Resolver` are its own, for example `DialerControl`. What the tunnel has learned about a resolver stays when it connects again, and is forgotten after `Reset`, except for a lower rate after a long silence.

`TunnelServer.RPS` is the limit of queries for all of them together, and `Resolver.RPS` that of a single resolver, also of the field `Resolver`. Set it for a resolver that goes silent after too many queries: the others then get the rest. It counts for each entry, not for each provider: with 700 each for `8.8.8.8:53` and `8.8.4.4:53`, Google gets up to 1,400. If a resolver is in the list twice, the first number counts. A new `RPS` in `SetResolvers` counts at once, and the resolver goes on as it is. One with `Open` begins anew then. Its limit begins anew with each session, too, after `Reset`, and each time that the tunnel connects to it again because the server is silent. With `-rps-per-resolver`, `vaydns-client` sets the same number for all of them. With `Resolvers`, the tunnel also slows down one of them by itself, for some time, after a long silence that looks like a limit of this resolver. When one is at its limit, its queries go to the others. When all are, the queries wait.

**`ResolverTypeUDP` and `ResolverTypeTCP` show the tunnel domain to everybody on the way,** also if other resolvers in the list are encrypted. To hide it, list only DoH and DoT. The same resolver by two ways, such as UDP and DoH, counts as two, and each is judged by itself.

### Changing the list

`SetResolvers` takes the whole new list. Keep your own copy of it:

```go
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
```

| What | What happens |
|---|---|
| Open connections | They stay open. |
| A new resolver | It is used as soon as it answers. `SetResolvers` does not wait for that. |
| One that is not in the list any more | It gets nothing from now on, and what was under way through it goes through the others, or is sent again a little later if these are at their limit. That is also so for the resolver in the field `Resolver`, if the tunnel has used that so far. |
| One that was in the last list, with the same settings | It goes on as it is. The tunnel cannot compare functions: to change `DialContext`, for example, take the resolver out with one call and put it in again with the next. |
| One that was in the last list, with the same `ResolverType` and `ResolverAddr`, but other settings than `RPS` | It is opened again, and the tunnel begins anew to find out how good it is. |
| One with `Open` | It is always opened again, and the tunnel remembers nothing about it. |
| None of the last ones is in the list | Everything waits until one of the new ones answers. If none does, the session ends after 2 minutes, as in any outage. |
| There is no session | The pause before the next attempt is at most `ReconnectMinDelay` long now. |
| An empty list | An error, and nothing changes. To stop, use `Close`. |

It can be called at any time and from any goroutine. It returns at once, with an error only if the list is empty or a setting in it can never work. It also sets `tunnel.Resolvers` and empties `tunnel.Resolver`, so do not read or change these two fields in another goroutine meanwhile.

**New resolvers while no answers come:** if you have [several domains](#several-domains), leave the old resolvers that have worked in the list until a new one is in use. This matters if one of the domains leads to another server by mistake. With only new resolvers, the client does not know yet which server is the right one. The wrong one says that it does not have the session, and if the right one does not answer within about a second after that, the session and its open connections end. `Serve` and `ListenAndServe` then connect again by themselves, `Dial` and `Connect` with the next call. One with `Open` does not help here, because it begins anew with each `SetResolvers`.

### How each one is doing

`ResolverStatus` says how the resolvers of the list are doing. It is empty until the tunnel begins to connect, or until you call `SetResolvers`. `s.Resolver` in the example below says which one an entry is about: compare its `ResolverType` and `ResolverAddr`, and do not count places. One that is in the list twice counts once. Those with `Open` have no type and no address, see the end of this section. `OnResolverState` gets such an entry for each new state, also while the tunnel connects for the first time. It is not called if only another field changes:

```go
for _, s := range tunnel.ResolverStatus() {
	fmt.Println(s.Resolver.ResolverAddr, s.State, s.RoundTrip, s.Answered) // 8.8.8.8:53 in use 31ms 0.97
}
```

| State | Meaning | What an app can do |
|---|---|---|
| `ResolverConnecting` | It has not answered yet: since it is in the list, since `Reset`, or with this domain. | wait |
| `ResolverInUse` | It works and gets queries, or would get some if there were more to do. | nothing |
| `ResolverWaiting` | It works, but another one is more than twice as good. It gets a query now and then, to see whether that has changed. | nothing |
| `ResolverResting` | It has worked, but does not answer at the moment, or it is a DoH resolver that has asked for a pause. It gets fewer and fewer queries until it answers again. | Replace it if it has been silent for a minute and others work. If none works, wait: it is most likely the network. |
| `ResolverUnusable` | It is no use here, although others work: no answer at all for 30 seconds, only short queries or small answers get through, it has been silent for 10 minutes, or the domain leads to [another server](#several-domains) there. An outage of all for more than 30 seconds does not count. | replace it |

A resolver never stays unusable for good: if it works later, the state changes again. But mostly, that needs another network or another domain.

| Field | Meaning |
|---|---|
| `Resolver`, `Domain` | the entry of your list as you gave it, and the tunnel domain that the other fields are about. With [several domains](#several-domains), each resolver has an entry for each of them. |
| `Since` | when the state began; zero if the tunnel has not used the resolver yet |
| `Err` | why it is not in use, or gets fewer queries than it could: `ErrNoAnswer`, `ErrResolverRefused`, `ErrNoServer` (the resolver works, but gets nothing useful from the tunnel server: that may be down, or out of its reach), `ErrForged`, `ErrSizeLimit` or `ErrRateLimit` (the tunnel slows it down by itself, see [Several resolvers](#several-resolvers); your own `RPS` is no error), to compare with `errors.Is`. All others are errors of the connection to the resolver. `nil` if nothing is wrong, or nothing is known yet. |
| `LastAnswer` | when the last answer of the tunnel server came through it, or zero |
| `SilentSince` | since when no answer of the tunnel server has come through it although it was asked, or since when its connection fails; zero if neither is so. An error of the resolver is no answer. It begins with the first query that is overdue, so at least 5 seconds before `ResolverInUse` ends, and stays the same over all rests until an answer comes. With `ResolverResting`, it is never zero. An outage of all for more than 30 seconds does not count: after it, `SilentSince` is the end of the outage. An idle tunnel asks rarely, so an old `LastAnswer` alone says nothing. |
| `Answered` | the share of its last 128 queries that have an answer of the tunnel server, from 0 to 1; also 0 if there were none yet. An outage of the network does not count. |
| `RoundTrip`, `SlowRoundTrip` | how long the answers take: `RoundTrip` is the median, and one of ten takes `SlowRoundTrip` or longer. Both are 0 as long as they are not known, for example in an idle tunnel. |

This app has more resolvers than it uses, `list` and `spare`, and none of them twice. While another one is in use, it replaces each one that is unusable, or that rests and has been silent for a minute:

```go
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
```

- **Do not replace one after a shorter silence:** in a network with heavy losses, good resolvers are silent now and then.
- **With [several domains](#several-domains),** a resolver can fail for one of them and work for the others. So this app looks at all entries of a resolver.
- **Measure the silence with `SilentSince`,** not with `Since`. After an outage of all, the others may rest a few seconds longer than the first one. Their `Since` is still from before the outage, so an app would replace good ones.
- **If none is in use,** the states cannot say whether that is the network, the server or all of these resolvers. So this app then does nothing. Take others after some failed attempts to connect, as in [States](#states).
- **`Since`, `LastAnswer` and `SilentSince` can be zero.** Check that with `IsZero` before you calculate with them or pass them on, for example to an app in another language.
- The calls of `OnResolverState` are like those of [`OnState`](#states) and in one order with them, never two at once. So the function may take long, and it may use the tunnel.
- A resolver that works must look different for 5 seconds before that is a new state, because a short silence is normal. After three changes within 10 minutes, it is a minute, so one that goes back and forth does not call you all the time. All other changes count at once, such as the first answer, the end of a rest, or that the domain leads to [another server](#several-domains).
- If more than 100 calls wait for your function, older ones about the same resolver and domain are left out.
- After `Reset`, each one begins with `ResolverConnecting` again, and so does an entry for a new domain. A new session with the same domain goes on with the last states, and does not report them again.
- After `SetResolvers` has taken one out, a change that was waiting for your function can still come. After `Close`, none does, except for one that is just about to begin.
- One with `Open` begins anew with each `SetResolvers`, as [above](#changing-the-list).
- **Several with `Open` look the same,** because they have no type and no address, and functions cannot be compared. Only `ResolverStatus` can tell them apart, by the order: its entries come in that of the list. `OnResolverState` cannot, so call `ResolverStatus` there. The app above does not work with several of them.
- `vaydns-client` uses the resolvers in the same way, but has no states: it takes no commands while it runs. Its log says when a resolver rests and when it answers again.
- For a tunnel with a single resolver, use `Resolvers` with one entry. With the field `Resolver`, there is a status only if `TunnelServer.Domains` is set (since v0.4.3).

## Several domains

Since v0.4.3, a tunnel can use several domains together, for one session, if [the server has them](dns-setup.md#several-domains). [Resolvers](resolvers.md#several-domains) says what that is good for, and who can see it. The server has to be v0.4.0 or later:

```go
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
```

All domains have to lead to the same server, and there to the same tunnel: behind a DNS router, each tunnel is a server of its own. The tunnel finds out if one does not, and goes on with the others. For that domain, `ResolverStatus` then says `ResolverUnusable` and `ErrNoServer`, with the text "the domain leads to another server".

Set either `Addr` or `Domains`. `ResolverStatus` then has an entry for each pair of a resolver and a domain, also if the tunnel has only the field `Resolver`. The tunnel uses all domains at the same time. `TunnelServer.RPS` and `Resolver.RPS` count for all of them together. So do the numbers in a `ConnectError`; `ResolverStatus` says which domain fails.

`SetDomains` changes the list while the tunnel is in use, as `SetResolvers` does for the resolvers. It takes the whole new list:

```go
if err := tunnel.SetDomains([]dns.Name{second, third}); err != nil {
	return err // a domain can never work, and nothing has changed
}
```

| What | What happens |
|---|---|
| Open connections | They stay open, unless a new domain is longer, see the next line. |
| A domain that is longer than the longest one with which the session has begun | The packets of the session do not fit into its queries. So the tunnel closes the session with all connections, and connects again by itself. `OnState` gets `StateDisconnected` with this as the reason, and then `StateConnected`. |
| A new domain that is not longer | It is used as soon as an answer comes through it. |
| One that is not in the list any more | It gets no new queries. Those that are already on their way out can still follow for a moment. That is also so for the one in the field `Addr`. |
| None of the last ones is in the list | Everything waits until an answer comes through one of the new ones. If none does, the session ends after 2 minutes, as in any outage. |
| There is no session | The pause before the next attempt is at most `ReconnectMinDelay` long now. |
| All domains lead to another server | The session ends after about 3 seconds, and the tunnel connects to that server if it has the same key. |
| An empty list, or a domain below another one | An error, and nothing changes. |

- **To avoid a new connection later,** begin with the longest domain in the list, or take only domains of the same length.
- It can be called at any time and from any goroutine, and returns at once. It also sets `TunnelServer.Domains` and empties `TunnelServer.Addr`, so do not read or change these two fields in another goroutine meanwhile.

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
| `DialContext` | opening the connections yourself: through a proxy, or the network of another core | TLS fingerprints, TCP, DoT and DoH with their pauses and their number of connections, UDP workers |
| `Open` | a transport of your own | the session on top of it |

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

For UDP, it is called for every new socket, by default after 5 queries of a worker or 1.5 seconds. With `UDPSharedSocket`, it is called when the client connects or reconnects, and when sending fails, for example after a change of the network, up to once a second.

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

- `address` is the one from `ResolverAddr`. A host name is not looked up, so you can do that, or connect to any address that you know for it. The name is still the one in the TLS certificate. `net.Dialer.DialContext` looks a name up in every call, so with UDP many times a second when the tunnel is busy: better use an IP address, or keep the result.
- `ctx` is only for opening the connection. It ends after 30 seconds, or 10 for `"udp"`, when another call was faster, and when the tunnel is closed. `DialContext` must return then. **`ctx` is also cancelled as soon as `DialContext` has returned**, so do not tie the connection to it.
- The library closes the connection. It can have any type, and need not support deadlines. For `"udp"`, each `Write` has to send one message and each `Read` has to return one. A `Write` must not wait for long: with `UDPSharedSocket`, it holds up the whole tunnel. An error ends the connection, and the client opens another one after a pause. Only an ICMP message does not, if it comes as a `syscall.Errno` such as `ECONNREFUSED`, as from the sockets of Go. If those of your core have errors of their own, ignore them in `Read`.
- A connected UDP socket only gets answers from the address that it is connected to. A few resolvers answer from another one. The sockets of the library take such answers, too.
- Calls can overlap. For TCP and DoT, there is normally one connection, but up to 16 for TCP and 8 for DoT if the resolver or the network allows only a few queries on each. If no connection works and a call has not returned after 2 seconds, or later if connecting usually takes long, the client makes another one beside it, up to 3 more in 30 seconds. They come on top of the 16 or 8. It uses the first connection that a call returns, and closes the others. If `DialContext` returns three errors in a row while other connections work, the client takes that for a limit of the resolver, whatever the reason is, and goes on with fewer for some minutes. All this counts for each `Tunnel`, so a program with many tunnels to the same resolver can open that many times more connections. For UDP, a worker opens a new connection after 5 queries or 1.5 seconds. That is up to 100 at the same time (`UDPWorkers`), and up to 300 more that still wait for a late answer. If opening one is slow or expensive, for example with a SOCKS5 proxy, set `UDPQueriesPerSocket` to 10. That is better than `UDPSharedSocket`: when the proxy forgets a connection, only a few queries are lost. A shared connection is replaced when it returns an error, or after 5 seconds without any answer.
- The proxy from the environment is not used.

### Open

Here the tunnel only exchanges DNS messages with a `net.PacketConn` of yours. All other fields of the `Resolver` except `RPS` stay empty.

```go
resolver := client.Resolver{
	Open: func(ctx context.Context) (net.PacketConn, error) {
		return newPool(ctx) // your code
	},
}
```

- `WriteTo` gets a DNS query. It should send it to a resolver and return without waiting for the answer. `ReadFrom` returns the next answer, in any order. Neither address means anything, so ignore the one of `WriteTo`. The tunnel does not use deadlines. This also means that a plain socket is not enough: wrap one from `net.ListenPacket` so that `WriteTo` sends to your resolver, and one from `net.DialUDP` so that it calls `Write`.
- Lost messages are sent again. Pass on all answers: the tunnel ignores those with an error, and those that are not from its server, and waits for the right one.
- `Open` is called for every attempt to connect, after `Reset`, and again and again while the server is silent. With several resolvers, it is also called each time this one gets a rest because it does not answer. Calls can overlap, for example if one takes long while the server is silent, or if two entries of `Resolvers` have the same function. Return a new connection each time, because the tunnel closes the old one: after `Reset` at least 3 seconds later, because answers may still arrive with it. `Close` must end a `ReadFrom` that waits.
- After an error of `ReadFrom` or `WriteTo`, it depends on the field. With `Resolver`, the session normally ends, and the tunnel opens a new one, as after any other loss. With `Resolvers`, also with a single entry, or with `TunnelServer.Domains`, the tunnel calls `Open` again, and the session goes on. An error that can pass only costs the message: a timeout, or a `syscall.Errno` such as `ENETUNREACH`. A core that has other errors for this should not return them.
- `ctx` ends when the tunnel has closed the connection, or when the tunnel is closed. `Open` must return then: a call of `Serve` or `ListenAndServe` that ends waits for it. Unlike that of `DialContext`, it does not end when `Open` returns, so you can keep it to open a replacement later.

### PacketConn: our transports in yours

`Resolver.PacketConn` opens one of the transports of the library alone, for an `Open` that does more than that. This one counts the queries:

```go
resolver := client.Resolver{
	Open: func(ctx context.Context) (net.PacketConn, error) {
		conn, err := dot.PacketConn(ctx) // dot is another Resolver
		if err != nil {
			return nil, err
		}
		return &countingConn{PacketConn: conn}, nil
	},
}
```

To use several resolvers, you do not need this, see [Several resolvers](#several-resolvers).

A limit of queries (`RPS`) has no effect on what `PacketConn` returns. Set it beside `Open`, as in `client.Resolver{Open: ..., RPS: 700}`.

`PacketConn` opens only the connection to the resolver and does not ask the tunnel server. To find out whether a tunnel works, use [`Tunnel.Connect`](#connect-try-a-resolver).

Give `PacketConn` the context of `Open`, as here, also when you replace a connection later. The context carries `PacketQueueSize` and `QueueOverflowMode` of the tunnel, its domains and record type for the filter against forged answers, and what also counts after a reconnect: the time that a DoH resolver has told the client to wait, how much a TCP or DoT resolver allows on each connection, and the TLS fingerprint that has worked.

It returns an error for a TCP or DoT resolver that cannot be reached, so try again later. UDP, except with `UDPSharedSocket`, and DoH open their connections only when there is something to send. The connection recovers from failures by itself, so a resolver that is gone just does not answer. Only with `UDPSharedSocket` and without `DialContext`, `ReadFrom` and `WriteTo` can return an error of the network. With UDP, it ignores answers that cannot be from the tunnel server, unless `UDPSharedSocket` or `UDPAcceptErrors` is set, so ordinary DNS queries may get no answer. Use a connection for one tunnel at a time: two would take the answers of each other. Close it when you no longer need it.

## Phone apps with gomobile

gomobile can bind only functions with simple types, so an app needs a small wrapper, in a package of its own. This one is complete, except for the line `package` and the imports: `context`, `errors`, `log/slog`, `net`, `sync`, `syscall` and `github.com/net2share/vaydns/client`.

```go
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
```

### What State means

`connected` is also false while the server is only silent, and then the tunnel goes on by itself when it answers again. So do not call `Start` again for that, because it would end all connections. Only when the system has taken the port away, `Serve` ends, and `Start` is needed again. This example does not tell the app which of the cases it is: give `State` one more value for that, and set it where `Serve` returns. After a new `Start`, the port is another one.

### When to call NetworkChanged

An app has to say when the network has changed, or connections stay dead for a while (see [A changed network](#a-changed-network)). It should call `NetworkChanged` for every report of the system:

- **Android:** in `onAvailable` of a `ConnectivityManager.NetworkCallback`. An ordinary app registers it with `registerDefaultNetworkCallback`. For a VPN app, the default network can be its own VPN, which does not change. It uses `registerBestMatchingNetworkCallback` (Android 12) with a `NetworkRequest` that has `NET_CAPABILITY_INTERNET`: that leaves out VPNs. On older versions, `requestNetwork` with the same request does it, with the permission `CHANGE_NETWORK_STATE`.
- **Android after a sleep:** the network can be the same as before, so `onAvailable` is not called, but the old connections may be dead. Register a receiver for `PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED`, and call `NetworkChanged` when `isDeviceIdleMode` is false.
- **iOS:** in `pathUpdateHandler` of an `NWPathMonitor` when `status` is `.satisfied`, and in `wake()` of a packet tunnel provider.

### Memory

A phone often gives a VPN app only little memory, so the example sets `MaxSessionBuffer` to 4 MB: see [Speed, traffic and memory](#speed-traffic-and-memory). A memory limit for Go, such as `debug.SetMemoryLimit`, helps as well.

### Sockets outside of the VPN

After `Stop`, `Protect` and `Log` can still get a few calls, `Protect` up to about a hundred over UDP. So do not release what they need in the same moment. `State` gets at most one.

The only connections are those to the resolver, and `Protect` keeps them out of the VPN. Use an IP address for the resolver, because the system looks up a name without protection.

## Speed, traffic and memory

**UDP workers.** Over UDP, a worker waits for the answer to its query before it sends the next one, so `UDPWorkers` limits the speed. More of them can make a tunnel faster when the resolver is far away, but public resolvers limit the number of queries, and may then stop answering for a while. In our tests, Google (`8.8.8.8`) went silent for a domain for about 15 minutes after about a minute with around 1,000 queries per second, from all users of the domain together. With `TunnelServer.RPS = 700` and one client, it kept answering in a test of 4 minutes. Both `RPS` count for each tunnel, so several busy ones need a smaller number.

**An idle tunnel.** With the defaults, an open tunnel that nobody uses needs about 70 MB a day over UDP. With a `KeepAlive` of 5 s on both sides (`-keepalive 5s` on the server), it is about 30 MB. In return, messages that the server sends by itself arrive later. There is no way to pause a tunnel. To save the battery of a phone when nobody needs it, call `Close`, and make a new `Tunnel` later.

**Open files.** Over UDP, each resolver has up to `UDPWorkers` sockets (100) in use, and up to three times as many that wait for late answers. When the limit of open files is reached, `Serve` lets new connections wait, and the log says so. Where the limit is low, use fewer workers.

**Several tunnels.** Each `Tunnel` has a session, buffers and UDP workers of its own, so what stands here counts for each of them.

**Paused downloads.** When a program stops reading, for example because the user has paused a video, what is on its way waits in the memory of your app: up to `MaxStreamBuffer` for each connection and `MaxSessionBuffer` for all together. When that is full, every connection has to wait, also new ones, until one of the paused goes on or is closed. A VPN app on a phone often has little memory. There, set `MaxSessionBuffer = 4 << 20` (4 MB); `MaxStreamBuffer` is then smaller, too:

| `MaxSessionBuffer` | `MaxStreamBuffer`, if you do not set it | So many paused downloads leave room for others | The process grows by at most about |
|---|---|---|---|
| 16 MB (the default) | 1 MB | 15 | 37 MB |
| 8 MB | 512 KB | 15 | 21 MB |
| 4 MB | 256 KB | 15 | 13 MB |
| 1 MB | 256 KB | 3 | 6 MB |

- The process grows by about twice the limit and 3 to 5 MB more, because the garbage collector of Go does not run all the time. It needs more if the program behind the server writes many very small pieces: with 16 bytes each, about 5 times as much.
- When a session is lost, its paused connections keep their data until your program closes them, in addition to those of the next session.
- With 4 MB or less, a single download was 3 to 7 % slower in our tests with a round trip of 80 ms, and 5 to 15 % with 300 ms. With 8 MB, or with four downloads at the same time, there was no difference.
- 256 KB for each connection and 512 KB for all are the least that is allowed.

## From the old functions to the new ones

Everything that a program for v0.2.9 uses still works, but these functions and fields are deprecated and go away in v0.5, which has one new message format (see [Moving to v0.5](upgrading.md#moving-to-v05)):

| Old | New |
|---|---|
| `InitiateResolverConnection`, `InitiateDNSPacketConn`, `InitiateKCPConn`, `InitiateNoiseChannel`, `InitiateSmuxSession` | `Connect(ctx)`, or nothing: `Dial` connects by itself |
| `OpenStream()` | `Dial(ctx)` |
| `Handle(conn)` | `Serve(ctx, listener)`, or `Dial` and `io.Copy` |
| `NewTunnel(resolver, server)` | `&client.Tunnel{Resolver: resolver, TunnelServer: server}`; there is no error to check |
| `Outbound` | `Tunnel` |
| `UTLSClientHelloID`, `SampleUTLSDistribution`, `UTLSLookup`, `UTLSClientHelloIDMap`, `UTLSDialContext`, `NewUTLSRoundTripper` | [`Resolver.Fingerprints`](#tls-fingerprint), `FingerprintNames` |
| `NewDNSPacketConn`, `DNSPacketConn`, `turbotunnel.WireConfig` | `Tunnel`, with [`Resolver.Open`](#vpn-apps-and-other-cores) for a transport of your own |
| `noise.NewClient`, `turbotunnel.ClientID`, `turbotunnel.NewClientID` | `Tunnel`, which does this itself. v0.5 has another handshake and other client IDs |
| `noise.NewServer` | nothing; only the server needs it |
| `NewUDPPacketConn`, `NewTLSPacketConn`, `NewHTTPPacketConn`, their types, `ForgedStats` | [`Resolver.PacketConn`](#packetconn-our-transports-in-yours) |
| `NewRateLimiter`, `RateLimiter` | `TunnelServer.RPS`, `Resolver.RPS` |
| `DNSNameCapacity`, and in the package `dns` the functions for the data in `A`, `AAAA`, `CNAME`, `NS`, `MX` and `SRV` records, `MultiRRCapacity`, `UnnumberedMultiRR` | nothing; only the old message format needs them |
| in the package `dns`, `EncodeRDataTXT`, `DecodeRDataTXT`, and the same functions for `NULL`, `CAA` and `HTTPS` records | nothing; only the client and the server need them |
| `DnsttCompat`, `DnsttIdleTimeout`, `DnsttKeepAlive` | nothing; for a dnstt server, use a dnstt client |
| `PacketQueueSize`, `QueueOverflowMode`, and in the package `turbotunnel` the type `QueueOverflowMode`, its values, `DefaultQueueOverflowMode`, `ParseQueueOverflowMode`, `QueuePacketConn.Drops` and the last parameter of `NewQueuePacketConn` | nothing; the defaults are best, and in v0.5 the sizes are fixed |
| `KCPWindowSize` | nothing; the default is best, and in v0.5 the window is always 256 |
| `SessionCheckInterval`, `DefaultSessionCheckInterval` | nothing; in v0.5, the pause is fixed |
| `TunnelServer.MTU` | `MaxQnameLen`, if queries should be shorter |
| `MaxQnameLen`, `DefaultMaxQnameLen` | Keep `MaxQnameLen` until you move. v0.5 has `MaxNameLength` instead, which counts the characters of a name. That is one less: `60` instead of `61`. v0.4 does not know it yet, so the comments in the code do not say "deprecated". |
| `ClientIDSize`, `DefaultClientIDSize` | v0.5 needs no setting for it; in v0.4, it works as before |

`ListenAndServe` stays.

What to know when you change:

- **Your own loop for reconnecting can go.** The old steps have one session, which does not come back. `Dial` and `Serve` do that.
- **`Close` is final** for the new calls. If your program calls `Close` before each new attempt, make a new `Tunnel` there, or leave `Close` out.
- **`MaxStreams`, `ReconnectMinDelay` and `ReconnectMaxDelay`** had no effect on the steps. They have one on `Dial`.
- **TLS:** without a fingerprint, a tunnel now looks like a browser and not like a Go program, and DoH does not use `http.DefaultTransport`. See [TLS fingerprint](#tls-fingerprint).
- **The log** goes to `log/slog`, no longer to logrus. If your program has turned logrus off, for example to keep addresses out of a log, set `Logger` as well.
- **Client IDs:** the old steps keep 4 bytes, also in [queries with little room](upgrading.md#queries-with-little-room).
- The old steps have a session of their own. Do not use them beside the new calls on one tunnel, except while you change your program.

### What else changes in v0.5

These have no name of their own that could be marked as deprecated. You can change your program now, because what v0.5 needs also works with v0.4:

| In v0.4 | In v0.5 |
|---|---|
| `ListenAndServe` without a `Logger` logs to the standard logger of logrus | It logs to `slog.Default()`, like `Serve`. If your program turns logrus off or reads its lines, set `Logger`. |
| The errors of closed streams match `net.ErrClosed`, and also `io.ErrClosedPipe` | They match only `net.ErrClosed` |
| A tunnel works if the program clears `PubKey` after `NewTunnelServer` | `PubKey` has to stay set |
| The library accepts some values that the command-line client refuses: a `KeepAlive` that is as long as `IdleTimeout`, a negative `ReconnectMinDelay` or `ReconnectMaxDelay`, a `ReconnectMaxDelay` that is shorter than `ReconnectMinDelay`, and a `RecordType` with a space or a line break at one end. The defaults count as well: a `ReconnectMinDelay` of 1 minute needs a longer `ReconnectMaxDelay` than the default, 30 seconds. | Both refuse them |
