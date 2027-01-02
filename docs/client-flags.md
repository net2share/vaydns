# Client flags

The flags `-domain`, `-listen`, one for the server's key and at least one for the [transport](#transport) are always needed. All others have a default.

## Transport

Choose one of these, or [several](resolvers.md#several-resolvers):

| Flag | DNS over | Encrypted | Use it when |
| ---- | -------- | --------- | ----------- |
| `-doh URL` | HTTPS | yes | DoH resolvers can be reached. On the network, it looks like other HTTPS connections. |
| `-dot ADDR` | TLS | yes | DoH is blocked. DoT has a port of its own, 853, so it is easy to block as well. |
| `-udp ADDR` | UDP | no | DoH and DoT are blocked, or nobody has to be kept from seeing the tunnel. Nearly every resolver offers it. |
| `-tcp ADDR` | TCP | no | DoH and DoT are blocked, and UDP to port 53 is blocked, forged or throttled. |

**With `-udp` or `-tcp`, everybody on the way can see the tunnel domain.** That is also so if you use [several resolvers](resolvers.md#several-resolvers) and others in the list are encrypted. If you want to hide the domain on the way, use only `-doh` and `-dot`.

**A name instead of an address,** such as `dns.google` after `-doh` or `-dot`, is looked up with the DNS of your system. If the network blocks or forges that, give the address, such as `-doh https://8.8.8.8/dns-query` or `-dot 8.8.8.8:853`. That works if the certificate of the resolver has the address in it, as those of Google and Cloudflare do.

`-tcp` is only about the way to the resolver. The resolver chooses how it asks the server, mostly over UDP. So the server always needs UDP.

`-tcp` is no protection from a censor: the queries can be read and recognised as easily as with `-udp`. It only helps where a network treats TCP differently. Not all resolvers offer DNS over TCP; the log says if there is no answer. In some networks, a TCP connection to port 53 opens, but no data gets through. Then use `-dot`, `-doh` or `-udp`.

With `-tcp` and `-dot`, the client normally uses one connection. Some resolvers and networks allow only a few queries on each: Cloudflare may answer only about 20 per second, and some home routers break a connection to port 53 when there is more than one query at a time. When the client notices that, it uses more connections, up to 16 with `-tcp` and 8 with `-dot`. It also tries a second one when a transfer takes more than a few seconds, and uses more if that is clearly faster. With `-tcp`, some resolvers end each connection after a number of queries, Google after 64, or at any time, as OpenDNS does. Then the client opens the next one, in time if it can.

With `-doh`, it normally uses up to 4 connections when it is busy. Anyone on the way can see the connections. When the client begins to use more with `-tcp` or `-dot`, the log has a line like this, which is no error:

```
using up to 4 connections to the resolver at 1.1.1.1:53, because it answers only about 20 queries per second on each
```

## Required

| Flag                | Description                                                     |
| ------------------- | --------------------------------------------------------------- |
| `-domain NAME`      | Tunnel domain. Since v0.4.3, it can be given several times, once for each domain and not as a list with commas, see [Several domains](resolvers.md#several-domains). Use domains of the same, short length, above all with a small `-max-qname-len`. |
| `-listen ADDR`      | Local TCP listen address. With `127.0.0.1:7000`, only programs on this computer can use the tunnel. With `:7000` or `0.0.0.0:7000`, every computer that can reach this one can use it too |
| `-pubkey-file PATH` | Server public key file                                          |
| `-pubkey HEX`       | Server public key as hex string (alternative to `-pubkey-file`) |

## Session and recovery

| Flag                        | Description                                        | Default |
| --------------------------- | -------------------------------------------------- | ------- |
| `-idle-timeout D`           | Session idle timeout, the same as on the server                                             | `10s`   |
| `-keepalive D`              | Keepalive ping interval, the same as on the server. Must be less than `-idle-timeout`. `0` means the default. | `2s`    |
| `-max-streams N`            | Max connections at the same time. More have to wait. `0` means no limit in the client; servers since v0.4.0 allow 2048.                        | `0`     |
| `-open-stream-timeout D`    | How long a new connection may take to get through once there is a session, at most `30s`. On a slow path, that can take a few seconds. The time that it waits for a session, for the end of an outage, or because of `-max-streams`, does not count. | `30s`   |
| `-reconnect-min D`          | Initial backoff delay for session reconnect                                                  | `1s`    |
| `-reconnect-max D`          | Max backoff delay (must be >= reconnect-min); while a local connection waits, it is at most `5s`, but not below reconnect-min | `30s`   |

> **Same values on both sides:** Set `-idle-timeout` and `-keepalive` to the same values on client and server. Otherwise, one side can end a session that the other one still uses. Keep `-keepalive` well below `-idle-timeout`; by default, it is a fifth.
>
> **How they relate:** `-keepalive` is how often both sides send a ping to show that the session is alive. `-idle-timeout` is for how long no data (pings included) may arrive before the session counts as dead. The client reconnects after 1.5 times this if the server answers, but has no data for the session. If it does not answer anything at all, the network or the resolver has probably failed. Then both sides wait for 12 times this, at most 2 minutes, but at least twice this. The server does so only for a session with an open connection, or with one that closed less than a minute before the silence, and ends all others after twice this. If programs behind the server have stopped taking their data, it waits for at least 5 minutes.
>
> **Less traffic:** `-keepalive 5s` on both sides more than halves the traffic of an idle tunnel, from about 70 to 30 MB a day over UDP. In return, messages that the server sends by itself arrive later.

## What the client does by itself

There is nothing to set for this. The times are those with the default `-idle-timeout`.

| What happens | What the client does |
| ------------ | -------------------- |
| One of [several resolvers](resolvers.md#several-resolvers) fails | It uses the others. |
| A resolver or a network blocks or limits one of [several domains](resolvers.md#several-domains) | It uses the others there. |
| The network or the only resolver fails for up to 2 minutes | It keeps the session, and open connections stand still and then go on. But the website or program at the other end can be less patient: some close a connection after 5 to 60 seconds without data, above all during uploads. Then that transfer breaks, but the session stays, and new connections mostly open within seconds after the outage. From 20 seconds on, it connects to the resolver again and again, and if the server is v0.3.0 or later, it sends only about 7 to 15 queries per second meanwhile to each of up to four resolvers. New connections wait until it is over. In the [library](client-library.md), only those of `Serve` do: `Dial` returns after 30 seconds, because a program may have another way. |
| The outage is longer | It tries again until it has a new session. Open connections end with an error, so a program does not take a part of a file for all of it. |
| The server was started again | It connects again after 3 to 5 seconds. Open connections end. |
| A connection to the resolver is dead, hangs while it is opened, or allows only a few queries | It opens another one, or [uses several](#transport). |
| Something on the way drops certain messages, for example because of a word in them | It sends the data again in [another form](protocol.md#repeated-data), and so does the server with most [record types](resolvers.md#record-types). If one packet still never gets through, it begins a new session after 10 to 25 seconds, or later on a path that is slow or loses a lot. Open connections end then. |
| A TLS handshake fails | It tries [another fingerprint](#tls-fingerprinting). |
| The server uses client IDs of 2 bytes, as before v0.3.0 | It uses them too, see [Client IDs](upgrading.md#client-ids). |
| A query has almost no room for data, as with `-max-qname-len 61` | Since v0.4.1, it uses client IDs of 2 bytes, see [Queries with little room](upgrading.md#queries-with-little-room). |

The line about several domains and the few queries in an outage are new in v0.4.3. The first line, outages of up to 2 minutes and the last line are new in v0.4.1, and the rest is so since v0.3.0. With an older server, the client notices a restart only after 15 seconds, and fewer connections survive an outage. If the client or the server is older than v0.4.1, open connections survive only about 17 seconds.

## UDP

These flags only apply when using `-udp`.

| Flag                 | Description                                                                                                                                                | Default |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- |
| `-udp-workers N`     | Concurrent UDP worker goroutines                                                                                                                           | `100`   |
| `-udp-queries-per-socket N` | Queries that a worker sends from one socket before it opens a new one (-1 = keep the socket), see [UDP sockets and source ports](tuning.md#udp-sockets-and-source-ports). | `5`     |
| `-udp-timeout D`     | How long a worker waits for an answer to a query, see [below](#waiting-for-an-answer). | `500ms` |
| `-udp-shared-socket` | Use a single socket for all queries until the client reconnects, see [UDP sockets and source ports](tuning.md#udp-sockets-and-source-ports). The other flags of this table have no effect then. | `false` |
| `-udp-accept-errors` | Take the first answer, also an error or an empty one. This turns the filter for forged answers off, and real ones that come after them can be lost. Only for debugging. | `false` |

### Waiting for an answer

A worker waits for an answer for at most `-udp-timeout`. After that, it usually makes a short pause before its next query. The pause gets longer while no answers come, up to a few seconds. With `-udp-queries-per-socket -1`, there is a pause only after a network error. Forged answers (errors, and those without data of the tunnel server) do not count as an answer. After one with NXDOMAIN or without an error, the worker goes on at once, but only as often as there are real answers. An answer that arrives within 5 s of the query can still be used.

## Queues and KCP

These flags apply to all transports (UDP, TCP, DoH, DoT) on the client side. The server has the same flags.

| Flag                   | Description                                                        | Default |
| ---------------------- | ------------------------------------------------------------------ | ------- |
| `-queue-size N`        | [Deprecated](upgrading.md#moving-to-v05), but works as before in v0.4. Packet queue size for transport and DNS layers. Leave it out: half of it is the window of KCP, so a smaller one makes downloads slower. | `512`   |
| `-kcp-window-size N`   | [Deprecated](upgrading.md#moving-to-v05), but works as before in v0.4. KCP send/receive window size in packets (0 = queue-size/2). Must be <= queue-size, and is at most 65535. Leave it out, see [Websites load slowly beside a download](tuning.md#websites-load-slowly-beside-a-download). | `0`     |
| `-queue-overflow MODE` | [Deprecated](upgrading.md#moving-to-v05), but works as before in v0.4. Queue overflow behavior: `drop` (silent discard, KCP retransmits) or `block` (backpressure). | `drop`  |

> **Note:** Keep the default, `drop`: KCP sends lost packets again. With the default sizes, a queue hardly ever overflows. The client and the server can use different modes.

## Length of the names

| Flag                | Description                                                                 | Default |
| ------------------- | --------------------------------------------------------------------------- | ------- |
| `-max-qname-len N`  | Max total QNAME length in wire format (0 = default). v0.5 has [`-max-name-length`](upgrading.md#moving-to-v05) instead. | `101`   |
| `-max-num-labels N` | Max data labels before the tunnel domain (0 = unlimited, 1 = most DNS-like) | `0`     |

Lower values make uploads slower, but work with more resolvers, see [Resolvers that take only short names](resolvers.md#resolvers-that-take-only-short-names). `253` makes them several times as fast where such names get through, see [Faster uploads with long names](resolvers.md#faster-uploads-with-long-names). The size of the answers is set on the server, with [`-mtu`](tuning.md#payload-sizes).

## Record type, query limit and other flags

| Flag               | Description                                                | Default         |
| ------------------ | ---------------------------------------------------------- | --------------- |
| `-rps N`           | Rate limit outgoing DNS queries per second (0 = unlimited), for all resolvers together, see [below](#limiting-the-queries) | `0`             |
| `-rps-per-resolver N` | The same limit for each resolver by itself (0 = none of its own). With `-rps`, both count. | `0`             |
| `-dnstt-compat`    | [Deprecated](upgrading.md#moving-to-v05). Use original dnstt wire format (8-byte ClientID, padding prefixes). Also changes some defaults, see [dnstt compatibility](upgrading.md#what--dnstt-compat-changes). | `false`         |
| `-clientid-size N` | [Deprecated](upgrading.md#moving-to-v05), but works as before in v0.4. ClientID size in bytes. Normally, leave it out: `0` means 4, or 2 if the server does not understand 4, as before v0.3.0, or if a query has almost no room for data (see [Client IDs](upgrading.md#client-ids)). An ID of 2 bytes is shared by chance or guessed more easily, and `4` keeps 4 if there is room. No effect with `-dnstt-compat`. | `0`             |
| `-record-type TYPE` | DNS record type for downstream data: `txt`, `null`, `cname`, `a`, `aaaa`, `mx`, `ns`, `srv`, `caa`, `private`, `https`, `ptr`, or a number from `65280` to `65534`. Servers since v0.4.0 answer all of them, unless they have a `-record-type` of their own. Older ones answer only one. See [Record types](resolvers.md#record-types). | `txt`           |
| `-utls SPEC`       | TLS fingerprint distribution, see [TLS fingerprinting](#tls-fingerprinting)                   | weighted random |
| `-log-level LEVEL` | Log level: debug, info, warning, error                     | `info`          |
| `-v`               | Print the version and exit                                 | —               |

### Limiting the queries

With `-rps N`, the queries go out evenly, with no more than about N in any second, also after a pause, an outage or a new session. After an outage, it can be more for a moment over DoH, DoT and TCP. A fraction is left out, and the most is 100000. Below 5, even small requests can take many seconds or fail.

It is for resolvers that block clients above a limit, or stop answering for a domain, see [Limits of public resolvers](resolvers.md#limits-of-public-resolvers).

`-rps` is for all resolvers together, and `-rps-per-resolver` for each one by itself, with the same number for all. Both count, so with a single resolver, the lower one does. Take `-rps-per-resolver` if one of several resolvers needs a limit: the others then get the rest, but each of them at most the same number. Each resolver flag counts as one, also if two belong to the same provider, or lead to the same address in different ways. The same flag with the same address, given twice, counts only once. Below 5, even small requests can take many seconds or fail if no other resolver works. The Go library can also set [a different number for each](client-library.md#several-resolvers), or a limit for only one of them. With several resolvers, the client also slows down one by itself, with or without a limit, if it was silent after too many queries, see [Several resolvers](resolvers.md#several-resolvers).

## TLS fingerprinting

The client uses [uTLS](https://github.com/refraction-networking/utls) to disguise its TLS fingerprint. The `-utls` flag accepts a comma-separated list of fingerprints, optionally weighted:

```sh
./vaydns-client -utls '3*Chrome,2*Firefox' ...
./vaydns-client -utls Firefox ...
./vaydns-client -utls random ...   # fully randomized fingerprint
./vaydns-client -utls none ...     # native Go TLS (less covert, more compatible)
```

The client chooses one of them at random when it starts. If the TLS handshake fails, it tries the others from the list, and keeps the first one that works. It looks for another one only if that one fails at least three times in a row, and for 20 seconds or more. A single fingerprint is never replaced.

With `-dot`, the client leaves out the list of HTTP versions that browsers send, because some resolvers, such as Knot Resolver, refuse it. The rest is as with `-doh`.

With `none`, DoH goes through the proxy from the environment variable `HTTPS_PROXY`, if there is one, and the log says so. With a fingerprint, the client connects directly. For a DoH URL with `http://`, it uses `HTTP_PROXY` in both cases.

Run `./vaydns-client -help` to see all available fingerprint names and the default list. The names `Chrome`, `Firefox`, `iOS`, and `Safari` stand for the newest version that uTLS has.

The fingerprints `iOS`, `iOS_13`, `iOS_14`, `Safari`, and `Safari_16` do not work with Cloudflare over DoH, because of [a bug in uTLS](https://github.com/refraction-networking/utls/issues/274). If it takes 10 seconds or more to connect, try `-utls Firefox`: the first message of new Chrome versions does not fit into one packet, and some networks drop it.
