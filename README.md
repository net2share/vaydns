# VayDNS

Userspace DNS tunnel with support for DoH, DoT, and plaintext DNS over UDP or TCP.

> VayDNS is a fork of [dnstt](https://www.bamsoftware.com/software/dnstt/) by David Fifield, with protocol optimizations and additional features. The wire protocol differs from upstream dnstt by default, but the `-dnstt-compat` flag enables interoperability with original dnstt clients and servers.

## Features

- **Multiple transports** — DNS over HTTPS (DoH), DNS over TLS (DoT), and plaintext DNS over UDP or TCP
- **Reliable delivery** — KCP/smux session protocol with automatic retransmission
- **End-to-end encryption** — Noise protocol with server authentication by public key
- **TLS fingerprint camouflage** — uTLS randomizes the client's TLS fingerprint
- **Censorship resistance** — per-query UDP sockets with forged-response filtering
- **Auto-recovery** — client automatically reconnects on session failure

## Architecture

```
.------.  |            .---------.             .------.
|tunnel|  |            | public  |             |tunnel|
|client|<---DoH/DoT--->|recursive|<--UDP DNS-->|server|
'------'  |c           |resolver |             '------'
   |      |e           '---------'                |
.------.  |n                                   .------.
|local |  |s                                   |remote|
| app  |  |o                                   | app  |
'------'  |r                                   '------'
```

VayDNS is an application-layer tunnel that runs in userspace. It connects a local TCP port to a remote TCP port by way of a DNS resolver. It does not provide a TUN/TAP interface or a built-in proxy — pair it with a SOCKS or HTTP proxy on the server side.

A connection through the tunnel can only be closed as a whole. If a program closes its sending direction and still waits for the answer, as `nc -N` does, the answer is lost. Browsers and SSH do not work that way.

## Quick start

### 1. Build

```sh
go build -o bin/ ./vaydns-server ./vaydns-client
cd bin
```

Building needs Go 1.27 or later. Run the commands below in this directory.

Binaries for Linux, macOS and Windows are on the [releases page](https://github.com/net2share/vaydns/releases). `amd64` is for most PCs and servers, `386` for 32-bit ones, `arm64` for 64-bit ARM, such as Macs with Apple silicon, and `armv7` for 32-bit ARM from version 7 on, with a floating point unit. Rename the files to `vaydns-server` and `vaydns-client`, and make them executable. On macOS, building and the released binaries from v0.3.0 on need macOS 13 or later.

For a router with OpenWrt, `grep ARCH /etc/openwrt_release` shows which file it needs:

| Architecture | File |
|---|---|
| `mipsel_…` | `linux-mipsle` (from v0.3.0 on) |
| `mips_…` | `linux-mips` (from v0.3.0 on) |
| `aarch64_…` | `linux-arm64` |
| `arm_cortex-…` with `neon` or `vfp` in the name | `linux-armv7` |
| `x86_64` | `linux-amd64` |
| `i386_pentium4` | `linux-386` |

There is no file for others, such as `mips64_…` or `i386_pentium-mmx`. The client has about 10 MB, more than many routers have left in their flash. It can also run from `/tmp`, which is in memory and empty after a restart.

### 2. Generate keys

```sh
./vaydns-server -gen-key -privkey-file server.key -pubkey-file server.pub
```

Copy `server.pub` to the client. Keep `server.key` on the server only.

### 3. Run the server

First set up the [DNS zone](#dns-zone-setup) and [port 53](#port-forwarding). For a test without them, give the client the address of the server: `-udp 203.0.113.2:5300`.

```sh
./vaydns-server -udp :5300 -privkey-file server.key \
  -domain t.example.com -upstream 127.0.0.1:8000
```

You also need something for the server to forward to (a proxy, SSH, etc.). For testing, use an Ncat listener:

```sh
ncat -l -k -v 127.0.0.1 8000
```

### 4. Run the client

Choose a public resolver. Lists of DoH resolvers: [curl wiki](https://github.com/curl/curl/wiki/DNS-over-HTTPS#publicly-available-servers). DoT resolvers: [dnsprivacy.org](https://dnsprivacy.org/wiki/display/DP/DNS+Privacy+Public+Resolvers#DNSPrivacyPublicResolvers-DNS-over-TLS%28DoT%29), [dnsencryption.info](https://dnsencryption.info/imc19-doe.html).

Using plaintext UDP (no covertness):

```sh
./vaydns-client -udp 8.8.8.8:53 \
  -pubkey-file server.pub -domain t.example.com -listen 127.0.0.1:7000
```

Using DoH:

```sh
./vaydns-client -doh https://doh.example/dns-query \
  -pubkey-file server.pub -domain t.example.com -listen 127.0.0.1:7000
```

Using DoT:

```sh
./vaydns-client -dot dot.example:853 \
  -pubkey-file server.pub -domain t.example.com -listen 127.0.0.1:7000
```

Using plaintext TCP (no covertness), if UDP does not work:

```sh
./vaydns-client -tcp 8.8.8.8:53 \
  -pubkey-file server.pub -domain t.example.com -listen 127.0.0.1:7000
```

### 5. Test

```sh
ncat -v 127.0.0.1 7000
```

## Docker

The image `ghcr.io/net2share/vaydns` has both programs and runs them as user 65532, not as root.

```sh
# Keys in a volume, and the public key for the client.
docker run --rm -v vaydns-keys:/keys ghcr.io/net2share/vaydns \
  vaydns-server -gen-key -privkey-file /keys/server.key -pubkey-file /keys/server.pub
docker run --rm -v vaydns-keys:/keys ghcr.io/net2share/vaydns cat /keys/server.pub

# Server, with the upstream on another host or container.
docker run -d --restart unless-stopped -p 53:53/udp -p 53:53/tcp -v vaydns-keys:/keys ghcr.io/net2share/vaydns \
  vaydns-server -udp :53 -privkey-file /keys/server.key -domain t.example.com -upstream proxy.example:8000

# Or in the network of the host, with the upstream on the host.
docker run -d --restart unless-stopped --network host -v vaydns-keys:/keys ghcr.io/net2share/vaydns \
  vaydns-server -udp :53 -privkey-file /keys/server.key -domain t.example.com -upstream 127.0.0.1:8000
```

**Port 53.** Docker's own networks let every user listen on it. Elsewhere, such as with `--network host` or in Podman's networks, the programs use the capability `NET_BIND_SERVICE`. So with `--cap-drop ALL`, add `--cap-add NET_BIND_SERVICE` there. `--security-opt no-new-privileges` can turn the capability off: it does in rootless Podman, and in Docker (tried with 29.10) when `--init` or a shell starts the program, though not when the program is the command of the container. Then listen on a port above 1023, such as 5300, and publish it as 53, or with `--network host`, redirect port 53 to it. Rootless Podman cannot listen on port 53 of the host unless the host allows it.

**Key files.** The user in the container has to be able to read them. For a directory of the host: in rootful Docker, either give them to that user (`sudo chown 65532 server.key`), or run the container as their owner with `--user "$(id -u):$(id -g)"`. Neither is right for rootless Podman, where the numbers in the container are others: use `--userns keep-id --user "$(id -u):$(id -g)"` there. The working directory of the container is not writable for the user, so give `-gen-key` a path below `/keys` or another mounted directory.

**Crash reports.** `GOTRACEBACK` and the stacks after `SIGQUIT` or a fatal error of the Go runtime work only with `--cap-drop ALL` or `--user 0`.

**Upgrading.** Earlier images ran as root, so the keys that they made belong to root, and the server now stops with `permission denied`. Give them to the new user once:

```sh
docker run --rm --user 0 -v vaydns-keys:/keys ghcr.io/net2share/vaydns chown -R 65532:65532 /keys
```

`--user 0` runs the container as root as before, if you need that. An image built `FROM` this one needs `USER 0` before `apk add`, and `USER 65532:65532` again after it.

## DNS zone setup

The server acts as an authoritative nameserver, so you need a domain with an NS record pointing to it. For example, if your domain is `example.com` and your server IP is `203.0.113.2`:

| Type | Name            | Value           |
| ---- | --------------- | --------------- |
| A    | tns.example.com | 203.0.113.2     |
| AAAA | tns.example.com | 2001:db8::2     |
| NS   | t.example.com   | tns.example.com |

- `tns` is the glue record pointing to your server's IP
- `t` is the tunnel subdomain (keep it short to maximize payload space)
- `tns` must **not** be a subdomain of `t`
- Some networks silently drop DNS messages that contain certain words, for example names of well-known programs. With such a word in the domain, the tunnel does not work there. Choose a neutral one.

Queries for `*.t.example.com` will now be forwarded to your tunnel server.

### Port forwarding

The server needs to receive DNS on port 53. Rather than running as root, listen on an unprivileged port and redirect:

```sh
for proto in udp tcp; do
  sudo iptables -I INPUT -p $proto --dport 5300 -j ACCEPT
  sudo iptables -t nat -I PREROUTING -i eth0 -p $proto --dport 53 -j REDIRECT --to-ports 5300
  sudo ip6tables -I INPUT -p $proto --dport 5300 -j ACCEPT
  sudo ip6tables -t nat -I PREROUTING -i eth0 -p $proto --dport 53 -j REDIRECT --to-ports 5300
done
```

Replace `eth0` with your network interface.

Most queries come over UDP. Resolvers use TCP for responses that are too large for them over UDP, and some also after timeouts. If TCP does not work then, a resolver such as Knot Resolver may not use the server again for an hour or more.

If another program on the machine uses TCP port 53, add `-tcp none`, and leave `tcp` out of the rules above. Otherwise it depends on the order of the start which of the two gets the port.

## Configuration reference

### Server flags

| Flag                 | Description                                | Default    |
| -------------------- | ------------------------------------------ | ---------- |
| `-udp ADDR`          | Listen address for UDP DNS                                        | (required) |
| `-tcp ADDR`          | Listen address for DNS over TCP, or `none`                        | same as `-udp` |
| `-domain NAME`       | Tunnel domain                                                     | (required) |
| `-upstream ADDR`     | Forward tunnel streams to this TCP address                        | (required) |
| `-privkey-file PATH` | Server private key file                                           | —          |
| `-privkey HEX`       | Server private key as hex string. Other users of the machine can see it in the list of processes, so prefer `-privkey-file`. | —          |
| `-gen-key`           | Generate a new keypair and exit                                   | —          |
| `-pubkey-file PATH`  | With `-gen-key`, write the public key to this file                | —          |
| `-force`             | With `-gen-key`, replace key files that exist and are not empty   | `false`    |
| `-mtu N`             | Max UDP payload size for responses                                | `1232`     |
| `-idle-timeout D`    | Session idle timeout (must match client)                          | `10s`      |
| `-keepalive D`       | Keepalive ping interval (must match client, must be < idle-timeout) | `2s`      |
| `-fallback ADDR`     | UDP endpoint to forward non-DNS packets to (e.g. `127.0.0.1:8888`), for at most 4096 senders at a time: when one more comes, the one that has been silent the longest is dropped | —          |
| `-dnstt-compat`      | Use original dnstt wire format (8-byte ClientID, padding prefixes). Also sets `-idle-timeout` to 2m and `-keepalive` to 10s unless explicitly overridden. | `false`    |
| `-clientid-size N`   | Accept only clients with this ClientID size in bytes. Normally, leave it out. With many users, set `4`, see [Client IDs](#client-ids). Ignored when `-dnstt-compat` is set. | `4` and `2` |
| `-record-type TYPE`  | DNS record type for downstream data: `txt`, `null`, `cname`, `a`, `aaaa`, `mx`, `ns`, `srv`, `caa`. Must match the client. Ignored (forced to `txt`) when `-dnstt-compat` is set. | `txt`      |
| `-queue-size N`      | Packet queue size for transport and DNS layers, at least 32       | `512`      |
| `-kcp-window-size N` | KCP send/receive window size in packets (0 = queue-size/2)        | `0`        |
| `-queue-overflow MODE` | Queue overflow behavior: `drop` (silent discard) or `block` (backpressure) | `drop`     |
| `-log-level LEVEL`   | Log level: debug, info, warning, error                            | `info`     |
| `-v`                 | Print the version and exit                                        | —          |

### Client flags

#### Transport (pick one)

| Flag        | Description                                      |
| ----------- | ------------------------------------------------ |
| `-doh URL`  | Use DNS over HTTPS with the given resolver URL   |
| `-dot ADDR` | Use DNS over TLS with the given resolver address |
| `-udp ADDR` | Use plaintext UDP DNS (no covertness)            |
| `-tcp ADDR` | Use plaintext DNS over TCP (no covertness)       |

Which one to choose:

| Transport | Encrypted | Use it when |
| --------- | --------- | ----------- |
| `-doh` | yes | DoH resolvers can be reached. On the network, it looks like other HTTPS connections. |
| `-dot` | yes | DoH is blocked. DoT has a port of its own, 853, so it is easy to block as well. |
| `-udp` | no | DoH and DoT are blocked, or nobody has to be kept from seeing the tunnel. Nearly every resolver offers it. |
| `-tcp` | no | DoH and DoT are blocked, and UDP to port 53 is blocked, forged or throttled. |

`-tcp` is no protection from a censor: the queries can be read and recognised as easily as with `-udp`. It only helps where a network treats TCP differently. Not all resolvers offer DNS over TCP; the log says if there is no answer.

With `-tcp` and `-dot`, the client normally uses one connection. Some resolvers and networks allow only a few queries on each: Cloudflare may answer only about 20 per second, and some home routers break a connection to port 53 when there is more than one query at a time. When the client notices that, it uses more connections, up to 16 with `-tcp` and 8 with `-dot`. It also does so if a second connection, which it tries when a transfer takes more than a few seconds, makes that clearly faster. Some resolvers end each connection after a number of queries, Google with `-tcp` after 64; then the client opens the next one in time. Anyone on the way can see the connections. When the client begins to use more, the log has a line like this, which is no error. Short trials and replaced connections are not in the log.

```
using up to 4 connections to the resolver at 1.1.1.1:53, because it answers only about 20 queries per second on each
```

#### Required

| Flag                | Description                                                     |
| ------------------- | --------------------------------------------------------------- |
| `-domain NAME`      | Tunnel domain                                                   |
| `-listen ADDR`      | Local TCP listen address                                        |
| `-pubkey-file PATH` | Server public key file                                          |
| `-pubkey HEX`       | Server public key as hex string (alternative to `-pubkey-file`) |

#### Session and recovery

| Flag                        | Description                                        | Default |
| --------------------------- | -------------------------------------------------- | ------- |
| `-idle-timeout D`           | Session idle timeout (must match server)                                                    | `10s`   |
| `-keepalive D`              | Keepalive ping interval (must match server, must be < idle-timeout)                         | `2s`   |
| `-max-streams N`            | Max concurrent streams per session (0 = unlimited)                                          | `0`   |
| `-open-stream-timeout D`    | Timeout for opening an smux stream                                                          | `10s`   |
| `-reconnect-min D`          | Initial backoff delay for session reconnect                                                  | `1s`    |
| `-reconnect-max D`          | Max backoff delay (must be >= reconnect-min); while a local connection waits, it is at most `5s`, but not below reconnect-min | `30s`   |

> **Note:** `idle-timeout` and `keepalive` must be set to the same values on both client and server — mismatched values will cause one side to close the session before the other detects it. Keep `keepalive` well below `idle-timeout` (the default 5x ratio allows ~5 ping attempts before timeout).
>
> **How they relate:** `keepalive` controls how often smux sends ping frames to prove the session is alive. `idle-timeout` is for how long no data (pings included) may arrive before the session counts as dead: the client reconnects after 1.5 times this, or up to twice this if the server does not answer anything at all, because the network may be back soon. The server ends the session after twice this. While the streams of a session do not take their data, the server ends it after 5 minutes without any packet, or after twice the idle timeout if that is longer.
>
> **Less traffic:** `-keepalive 5s` on both sides halves the traffic of an idle tunnel, from about 95 to 45 MB a day over UDP. In return, the first request after a pause takes 0.2 to 0.4 s longer, and messages from the server arrive later.

#### UDP transport tuning

These flags only apply when using `-udp`. By default, each query is sent from a fresh socket with a randomized source port.

| Flag                 | Description                                                                                                                                                | Default |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- |
| `-udp-workers N`     | Concurrent UDP worker goroutines                                                                                                                           | `100`   |
| `-udp-queries-per-socket N` | Queries that a worker sends from one socket, and so from one source port, before it opens a new one. See below. | `1`     |
| `-udp-timeout D`     | Per-query response timeout — the total time a worker waits for an answer of the tunnel server. Forged responses (errors, and answers without a record that the client can decode) are discarded but the deadline is not extended — if no valid response arrives within this window, the worker goes on with the next query. After a forged one with NXDOMAIN or without an error, it goes on at once, but only as often as there are real answers. A response that arrives within 5 s of the query can still be used. | `500ms` |
| `-udp-shared-socket` | Use a single shared UDP socket instead of per-query sockets. By default, each query is sent from a new socket with a random ephemeral source port, making the tunnel harder to fingerprint or block by port. With this flag, all queries share one socket and source port until the client reconnects — blocking that port interrupts the tunnel. | `false` |
| `-udp-accept-errors` | In per-query mode, accept the first DNS response, also an error or an empty one, instead of waiting for an answer of the tunnel server. This disables forged response filtering — the socket is closed after the first forged response, so the real response is likely lost, unless the worker keeps its socket (see `-udp-queries-per-socket`). Only useful for debugging; not recommended in production. Ignored when `-udp-shared-socket` is set. | `false` |

The client can use its sockets, and so its source ports, in four ways:

| Sockets | Flags | For |
| ------- | ----- | --- |
| A new one for each query | none (default) | the source port changes all the time |
| A new one after 10 queries | `-udp-queries-per-socket 10` | home routers and old devices with a small connection table |
| One for each worker | `-udp-queries-per-socket -1` | only a resolver on this computer, for example a pool of resolvers on `127.0.0.1` |
| A single one for everything | `-udp-shared-socket` | one source port for the whole client |

A new socket for each query makes every query an entry in the connection table of a router, and costs CPU. With `10`, keep the number that small: on some networks a UDP flow to a resolver goes silent after about 15 queries, while a new source port is answered at once. Use `-1` only for a resolver on this computer, where changing ports buys nothing and only costs CPU. A worker then does not pause after a query without answer, so when a public resolver stops answering, the client goes on with about 200 queries per second (100 workers, 500 ms).

With a resolver of Google (`8.8.8.8`), `-udp-workers 200` is about 70 % faster than the default. Others limit the number of queries and gain nothing: Quad9 stopped answering for a while.

The fewer source ports the client uses, the easier it is to forge answers to it, and the easier its traffic is to recognise and to block. With a number above 1, a worker takes a new socket early if 6 queries in a row get no answer, because the port may be blocked. With a number above 1 or `-1`, it takes a new one after a socket error.

#### Queue and KCP tuning

These flags apply to all transports (UDP, TCP, DoH, DoT) on the client side. The server has the same flags.

| Flag                   | Description                                                        | Default |
| ---------------------- | ------------------------------------------------------------------ | ------- |
| `-queue-size N`        | Packet queue size for transport and DNS layers                     | `512`   |
| `-kcp-window-size N`   | KCP send/receive window size in packets (0 = queue-size/2). Must be <= queue-size. | `0`     |
| `-queue-overflow MODE` | Queue overflow behavior: `drop` (silent discard, KCP retransmits) or `block` (backpressure). | `drop`  |

> **Note:** Keep the default, `drop`: KCP sends lost packets again. `block` waits instead of dropping, but with the default sizes the queue hardly ever overflows, because KCP has at most `-kcp-window-size` packets under way. The client and the server can use different modes.

#### QNAME constraints

Many resolvers drop queries with names of more than 101 characters, and answer with an error or not at all. With the default, no name is longer. Some need even shorter names. There are resolvers, for example in Iran, that take names of at most 60 characters and 5 labels, and drop all others without an answer. If the client does not connect through a resolver that otherwise works, try `-max-qname-len 80`, and then `61`. With 61:

- Names have at most 60 characters. The tunnel domain can have up to 14 characters, or 11 if the server accepts only client IDs of 4 bytes, and up to 4 labels for the resolvers above.
- Downloads work, but a query has room for only 1 to 6 bytes of data. An upload of 20 kB takes thousands of queries, and larger ones may never finish. Every character counts: use a tunnel domain that is as short as possible, and `-clientid-size 2`, unless the server accepts only 4.

| Flag                | Description                                                                 | Default |
| ------------------- | --------------------------------------------------------------------------- | ------- |
| `-max-qname-len N`  | Max total QNAME length in wire format (0 = default)                         | `101`   |
| `-max-num-labels N` | Max data labels before the tunnel domain (0 = unlimited, 1 = most DNS-like) | `0`     |

These reduce upstream throughput but improve compatibility. The minimum effective MTU is 25 bytes — below that the client exits with an error. Below 48 bytes, a query has room for only one acknowledgement, which makes downloads slower. With the default, a tunnel domain of up to 13 characters leaves room for 48.

> **How these interact:** The client computes the upstream MTU from the tunnel domain length, `max-qname-len`, and `max-num-labels`. The relationship is:
>
> ```
> maxQnameLen >= dataLabelWireBytes + domainWireLen
> ```
>
> Where `domainWireLen` is the wire-format length of the tunnel domain (`1 + len` per label — e.g. `t.example.com` = 14 bytes), and `dataLabelWireBytes` must leave enough room for the MTU and the framing overhead (5 bytes in default mode, 13 bytes with `-dnstt-compat`) after base32 encoding. The default `max-qname-len=101` gives an MTU of 48 bytes with a domain like `t.example.com`. With `-dnstt-compat`, the default is raised to 253 to accommodate the larger overhead. The client will exit with an error if the combination produces an MTU below 25 bytes.

#### Other

| Flag               | Description                                                | Default         |
| ------------------ | ---------------------------------------------------------- | --------------- |
| `-rps N`           | Rate limit outgoing DNS queries per second (0 = unlimited). Uses a token bucket with 1-second burst allowance. Useful for resolvers that block clients above a limit. Below 5, even small requests can take many seconds or fail. | `0`             |
| `-dnstt-compat`    | Use original dnstt wire format (8-byte ClientID, padding prefixes). Sets `-max-qname-len` to 253, `-idle-timeout` to 2m and `-keepalive` to 10s unless explicitly overridden. Forces `-record-type` to `txt` with a warning if another type is set. | `false`         |
| `-clientid-size N` | ClientID size in bytes. Normally, leave it out: `0` means 4, or 2 if the server does not understand 4, as before v0.3.0 (see [Client IDs](#client-ids)). Ignored when `-dnstt-compat` is set. | `0`             |
| `-record-type TYPE` | DNS record type for downstream data: `txt`, `null`, `cname`, `a`, `aaaa`, `mx`, `ns`, `srv`, `caa`. Must match the server. | `txt`           |
| `-utls SPEC`       | TLS fingerprint distribution (see below)                   | weighted random |
| `-log-level LEVEL` | Log level: debug, info, warning, error                     | `info`          |
| `-v`               | Print the version and exit                                 | —               |

### TLS fingerprinting (client)

The client uses [uTLS](https://github.com/refraction-networking/utls) to disguise its TLS fingerprint. The `-utls` flag accepts a comma-separated list of fingerprints, optionally weighted:

```sh
./vaydns-client -utls '3*Chrome,2*Firefox' ...
./vaydns-client -utls Firefox ...
./vaydns-client -utls random ...   # fully randomized fingerprint
./vaydns-client -utls none ...     # native Go TLS (less covert, more compatible)
```

The client chooses one of them at random when it starts. If the TLS handshake fails, it tries the others from the list, and keeps the first one that works. It looks for another one only if that one fails for 20 seconds. A single fingerprint is never replaced.

With `-dot`, the client leaves out the list of HTTP versions that browsers send, because some resolvers, such as Knot Resolver, refuse it. The rest is as with `-doh`.

With `none`, DoH goes through the proxy from the environment variable `HTTPS_PROXY`, if there is one, and the log says so. With a fingerprint, the client connects directly. For a DoH URL with `http://`, it uses `HTTP_PROXY` in both cases.

Run `./vaydns-client -help` to see all available fingerprint names and the default list. The names `Chrome`, `Firefox`, `iOS`, and `Safari` stand for the newest version that uTLS has.

The fingerprints `iOS`, `iOS_13`, `iOS_14`, `Safari`, and `Safari_16` do not work with Cloudflare over DoH, because of [a bug in uTLS](https://github.com/refraction-networking/utls/issues/274). If it takes 10 seconds or more to connect, try `-utls Firefox`: the first message of new Chrome versions does not fit into one packet, and some networks drop it.

### Resolver notes

- With `-dot` and `-tcp`, use a resolver that can answer queries out of order ([RFC 7766, section 7](https://www.rfc-editor.org/rfc/rfc7766#section-7)). CoreDNS, dnsmasq (in many home routers), and dnsdist without `maxInFlight` answer the queries of a connection one after another. With `-tcp`, the client then uses more connections, which can be enough if such a resolver is very close to the tunnel server. Otherwise, and with `-dot`, most transfers time out.
- With `-dot` and `-tcp`, BIND works on at most 23 queries of a connection at the same time, and PowerDNS Recursor by default on 10. When the tunnel server is far away from such a resolver, uploads are much slower than with `-udp`, although the client uses more connections for longer ones.
- BIND 9.11 mixes up the queries of a connection when it gets more than 23 at a time. With `-tcp`, this disturbs a transfer for some seconds, until the client sends fewer.
- With `-tcp`, Unbound (1.26) holds back an answer until the one before has arrived, so small requests take one more round trip to the resolver.
- BIND 9.11 accepts only 512 bytes over UDP at first and after lost packets. Open TCP port 53 of the server for it: without TCP, small requests can then take more than a second.
- `-record-type ns` behind BIND 9.18 or 9.20 needs `-max-num-labels 1` on the client, which more than halves the upload speed.
- `-record-type caa` does not work through CoreDNS and AdGuard dnsproxy, because they remove backslashes from the data.
- After the server was down for some minutes, Unbound can take another ten minutes until it asks the server again. BIND does so within seconds, and Knot Resolver too if TCP port 53 of the server is open.

## Proxy examples

VayDNS is only a tunnel — pair it with a proxy server for web browsing.

### HTTP proxy (Ncat)

> Ncat's proxy is not intended for use by untrusted clients — it won't prevent them from connecting to localhost ports on the server.

```sh
# Server
ncat -l -k --proxy-type http 127.0.0.1 8000
./vaydns-server -udp :5300 -privkey-file server.key -domain t.example.com -upstream 127.0.0.1:8000

# Client
./vaydns-client -doh https://doh.example/dns-query -pubkey-file server.pub -domain t.example.com -listen 127.0.0.1:7000
curl --proxy http://127.0.0.1:7000/ https://wtfismyip.com/text
```

### SOCKS5 proxy (SSH)

Server-side SOCKS (accessible to anyone with tunnel access):

```sh
# Server
ssh -N -D 127.0.0.1:8000 -o NoHostAuthenticationForLocalhost=yes 127.0.0.1
./vaydns-server -udp :5300 -privkey-file server.key -domain t.example.com -upstream 127.0.0.1:8000

# Client
./vaydns-client -doh https://doh.example/dns-query -pubkey-file server.pub -domain t.example.com -listen 127.0.0.1:7000
curl --proxy socks5h://127.0.0.1:7000/ https://wtfismyip.com/text
```

Client-side SOCKS (private, SSH through the tunnel). Ensure `AllowTcpForwarding yes` (default) is set in sshd_config. The `HostKeyAlias` option lets SSH verify the host key when connecting through the tunnel:

```sh
# Server — forward directly to SSH
./vaydns-server -udp :5300 -privkey-file server.key -domain t.example.com -upstream 127.0.0.1:22

# Client — tunnel SSH, then SOCKS through SSH
./vaydns-client -doh https://doh.example/dns-query -pubkey-file server.pub -domain t.example.com -listen 127.0.0.1:8000
ssh -N -D 127.0.0.1:7000 -o HostKeyAlias=tunnel-server -p 8000 127.0.0.1
curl --proxy socks5h://127.0.0.1:7000/ https://wtfismyip.com/text
```

sshd sees all users of the tunnel as one address, the one of the tunnel server. Since OpenSSH 9.8, it refuses connections from an address for a while after failed logins, so one user with a wrong key can lock out the others. If sshd accepts only keys (`PasswordAuthentication no` and `KbdInteractiveAuthentication no`), you can exempt the tunnel server in `sshd_config`:

```
PerSourcePenaltyExemptList 127.0.0.1
```

sshd before 9.8 refuses to start with this line. If sshd runs on another machine, use the address of the tunnel server instead. Do not use it with password logins, because it also removes the limit on password guessing through the tunnel.

### Tor bridge

```sh
# Server (ORPort 9001)
./vaydns-server -udp :5300 -privkey-file server.key -domain t.example.com -upstream 127.0.0.1:9001

# Client
./vaydns-client -doh https://doh.example/dns-query -pubkey-file server.pub -domain t.example.com -listen 127.0.0.1:7000
```

Add to `/etc/tor/torrc` or Tor Browser (`FINGERPRINT` from `/var/lib/tor/fingerprint`):

```
Bridge 127.0.0.1:7000 FINGERPRINT
```

System tor SOCKS port: `127.0.0.1:9050`. Tor Browser: `127.0.0.1:9150`.

## Security

### Encryption and authentication

The tunnel uses the [Noise protocol](https://noiseprotocol.org/noise.html) (`Noise_NK_25519_ChaChaPoly_BLAKE2s`) for end-to-end encryption, independent of DoH/DoT transport encryption. The NK handshake authenticates the server but not the client.

Protocol stack:

```
application data
smux              (stream multiplexing)
Noise             (encryption + authentication)
KCP               (reliable delivery over datagrams)
DNS messages
DoH / DoT / UDP / TCP
```

An observer at the resolver level can see KCP headers but cannot read smux frames or application data.

#### Key management

Generate and save keys to files:

```sh
./vaydns-server -gen-key -privkey-file server.key -pubkey-file server.pub
```

If one of the files exists and is not empty, both stay as they are. `-force` replaces them. On Windows, a new file gets the permissions of its folder, not those of the one that it replaces: if you restricted those, set them again.

Or use hex strings directly:

```sh
./vaydns-server -gen-key
# privkey 0123456789abcdef...
# pubkey  0000111122223333...

./vaydns-server -udp :5300 -privkey 0123456789abcdef... -domain t.example.com -upstream 127.0.0.1:8000
./vaydns-client -dot dot.example:853 -pubkey 0000111122223333... -domain t.example.com -listen 127.0.0.1:7000
```

Other users of the server machine can see a key given with `-privkey`, for example with `ps`, so prefer `-privkey-file`.

If no key is provided, the server generates a temporary keypair on each start.

### Covertness

DoH/DoT hides tunnel traffic from local network observers — they can see you're connecting to a resolver but not the tunnel destination or contents. An observer can likely infer from traffic volume that a tunnel is being used, but cannot determine the remote endpoint or read the contents. Without DoH/DoT (plaintext UDP or TCP), the tunnel is visible to anyone on the path, including its destination.

Observers between the resolver and the tunnel server (including the resolver itself) can identify the tunnel and its destination, but cannot read the encrypted contents.

An observer watching traffic leaving the tunnel server can see any unencrypted data the server forwards (e.g., to a proxy). To protect this leg, use end-to-end encryption (HTTPS, SSH, etc.) inside the tunnel.

### Payload sizes

Upstream (client → server) payload depends on the domain name length. Shorter domains = more space.

Downstream (server → client) payload depends on the UDP response size. The `-mtu` flag on the server controls the max UDP payload:

```sh
./vaydns-server -mtu 512 -udp :5300 -privkey-file server.key -domain t.example.com -upstream 127.0.0.1:8000
```

- Default: `1232` bytes (safe for most EDNS(0) resolvers). If the tunnel connects but downloads stop, use a smaller value.
- Larger: the tunnel connects, but larger transfers stop behind resolvers that accept only smaller responses, and many accept at most 1232 bytes. Only with `-dot`, `-doh` or `-tcp` and an open TCP port 53 of the server do they work. Above about 1452 bytes, responses are also split into IP fragments, which some networks drop. The maximum is `4096`.
- Smaller: less bandwidth, but some resolvers accept only `512` bytes. Between `513` and about `660`, there is less room for data than with `512`, see below. The server warns about that.

With the record types `cname`, `ns`, `mx` and `srv`, responses are small anyway, and a larger `-mtu` does not make room for more data.

The smallest `-mtu` is 730 for `a`, 450 for `aaaa`, and about 380 for `txt`, `null` and `caa`. The types `cname`, `ns`, `mx` and `srv` need about 400 bytes, and up to 554 with a larger `-max-qname-len`. The tunnel domain can have up to 118 characters with them.

A resolver that accepts less gets the larger responses over TCP, which is slower. If TCP port 53 cannot be opened, use `-mtu 512` for clients behind such resolvers.

Both client and server log their effective MTU at startup. Every response repeats the name of its query, and the server always leaves room for the longest possible name. So the responses to clients with shorter names stay about 150 bytes below `-mtu`: with the default settings, they have at most about 1080 bytes. Data that is sent for the third time or more often may take all of `-mtu`, see [Wire protocol differences](#wire-protocol-differences). Only with a `-mtu` of `512` or less do responses use all of it, except with `cname`, `ns`, `mx` and `srv`. Then clients with shorter names get larger packets: with the default `-max-qname-len` of 101, the MTU is 367 instead of 215. With a `-max-qname-len` above about 140, the packets get larger once the client has sent a larger request.

## dnstt compatibility

By default, VayDNS uses a leaner wire protocol than dnstt (4-byte ClientID, no padding). The `-dnstt-compat` flag restores the original dnstt format on both client and server, enabling interoperability with upstream dnstt binaries.

```sh
# VayDNS server accepting connections from original dnstt clients
./vaydns-server -udp :5300 -dnstt-compat -privkey-file server.key \
  -domain t.example.com -upstream 127.0.0.1:8000

# VayDNS client connecting to an original dnstt server
./vaydns-client -doh https://doh.example/dns-query -dnstt-compat \
  -pubkey-file server.pub -domain t.example.com -listen 127.0.0.1:7000
```

Both sides must use the same mode, otherwise the client never connects; its log then says which settings to check.

The `-clientid-size` flag sets the size of the ClientID without the dnstt padding format, see [Client IDs](#client-ids). It is ignored when `-dnstt-compat` is set.

### What `-dnstt-compat` changes

On both client and server, `-dnstt-compat` switches to the original dnstt wire format (8-byte ClientID, padding prefixes) and overrides the following defaults to match dnstt's values:

| Setting | VayDNS default | With `-dnstt-compat` | Applies to |
| ------- | -------------- | -------------------- | ---------- |
| `-max-qname-len` | `101` | `253` | client |
| `-idle-timeout` | `10s` | `2m` | client and server |
| `-keepalive` | `2s` | `10s` | client and server |

All three can be explicitly overridden even when `-dnstt-compat` is set — the flag only changes the defaults, it does not lock the values. For example, `-dnstt-compat -idle-timeout 30s` uses the dnstt wire format with a 30-second idle timeout.

> **Note:** `-dnstt-compat` forces `-record-type` to `txt` (with a warning if another type was set). dnstt only supports TXT records, so other record types are incompatible.
>
> The timeout defaults are critical for interop with original dnstt binaries. dnstt uses a 10-second keepalive interval (smux default) and a 2-minute idle timeout. Setting the client's `-idle-timeout` below 10s in compat mode will cause sessions to churn because dnstt servers only send keepalives every 10 seconds. When connecting to dnstt, keep the compat defaults unless you know what you're doing.

### Record types

VayDNS supports multiple DNS record types for downstream data encoding. Both client and server must use the same `-record-type`. The default is `txt`, which is compatible with original dnstt and older VayDNS versions.

| Type | Description | Capacity |
| ---- | ----------- | -------- |
| `txt` | TXT record (default). Highest capacity, compatible with dnstt. | Bounded by UDP payload (~1200 bytes) |
| `null` | NULL record. Raw binary payload in a single RR. Some recursive resolvers may filter or refuse to relay NULL records. | Bounded by UDP payload |
| `cname` | CNAME record. Data encoded as a DNS name under the tunnel domain. | Bounded by 255-byte DNS name limit |
| `ns` | NS record. Same encoding as CNAME. | Same as CNAME |
| `mx` | MX record. 2-byte preference header + name encoding. | Same as CNAME |
| `srv` | SRV record. 6-byte header + name encoding. | Same as CNAME |
| `a` | A records. Data split over up to 100 numbered answer RRs with 3 bytes each. | Bounded by UDP payload (173 bytes, up to 296 with a larger `-mtu`) |
| `aaaa` | AAAA records. Data split over up to 100 numbered answer RRs with 15 bytes each. | Bounded by UDP payload |
| `caa` | CAA record. Payload encoded in the value portion of a fixed `issue` property. | Bounded by UDP payload |

> **Compatibility:** Old VayDNS clients (pre-record-type) only send TXT queries. A new server with the default `-record-type txt` works with old clients. Using a non-TXT type requires updating both client and server. The types `a` and `aaaa` need v0.3.0 or later on both sides, because resolvers change the order of the records and older versions could not restore it.

### Client IDs

Each client draws a random ClientID when it connects. The default size is 4 bytes since v0.3.0 and was 2 before.

**What to set:**

- **Clients:** nothing. They find out by themselves whether the server uses 4 or 2 bytes.
- **Servers:** nothing. They accept clients with 4 and with 2 bytes at the same time.
- **Servers with many users:** `-clientid-size 4`, once most clients are updated. Clients before v0.3.0 can then connect only if they set `-clientid-size 4` too. The tunnel domain must have at most 51 characters then, because longer ones have no room for 4 bytes with the default settings of a client.

If a client cannot connect because of the size, the log of the server says so.

#### Server

Without `-clientid-size`, a server accepts clients of both sizes at the same time, so clients can be updated later. With the flag, it accepts only that size. When a client uses another one, the log of the server says so. After an update of an older server, clients that are already running can keep 2 bytes until they are restarted, or until the server is set to 4.

With 2 bytes, clients can get the same ID. Then the newer client works, and the older one loses its connections and has to reconnect (servers before v0.2.9 mix up the two). Clients with 4 bytes are not affected by those with 2. This is how likely it is at any moment that at least two clients share an ID:

| Clients at the same time | 2 bytes | 4 bytes |
| ------------------------ | ------- | ------- |
| 36 | 1% | almost never |
| 100 | 7% | almost never |
| 1000 | almost always | 0.01% |

Clients draw a new ID each time they connect, so over time it happens more often: with 36 clients that connect 10 times a day each, about once in five days, and with 100 clients more than once a day.

That is why a server with many users should have `-clientid-size 4`. Newer clients find this by themselves. Those before v0.3.0 can no longer connect then, until they are updated or set `-clientid-size 4` too, which they support since v0.1.2. The log of the server gives this advice when it notices that two clients have the same ID, but it does not notice all of them. A single message is no reason to follow it, because everybody who can use the server can also cause one on purpose.

#### Client

Without `-clientid-size`, the client finds out which of these two the server uses. It begins with 4 bytes. A server that uses 2 answers without data. When the client is sure of that, it also tries 2 bytes, and keeps the size that works. The log says so. After two connections in a row with 2 bytes, the next one begins with them, and looks for the other size only if the server does not understand this one any more.

With a server that uses 4 bytes, connecting takes no longer, and at most a few more queries when the server is busy. With one that uses 2, the first two connections take about two round trips and 0.1 seconds longer, and about 10 more queries. With a low `-rps`, it takes much longer until the first answer, for example 4 seconds instead of 2 with `-rps 5`, and 16 instead of 6 with `-rps 2`. To avoid that, set `-clientid-size 2`.

If the tunnel domain is so long that a query has no room for 4 bytes, the client uses 2 from the start. With the default `-max-qname-len`, these are domains of 52 to 54 characters. They do not work with a server that accepts only 4.

If the server uses any other size, set `-clientid-size` to the same. The log of the client says so when the server understands neither 4 nor 2 bytes.

### Wire protocol differences

| Aspect | VayDNS (default) | dnstt / `-dnstt-compat` |
| ------ | ---------------- | ----------------------- |
| ClientID | 4 bytes | 8 bytes |
| Data packet | `[ClientID][DataLen:1][Data]`, or `[ClientID][0][DataLen:1][Data]` | `[ClientID][224+3][Padding:3][DataLen:1][Data]`, or 2 instead of 3 |
| Poll packet | `[ClientID][Nonce:4]` | `[ClientID][224+8][Padding:8]` |
| Max data/query | 255 bytes | 223 bytes |

**Repeated data.** The same data always gives the same name, and some networks silently drop queries with certain words in the name. So since v0.3.0, the client puts an empty packet (`[0]`) before every second packet (with `-dnstt-compat`, one byte less of padding instead). It does so in turns, also when the same data is sent again. All letters behind the client ID are other ones then. Servers skip empty packets. When a query has room for at most 8 bytes of data, full packets have no room for that, and repeated data looks the same. When the server repeats data, it does the same with the record types `cname`, `ns`, `mx` and `srv` (`[0][0]`, because the length has 2 bytes there). With `txt`, it puts the borders between the strings of the record at other places, as many as possible.

**Lost sessions.** Since v0.3.0, a server tells a client when it does not have its session, for example because the server was started again or has ended the session. This is the same in both modes:

- The server answers a KCP packet when it has no session with this ClientID and conversation number, and `una` in the KCP header is not 0. Then the client has already received data in the session, so it is not a new one. There is no answer while other data waits for this ClientID.
- In the place of a KCP packet, and with its 2-byte length before it like every packet, the answer has only 4 bytes: the conversation number as at the beginning of the KCP header (little-endian). A KCP packet has at least 24 bytes.
- A client must not end the session at once, but only when no KCP packet with this conversation number has arrived for some seconds after the answer. When a tunnel moves to another server, both may get queries for a while, and the answer may come from the one that never had the session. If the session is quiet, nothing else arrives until the next keepalive. So the client of VayDNS waits for 3 seconds, or for the time of `-keepalive` if that is longer. Then it connects again. Count from the first answer: the server repeats it, sometimes twice in one DNS response, and this must not extend the wait.
- Clients before v0.3.0 and dnstt ignore the answer, because it is too short for KCP. They notice only after their idle timeout that nothing arrives any more.

## Client library

The `client` package (`github.com/net2share/vaydns/client`) provides a reusable Go library for embedding VayDNS in other applications. `Tunnel.Dial` opens connections inside your program, `Tunnel.Serve` forwards those of a local port, and `Tunnel.Connect` tries whether a resolver works. See [docs/client-library.md](docs/client-library.md) for usage and examples.

## E2E tests

End-to-end tests run the full tunnel stack in Docker containers. Requires Docker. Run them in the root of the repository.

```sh
# Run all tests
bash e2e/run-test.sh

# Or individually
bash e2e/tunnel/run.sh           # basic tunnel (TXT, default)
bash e2e/tunnel/run.sh cname     # tunnel with CNAME records
bash e2e/socks-download/run.sh   # 10MB file download via SOCKS5
bash e2e/recovery/run.sh         # server crash recovery
bash e2e/transport-recovery/run.sh  # resolver restart
bash e2e/compatibility/run.sh    # last release and dnstt, several resolvers
```

## License

VayDNS is a fork of [dnstt](https://www.bamsoftware.com/software/dnstt/) by David Fifield. The original dnstt is public domain. VayDNS is also released under [CC0 1.0](COPYING).
