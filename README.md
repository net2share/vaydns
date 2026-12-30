# VayDNS

Userspace DNS tunnel with support for DoH, DoT, and plaintext DNS over UDP or TCP. It carries TCP connections inside DNS messages, for networks where little else gets through.

> VayDNS is a fork of [dnstt](https://www.bamsoftware.com/software/dnstt/) by David Fifield, with protocol optimizations and additional features. The wire protocol differs from upstream dnstt by default. Up to v0.4, the `-dnstt-compat` flag enables interoperability with original dnstt clients and servers.

## Features

- **Multiple transports** — DNS over HTTPS (DoH), DNS over TLS (DoT), and plaintext DNS over UDP or TCP
- **Reliable delivery** — KCP/smux session protocol with automatic retransmission
- **End-to-end encryption** — Noise protocol with server authentication by public key
- **TLS fingerprint camouflage** — the client's TLS connections look like those of a browser, or random (uTLS)
- **Censorship resistance** — forged answers are ignored, the source ports of UDP queries change all the time, and data that a filter drops is sent again in another form
- **Auto-recovery** — the client keeps connections in short outages, and [reconnects by itself](#what-the-client-does-by-itself)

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

### 1. Get the programs

Download `vaydns-server` for the server and `vaydns-client` for your computer from the [releases page](https://github.com/net2share/vaydns/releases). `amd64` is for most PCs and servers, `386` for 32-bit ones, `arm64` for 64-bit ARM, such as Macs with Apple silicon, and `armv7` for 32-bit ARM from version 7 on, with a floating point unit. For routers, see [below](#files-for-openwrt). Beside each file, there is one with its checksum. With both in one directory, `sha256sum -c vaydns-client-linux-amd64.sha256` checks the download. On macOS, use `shasum -a 256 -c` instead. On Windows, `certutil -hashfile vaydns-client-windows-amd64.exe SHA256` shows the checksum to compare. The checksum does not help if you have both files from somewhere else. Then the [GitHub CLI](https://cli.github.com) can check, after `gh auth login`, that a file is from the release on GitHub, from v0.3.0 on: `gh release verify-asset v0.3.0 vaydns-client-linux-amd64 -R net2share/vaydns`. From v0.4.0 on, `gh attestation verify vaydns-client-linux-amd64 -R net2share/vaydns` also shows that a GitHub workflow of this project built it, and from which commit. Then rename the files to `vaydns-server` and `vaydns-client`, and make them executable (`chmod +x`).

Or get the source, and build it in that directory with Go 1.27 or later:

```sh
git clone https://github.com/net2share/vaydns
cd vaydns
go build -o bin/ ./vaydns-server ./vaydns-client
cd bin
```

On macOS, both ways need version 13 or later. Run the commands below in the directory of the programs. On Windows, write each command in one line.

### 2. Generate keys

On the server:

```sh
./vaydns-server -gen-key -privkey-file server.key -pubkey-file server.pub
```

Copy `server.pub` to the client. Keep `server.key` on the server only. If `server.key` exists already, for example as an empty file, it keeps its mode. On Linux and macOS, the program then says so if others can read it.

### 3. Run the server

For real use, first set up the [DNS zone](#dns-zone-setup) and [port 53](#port-forwarding). You can also test without them: in step 4, use `-udp 203.0.113.2:5300` with the address of your server instead of the resolver. UDP port 5300 must be open in its firewall.

```sh
./vaydns-server -udp :5300 -privkey-file server.key \
  -domain t.example.com -upstream 127.0.0.1:8000
```

The server keeps running, so open a second terminal for the next command. The server also needs a program to forward to (a proxy, SSH, etc.). For a test, use Ncat, from the package `ncat` or `nmap`:

```sh
ncat -l -k -v 127.0.0.1 8000
```

### 4. Run the client

The client needs a public resolver. This is the simplest way, over plain UDP, which everybody on the way can recognise:

```sh
./vaydns-client -udp 8.8.8.8:53 \
  -pubkey-file server.pub -domain t.example.com -listen 127.0.0.1:7000
```

For another way, replace `-udp 8.8.8.8:53`:

| Way | Flag | Resolvers |
| --- | ---- | --------- |
| DNS over HTTPS (DoH), encrypted | `-doh https://dns.google/dns-query` | [curl wiki](https://github.com/curl/curl/wiki/DNS-over-HTTPS#publicly-available-servers) |
| DNS over TLS (DoT), encrypted | `-dot dns.google:853` | [dnsprivacy.org](https://dnsprivacy.org/wiki/display/DP/DNS+Privacy+Public+Resolvers#DNSPrivacyPublicResolvers-DNS-over-TLS%28DoT%29), [dnsencryption.info](https://dnsencryption.info/imc19-doe.html) |
| DNS over TCP, if UDP does not work | `-tcp 8.8.8.8:53` | many of those for UDP |

[Transport](#transport-pick-one) says when to use which.

### 5. Test

The client keeps running, too, so open a second terminal on this side as well:

```sh
ncat -v 127.0.0.1 7000
```

What you type here appears at the Ncat listener on the server, and the other way round. For browsing, put a [proxy](#proxy-examples) in the place of the listener.

If it does not work:

- When the client has reached the server, both logs say `session … ready`. If not, the log of the client says after about 15 seconds what to check.
- Try the address of the server instead of a resolver, as in step 3. If that works, the fault is in the DNS zone, port 53 or the resolver.
- Try another resolver. Some take only [short names](#qname-constraints).
- Try another [record type](#record-types) on the client, for example `-record-type https`, in case the network filters TXT records.
- If small requests work, but downloads stop, use a smaller [`-mtu`](#payload-sizes) on the server, for example `512`.

### Files for OpenWrt

On the router, `grep ARCH /etc/openwrt_release` shows which file it needs:

| Architecture | File |
|---|---|
| `mipsel_…` | `linux-mipsle` (from v0.3.0 on) |
| `mips_…` | `linux-mips` (from v0.3.0 on) |
| `aarch64_…` | `linux-arm64` |
| `arm_cortex-…` with `neon` or `vfp` in the name | `linux-armv7` |
| `x86_64` | `linux-amd64` |
| `i386_pentium4` | `linux-386` |

There is no file for others, such as `mips64_…` or `i386_pentium-mmx`. The client has about 11 MB, more than many routers have left in their flash. It can also run from `/tmp`, which is in memory and empty after a restart.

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
- Leave out the AAAA record if your server has no IPv6 address.
- Some networks silently drop DNS messages that contain certain words, for example names of well-known programs. With such a word in the domain, the tunnel does not work there. Choose a neutral one.

Queries for `*.t.example.com` will now be forwarded to your tunnel server.

### Several domains

One server can have several domains, for example because some networks block one of them. The key is the same for all, and each client uses one of them. Give each domain an NS record; all of them can point to the same `tns`. For domains below the same name, such as `a.t.example.com` and `b.t.example.com`, the one of `t` is enough. Then use `-domain` several times, or a file:

```sh
./vaydns-server -udp :5300 -privkey-file server.key -upstream 127.0.0.1:8000 \
  -domain t.example.com -domain t.example.net

./vaydns-server -udp :5300 -privkey-file server.key -upstream 127.0.0.1:8000 \
  -domain-file domains.txt
```

The file has one domain in each line, and comments after a `#`. The server looks at it once a second and takes changes without a restart. Write a new file and rename it to the old name (`mv`), so that the server never reads half of it. In a container, mount the directory of the file: if you mount the file itself, the container keeps the old one.

- If the new file has a mistake, or is missing, the server keeps all its domains, and the log says why. At the start, the server ends with an error instead.
- Users of the other domains notice nothing. Users of a domain that you remove lose their connection.
- Put a new domain into the file before you add its NS record, so that no resolver remembers that its names do not exist.
- Domains must be beside each other. If one is below another, such as `a.t.example.com` and `t.example.com`, the server cannot always tell the queries for them apart, so it refuses them. Use only one of them, or domains beside each other, such as `a.t.example.com` and `b.t.example.com`. A second server does not help, because resolvers send the queries for both to the server of `t.example.com`.
- The server compares each query with all domains. With 10 domains, that takes no time that matters; with 870, a query takes about five times as long as with one. The file can have up to 16 kB.
- With the record types `cname`, `ns`, `mx`, `srv` and `ptr`, the longest domain decides how much data an answer has, for all users.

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

Replace `eth0` with your network interface. The rules are gone after a restart of the machine, unless you save them.

Most queries come over UDP. Resolvers use TCP for responses that are too large for them over UDP, and some also after timeouts. If TCP does not work then, a resolver such as Knot Resolver may not use the server again for an hour or more.

If another program on the machine uses TCP port 53, add `-tcp none`, and leave `tcp` out of the rules above. Otherwise it depends on the order of the start which of the two gets the port.

## Docker

The image `ghcr.io/net2share/vaydns` has both programs and runs them as user 65532, not as root. From v0.4.0 on, it is for `amd64`, `arm64` and `armv7`; before, only for `amd64`.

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

**Crash reports.** Some have a stack only with `--cap-drop ALL` or `--user 0`.

**Upgrading.** Images before v0.3.0 ran as root, so the keys that they made belong to root, and the server now stops with `permission denied`. Give them to the new user once:

```sh
docker run --rm --user 0 -v vaydns-keys:/keys ghcr.io/net2share/vaydns chown -R 65532:65532 /keys
```

`--user 0` runs the container as root as before, if you need that. An image built `FROM` this one needs `USER 0` before `apk add`, and `USER 65532:65532` again after it.

## Updating to v0.4.0

Replace the program files and start them again. No setting has to change, and v0.4.0 works with v0.3.0 and older versions in both directions. If you come from a version before v0.3.0, read [the next section](#updating-to-v030) as well.

- **Update the servers first.** The new clients download faster, and with an old server, a long download can then stand still on some networks until the client connects again. The new record types `private`, `https`, `ptr` and the numbers for private use also need v0.4.0 on both sides.
- **`-record-type` on the server** is not needed any more: the server answers each client with the type that it uses, see [Record types](#record-types).
- With the types `a` and `ns`, connecting takes one to two seconds, longer than before.
- A session can have at most 2048 connections at a time. The log says so if somebody reaches that.
- **A program with the client library** needs no change. Two defaults are new: `OpenStreamTimeout` is 30 instead of 10 seconds, and a UDP worker sends 5 queries from each socket instead of 1 (`UDPQueriesPerSocket`), so `DialerControl` and `DialContext` are called less often.
- **Google (`8.8.8.8`) and a high `-udp-workers`:** take it out again, see *Limits of public resolvers* in [UDP transport tuning](#udp-transport-tuning).

## Updating to v0.3.0

Replace the program files and start them again. Your keys, your domain and your flags stay as they are.

Update servers first, then clients. Old and new versions work together, except with `-record-type a` and `aaaa`. A new client with an old server connects [a little later](#client-ids), and misses a part of [what it does by itself](#what-the-client-does-by-itself).

| You have | Do this |
| --- | --- |
| `-record-type a` or `aaaa` | Update both sides at the same time. If you have set `-mtu` on the server, it must be at least 730 for `a`, and 450 for `aaaa`. |
| a server with many users | Set `-clientid-size 4` on the server once most clients are updated. Older clients cannot connect any more then, see [Client IDs](#client-ids). |
| a firewall or a redirect for port 53 | Let TCP through as well, see [Port forwarding](#port-forwarding). |
| scripts that replace keys with `-gen-key` | Add `-force`. |
| the Docker image | It does not run as root any more, see [Upgrading](#docker). |
| a program with the client library | See [what has changed](docs/client-library.md#from-the-old-functions-to-the-new-ones). |

## Moving to v0.5

v0.5 will have one new message format instead of two old ones, ours and that of dnstt. With only one, we can make it harder to filter. The new format does not work with older clients or servers. So update both sides at the same time, or run two servers for a while:

1. Start a server with v0.5 on another machine, with a [domain of its own](#dns-zone-setup). It can use the same key file, so the public key stays the same.
2. Give your users the new client and the new domain.
3. Stop the old server when its log has shown no new `session … ready` line for a week or so. Clients that stay connected do not write one.

One machine is enough if it has a second IP address. Let the new server listen on `-udp :5301`, and send it the queries for that address, here `203.0.113.3`:

```sh
for proto in udp tcp; do
  sudo iptables -I INPUT -p $proto --dport 5301 -j ACCEPT
  sudo iptables -t nat -I PREROUTING -d 203.0.113.3 -i eth0 -p $proto --dport 53 -j REDIRECT --to-ports 5301
done
```

Add these rules after those for the old server, because they have to stand above them. They are for IPv4 only, so leave out the AAAA record of the new domain.

These still work, but are deprecated and go away in v0.5:

| What | Instead |
| --- | --- |
| `-dnstt-compat` | If both sides are VayDNS, leave it out on both sides at the same time. With `-max-qname-len 253` on the client, queries stay as large as before. For dnstt clients, use the original `dnstt-server`, with the same key file. For a dnstt server, use the original `dnstt-client`. |
| `-clientid-size` | In v0.4, it works as before, so keep it where you [need it](#client-ids). v0.5 works without it, and ignores the flag. |
| `-record-type` on the server | Leave it out, each client then uses the type that works for it. On the client, the flag stays. |
| old functions of the client library | [New ones](docs/client-library.md#from-the-old-functions-to-the-new-ones) |

If your program speaks our message format itself: the description of the new one, with examples in bytes, comes with or before v0.5.

## Configuration reference

### Server flags

| Flag                 | Description                                | Default    |
| -------------------- | ------------------------------------------ | ---------- |
| `-udp ADDR`          | Listen address for UDP DNS                                        | (required) |
| `-tcp ADDR`          | Listen address for DNS over TCP, or `none`                        | same as `-udp` |
| `-domain NAME`       | Tunnel domain. Can be given several times, see [Several domains](#several-domains). | (required) |
| `-domain-file PATH`  | Read the tunnel domains from this file instead, one in each line. The server takes changes without a restart. | —          |
| `-upstream ADDR`     | Forward tunnel streams to this TCP address, or to a [Unix socket](#unix-socket-as-the-upstream) (`unix:/run/app/s.sock`) | (required) |
| `-privkey-file PATH` | Server private key file                                           | —          |
| `-privkey HEX`       | Server private key as hex string. Other users of the machine can see it in the list of processes, so prefer `-privkey-file`. | —          |
| `-gen-key`           | Generate a new keypair and exit                                   | —          |
| `-pubkey-file PATH`  | With `-gen-key`, write the public key to this file                | —          |
| `-force`             | With `-gen-key`, replace key files that exist and are not empty   | `false`    |
| `-mtu N`             | Largest DNS response in bytes, at most 4096. See [Payload sizes](#payload-sizes). At least `377`; some [record types](#record-types) need more. | `1232`     |
| `-idle-timeout D`    | Session idle timeout, the same as on the clients                  | `10s`      |
| `-keepalive D`       | Keepalive ping interval, the same as on the clients. Must be less than `-idle-timeout`. `0` means the default. | `2s`      |
| `-fallback ADDR`     | UDP endpoint to forward non-DNS packets to (e.g. `127.0.0.1:8888`), for at most 4096 senders at a time: when one more comes, the one that has been silent the longest is dropped | —          |
| `-dnstt-compat`      | [Deprecated](#moving-to-v05). Use original dnstt wire format (8-byte ClientID, padding prefixes). Also changes some defaults, see [below](#what--dnstt-compat-changes). | `false`    |
| `-clientid-size N`   | [Deprecated](#moving-to-v05), but works as before in v0.4. Accept only clients with this ClientID size in bytes. Normally, leave it out. With many users, set `4`, see [Client IDs](#client-ids). No effect with `-dnstt-compat`. | `4` and `2` |
| `-record-type TYPE`  | [Deprecated](#record-types): leave it out, then the server answers all record types, each client with its own. With it, the server answers only this one, and the clients must use the same. With `-dnstt-compat`, it is always `txt`. | all types  |
| `-queue-size N`      | Packet queue size for transport and DNS layers, at least 32       | `512`      |
| `-kcp-window-size N` | KCP send/receive window size in packets (0 = queue-size/2). Must be <= queue-size. A smaller one helps small requests beside downloads, see [Queue and KCP tuning](#queue-and-kcp-tuning). | `0`        |
| `-queue-overflow MODE` | Queue overflow behavior: `drop` (silent discard) or `block` (backpressure) | `drop`     |
| `-log-level LEVEL`   | Log level: debug, info, warning, error                            | `info`     |
| `-v`                 | Print the version and exit                                        | —          |

**A server with several IP addresses:** if the DNS record of the tunnel points to an address that is not the main one of the server, name it, for example `-udp 203.0.113.7:53`. With only `:53`, the answers can come from the main address, and resolvers ignore them. Then no client connects, although queries arrive.

A session has at most 2048 connections at a time. One that the client has closed counts until the program behind the server has closed it too, at most about a minute. Only if the program has stopped reading in the middle of a large upload (about 4 MB with TCP, 0.4 MB with a Unix socket), it counts until the session ends. More are closed at once, the others go on, and the log says so.

#### Unix socket as the upstream

With `-upstream unix:/run/app/s.sock`, the server forwards to a Unix socket instead of a TCP port, so the program behind it needs no port that others on the machine can use. This does not work on Windows.

- The path must have a slash. `unix:8000` is port 8000 of a host with the name `unix`.
- The server needs the right to write to the socket, and to enter the directories above it. If it runs as another user than the program, give both a common group and the socket the mode `0660`.
- Put the socket into a directory in which only the program can create files, such as `/run/app`. In `/tmp`, another user of the machine could create it first and get all connections.
- The socket can be missing at the start of the server, and the program can replace it at any time, because the server connects anew for each stream. In a container, mount the directory of the socket. If you mount the socket itself, the container keeps the old one when the program starts again.
- If the session is lost during an upload, a program behind TCP gets an error, `connection reset by peer`. A Unix socket often has no error then. On Linux, the program can ask with `poll` after `read` has returned 0, not before: without `POLLHUP`, the upload is complete; with it, something may be missing. This works only as long as the program has not closed its own sending side, and if it does not take more than a minute for the last bytes and looks for the end within 10 seconds after them.
- When a client cancels a download, the connection to the program ends about 10 seconds later, or after a minute if the program has not read everything that the client sent.

### Client flags

#### Transport (pick one)

| Flag | DNS over | Encrypted | Use it when |
| ---- | -------- | --------- | ----------- |
| `-doh URL` | HTTPS | yes | DoH resolvers can be reached. On the network, it looks like other HTTPS connections. |
| `-dot ADDR` | TLS | yes | DoH is blocked. DoT has a port of its own, 853, so it is easy to block as well. |
| `-udp ADDR` | UDP | no | DoH and DoT are blocked, or nobody has to be kept from seeing the tunnel. Nearly every resolver offers it. |
| `-tcp ADDR` | TCP | no | DoH and DoT are blocked, and UDP to port 53 is blocked, forged or throttled. |

`-tcp` is no protection from a censor: the queries can be read and recognised as easily as with `-udp`. It only helps where a network treats TCP differently. Not all resolvers offer DNS over TCP; the log says if there is no answer. In some networks, a TCP connection to port 53 opens, but no data gets through. Then use `-dot`, `-doh` or `-udp`.

With `-tcp` and `-dot`, the client normally uses one connection. Some resolvers and networks allow only a few queries on each: Cloudflare may answer only about 20 per second, and some home routers break a connection to port 53 when there is more than one query at a time. When the client notices that, it uses more connections, up to 16 with `-tcp` and 8 with `-dot`. It also tries a second one when a transfer takes more than a few seconds, and uses more if that is clearly faster. With `-tcp`, some resolvers end each connection after a number of queries, Google after 64, or at any time, as OpenDNS does. Then the client opens the next one, in time if it can.

With `-doh`, it normally uses up to 4 connections when it is busy. Anyone on the way can see the connections. When the client begins to use more with `-tcp` or `-dot`, the log has a line like this, which is no error:

```
using up to 4 connections to the resolver at 1.1.1.1:53, because it answers only about 20 queries per second on each
```

#### Required

| Flag                | Description                                                     |
| ------------------- | --------------------------------------------------------------- |
| `-domain NAME`      | Tunnel domain                                                   |
| `-listen ADDR`      | Local TCP listen address. With `127.0.0.1:7000`, only programs on this computer can use the tunnel. With `:7000` or `0.0.0.0:7000`, every computer that can reach this one can use it too |
| `-pubkey-file PATH` | Server public key file                                          |
| `-pubkey HEX`       | Server public key as hex string (alternative to `-pubkey-file`) |

#### Session and recovery

| Flag                        | Description                                        | Default |
| --------------------------- | -------------------------------------------------- | ------- |
| `-idle-timeout D`           | Session idle timeout, the same as on the server                                             | `10s`   |
| `-keepalive D`              | Keepalive ping interval, the same as on the server. Must be less than `-idle-timeout`. `0` means the default. | `2s`    |
| `-max-streams N`            | Max connections at the same time (0 = unlimited). More have to wait.                        | `0`     |
| `-open-stream-timeout D`    | How long a new connection may wait until it gets through, at most `30s`. On a slow path, that can take a few seconds. | `30s`   |
| `-reconnect-min D`          | Initial backoff delay for session reconnect                                                  | `1s`    |
| `-reconnect-max D`          | Max backoff delay (must be >= reconnect-min); while a local connection waits, it is at most `5s`, but not below reconnect-min | `30s`   |

> **Same values on both sides:** Set `-idle-timeout` and `-keepalive` to the same values on client and server. Otherwise, one side can end a session that the other one still uses. Keep `-keepalive` well below `-idle-timeout`; by default, it is a fifth.
>
> **How they relate:** `-keepalive` is how often both sides send a ping to show that the session is alive. `-idle-timeout` is for how long no data (pings included) may arrive before the session counts as dead. The client reconnects after 1.5 times this, or up to twice this if the server does not answer anything at all, because the network may be back soon. The server ends the session after twice this. If programs behind the server have stopped taking their data, it waits for at least 5 minutes.
>
> **Less traffic:** `-keepalive 5s` on both sides halves the traffic of an idle tunnel, from about 70 to 30 MB a day over UDP. In return, messages that the server sends by itself arrive later.

#### What the client does by itself

There is nothing to set for this. The times are those with the default `-idle-timeout`.

| What happens | What the client does |
| ------------ | -------------------- |
| The network or the resolver fails for up to about 15 seconds | It keeps the session, and open connections go on. |
| The outage is longer | It tries again until it has a new session. Open connections end with an error, so a program does not take a part of a file for all of it. |
| The server was started again | It connects again after 3 to 5 seconds. Open connections end. |
| A connection to the resolver is dead, hangs while it is opened, or allows only a few queries | It opens another one, or [uses several](#transport-pick-one). |
| Something on the way drops certain messages, for example because of a word in them | It sends the data again in [another form](#wire-protocol-differences), and so does the server. If one packet still never gets through, it begins a new session after 10 to 25 seconds, or later on a slow path. Open connections end then. |
| A TLS handshake fails | It tries [another fingerprint](#tls-fingerprinting-client). |
| The server uses client IDs of 2 bytes, as before v0.3.0 | It uses them too, see [Client IDs](#client-ids). |

This is so since v0.3.0. With an older server, the client notices a restart only after 15 seconds, and fewer connections survive an outage.

#### UDP transport tuning

These flags only apply when using `-udp`.

| Flag                 | Description                                                                                                                                                | Default |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- |
| `-udp-workers N`     | Concurrent UDP worker goroutines                                                                                                                           | `100`   |
| `-udp-queries-per-socket N` | Queries that a worker sends from one socket before it opens a new one (-1 = keep the socket). See below. | `5`     |
| `-udp-timeout D`     | How long a worker waits for an answer before it goes on with the next query. Forged answers (errors, and those without data of the tunnel server) do not count. After one with NXDOMAIN or without an error, the worker goes on at once, but only as often as there are real answers. An answer that arrives within 5 s of the query can still be used. | `500ms` |
| `-udp-shared-socket` | Use a single socket for all queries until the client reconnects. See below. | `false` |
| `-udp-accept-errors` | Take the first answer, also an error or an empty one. This turns the filter for forged answers off, and real ones that come after them can be lost. Only for debugging. No effect with `-udp-shared-socket`. | `false` |

The client can use its sockets, and so its source ports, in four ways:

| Sockets | Flags | For |
| ------- | ----- | --- |
| A new one after 5 queries or 1.5 s | none (default) | most networks, also behind home routers |
| A new one for each query | `-udp-queries-per-socket 1` | the source port changes with every query |
| One for each worker | `-udp-queries-per-socket -1` | only a resolver on this computer, for example a pool of resolvers on `127.0.0.1` |
| A single one for everything | `-udp-shared-socket` | one source port for the whole client |

A router, and a computer with a firewall such as ufw, remembers connections in a table, so that it knows where an answer belongs. For UDP, each source port is an entry. When the table is full, queries are lost. With the default, a worker sends up to 5 queries from a port, for at most 1.5 seconds, because Linux remembers a port that is used longer for 2 minutes instead of 30 seconds. A busy tunnel then needs far fewer entries than with a port for each query (`1`, which makes forged answers a little harder). With little traffic it makes no difference. The time limit applies to numbers up to `10`.

If the table of this computer is full, the client may log `operation not permitted`. A firewall rule gives the same message; a full table also shows as `nf_conntrack: table full` in the kernel log. On a Linux machine of your own, look at the size of the table first:

```sh
cat /proc/sys/net/netfilter/nf_conntrack_max
```

If there is no such file, this computer has no such table at the moment. Only if the number is below 65536, make it larger, also for after a restart (about 17 MB if it is full):

```sh
echo nf_conntrack | sudo tee /etc/modules-load.d/conntrack.conf
echo 'net.netfilter.nf_conntrack_max = 65536' | sudo tee /etc/sysctl.d/99-conntrack.conf
sudo modprobe nf_conntrack
sudo sysctl --system
```

Most home routers cannot be changed like that. There, a larger number of queries per port can help, but not above `10`: on some networks, a UDP flow to a resolver goes silent after 11 to 31 queries, while a new source port is answered at once. Use `-1` only for a resolver on this computer: a worker then does not pause after a query without answer, so when a public resolver stops answering, the client goes on with about 200 queries per second.

**Limits of public resolvers:** A public resolver may stop answering when it gets too many queries. In our tests over UDP, Google (`8.8.8.8`) then gave no answers for a domain for about 15 minutes. That happened several times, after about a minute with around 1,000 queries per second; another time, the same rate went well for 2.5 minutes. All users of the domain count together, but other domains on the same server go on. One busy client on a fast line can be enough.

If this happens, use another resolver for that time. To avoid it, try `-rps 700`: with one client, Google kept answering for the 4 minutes of our test. Uploads took twice as long, and downloads were as fast as before. `-rps` counts for each client, so with several busy users, choose a smaller number or use several resolvers. Quad9 also stopped answering for a while. More `-udp-workers` can make a tunnel faster when the resolver is far away, but it also reaches such a limit sooner.

The fewer source ports the client uses, the easier it is to forge answers to it, and the easier its traffic is to recognise and to block. With a number above 10, a worker takes a new socket early if 6 queries in a row get no answer, because the port may be blocked. It also takes a new one after a socket error.

#### Queue and KCP tuning

These flags apply to all transports (UDP, TCP, DoH, DoT) on the client side. The server has the same flags.

| Flag                   | Description                                                        | Default |
| ---------------------- | ------------------------------------------------------------------ | ------- |
| `-queue-size N`        | Packet queue size for transport and DNS layers                     | `512`   |
| `-kcp-window-size N`   | KCP send/receive window size in packets (0 = queue-size/2). Must be <= queue-size. | `0`     |
| `-queue-overflow MODE` | Queue overflow behavior: `drop` (silent discard, KCP retransmits) or `block` (backpressure). | `drop`  |

> **Note:** Keep the default, `drop`: KCP sends lost packets again. With the default sizes, a queue hardly ever overflows. The client and the server can use different modes.

**Websites load slowly beside a download?** Then try `-kcp-window-size 64` **on the server**. Up to 256 packets of the download wait there in front of everything else, by default, and over a slow resolver that is some seconds for each step of a new connection. No client has to change anything. In our tests with one download running, one for each number:

| Resolver | A small website, 256 / 64 | The download, 256 / 64 |
|---|---|---|
| 100 ms away | 4.7 / 1.3 s | 161 / 166 KB/s |
| 240 ms away | 10.6 / 2.6 s | 90 / 69 KB/s |
| 90 ms away, loses 5 to 8 % of the queries, allows only short names | 13.1 / 4.8 s | 140 / 96 KB/s |

Clients from v0.4.0 on are faster in both, and then `64` costs more: in our tests, a small website went from 2.1 to 0.7 s, but the download from 463 to 299 KB/s.

A lossy resolver also makes other transfers slower with `64`: uploads took about 45 % longer there. If most of your users have such a resolver, try `128` or keep the default.

#### QNAME constraints

Many resolvers drop queries with names of more than 101 characters, and answer with an error or not at all. With the default, no name is longer. Some need even shorter names: they take at most 60 characters and 5 labels, and drop all others without an answer. If the client does not connect through a resolver that otherwise works, try `-max-qname-len 80`, and then `61`. With 61:

- Names have at most 60 characters. The tunnel domain can have up to 14 characters, or 11 if the server accepts only client IDs of 4 bytes, and up to 4 labels for the resolvers above.
- Downloads work, but a query has room for only 1 to 6 bytes of data. An upload of 20 kB takes thousands of queries, and larger ones may never finish. Use a tunnel domain that is as short as possible, and `-clientid-size 2`, unless the server accepts only 4.

| Flag                | Description                                                                 | Default |
| ------------------- | --------------------------------------------------------------------------- | ------- |
| `-max-qname-len N`  | Max total QNAME length in wire format (0 = default)                         | `101`   |
| `-max-num-labels N` | Max data labels before the tunnel domain (0 = unlimited, 1 = most DNS-like) | `0`     |

Lower values make uploads slower, but work with more resolvers.

The client logs how much fits into a query as `effective MTU`. It must be at least 25 bytes, otherwise the client exits with an error that says what helps. Below 48, a query has room for only one acknowledgement, which makes downloads slower. With the default, a tunnel domain of up to 13 characters leaves room for 48.

> **How to calculate it:** (`-max-qname-len` - domain) * 63/64 * 5/8 - 5, rounded down after each step. The domain counts with its length and 1 more, so 14 for `t.example.com`: 87, 85, 53, 48. In the place of the 5 at the end, it is 3 with client IDs of 2 bytes, and 13 with `-dnstt-compat`. With `-max-num-labels`, the result of the second step is at most 63 for each label.

#### Other

| Flag               | Description                                                | Default         |
| ------------------ | ---------------------------------------------------------- | --------------- |
| `-rps N`           | Rate limit outgoing DNS queries per second (0 = unlimited). The queries go out evenly, with no more than about N in any second, also after a pause, an outage or a new session. After an outage, it can be more for a moment over DoH, DoT and TCP. A fraction is left out, and the most is 100000. For resolvers that block clients above a limit, or stop answering for a domain, see *Limits of public resolvers* above. Below 5, even small requests can take many seconds or fail. | `0`             |
| `-dnstt-compat`    | [Deprecated](#moving-to-v05). Use original dnstt wire format (8-byte ClientID, padding prefixes). Also changes some defaults, see [below](#what--dnstt-compat-changes). | `false`         |
| `-clientid-size N` | [Deprecated](#moving-to-v05), but works as before in v0.4. ClientID size in bytes. Normally, leave it out: `0` means 4, or 2 if the server does not understand 4, as before v0.3.0 (see [Client IDs](#client-ids)). No effect with `-dnstt-compat`. | `0`             |
| `-record-type TYPE` | DNS record type for downstream data: `txt`, `null`, `cname`, `a`, `aaaa`, `mx`, `ns`, `srv`, `caa`, `private`, `https`, `ptr`, or a number from `65280` to `65534`. Servers since v0.4.0 answer all of them, older ones only their own `-record-type`, see [Record types](#record-types). | `txt`           |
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
- `-record-type ns` behind BIND 9.18 or 9.20 needs `-max-num-labels 1` on the client if the server is older than v0.4.0 or has a `-record-type` itself. This more than halves the upload speed.
- `-record-type caa` does not work through CoreDNS and AdGuard dnsproxy, because they remove backslashes from the data. Use `https`, `null` or `private` there.
- OpenDNS answers about half of the queries for `null` and `private` without data. The client asks again, so these types work there, but slowly. `txt`, `https` and `cname` have no such problem.
- Unbound with `qname-minimisation-strict: yes`, which is not its default, needs v0.4.0 on the server and `-max-num-labels 1` on the client. Otherwise, the client cannot connect, or uploads fail. Who already uses `-record-type a` on both sides there can also keep it like that.
- After the server was down for some minutes, Unbound can take another ten minutes until it asks the server again. BIND does so within seconds, and Knot Resolver too if TCP port 53 of the server is open.

## Proxy examples

VayDNS is only a tunnel — pair it with a proxy server for web browsing. Where nothing else is said, the server and the client run as in the [quick start](#quick-start).

### HTTP proxy (Ncat)

> Ncat's proxy is not intended for use by untrusted clients — it won't prevent them from connecting to localhost ports on the server.

```sh
# Server, instead of the listener for the test
ncat -l -k --proxy-type http 127.0.0.1 8000

# Client
curl --proxy http://127.0.0.1:7000/ https://wtfismyip.com/text
```

### SOCKS5 proxy (SSH)

Server-side SOCKS (accessible to anyone with tunnel access):

```sh
# Server
ssh -N -D 127.0.0.1:8000 -o NoHostAuthenticationForLocalhost=yes 127.0.0.1

# Client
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

Start the server with `-upstream 127.0.0.1:9001`, if 9001 is the ORPort of the bridge.

On the client, add to `/etc/tor/torrc` or Tor Browser (`FINGERPRINT` from `/var/lib/tor/fingerprint`):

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

[Step 2](#2-generate-keys) of the quick start saves the keys to files. If one of the files exists and is not empty, both stay as they are. `-force` replaces them. On Windows, a new file gets the permissions of its folder, not those of the one that it replaces: if you restricted those, set them again.

You can also use the keys as text:

```sh
./vaydns-server -gen-key
# privkey 0123456789abcdef...
# pubkey  0000111122223333...

./vaydns-server -udp :5300 -privkey 0123456789abcdef... -domain t.example.com -upstream 127.0.0.1:8000
./vaydns-client -dot dot.example:853 -pubkey 0000111122223333... -domain t.example.com -listen 127.0.0.1:7000
```

If no key is provided, the server generates a temporary keypair on each start.

### Covertness

DoH/DoT hides tunnel traffic from local network observers — they can see you're connecting to a resolver but not the tunnel destination or contents. An observer can likely infer from traffic volume that a tunnel is being used, but cannot determine the remote endpoint or read the contents. Without DoH/DoT (plaintext UDP or TCP), the tunnel is visible to anyone on the path, including its destination.

Observers between the resolver and the tunnel server (including the resolver itself) can identify the tunnel and its destination, but cannot read the encrypted contents.

An observer watching traffic leaving the tunnel server can see any unencrypted data the server forwards (e.g., to a proxy). To protect this leg, use end-to-end encryption (HTTPS, SSH, etc.) inside the tunnel.

### Payload sizes

Upstream (client → server), the room for data depends on the length of the tunnel domain, see [QNAME constraints](#qname-constraints). Shorter domains leave more.

Downstream (server → client), it depends on the size of the responses, which `-mtu` on the server limits:

- Default: `1232` bytes, which most resolvers accept. If the tunnel connects but downloads stop, use a smaller value.
- Larger: many resolvers accept at most 1232 bytes. Behind them, the tunnel connects, but larger transfers stop, unless the clients use `-dot`, `-doh` or `-tcp` and TCP port 53 of the server is open. Above about 1452 bytes, responses are also split into IP fragments, which some networks drop. The maximum is `4096`.
- Smaller: less room for data, but some resolvers accept only `512` bytes. Between `513` and about `660`, there is less room than with `512`, see below. The server warns about that. The smallest values are in the table of the [record types](#record-types).

A resolver that accepts less gets the larger responses over TCP, which is slower. If TCP port 53 cannot be opened, use `-mtu 512` for clients behind such resolvers.

Every response repeats the name of its query, and the server leaves room for the longest possible name. So with the default settings, responses have at most about 1080 bytes. With `txt`, data that is sent for the third time or more often can take all of `-mtu`, see [Wire protocol differences](#wire-protocol-differences). With a `-mtu` of `512` or less, the server uses the room that shorter names leave: with the default `-max-qname-len`, a packet then has 362 bytes instead of 209. This is not so for `cname`, `ns`, `mx`, `srv` and `ptr`.

## dnstt compatibility

> **Deprecated:** `-dnstt-compat` goes away in v0.5, see [Moving to v0.5](#moving-to-v05).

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

### What `-dnstt-compat` changes

On both client and server, `-dnstt-compat` uses the original dnstt wire format (8-byte ClientID, padding prefixes) and these defaults of dnstt:

| Setting | VayDNS default | With `-dnstt-compat` | Applies to |
| ------- | -------------- | -------------------- | ---------- |
| `-max-qname-len` | `101` | `253` | client |
| `-idle-timeout` | `10s` | `2m` | client and server |
| `-keepalive` | `2s` | `10s` | client and server |

You can still set all three yourself. For example, `-dnstt-compat -idle-timeout 30s` uses the dnstt wire format with a 30-second idle timeout. But keep these defaults when the other side is dnstt: it sends a keepalive only every 10 seconds, so with a much shorter idle timeout, the client ends sessions that work.

The record type is always `txt`, because dnstt knows no other. `-clientid-size` has no effect.

### Record types

The server can put its data into different DNS records. The client chooses the type with `-record-type`, by default `txt`. The server answers all types at the same time, each client with its own. So if a network blocks one type, only the client needs another setting.

If TXT records do not get through, try `https` first, because browsers ask for it too, then `null` or `private`. Take `ptr` or `cname` only if these fail: they carry much less data.

| Type | How the data is stored | Bytes in a packet | Smallest `-mtu` |
| ---- | ---------------------- | ----------------- | --------------- |
| `txt` | in one TXT record | 929 | 377 |
| `null` | in one NULL record, without any encoding. Some resolvers do not pass on NULL records. | 929 | 377 |
| `caa` | in the value of one CAA record with the property `issue` | 929 | 383 |
| `private` | in one record of the type 65399, one of those for private use, without any encoding. Some resolvers may not pass it on. | 929 | 377 |
| a number from `65280` to `65534` | as with `private`, in a record of the type with this number. If a network blocks 65399, another number may work. | 929 | 377 |
| `https` | in a parameter for private use (`key65280`) of one HTTPS record, the type that browsers ask for before they open a website | 929 | 383 |
| `aaaa` | in up to 100 numbered AAAA records with 15 bytes each | 491, up to 1496 with a larger `-mtu` | 450 |
| `a` | in up to 100 numbered A records with 3 bytes each | 173, up to 296 with a larger `-mtu` | 730 |
| `cname`, `ns`, `mx`, `srv`, `ptr` | in a name below the tunnel domain | 145 with `t.example.com`, less with longer domains | about 400, or 554 if clients set a larger `-max-qname-len` |

The bytes in a packet are those with the default `-mtu`; the server logs them as `effective MTU`. Some of the types with 929 have room for up to 7 bytes more. They have the same size so that later clients can use several of them in one session. With `cname`, `ns`, `mx`, `srv` and `ptr`, a larger `-mtu` makes no difference, and the tunnel domain can have up to 118 characters. If the server has several domains, the longest one counts for all.

If `-mtu` is too small or the domain too long for a type, the server answers only the others, and logs which ones clients cannot use. Below 377, it does not start.

Connecting with `a` or `ns` takes one to two seconds, and longer when queries get lost. Some resolvers ask for these types by themselves, so the server waits for a few queries until it is sure that they are from a client.

> **Compatibility:** The types `a` and `aaaa` need v0.3.0 or later on both sides, because resolvers change the order of the records and older versions could not restore it. The types `private`, `https` and `ptr`, and the numbers, need v0.4.0 or later on both sides. Servers before v0.4.0 answer only one type, that of their own `-record-type`, by default `txt`. dnstt and VayDNS before v0.2.4 know only `txt`.

> **Deprecated:** `-record-type` on the server still limits it to one type. Leave it out: clients with that type go on working, and others can use another one. Set it only if a type does not work without it. With `a`, `aaaa` and `ns`, that can happen when many queries with other types arrive for the names of a client, for example because its resolver sends them by itself. We know of no resolver that sends so many. All other types keep working. If all your clients use the same record type, you can keep this setting until v0.5.

### Client IDs

> **Deprecated:** `-clientid-size` works as before in v0.4. v0.5 works without it, see [Moving to v0.5](#moving-to-v05).

Each client draws a random ClientID when it connects. It has 4 bytes since v0.3.0 and had 2 before. Normally, there is nothing to set: servers accept both sizes, and clients find out which one the server uses.

| Client | Server | Do they work together? |
| ------ | ------ | ---------------------- |
| any version | v0.3.0 or later | yes |
| v0.3.0 or later | before v0.3.0 | yes, but connecting takes a little longer |
| before v0.3.0 | v0.3.0 or later with `-clientid-size 4` | only if the client sets `-clientid-size 4` too, which it can since v0.1.2 |

#### Servers with many users

Set `-clientid-size 4` on the server once most clients are updated. Clients before v0.3.0 can then no longer connect, unless they set `-clientid-size 4` too.

With 2 bytes, two clients can get the same ID. Then the newer one works, and the older one loses its connections and has to reconnect (servers before v0.2.9 mix up the two). Clients with 4 bytes are not affected by those with 2. This is how likely it is at any moment that at least two clients share an ID:

| Clients at the same time | 2 bytes | 4 bytes |
| ------------------------ | ------- | ------- |
| 36 | 1% | almost never |
| 100 | 7% | almost never |
| 1000 | almost always | 0.01% |

Clients draw a new ID each time they connect, so over time it happens more often: with 36 clients that connect 10 times a day each, about once in five days, and with 100 clients more than once a day.

The log of the server gives the same advice when it notices that two clients have the same ID. It does not notice all of them. A single message is no reason to follow it: everybody who can use the server can also cause one on purpose.

#### New clients with an old server

The client begins with 4 bytes. A server that uses 2 answers without data, and then the client also tries 2 bytes. So the first two connections take about two round trips and 0.1 seconds longer. After these, the client begins with 2 bytes. With a low `-rps`, it takes much longer until the first answer, for example 6 seconds instead of 2 with `-rps 5`. With `-rps 2`, the first requests can fail. To avoid that, set `-clientid-size 2` on the client.

When the server is updated, clients that are already running can keep 2 bytes until they are restarted, or until the server is set to 4.

#### Long domains and other sizes

With the default `-max-qname-len`, a tunnel domain of 52 to 54 characters has no room for 4 bytes. The client then uses 2 from the start, and cannot connect to a server with `-clientid-size 4`.

If the server uses another size than 4 and 2, set the same on the client. When the sizes do not fit, the logs of both sides say so.

### Wire protocol differences

| Aspect | VayDNS (default) | dnstt / `-dnstt-compat` |
| ------ | ---------------- | ----------------------- |
| ClientID | 4 bytes, or 2 as before v0.3.0 | 8 bytes |
| Data packet | `[ClientID][DataLen:1][Data]`, or `[ClientID][0][DataLen:1][Data]` | `[ClientID][224+3][Padding:3][DataLen:1][Data]`, or 2 instead of 3 |
| Poll packet | `[ClientID][Nonce:4]` | `[ClientID][224+8][Padding:8]` |
| Max data/query | 255 bytes | 223 bytes |

**Repeated data.** The same data always gives the same letters or bytes, and some networks silently drop DNS messages with certain words or bytes in them. So since v0.3.0, repeated data looks different:

- **Queries:** The client puts an empty packet (`[0]`) before every second packet (with `-dnstt-compat`, one byte less of padding instead). It does so in turns, also when the same data is sent again. All letters behind the client ID are other ones then. Servers skip empty packets. It costs one byte in each query with data, so uploads take about 5 % longer, and about 10 % with `-max-qname-len 80`. When a query has room for at most 8 bytes of data, full packets have no room for that, and repeated data looks the same.
- **Answers:** With the types `cname`, `ns`, `mx`, `srv` and `ptr`, the server puts an empty packet (`[0][0]`, because the length has 2 bytes there) before every second repetition. With `txt`, it puts the borders between the strings of the record at other places. For more borders, every second repetition can take all of `-mtu`. The other types always look the same.

**Lost sessions.** Since v0.3.0, a server tells a client when it does not have its session, for example because the server was started again or has ended the session. This is the same in both modes:

- The server answers a KCP packet when it has no session with this ClientID and conversation number, and `una` in the KCP header is not 0. Then the client has already received data in the session, so it is not a new one. There is no answer while other data waits for this ClientID.
- In the place of a KCP packet, and with its 2-byte length before it like every packet, the answer has only 4 bytes: the conversation number as at the beginning of the KCP header (little-endian). A KCP packet has at least 24 bytes.
- A client must not end the session at once, but only when no KCP packet with this conversation number has arrived for some seconds after the answer. When a tunnel moves to another server, both may get queries for a while, and the answer may come from the one that never had the session. If the session is quiet, nothing else arrives until the next keepalive. So the client of VayDNS waits for 3 seconds, or for the time of `-keepalive` if that is longer. Then it connects again. Count from the first answer: the server repeats it, sometimes twice in one DNS response, and this must not extend the wait.
- Clients before v0.3.0 and dnstt ignore the answer, because it is too short for KCP. They notice only after their idle timeout that nothing arrives any more.

## Client library

The `client` package (`github.com/net2share/vaydns/client`) provides a reusable Go library for embedding VayDNS in other applications. `Tunnel.Dial` opens connections inside your program, `Tunnel.Serve` forwards those of a local port, and `Tunnel.Connect` tries whether a resolver works. See [docs/client-library.md](docs/client-library.md) for usage and examples.

## Development

[CONTRIBUTING.md](CONTRIBUTING.md) says how to run the tests.

## License

VayDNS is a fork of [dnstt](https://www.bamsoftware.com/software/dnstt/) by David Fifield. The original dnstt is public domain. VayDNS is also released under [CC0 1.0](COPYING).
