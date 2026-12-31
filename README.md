# VayDNS

Userspace DNS tunnel with support for DoH, DoT, and plaintext DNS over UDP or TCP. It carries TCP connections inside DNS messages, for networks where little else gets through.

> VayDNS is a fork of [dnstt](https://www.bamsoftware.com/software/dnstt/) by David Fifield, with protocol optimizations and additional features. The wire protocol differs from upstream dnstt by default. Up to v0.4, the [`-dnstt-compat`](docs/upgrading.md#dnstt-compatibility) flag enables interoperability with original dnstt clients and servers.

## Features

- **Multiple transports** — DNS over HTTPS (DoH), DNS over TLS (DoT), and plaintext DNS over UDP or TCP
- **Reliable delivery** — KCP/smux session protocol with automatic retransmission
- **End-to-end encryption** — Noise protocol with server authentication by public key
- **TLS fingerprint camouflage** — the client's TLS connections look like those of a browser, or random (uTLS)
- **Censorship resistance** — forged answers are ignored, the source ports of UDP queries change all the time, and data that a filter drops is sent again in another form
- **Auto-recovery** — the client keeps connections in short outages, and [reconnects by itself](docs/client-flags.md#what-the-client-does-by-itself)

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-dark.svg">
  <img src="docs/images/architecture-light.svg" alt="A browser on your computer connects to vaydns-client. The client reaches a DNS resolver through the restricted network, and the resolver reaches vaydns-server on your server, which connects to a proxy. The tunnel between client and server is encrypted end to end.">
</picture>

VayDNS is an application-layer tunnel that runs in userspace. It connects a local TCP port to a remote TCP port or Unix socket by way of a DNS resolver. It does not provide a TUN/TAP interface or a built-in proxy — pair it with a SOCKS or HTTP proxy on the server side.

A connection through the tunnel can only be closed as a whole. If a program closes its sending direction and still waits for the answer, as `nc -N` does, the answer is lost. Browsers and SSH do not work that way.

## Quick start

This is the shortest way to a working tunnel, for a first test by hand. The client asks the server directly here, so it needs no domain of your own yet. For a server that you want to keep, use [DNSTM](docs/run-a-server.md) instead.

1. Download `vaydns-server` and `vaydns-client` from the [releases page](https://github.com/net2share/vaydns/releases), rename the files to these names, and make them executable (`chmod +x`).

2. On the server, make the keys. Copy `server.pub` to your computer, and keep `server.key` on the server only.

   ```sh
   ./vaydns-server -gen-key -privkey-file server.key -pubkey-file server.pub
   ```

3. On the server, start a proxy and, in a second terminal, the tunnel server. UDP port 5300 must be open in the firewall. The proxy here is Ncat, from the package `ncat` or `nmap`. It is only for a test, because everybody who can use the tunnel can also reach the local ports of the server through it. See [Proxies](docs/proxies.md) for others.

   ```sh
   ncat -l -k --proxy-type http 127.0.0.1 8000
   ```

   ```sh
   ./vaydns-server -udp :5300 -privkey-file server.key -domain t.example.com -upstream 127.0.0.1:8000
   ```

4. On your computer, start the client, with the address of your server instead of `203.0.113.2`:

   ```sh
   ./vaydns-client -udp 203.0.113.2:5300 -pubkey-file server.pub -domain t.example.com -listen 127.0.0.1:7000
   ```

5. In a second terminal on your computer, open a website through the tunnel:

   ```sh
   curl --proxy http://127.0.0.1:7000/ https://wtfismyip.com/text
   ```

If it does not work, see [Troubleshooting](docs/troubleshooting.md).

For real use, the queries go through a public resolver. That needs a domain and port 53. [DNSTM](docs/run-a-server.md) sets up such a server with a few commands. By hand, see [DNS setup](docs/dns-setup.md). [Getting started](docs/getting-started.md) explains each step, and has the files for routers and the other ways to a resolver.

## Documentation

| Page | What is in it |
| --- | --- |
| [Run a server](docs/run-a-server.md) | The easy way with DNSTM, for a server that runs all the time |
| [Getting started](docs/getting-started.md) | Set up both sides by hand: download, keys, server, client and a first test |
| [DNS setup](docs/dns-setup.md) | The DNS zone, several domains, port 53 |
| [Docker](docs/docker.md) | The container image |
| [Proxies](docs/proxies.md) | HTTP, SOCKS, SSH and Tor behind the tunnel, and Unix sockets |
| [Server flags](docs/server-flags.md), [client flags](docs/client-flags.md) | All settings, and what the client does by itself |
| [Resolvers](docs/resolvers.md) | Limits of public resolvers, short names, record types |
| [Tuning](docs/tuning.md) | Slow websites, payload sizes, UDP sockets |
| [Troubleshooting](docs/troubleshooting.md) | What to try when something does not work |
| [Upgrading](docs/upgrading.md) | v0.3, v0.4 and v0.5, client IDs, compatibility with dnstt |
| [Security](docs/security.md) | Encryption, keys, and what others can see |
| [Protocol](docs/protocol.md) | How the message format differs from that of dnstt, for other implementations |
| [Client library](docs/client-library.md) | VayDNS in your own Go program |

## Client library

The `client` package (`github.com/net2share/vaydns/client`) provides a reusable Go library for embedding VayDNS in other applications. `Tunnel.Dial` opens connections inside your program, `Tunnel.Serve` forwards those of a local port, and `Tunnel.Connect` tries whether a resolver works. See [docs/client-library.md](docs/client-library.md) for usage and examples.

## Development

[CONTRIBUTING.md](CONTRIBUTING.md) says how to run the tests.

## License

VayDNS is a fork of [dnstt](https://www.bamsoftware.com/software/dnstt/) by David Fifield. The original dnstt is public domain. VayDNS is also released under [CC0 1.0](COPYING).
