# Getting started

This page sets up a server and a client with the commands of `vaydns-server` and `vaydns-client`, and tests them. For containers, there is also an [image](docker.md).

## 1. Get the programs

Download `vaydns-server` for the server and `vaydns-client` for your computer from the [releases page](https://github.com/net2share/vaydns/releases). The last part of the file name says for which machine it is (before `.exe` on Windows):

| Name | Machine |
| --- | --- |
| `amd64` | most PCs and servers |
| `386` | 32-bit PCs and servers |
| `arm64` | 64-bit ARM, such as Macs with Apple silicon |
| `armv7` | 32-bit ARM from version 7 on, with a floating point unit |
| `mips`, `mipsle` | routers, see [Files for OpenWrt](#files-for-openwrt) |

There is no app for phones.

You can [check the download](#check-the-download) now, before you rename the files. Then rename them to `vaydns-server` and `vaydns-client`, and make them executable (`chmod +x`).

On macOS, the programs need version 13 or later. If macOS refuses to open a file that a browser has downloaded: `xattr -d com.apple.quarantine vaydns-client`. Run the commands below in the directory of the programs. On Windows, write each command in one line.

### Check the download

This is optional. Beside each file, there is one with its checksum. With both in one directory:

| System | Command |
| --- | --- |
| Linux | `sha256sum -c vaydns-client-linux-amd64.sha256` |
| macOS | `shasum -a 256 -c vaydns-client-darwin-arm64.sha256` |
| Windows | `certutil -hashfile vaydns-client-windows-amd64.exe SHA256` shows the checksum to compare |

The checksum does not help if you have both files from somewhere else. Then the [GitHub CLI](https://cli.github.com) can check the file, after `gh auth login`:

```sh
# The file is from the release on GitHub (from v0.2.9 on).
gh release verify-asset v0.4.0 vaydns-client-linux-amd64 -R net2share/vaydns

# A GitHub workflow of this project built it, and from which commit (from v0.4.0 on).
gh attestation verify vaydns-client-linux-amd64 -R net2share/vaydns
```

### Build from source

Instead of a download, you can get the source, and build it in that directory with Go 1.27 or later:

```sh
git clone https://github.com/net2share/vaydns
cd vaydns
go build -o bin/ ./vaydns-server ./vaydns-client
cd bin
```

Or let Go do all of this: `go install github.com/net2share/vaydns/vaydns-client@latest`, and the same with `vaydns-server`. The programs are then in `~/go/bin`.

## 2. Generate keys

> [!TIP]
> **For a server that you want to keep, we suggest DNSTM instead of steps 2 and 3.** From step 1, you then need only `vaydns-client`. DNSTM installs `vaydns-server` itself, and sets up the keys, a proxy, the service and port 53: see [Run a server](run-a-server.md).

On the server:

```sh
./vaydns-server -gen-key -privkey-file server.key -pubkey-file server.pub
```

Copy `server.pub` to the client. Keep `server.key` on the server only. If `server.key` exists already, for example as an empty file, it keeps its mode. On Linux and macOS, the program then says so if others can read it.

## 3. Run the server

For real use, first set up the [DNS zone](dns-setup.md#dns-zone) and [port 53](dns-setup.md#port-53). You can also test without them: in step 4, use `-udp 203.0.113.2:5300` with the address of your server instead of the resolver. UDP port 5300 must be open in its firewall.

```sh
./vaydns-server -udp :5300 -privkey-file server.key \
  -domain t.example.com -upstream 127.0.0.1:8000
```

The server keeps running, so open a second terminal for the next command. The server also needs a program to forward to (a proxy, SSH, etc.). For a test, use Ncat, from the package `ncat` or `nmap`:

```sh
ncat -l -k -v 127.0.0.1 8000
```

## 4. Run the client

The client needs a public resolver. This is the simplest way, over plain UDP, which everybody on the way can recognise:

```sh
./vaydns-client -udp 8.8.8.8:53 \
  -pubkey-file server.pub -domain t.example.com -listen 127.0.0.1:7000
```

For another way, replace `-udp 8.8.8.8:53`:

| Way | Flag | Resolvers |
| --- | ---- | --------- |
| DNS over HTTPS (DoH), encrypted | `-doh https://dns.google/dns-query` | [curl wiki](https://github.com/curl/curl/wiki/DNS-over-HTTPS#publicly-available-servers) |
| DNS over TLS (DoT), encrypted | `-dot dns.google:853` | [dnsprivacy.org](https://dnsprivacy.org/public_resolvers/#dns-over-tls-dot) |
| DNS over TCP, if UDP does not work | `-tcp 8.8.8.8:53` | many of those for UDP |

[Transport](client-flags.md#transport) says when to use which. You can also give several of these flags, [to use several resolvers together](resolvers.md#several-resolvers). Then the tunnel goes on when one of them fails.

## 5. Test

The client keeps running, too, so open a second terminal on this side as well:

```sh
ncat -v 127.0.0.1 7000
```

What you type here appears at the Ncat listener on the server, and the other way round. For browsing, put a [proxy](proxies.md) in the place of the listener.

If it does not work, see [Troubleshooting](troubleshooting.md).

**To run the client as a service** with systemd, use `Restart=always` and `RestartSec=5` in the section `[Service]`, but not `Type=notify`: unlike the server, the client does not tell systemd when it is ready. It connects again by itself after an outage.

**To remove everything,** stop both programs, delete them and the key files, and take away the DNS records and the rules for [port 53](dns-setup.md#port-53).

## If you have a dnst:// link

DNSTM creates such links. `vaydns-client` does not read them. If the link shows no names and values, ask for the readable form (`sudo dnstm tunnel share -t TAG --readable`, and for a tunnel to SSH also `--user USER --password-stdin`). Then copy the values:

| In the link | For the client |
| --- | --- |
| the name after `dnst://`, up to the next `/` | `-domain` |
| `domains` | one more `-domain` for each of them, for a client with v0.4.3 or later |
| `pubkey`, `record-type`, `clientid-size`, `idle-timeout`, `keepalive` | the flag with the same name |
| `dnstt-compat=true` | `-dnstt-compat`, without a value |
| `user`, `password`, or `pk` for an SSH key | the login of the proxy or of SSH, not for `vaydns-client` |
| what follows the `#` | only a name for the tunnel |

The resolver and the address after `-listen` are not in the link: you choose them. For browsing, see [Browsing](run-a-server.md#browsing). A `%` with two digits or letters in the link stands for another character, such as `%2B` for `+`. Keep the link private, because it contains the login.

## Files for OpenWrt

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

## What comes next

- [DNS setup](dns-setup.md): the zone for your domain, and port 53. Without them, clients can reach the server only directly.
- [Proxies](proxies.md): a program behind the server, for browsing and other uses.
- [Server flags](server-flags.md) and [client flags](client-flags.md): all settings.
- [Resolvers](resolvers.md): what public resolvers allow, and what to do in networks that filter.
