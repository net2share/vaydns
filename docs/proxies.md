# Proxies

VayDNS is only a tunnel — pair it with a proxy server for web browsing. [DNSTM](run-a-server.md) sets up a SOCKS5 proxy with a login, which refuses addresses on the server and in private networks. The proxies on this page are for a server that you set up by hand. Where nothing else is said, the server and the client run as in [Getting started](getting-started.md).

## HTTP proxy (Ncat)

> Ncat's proxy is not intended for use by untrusted clients — it won't prevent them from connecting to localhost ports on the server.

```sh
# Server, instead of the listener for the test
ncat -l -k --proxy-type http 127.0.0.1 8000

# Client
curl --proxy http://127.0.0.1:7000/ https://wtfismyip.com/text
```

## SOCKS5 proxy (SSH)

Server-side SOCKS. Everyone who can use the tunnel can use it, also to connect to localhost ports on the server:

```sh
# Server
ssh -N -D 127.0.0.1:8000 -o NoHostAuthenticationForLocalhost=yes 127.0.0.1

# Client
curl --proxy socks5h://127.0.0.1:7000/ https://wtfismyip.com/text
```

Client-side SOCKS (private, SSH through the tunnel). To give SSH to other people, use [SSH Tunnel Users](https://github.com/net2share/sshtun-user#readme): its users can only open tunnels, so they need `ssh -N` as below. Ensure `AllowTcpForwarding yes` (default) is set in sshd_config. The `HostKeyAlias` option lets SSH verify the host key when connecting through the tunnel:

```sh
# Server — forward directly to SSH
./vaydns-server -udp :5300 -privkey-file server.key -domain t.example.com -upstream 127.0.0.1:22

# Client — tunnel SSH, then SOCKS through SSH
./vaydns-client -doh https://doh.example/dns-query -pubkey-file server.pub -domain t.example.com -listen 127.0.0.1:8000
ssh -N -D 127.0.0.1:7000 -o HostKeyAlias=tunnel-server -p 8000 127.0.0.1
curl --proxy socks5h://127.0.0.1:7000/ https://wtfismyip.com/text
```

sshd sees all users of the tunnel as one address, the one of the tunnel server. Since OpenSSH 9.8, it refuses connections from an address for a while after failed logins, so one user with a wrong key can lock out the others. You can exempt the tunnel server in `sshd_config`:

```
PerSourcePenaltyExemptList 127.0.0.1
```

sshd before 9.8 refuses to start with this line. If sshd runs on another machine, use the address of the tunnel server instead. This also removes the limit on password guessing through the tunnel, so let sshd accept only keys (`PasswordAuthentication no` and `KbdInteractiveAuthentication no`, also in the files in `/etc/ssh/sshd_config.d`, because those count first), or use long random passwords. sshd uses only the first such list that it reads. If DNSTM or sshtun-user has set up sshd, the exemption is there already, in `/etc/ssh/sshd_config.d/99-tunnel-penalties.conf`: add other addresses there.

## Tor bridge

Start the server with `-upstream 127.0.0.1:9001`, if 9001 is the ORPort of the bridge.

On the client, add to `/etc/tor/torrc` or Tor Browser (`FINGERPRINT` from `/var/lib/tor/fingerprint`):

```
Bridge 127.0.0.1:7000 FINGERPRINT
```

System tor SOCKS port: `127.0.0.1:9050`. Tor Browser: `127.0.0.1:9150`.

## Xray, sing-box and other programs

Every program that takes TCP connections can be behind the server: put its address after `-upstream`. On the other side, its client connects to the address after `-listen`, as if that were the server. What uses UDP, such as QUIC or mKCP, does not work. `-mtu` is the size of the DNS answers, and has nothing to do with TCP settings of that program, such as `tcpMaxSeg`.

## Unix socket as the upstream

With `-upstream unix:/run/app/s.sock`, the server forwards to a Unix socket instead of a TCP port, so the program behind it needs no port that others on the machine can use. This does not work on Windows.

- The path must have a slash. `unix:8000` is port 8000 of a host with the name `unix`, but a socket in v0.5.
- The server needs the right to write to the socket, and to enter the directories above it. If it runs as another user than the program, give both a common group and the socket the mode `0660`.
- Put the socket into a directory in which only the program can create files, such as `/run/app`. In `/tmp`, another user of the machine could create it first and get all connections.
- The socket can be missing at the start of the server, and the program can replace it at any time, because the server connects anew for each stream. In a container, mount the directory of the socket. If you mount the socket itself, the container keeps the old one when the program starts again.
- If the session is lost during an upload, a program behind TCP gets an error, `connection reset by peer`. A Unix socket often has no error then. On Linux, the program can ask with `poll` after `read` has returned 0, not before: without `POLLHUP`, the upload is complete; with it, something may be missing. This works only as long as the program has not closed its own sending side, and if it does not take more than a minute for the last bytes and looks for the end within 10 seconds after them.
- When a client cancels a download, the connection to the program ends about 10 seconds later, or after a minute if the program has not read everything that the client sent.
