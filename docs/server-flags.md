# Server flags

| Flag                 | Description                                | Default    |
| -------------------- | ------------------------------------------ | ---------- |
| `-udp ADDR`          | Listen address for UDP DNS. On a server with several addresses, name the right one, see [DNS setup](dns-setup.md#a-server-with-several-ip-addresses). | (required) |
| `-tcp ADDR`          | Listen address for DNS over TCP, or `none`                        | same as `-udp` |
| `-domain NAME`       | Tunnel domain. Can be given several times, see [Several domains](dns-setup.md#several-domains). | (required, or `-domain-file`) |
| `-domain-file PATH`  | Read the tunnel domains from this file instead, one in each line. The server takes changes without a restart. Not together with `-domain`. | —          |
| `-upstream ADDR`     | Forward tunnel streams to this TCP address, or to a [Unix socket](proxies.md#unix-socket-as-the-upstream) (`unix:/run/app/s.sock`) | (required) |
| `-privkey-file PATH` | Server private key file. Without a key, the server makes a new one at each start, which is only for tests. | —          |
| `-privkey HEX`       | Server private key as hex string. Other users of the machine can see it in the list of processes, so prefer `-privkey-file`. | —          |
| `-gen-key`           | Generate a new keypair and exit                                   | —          |
| `-pubkey-file PATH`  | With `-gen-key`, write the public key to this file                | —          |
| `-force`             | With `-gen-key`, replace key files that exist and are not empty   | `false`    |
| `-mtu N`             | Largest DNS response in bytes, at most 4096. See [Payload sizes](tuning.md#payload-sizes). At least `377`; some [record types](resolvers.md#record-types) need more. | `1232`     |
| `-idle-timeout D`    | Session idle timeout, the same as on the clients. The server ends a session after twice this time without any packet from the client, or after at least 5 minutes if programs behind it have stopped taking their data. | `10s`      |
| `-keepalive D`       | Keepalive ping interval, the same as on the clients. Must be less than `-idle-timeout`. `0` means the default. | `2s`      |
| `-fallback ADDR`     | UDP endpoint to forward non-DNS packets to (e.g. `127.0.0.1:8888`), for at most 4096 senders at a time: when one more comes, the one that has been silent the longest is dropped | —          |
| `-dnstt-compat`      | [Deprecated](upgrading.md#moving-to-v05). Use original dnstt wire format (8-byte ClientID, padding prefixes). Also changes some defaults, see [dnstt compatibility](upgrading.md#what--dnstt-compat-changes). | `false`    |
| `-clientid-size N`   | [Deprecated](upgrading.md#moving-to-v05), but works as before in v0.4. Accept only clients with this ClientID size in bytes. Normally, leave it out. With many users, set `4`, see [Client IDs](upgrading.md#client-ids). No effect with `-dnstt-compat`. | `4` and `2` |
| `-record-type TYPE`  | [Deprecated](resolvers.md#record-types): leave it out, then the server answers all record types, each client with its own. With it, the server answers only this one, and the clients must use the same. With `-dnstt-compat`, it is always `txt`. | all types  |
| `-queue-size N`      | Packet queue size of the tunnel transport, at least 32            | `512`      |
| `-kcp-window-size N` | KCP send/receive window size in packets (0 = queue-size/2). Must be <= queue-size, and is at most 65535. A smaller one helps small requests beside downloads, see [Websites load slowly beside a download](tuning.md#websites-load-slowly-beside-a-download). | `0`        |
| `-queue-overflow MODE` | Queue overflow behavior: `drop` (silent discard) or `block` (backpressure) | `drop`     |
| `-log-level LEVEL`   | Log level: debug, info, warning, error                            | `info`     |
| `-v`                 | Print the version and exit                                        | —          |

## Connections of a session

A session has at most 2048 connections at a time. One that the client has closed counts until the program behind the server has closed it too, at most about a minute. Only if the program has stopped reading in the middle of a large upload (about 4 MB with TCP, 0.4 MB with a Unix socket), it counts until the session ends. More are closed at once, the others go on, and the log says so.
