# Server flags

If DNSTM runs your server, it sets these flags, see [Change settings with DNSTM](run-a-server.md#change-settings-with-dnstm).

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
| `-idle-timeout D`    | Session idle timeout, the same as on the clients. The server ends a session after twice this time without any packet from the client. One with an open connection, or with one that closed less than a minute before the silence, has 12 times this time, at most 2 minutes, but at least twice this time, because the network or a resolver may have failed. If packets still arrive, but bring nothing new, it ends after 2 minutes with the default, and never before ten times the value of this flag. See `-max-silent-memory` for how much memory these can hold. If programs behind the server have stopped taking their data, a session has at least 5 minutes. | `10s`      |
| `-keepalive D`       | Keepalive ping interval, the same as on the clients. Must be less than `-idle-timeout`. `0` means the default. | `2s`      |
| `-max-silent-memory N` | How much memory, in MB, sessions can hold together that wait for a silent client, for example in an outage. It is a rough sum. Above it, the one that has been silent the longest ends, and its client connects again. 1000 MB are enough for about 2,000 clients with one idle connection each, or for 700 with a full download each. With `auto`, sessions wait as long as enough memory is left, see [Memory](#memory). With a number, they also end earlier when little is left. With `none`, no session waits, and all end after twice `-idle-timeout`. | `auto` |
| `-fallback ADDR`     | UDP endpoint to forward non-DNS packets to (e.g. `127.0.0.1:8888`), for at most 4096 senders at a time: when one more comes, the one that has been silent the longest is dropped | —          |
| `-dnstt-compat`      | [Deprecated](upgrading.md#moving-to-v05). Use original dnstt wire format (8-byte ClientID, padding prefixes). Also changes some defaults, see [dnstt compatibility](upgrading.md#what--dnstt-compat-changes). | `false`    |
| `-clientid-size N`   | [Deprecated](upgrading.md#moving-to-v05), but works as before in v0.4. Accept only clients with this ClientID size in bytes. Normally, leave it out. With many users, set `4`, see [Client IDs](upgrading.md#client-ids). No effect with `-dnstt-compat`. | `4` and `2` |
| `-record-type TYPE`  | [Deprecated](resolvers.md#record-types), goes away in v0.5: leave it out, then the server answers all record types, each client with its own. With it, the server answers only this one, and the clients must use the same. With `-dnstt-compat`, it is always `txt`. | all types  |
| `-queue-size N`      | [Deprecated](upgrading.md#moving-to-v05), but works as before in v0.4. Packet queue size of the tunnel transport, at least 32. Lost packets and acknowledgements go first, and have a queue of their own for up to 256 packets per client. Leave it out: half of it is the window of KCP, so a smaller one makes downloads slower. | `512`      |
| `-kcp-window-size N` | [Deprecated](upgrading.md#moving-to-v05), but works as before in v0.4. KCP send/receive window size in packets (0 = queue-size/2). Must be <= queue-size, and is at most 65535. Leave it out: since v0.4.1, a smaller one no longer helps small requests beside downloads when there are few queries per second, and it makes fast downloads and uploads slower, see [Websites load slowly beside a download](tuning.md#websites-load-slowly-beside-a-download). | `0`        |
| `-queue-overflow MODE` | [Deprecated](upgrading.md#moving-to-v05), but works as before in v0.4. Queue overflow behavior: `drop` (silent discard) or `block` (backpressure) | `drop`     |
| `-log-level LEVEL`   | Log level: debug, info, warning, error                            | `info`     |
| `-check`             | Check the settings and files, print the values in effect as JSON, and exit without opening a port, see [Checking the settings](#checking-the-settings) | —          |
| `-v`                 | Print the version and exit                                        | —          |

## Watching the server

The server has no status command and does not count users. It writes its log to standard error. `session … ready` stands there for each new session, without saying who it is. With `-log-level debug`, you also see when sessions and connections end.

## Connections of a session

A session has at most 2048 connections at a time. One that the client has closed counts until the program behind the server has closed it too, at most about a minute. Only if the program has stopped reading in the middle of a large upload (about 4 MB with TCP, 0.4 MB with a Unix socket), it counts until the session ends. More are closed at once, the others go on, and the log says so.

## Memory

After an outage with many clients, the server can need much more memory than before for up to 2 minutes: some clients open a new session, while the server still keeps the old one. With `-max-silent-memory auto`, the default, this needs no settings:

- **On Linux,** the server looks once a second how much memory is left: on the computer, and below the limits of its container or service, such as `MemoryMax=` of systemd. An eighth of the memory, but at most 256 MB, stays free for other programs. When little is left, the server first cleans up its memory more often. If that is not enough, the sessions that have been silent the longest end.
- Silent sessions never hold more than half of the memory, or 1 GB if that is more. So on a small computer, only the memory that is left counts.
- **On other systems,** the server cannot see how much memory is left. There, `auto` means 256 MB. The same holds on Linux if nothing says how much there is: in a container that hides `/proc/meminfo` and has no limit of its own.

This works in the same way for several servers on one computer. If you set the environment variable `GOMEMLIMIT` of Go, the server does not change that limit, and ends silent sessions when it comes near it.

## Checking the settings

With `-check` and otherwise the same flags, the server reads all settings and files and ends. It opens no port and looks up no name, so you can use it while another server runs, for example before an update or a restart:

```sh
vaydns-server -check -udp :53 -privkey-file server.key -domain t.example.com -upstream 127.0.0.1:8000
```

- **If everything is right,** it prints all that it knows as JSON and ends with `0`. Apart from `deprecated`, `query_bytes`, `answer_bytes` and the names of settings that [go away](upgrading.md#moving-to-v05), the names stay the same in later versions, but there can be more, so programs should ignore those that they do not know.
- **If something is wrong,** it prints no JSON. As with a real start, the message is on standard error, and in some cases the help text follows, see [Exit codes](#exit-codes). The [exit code](#exit-codes) is that of a real start as well: `78`, or `1` if it could not read a file. The first flag in the message is the one that it is about. Only the message about an argument too many has no flag, and together with `-gen-key` there is only the help text.

```json
{
  "version": "0.4.1",
  "go_version": "go1.27.5",
  "platform": "linux/amd64",
  "public_key": "a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a209",
  "key_source": "file",
  "privkey_file": "server.key",
  "domains": ["t.example.com"],
  "domain_count": 1,
  "domain_file": "",
  "shortest_domain": {
    "name": "t.example.com",
    "length": 13,
    "query_bytes": 48,
    "answer_bytes": {"a": 173, "aaaa": 491, "caa": 929, "cname": 145, "https": 929, "mx": 145, "ns": 145, "null": 929, "private": 929, "ptr": 145, "srv": 145, "txt": 929}
  },
  "longest_domain": {
    "name": "t.example.com",
    "length": 13,
    "query_bytes": 48,
    "answer_bytes": {"a": 173, "aaaa": 491, "caa": 929, "cname": 145, "https": 929, "mx": 145, "ns": 145, "null": 929, "private": 929, "ptr": 145, "srv": 145, "txt": 929}
  },
  "udp": ":53",
  "tcp": ":53",
  "upstream": "127.0.0.1:8000",
  "fallback": "",
  "mtu": 1232,
  "idle_timeout": "10s",
  "session_timeout": "20s",
  "outage_timeout": "2m0s",
  "keepalive": "2s",
  "queue_size": 512,
  "kcp_window_size": 256,
  "queue_overflow": "drop",
  "max_silent_memory": "auto",
  "max_silent_memory_bytes": 1073741824,
  "log_level": "info",
  "answer_bytes": {"a": 173, "aaaa": 491, "caa": 929, "cname": 145, "https": 929, "mx": 145, "ns": 145, "null": 929, "private": 929, "ptr": 145, "srv": 145, "txt": 929},
  "limits": {
    "min_mtu": 377,
    "min_mtu_by_type": {"a": 730, "aaaa": 450, "caa": 383, "https": 383, "null": 376, "private": 376, "txt": 377},
    "max_mtu": 4096,
    "max_domain_length": 54,
    "max_domain_file_bytes": 16384,
    "min_queue_size": 32,
    "max_kcp_window_size": 65535,
    "max_pending_sessions": 256,
    "handshake_timeout": "15s",
    "upstream_dial_timeout": "30s",
    "max_streams_per_session": 2048,
    "max_tcp_connections": 512,
    "tcp_idle_timeout": "30s",
    "max_fallback_senders": 4096,
    "fallback_idle_timeout": "2m0s",
    "domain_file_interval": "1s",
    "answer_ttl": "1m0s",
    "max_message_bytes": 4096,
    "udp_read_buffer_bytes": 131072
  },
  "deprecated": {"dnstt_compat": false, "clientid_size": [4, 2], "record_type": "all"},
  "warnings": []
}
```

| Name | Meaning |
|---|---|
| `version`, `go_version`, `platform` | The version of the server, the version of Go with which it was built, and the system and processor for which it was built |
| those of flags, such as `mtu` | The value in effect, as the flag takes it. |
| `max_silent_memory_bytes` | How many bytes `max_silent_memory` stands for on this computer. It is the upper limit. Sessions can end earlier when little memory is left, also with a number. |
| `public_key`, `key_source` | The key for the clients, and where the private key comes from: `file`, `flag`, or `new` if the server would make a new one at each start. Then `public_key` is empty. The private key is not in the output. |
| `domains`, `domain_count` | The domains without repetitions. They are all from `domain_file`, if it is not empty. |
| `shortest_domain`, `longest_domain` | What one of the domains allows if it is the only one: a longer domain leaves less room. With several of the same length, it is the first one. |
| `query_bytes`, `answer_bytes` | The largest packet that fits into one query and into one answer, for clients with the default settings. 24 bytes of it are the header of KCP. v0.5 has `query_data_bytes` and `answer_data_bytes` instead, without these 24 bytes. `query_bytes` is `0` if they cannot use the domain. A record type is missing if they cannot use it with this `-mtu`, or because the domain is too long for it. The `answer_bytes` outside of the two domains is what is in effect: clients can use all domains, so the one with the least room counts, of those that can use the type. |
| `session_timeout`, `outage_timeout` | A session ends after `session_timeout` without any packet from the client. With an open connection, or one that closed less than a minute before the silence, it has `outage_timeout`, because the network or a resolver may have failed. With `-max-silent-memory none`, both are the same. While 4 MB of its data wait for the upstream, it always has at least 5 minutes. |
| `min_mtu`, `min_mtu_by_type` | With a smaller `-mtu`, the server does not start, or clients cannot use this type. For the types that are missing, `-mtu` does not matter. A number below `min_mtu`, as for `null` and `private`, counts only with `-record-type`: without it, the server needs room for `txt` as well. |
| `max_mtu`, `max_kcp_window_size` | With a larger `-mtu` or `-kcp-window-size`, the server uses this value |
| `max_domain_length` | The longest domain, in characters, for clients with the default settings |
| `max_domain_file_bytes`, `min_queue_size` | The largest file for `-domain-file`, and the smallest `-queue-size` |
| `max_streams_per_session` | Connections that a client can have open at the same time |
| `max_message_bytes` | The largest DNS query that the server reads, as a whole message. `query_bytes` is only the packet in it. |
| `handshake_timeout`, `upstream_dial_timeout` | How long a client has to connect, and how long the server tries to reach the upstream |
| `tcp_idle_timeout`, `fallback_idle_timeout` | How long a resolver can keep a TCP connection without a query, and how long the server remembers a sender of other packets |
| `domain_file_interval` | How often the server looks at the domain file |
| `answer_ttl` | How long a resolver may keep an answer. The client puts random bytes into its empty queries, so that it gets no old answers. |
| `max_pending_sessions`, `max_tcp_connections`, `max_fallback_senders` | Clients in their handshake, connections of resolvers, and senders of other packets at the same time. If there are more, an old one makes room. |
| `udp_read_buffer_bytes` | What the server asks the system for. The system may allow less. |
| `deprecated` | Three of the six [deprecated](upgrading.md#moving-to-v05) flags. The other three are above, as `queue_size`, `kcp_window_size` and `queue_overflow`. All these names go away with v0.5, also `min_queue_size` and `max_kcp_window_size`. `clientid_size` has all sizes that the server accepts, and `record_type` is `all` without the flag (with `-dnstt-compat`, `txt`). |
| `warnings` | What a start would log as a warning, except for what only opening a port or looking up a name shows. There are also hints about addresses that cannot be right. The texts can change. |

- **Run it as the user of the server,** for example with `sudo -u vaydns`. As root, it can read every file, also those that the server cannot.
- It does not find out whether a port is taken, whether a name can be resolved, and whether the server may use port 53.
- It needs v0.4.1. An older version does not know the flag and ends with `2`.

## Exit codes

Unless a crash or a signal such as `Ctrl+C` ends them, `vaydns-server` and `vaydns-client` end with one of these:

| Code | Meaning |
|---|---|
| `0` | Stopped by `SIGTERM`, or the output of `-h`, `-v`, `-gen-key` or `-check` is complete. On Windows, and as the first process of a container, also when stopped by `Ctrl+C` |
| `78` | A setting is wrong, and another start does not help until somebody changes it: a flag, a value, or what is in a file, such as a key that is not one |
| `1` | Anything else, which the next start may not have: a file cannot be read, a port is taken, or a name cannot be resolved at the moment |

The message on standard error says what it was. It is at the end, but for an unknown flag, a missing value, a word instead of a number, or an argument too many, it is the first line, and the help text follows. `-gen-key` with an argument, or with a flag for a start such as `-udp`, gives only the help text. With systemd, `RestartPreventExitStatus=78` in the section `[Service]` keeps it from starting a wrongly configured server again and again.

A file that is missing gives `1`, because it may come later, for example with its disk. So with a mistake in the path of the key file, systemd goes on trying. Set a pause for that, such as `RestartSec=5`. Without one, systemd gives up after five quick starts, and the server stays off, also when the file comes later. If a file is on a disk that is mounted late, `RequiresMountsFor=/path/of/the/file` in the section `[Unit]` makes systemd wait for it.

Up to v0.4.0, a wrong setting was `1` as well, and a wrong flag `2`. A script that looks for exactly these has to change. One that only tells `0` from the rest does not.
