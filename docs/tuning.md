# Tuning

The defaults suit most networks. This page is for those where something is slow, or where a router or resolver has a limit. If DNSTM runs your server, see [Change settings with DNSTM](run-a-server.md#change-settings-with-dnstm) for the flags of the server.

## Websites load slowly beside a download

Try `-kcp-window-size 64` **on the server**. Up to 256 packets of the download wait there in front of everything else, by default, and over a slow resolver that is some seconds for each step of a new connection. No client has to change anything. In our tests with one download running, one for each number:

| Resolver | A small website, 256 / 64 | The download, 256 / 64 |
|---|---|---|
| 100 ms away | 4.7 / 1.3 s | 161 / 166 KB/s |
| 240 ms away | 10.6 / 2.6 s | 90 / 69 KB/s |
| 90 ms away, loses 5 to 8 % of the queries, allows only short names | 13.1 / 4.8 s | 140 / 96 KB/s |

Clients from v0.4.0 on are faster in both, and then `64` costs more: in our tests, a small website went from 2.1 to 0.7 s, but the download from 463 to 299 KB/s.

A lossy resolver also makes other transfers slower with `64`: uploads took about 45 % longer there. If most of your users have such a resolver, try `128` or keep the default.

## Payload sizes

Upstream (client → server), the room for data depends on the length of the tunnel domain, see [Resolvers that take only short names](resolvers.md#resolvers-that-take-only-short-names). Shorter domains leave more.

Downstream (server → client), it depends on the size of the responses, which `-mtu` on the server limits:

- Default: `1232` bytes, which most resolvers accept. If the tunnel connects but downloads stop, use a smaller value.
- Larger: many resolvers accept at most 1232 bytes. Behind them, the tunnel connects, but larger transfers stop, unless the clients use `-dot`, `-doh` or `-tcp` and TCP port 53 of the server is open. Above about 1452 bytes, responses are also split into IP fragments, which some networks drop. The maximum is `4096`.
- Smaller: less room for data, but some resolvers accept only `512` bytes. Between `513` and about `660`, there is less room than with `512`, because only with `512` or less does the server use the room that shorter names leave. The server warns about that. The smallest values are in the table of the [record types](resolvers.md#record-types).

A resolver that accepts less gets the larger responses over TCP, which is slower. If TCP port 53 cannot be opened, use `-mtu 512` for clients behind such resolvers.

Every response repeats the name of its query, and the server leaves room for the longest possible name. So with the default settings, responses have at most about 1080 bytes. With `txt`, data that is sent for the third time or more often can take all of `-mtu`, see [Repeated data](protocol.md#repeated-data). With a `-mtu` of `512` or less, the server uses the room that shorter names leave: with the default `-max-qname-len`, a packet then has 362 bytes instead of 209. This is not so for `cname`, `ns`, `mx`, `srv` and `ptr`.

## UDP sockets and source ports

The flags in this section are only for `-udp`. The client can use its sockets, and so its source ports, in four ways:

| Sockets | Flags | For |
| ------- | ----- | --- |
| A new one after 5 queries or 1.5 s | none (default) | most networks, also behind home routers |
| A new one for each query | `-udp-queries-per-socket 1` | the source port changes with every query |
| One for each worker | `-udp-queries-per-socket -1` | only a resolver on this computer, for example a pool of resolvers on `127.0.0.1` |
| A single one for everything | `-udp-shared-socket` | one source port for the whole client |

The fewer source ports the client uses, the easier it is to forge answers to it, and the easier its traffic is to recognise and to block. With `-udp-queries-per-socket` above `10`, a worker takes a new socket early if 6 queries in a row get no answer, because the port may be blocked. It also takes a new one after a socket error.

### When the table of connections is full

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
