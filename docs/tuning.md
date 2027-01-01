# Tuning

The defaults suit most networks. This page is for those where something is slow, or where a router or resolver has a limit. If DNSTM runs your server, see [Change settings with DNSTM](run-a-server.md#change-settings-with-dnstm) for the flags of the server.

To compare settings, download the same file several times with each, for example through a SOCKS5 proxy. This prints the bytes per second:

```sh
curl --proxy socks5h://127.0.0.1:7000/ -o /dev/null -s -w '%{speed_download}\n' URL
```

## Websites load slowly beside a download

First update the server to v0.4.1 or later. It prepares only as much of a download as can leave soon, so that small requests get in between, with clients of all versions. Update the clients as well: with few queries per second, their acknowledgements then no longer keep a new request waiting. In our tests, with a server 100 ms away, one download running, and the same clients, old and new, for both versions of the server:

| Queries per second that the resolver takes | A small request, v0.4.0 / v0.4.1 | The download, v0.4.0 / v0.4.1 |
|---|---|---|
| 10 | more than 60 / more than 25 s | 4 / 6 KB/s |
| 100 | more than 13 / 2 s | 41 / 74 KB/s |
| no limit | 0.4 / 0.3 s | 470 / 720 KB/s |

With a low `-rps` in the client, update the client to v0.4.1 as well. With older clients, small requests are faster only for about the first minute of a download. After that, small requests wait in the client, behind its acknowledgements for the download.

Leave out `-kcp-window-size`, on the server and on the client. It is [deprecated](upgrading.md#moving-to-v05), and the default is best. If you have set `64` or `128` on the server because small requests were slow with an older version, take it out again. With v0.4.1, a smaller window does not make them faster when there are few queries per second. On a fast path, `64` halves the speed of downloads, and uploads take about 60 % longer. With `128`, a small request there takes 0.1 seconds less, but downloads are 9 to 16 % slower, and uploads with many losses take about a quarter longer.

A larger window does not make downloads faster. Uploads through overloaded resolvers can be faster with it. But if the connection breaks during an upload, other requests wait longer afterwards, because all data that was already on its way has to be sent first: with 50 queries per second and a break of 12 seconds, a small request took 8 seconds with the default of 256, and 20 seconds with `1024` (simulated).

## Payload sizes

Upstream (client → server), the room for data depends on the length of the tunnel domain, see [Resolvers that take only short names](resolvers.md#resolvers-that-take-only-short-names). Shorter domains leave more.

Downstream (server → client), it depends on the size of the responses, which `-mtu` on the server limits:

- Default: `1232` bytes, which most resolvers accept. If the tunnel connects but downloads stop, use a smaller value.
- Larger: many resolvers accept at most 1232 bytes. Behind them, the tunnel connects, but larger transfers stop, unless the clients use `-dot`, `-doh` or `-tcp` and TCP port 53 of the server is open. Above about 1452 bytes, responses are also split into IP fragments, which some networks drop. The maximum is `4096`.
- Smaller: less room for data, but some resolvers accept only `512` bytes. Between `513` and about `660`, there is less room than with `512`, because only with `512` or less does the server use the room that shorter names leave. The server warns about that. The smallest values are in the table of the [record types](resolvers.md#record-types).

A resolver that accepts less gets the larger responses over TCP, which is slower. If TCP port 53 cannot be opened and some clients are behind such resolvers, use `-mtu 512`. This is for all clients of the server: with `txt`, a packet then has 362 bytes instead of 929, so downloads get slower, and clients with [`-record-type a`](resolvers.md#record-types) cannot connect.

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
