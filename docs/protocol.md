# Protocol

This page is for people who write a program that speaks the message format of VayDNS, or who want to know how it works. It says how the format differs from that of dnstt, and what VayDNS adds to it. How the layers of the tunnel fit together is in [Security](security.md#encryption-and-authentication).

## Differences from dnstt

| Aspect | VayDNS (default) | dnstt / `-dnstt-compat` |
| ------ | ---------------- | ----------------------- |
| ClientID | 4 bytes, or 2 as before v0.3.0 and in [queries with little room](upgrading.md#queries-with-little-room) | 8 bytes |
| Data packet | `[ClientID][DataLen:1][Data]`, or `[ClientID][0][DataLen:1][Data]` | `[ClientID][224+3][Padding:3][DataLen:1][Data]`, or 2 instead of 3 |
| Poll packet | `[ClientID][Nonce:4]` | `[ClientID][224+8][Padding:8]` |
| Max data/query | 255 bytes | 223 bytes |

A name has room for less data: 141 bytes with VayDNS and 133 with dnstt, for `t.example.com` and `-max-qname-len 253`.

**Filled queries.** Since v0.4.0, `[255]` and random bytes can follow the packet in a query. 255 is the length of a packet that never fits, so servers ignore it and all after it. The client fills its queries like that over UDP, with `txt` and client IDs of 4 bytes, when many answers of a download are missing.

## Repeated data

The same data always gives the same letters or bytes, and some networks silently drop DNS messages with certain words or bytes in them. So since v0.3.0, repeated data looks different:

- **Queries:** The client puts an empty packet (`[0]`) before every second packet (with `-dnstt-compat`, one byte less of padding instead). It does so in turns, also when the same data is sent again. With the empty packet, all letters behind the client ID are other ones. Servers skip it. If only one of the two forms gets answers, the client nearly always uses that one. The empty packet costs one byte in each query with data, so uploads take about 5 % longer, and about 10 % with `-max-qname-len 80`. When a query has room for at most 8 bytes of data, full packets have no room for that, and repeated data looks the same.
- **Answers:** With the types `cname`, `ns`, `mx`, `srv` and `ptr`, the server puts an empty packet (`[0][0]`, because the length has 2 bytes there) before every second repetition. With `a` and `aaaa`, since v0.4.1, empty packets cut the data into records at other places: one with `a`, and 1 to 7 in turns with `aaaa`. They are in every second repetition, and later in three of four. Such an answer can have one record more. If `-mtu` or the resolver leaves no room for that, the data looks the same. With `txt`, it puts the borders between the strings of the record at other places. For more borders, every second repetition can take all of `-mtu`, and later three of four. With `null`, `caa`, `private`, `https` and the numbers from `65280` to `65534`, repeated data always looks the same.
- **What is lost again and again:** Since v0.4.1, a KCP packet of the server that has left four times without a confirmation goes alone in its answer. So whatever drops it takes no other packets along.

## Times in data packets

Since v0.4.1, the time (`ts`) in the KCP header of a data packet from the server can be much earlier than when the packet was made. During a download, only as much waits at the server as leaves in about half a second, or 16 packets if that is more, and more if the queries come in bunches. But the time shows the wait that a full queue would cause. A client sends it back unchanged in the acknowledgement, as KCP does, and the server calculates with the real time. Clients from v0.3.0 on also see from it how long packets wait at the server.

## Lost sessions

Since v0.3.0, a server tells a client when it does not have its session, for example because the server was started again or has ended the session. This is the same in both modes:

- The server answers a KCP packet when it has no session with this ClientID and conversation number, and `una` in the KCP header is not 0. Then the client has already received data in the session, so it is not a new one. There is no answer while other data waits for this ClientID.
- In the place of a KCP packet, and with its 2-byte length before it like every packet, the answer has only 4 bytes: the conversation number as at the beginning of the KCP header (little-endian). A KCP packet has at least 24 bytes.
- A client must not end the session at once, but only when no KCP packet with this conversation number has arrived for some seconds after the answer. When a tunnel moves to another server, both may get queries for a while, and the answer may come from the one that never had the session. If the session is quiet, nothing else arrives until the next keepalive. So the client of VayDNS waits for 3 seconds, or for the time of `-keepalive` if that is longer. After an outage, it waits for only 1 second, because no other server has answered for a long time. Then it connects again. Count from the first answer: the server repeats it, sometimes twice in one DNS response, and this must not extend the wait.
- Clients before v0.3.0 and dnstt ignore the answer, because it is too short for KCP. They notice only after their idle timeout that nothing arrives any more.
