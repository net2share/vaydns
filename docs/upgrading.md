# Upgrading and compatibility

**If DNSTM runs your server,** do not replace `vaydns-server` yourself. `sudo dnstm update --force` installs the version that this DNSTM release was made for, which can be older than the newest one. The advice for clients below is for you as well.

## Updating to v0.4.3

Replace the program files and start them again. No setting has to change, and v0.4.3 works with older versions in both directions. If you come from a version before v0.4.2, read the next sections as well.

**New on the client: several domains for one tunnel,** with a server of v0.4.0 or later. Give `-domain` once for each, see [Several domains](resolvers.md#several-domains). If your command has `-domain` more than once already, check that all of these domains lead to the same server, and that none is below another: older clients used only the last one.

**Better with the new client alone.** The server can stay as it is, if it has v0.4.2:

- **Answers come sooner while something is uploaded.** In our lab, with 100 queries per second, an answer of 3 kB was complete after 0.8 seconds instead of 1.4, and with 10 queries per second, one of 20 kB after 10.5 instead of 14.2.
- **Fewer queries while nothing answers.** After 20 seconds without an answer, the client sends only about 7 to 15 queries per second to a resolver until the next answer comes. Before, it repeated everything that was waiting, which was about 25 per second in an idle tunnel and 60 during an upload. With several resolvers, it asks up to four at a time, so with four of them an idle tunnel sends about as many queries as before.
- **With `-tcp` or `-dot`,** the client no longer connects again and again without a pause to a resolver that gives no answers. In some networks, this saves processor time and battery.

## Updating to v0.4.2

Replace the program files and start them again. No setting has to change, and v0.4.2 works with older versions in both directions. If you come from a version before v0.4.1, read the next sections as well.

**Update the servers first.** DNSTM v0.9.4 and later versions bring v0.4.2 or later. Two things get better with the new server alone, for clients of v0.4.1:

- **Uploads on very slow paths** get through, for example with `-max-qname-len 61`, or where many packets are lost. Older servers can end the session in the middle of such an upload, although its data still arrives.
- **Downloads go on after an outage** of up to 2 minutes, also with few queries per second, if the website or program at the other end waits as well. In our lab, with 4 or 5 queries per second and outages of 75 to 110 seconds, they went on at most 4 seconds after the outage had ended. With older servers, some stood still for up to 18 seconds, and others broke off.

## Updating to v0.4.1

Replace the program files and start them again. No setting has to change, and v0.4.1 works with older versions in both directions. If you come from a version before v0.4.0, read the next sections as well.

Update the servers first, and then the clients as well, because only both together bring all of it:

- **The new server** makes downloads faster, and [small requests beside them](tuning.md#websites-load-slowly-beside-a-download), with clients of all versions. In our tests, downloads were 1.5 to 1.8 times as fast.
- **The new client** makes small requests beside uploads faster. In our tests with both sides updated, they took 4.5 seconds instead of more than 12, with a resolver that takes 100 queries per second.
- **With both,** open connections survive up to [2 minutes without a resolver](client-flags.md#what-the-client-does-by-itself), instead of about 17 seconds, if the website or program at the other end waits as well.
- **A new client with an old server** works too. But on a slow line that loses very many packets (40 % in each direction in our simulation), it loses its connection more often than an old client. After an outage, it can take longer until it works again if there are few queries per second.

| You have | Do this |
| --- | --- |
| a smaller `-kcp-window-size` on the server, such as `64`, our tip for v0.4.0 | Take it out again. It hardly helps small requests any more, and [makes downloads slower](tuning.md#websites-load-slowly-beside-a-download). |
| `-udp`, `-tcp`, `-dot` or `-doh` more than once on a client | The client used only the last one. Now it uses [all of them](resolvers.md#several-resolvers). |
| a server whose TCP port 53 is closed | [Open it](dns-setup.md#port-53). Some large resolvers get larger answers only over TCP. Downloads through them are then much faster. If a client has several resolvers, its session also goes on through such a one when the others fail. |
| a server with many clients and little memory | After an outage, it can need more memory for up to 2 minutes. Normally, there is nothing to set, see [Memory](server-flags.md#memory). |
| scripts that look at the exit code | Wrong settings end with [78](server-flags.md#exit-codes) now, not with 1 or 2. |
| a program with the client library | After 20 seconds of silence, `OnState` gets `StateDisconnected` with a [`*client.SilentError`](client-library.md#states). The session still waits then: do not close its connections. |
| a server that DNSTM runs | [DNSTM](https://github.com/net2share/dnstm/releases) v0.9.3 and later versions bring v0.4.1 or later. Run `sudo dnstm update --force` on the server, and update the clients after that. |

Before you replace the server, you can run the new `vaydns-server` with `-check` and your flags. It says whether your settings are right, and the old server can go on running, see [Checking the settings](server-flags.md#checking-the-settings).

## Updating to v0.4.0

Replace the program files and start them again. No setting has to change, and v0.4.0 works with v0.3.0 and older versions in both directions. If you come from a version before v0.3.0, read [the next section](#updating-to-v030) as well.

- **Update the servers first.** The new clients download faster, and with an old server, a long download can then stand still on some networks until the client connects again. The new record types `private`, `https`, `ptr` and the numbers for private use also need v0.4.0 on both sides.
- **`-record-type` on the server** is not needed any more: the server answers each client with the type that it uses, see [Record types](resolvers.md#record-types).
- With the types `a` and `ns`, connecting takes one to two seconds. That is longer than before.
- A session can have at most 2048 connections at a time. The log says so if somebody reaches that.
- **A program with the client library** needs no change. Two defaults are new: `OpenStreamTimeout` is 30 instead of 10 seconds, and a UDP worker sends 5 queries from each socket instead of 1 (`UDPQueriesPerSocket`), so `DialerControl` and `DialContext` are called less often.
- **Google (`8.8.8.8`) and a high `-udp-workers`:** take it out again, see [Limits of public resolvers](resolvers.md#limits-of-public-resolvers).

## Updating to v0.3.0

Replace the program files and start them again. Your keys, your domain and your flags stay as they are.

Update servers first, then clients. Old and new versions work together, except with `-record-type a` and `aaaa`. A new client with an old server connects [a little later](#client-ids), and misses a part of [what it does by itself](client-flags.md#what-the-client-does-by-itself).

| You have | Do this |
| --- | --- |
| `-record-type a` or `aaaa` | Update both sides at the same time. If you have set `-mtu` on the server, it must be at least 730 for `a`, and 450 for `aaaa`. |
| a server with many users | Set `-clientid-size 4` on the server once most clients are updated. Older clients cannot connect any more then, see [Client IDs](#client-ids). |
| a firewall or a redirect for port 53 | Let TCP through as well, see [Port 53](dns-setup.md#port-53). |
| scripts that replace keys with `-gen-key` | Add `-force`. |
| the Docker image | It does not run as root any more, see [Docker](docker.md#upgrading-from-an-image-before-v030). |
| a program with the client library | See [what has changed](client-library.md#from-the-old-functions-to-the-new-ones). |

## Moving to v0.5

**v0.4 is complete.** v0.4.3 is the last release with new features. After that, it still gets fixes for serious security problems, as long as DNSTM uses it.

**v0.5 is a fresh start:** a new message format, a new handshake with a key for each client, and real UDP for calls. It does not understand v0.4, so servers and clients have to be updated together.

- **If your server runs DNSTM:** stay with v0.4, also on your own device. Do not give your users a client with v0.5: it cannot connect to your server.
- **If you build on the client library:** everything that is marked as deprecated goes away in v0.5, see [what to use instead](client-library.md#from-the-old-functions-to-the-new-ones).

The new message format takes the place of two old ones, ours and that of dnstt. With only one, we can make it harder to filter. If you run your server without DNSTM, update both sides at the same time, or run two servers for a while:

1. Start a server with v0.5 on another machine, with a [domain of its own](dns-setup.md#dns-zone). It can use the same key file, so the public key stays the same.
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

These still work in v0.4, but v0.5 does not have them any more. **Take the flags out before you move to v0.5:** its programs do not start with a flag that they do not know. Apps that read [`dnst://` links](getting-started.md#if-you-have-a-dnst-link) have to leave out `clientid-size` and `dnstt-compat` for a client with v0.5. Many links have `clientid-size`, although nobody has set it.

| What | Instead |
| --- | --- |
| `-dnstt-compat` | If both sides are VayDNS, leave it out on both sides at the same time. With `-max-qname-len 253` on the client, queries stay as large as before. For dnstt clients, use the original `dnstt-server`, with the same key file. For a dnstt server, use the original `dnstt-client`. |
| `-clientid-size` | In v0.4, it works as before, so keep it where you [need it](#client-ids) until you move. v0.5 needs no setting for it. |
| `-record-type` on the server | Leave it out, each client then uses the type that works for it. On the client, the flag stays. |
| `-kcp-window-size` | Leave it out on both sides. In v0.4, it works as before. In v0.5, the window is always 256, as it is now with the default settings. |
| `-queue-size`, `-queue-overflow` | Leave them out on both sides. In v0.4, they work as before, and half of `-queue-size` is also the window of KCP. In v0.5, the sizes are fixed. |
| `-max-qname-len` on the client | Keep it until you move. v0.5 has `-max-name-length` instead, which counts the characters of a name. So for the same length, the new number is one less: `60` instead of `61`, and `79` instead of `80`. v0.4 does not know the new flag. |
| `-session-check-interval` on the client | Leave it out. `-help` has not shown it since v0.2.7. |
| an empty `-domain=`, `-udp=`, `-tcp=`, `-dot=` or `-doh=` on the client, which takes back the same flag before it | Take out the empty flag, and the same flag wherever it stands before it. Other flags stay. In v0.5, an empty one is an error. |
| `-upstream unix:8000` for port 8000 of a host with the name `unix` | Use the IP address of the host, or another name for it. In v0.5, `unix:` always means a [Unix socket](proxies.md#unix-socket-as-the-upstream). |
| `query_bytes` and `answer_bytes` in the output of [`-check`](server-flags.md#checking-the-settings) | In v0.5, `query_data_bytes` and `answer_data_bytes`, which count only the data, without the header of KCP |
| `queue_size`, `queue_overflow`, `kcp_window_size`, `min_queue_size` and `max_kcp_window_size` in the same output | Nothing. They go away with the flags. |
| `pubkey` in the log of the server, with the whole key | In v0.5, the log shows only its first 8 characters. The whole key is in the file for the public key from `-gen-key`, and [`-check`](server-flags.md#checking-the-settings) shows it as `public_key`. |
| `effective MTU` in the log | In v0.5, it counts only the data, without the header of KCP |
| old functions and fields of the client library | [New ones](client-library.md#from-the-old-functions-to-the-new-ones), and [what else changes](client-library.md#what-else-changes-in-v05) |

If your program speaks our message format itself: the description of the new one, with examples in bytes, comes with or before v0.5.

## Client IDs

> **Deprecated:** `-clientid-size` works as before in v0.4, and goes away in v0.5, which needs no setting for it. Take it out before you [move to v0.5](#moving-to-v05).

Each client draws a random ClientID when it connects. It has 4 bytes since v0.3.0 and had 2 before. It still has 2 if a query has [little room](#queries-with-little-room). Normally, there is nothing to set: servers accept both sizes, and clients find out which one the server uses.

| Client | Server | Do they work together? |
| ------ | ------ | ---------------------- |
| any version | v0.3.0 or later | yes |
| v0.3.0 or later | before v0.3.0 | yes, but connecting takes a little longer |
| before v0.3.0 | v0.3.0 or later with `-clientid-size 4` | only if the client sets `-clientid-size 4` too, which it can since v0.1.2. Before v0.2.4, a domain of more than 10 characters also needs a larger `-max-qname-len`, such as `105` for `t.example.com`. |

### Servers with many users

Set `-clientid-size 4` on the server once most clients are updated. Clients before v0.3.0 can then no longer connect, unless they set `-clientid-size 4` too. Clients whose queries have [little room](#queries-with-little-room) then have 2 bytes less for data.

With 2 bytes, two clients can get the same ID. Then the newer one works, and the older one loses its connections and has to reconnect (servers before v0.2.9 mix up the two). Clients with 4 bytes are not affected by those with 2. This is how likely it is at any moment that at least two clients share an ID:

| Clients at the same time | 2 bytes | 4 bytes |
| ------------------------ | ------- | ------- |
| 36 | 1% | almost never |
| 100 | 7% | almost never |
| 1000 | almost always | 0.01% |

Clients draw a new ID each time they connect, so over time it happens more often: with 36 clients that connect 10 times a day each, about once in five days, and with 100 clients more than once a day.

The log of the server gives the same advice when it notices that two clients have the same ID. It does not notice all of them. A single message is no reason to follow it: everybody who can use the server can also cause one on purpose.

### New clients with an old server

The client normally begins with 4 bytes. A server that uses 2 answers without data, and then the client also tries 2 bytes. So the first two connections take about two round trips and 0.1 seconds longer. After these, the client begins with 2 bytes. With a low `-rps`, it takes much longer until the first answer, for example 6 seconds instead of 3 with `-rps 5`. With `-rps 2`, the first requests can fail. To avoid that, set `-clientid-size 2` on the client.

When the server is updated, clients that are already running can keep 2 bytes until they are restarted, or until the server is set to 4.

### Queries with little room

Since v0.4.1, the client begins with 2 bytes if a query has room for less than 6 bytes of data with 4. That is so with [`-max-qname-len 61`](resolvers.md#resolvers-that-take-only-short-names), which some resolvers need, with `80` if the tunnel domain has 23 characters or more, and with the default one if it has 44 or more. Then 2 bytes more make a difference: with a tunnel domain of 10 characters and names of 60, a query has room for 3 bytes of data instead of 1.

If the server accepts only 4 bytes, the client connects again with 4, and stays with them. Mostly, it notices that at once, and the first connection takes about three round trips longer. But with a server since v0.4.0 without a `-record-type` of its own, and another type than `txt` on the client, the first attempt fails after 15 seconds, and the next one uses 4. So the first connection after each start of the client takes about 17 seconds then, but not the later ones. In a program with the library, the first `Dial` or `Connect` returns the error of the failed attempt. To avoid this, set `-clientid-size 4` on the client. A size that is set is always used.

An ID of 2 bytes is shared by chance or guessed more easily than one of 4. `-clientid-size 4` on the client keeps 4 if there is room.

### Long domains and other sizes

With the default `-max-qname-len`, a tunnel domain of 52 to 54 characters has no room for 4 bytes at all. The client then uses only 2, and cannot connect to a server with `-clientid-size 4`.

If the server uses another size than 4 and 2, set the same on the client. When the sizes do not fit, the logs of both sides say so.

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
