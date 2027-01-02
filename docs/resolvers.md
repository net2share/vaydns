# Resolvers

The client reaches the server through a DNS resolver. Resolvers differ in what they let through, and some networks filter as well. This page says what is known about them, and which settings help.

The client does not look for resolvers, a record type or a length of names by itself: you set them. It also does not know beforehand how many queries a resolver takes, see [Limits of public resolvers](#limits-of-public-resolvers). **To test a resolver,** start the client with only this one. `session … ready` in the log means that it reaches the server. Then load a few pages through the tunnel, because some resolvers connect, but lose large answers or stop after many queries.

## Several resolvers

Give the flags as often as you like, also mixed. The client uses all these resolvers together, for one session. This is for reliability first: the speed is usually from a little below to well above that of the best one alone. Up to v0.4.0, `-udp A -udp B` used only the last one. For example:

```sh
./vaydns-client -udp 8.8.8.8:53 -udp 1.1.1.1:53 -dot dns.quad9.net:853 \
  -pubkey-file server.pub -domain t.example.com -listen 127.0.0.1:7000
```

- **If one fails,** the others go on, and open connections stay open. The client starts if any one of them works.
- **The good ones get the queries.** The client sees how long the answers take and how many are missing or forged. One that is much slower or loses much gets little or nothing while there are better ones.
- **One that does not answer** gets a rest: at least a second, and longer the longer it is silent, up to 10 minutes. After each rest, the client tries it with one query. After an answer, it is in use again at once. An outage of all, for example of the server, does not make a rest longer. If all others are much worse, a rest is at most a minute long, and if no other one works, a few seconds.
- **Use different providers.** All addresses and all ways of one provider can have a limit in common. Google, for example, adds up all queries for a registered domain, from all clients and to all of its addresses. So `-udp 8.8.8.8:53 -udp 8.8.4.4:53` can be faster than one of them, but reaches that limit sooner, and then both are silent for a long time. Use `-rps 700` with them, the same as with one of them, because it is for all resolvers together. `-rps-per-resolver` counts for each address, so Google would get twice as many. See [Limits of public resolvers](#limits-of-public-resolvers).
- **After many queries and a long silence,** the client takes it for such a limit. Those that went silent together then get at most 60 % of the queries per second that they had before, for 10 minutes, or longer if it happens again.
- **Speed:** with two or more good ones over `-udp`, uploads gain most, and each resolver gets fewer queries at a time than it would get alone. One that takes up to about twice as long as the best one can still help there, but downloads then take a little longer: a tenth with 180 instead of 100 ms (simulated). If you have set `-kcp-window-size` to 128 or less on the server, such a resolver makes downloads and uploads slower: with 128, uploads took a quarter longer, and downloads up to a third. If a resolver drops many queries, because it allows only a few per second, uploads can be a little slower than over the best one alone (7 % in a simulated network), so leave such a one out if there are better ones. `-tcp`, `-dot` and `-udp-shared-socket` can have many more queries under way, so a second one hardly makes them faster. With `-udp-shared-socket`, a second one that is farther away even makes the tunnel slower than the nearer one alone: in a simulated network, uploads took 10 to 30 % longer with 130 instead of 100 ms, and 30 to 45 % longer with 180 ms. It helped only when the nearer one was at its limit: with 1,500 queries per second for each, uploads took about a third less time. So use it only with resolvers that are about equally far away, or if the nearer one cannot take all queries. When there is little to do, the client sends about as many queries as with one resolver. `-rps` is the limit for all of them together. If one of them needs it, as Google does, it also holds back the others, although they could take more. Then use `-rps-per-resolver` instead, which counts for each one by itself.
- **With much loss on all of them** (simulated, 20 to 40 % in each direction), downloads gain most, but small requests can take up to a quarter longer than over the best one alone.
- **Hiding the domain:** one `-udp` or `-tcp` in the list is enough to show it to everybody on the way, whatever the others are. List only `-doh` and `-dot` to hide it. The resolvers themselves always see it. The client never uses a resolver, or a way to it, that is not in the list.
- **The same resolver by several ways,** such as `-udp 8.8.8.8:53 -doh https://8.8.8.8/dns-query`, counts as several, and each is judged by itself. So the client also finds out which way works best.
- **All have to take the same names.** One that takes only [short names](#resolvers-that-take-only-short-names) is not used. The log says so, or only that it does not answer, if it has not got a short query yet. If you need it, try `-max-qname-len 61`, which is for all of them. [Long names](#faster-uploads-with-long-names) are worth a try if at least one of them takes them: the others then hardly help with uploads, but still with downloads and small requests. But if the only one that takes them fails, the others cannot carry the tunnel alone, and it stands still. So use long names only if at least two take them, or if speed matters more to you.
- **One that loses all large answers** is used only if the others fail, and the log says so. A smaller [`-mtu`](tuning.md#payload-sizes) on the server helps then.
- **One that asks the server only for small answers** (at most 512 bytes) can slow down the others if the server cannot tell them apart. This is so with a server before v0.4.1, or if their queries come from the same network (/24, or /48 for IPv6), for example through a DNS router or forwarder that uses one address for all. With a server before v0.4.1, the session can also end when the others stop. With a newer one, it can still end then if [TCP port 53](dns-setup.md#port-53) of the server cannot be reached, because such a resolver gets larger answers only over TCP. [`-mtu 512`](tuning.md#payload-sizes) on the server helps in this case.

The log says when a resolver works. With several domains, it also names the domain. When one gets a rest and answers again, it says so at most once in 10 minutes, or if the rest gets as long as a minute. A program with the Go library can also ask for [the state of each resolver](client-library.md#how-each-one-is-doing). `vaydns-client` has no command for that, because it cannot be asked while it runs.

## Several domains

If [the server has several domains](dns-setup.md#several-domains), the client can use them together, for one session, since v0.4.3. It needs a server of v0.4.0 or later with all of them. Up to v0.4.2, the client used only the last `-domain`. For example:

```sh
./vaydns-client -udp 8.8.8.8:53 -udp 1.1.1.1:53 \
  -pubkey-file server.pub -domain t.example.com -domain t.example.net -listen 127.0.0.1:7000
```

- **It helps against limits for each domain, if the domains are registered separately.** A resolver such as Google adds up the queries for all names below one registered domain, so two names below the same one are no faster than one. In a simulated network with a resolver that let only 100 queries per second through for each domain, two domains were about twice as fast as one, and three almost three times. In our tests in a restricted network, a download through `1.1.1.1` was about three times as fast with two domains as with one (about 200 instead of 60 to 75 kB/s).
- **It helps if a single domain is blocked.** The client judges each resolver for each domain by itself. If one of them is blocked or gets forged answers, the others go on, and open connections stay open. The client starts if any one of the pairs works.
- **Without a limit or a block,** several domains are about as fast as one.
- **Others can see that they belong together,** because one client sends queries for all of them at the same time. Everybody on the way who can see the queries, and each resolver, can then block all at once. If you want to keep a domain for later, do not give it to the client.
- **Use domains of about the same length.** The longest one decides how much data fits into a query, also for the others, so a long one makes uploads slower. With [short names](#resolvers-that-take-only-short-names), a few characters more make the whole tunnel much slower. The log has a warning if the longest one leaves over 15 % less room for data than the shortest.
- **The limits `-rps` and `-rps-per-resolver`** count for all domains together. So with several domains that are registered separately, the number can be higher: 700 for each domain, such as `-rps 1400` for two, if you follow the [tip for Google](#limits-of-public-resolvers). If one of the domains fails, the others get its queries as well, and reach the limit sooner. A higher number does not help if the resolver also limits each client. After many queries and a long silence, the client limits the queries to this resolver for each domain separately.
- **All of them have to lead to the same server,** and there to the same tunnel. Behind a DNS router, such as the one of DNSTM, each tunnel is a server of its own, also on one machine. So domains of different tunnels cannot be used together. The client finds out by itself if a domain leads to another server, also when that changes later: it does not use that domain, goes on with the others, and the log has a warning that names it. In a transfer, that takes about a second if the other server is one of VayDNS since v0.3.0, because it says that it does not know the session. Others, such as one for dnstt, never say that. Then it takes some seconds for each resolver, or longer in a tunnel with little to do, and meanwhile everything is slower. If that server is also much nearer than the right one, open connections can break once in this time. If the right domains fail before the client has found such a domain, open connections survive that for only about 15 seconds instead of 2 minutes, because the answers of the wrong server look like a sign of life. If two servers have the same key, the client uses the server of the first domain, or that of the next one if the first one does not answer soon enough at the start. If the first domain leads to a server with another key, the first connection takes about 3 seconds longer.
- If the server does not have one of the domains, the client still works with the others.

## Limits of public resolvers

A public resolver may stop answering when it gets too many queries. In our tests over UDP, Google (`8.8.8.8`) then gave no answers for a domain for about 15 minutes. That happened several times, after about a minute with around 1,000 queries per second; another time, the same rate went well for 2.5 minutes. All users of the domain count together, but other domains on the same server go on. One busy client on a fast line can be enough.

If this happens, use another resolver for that time, or [several domains](#several-domains) that are registered separately. To avoid it, try `-rps 700`: with one client, Google kept answering for the 4 minutes of our test. Uploads took twice as long, and downloads were as fast as before. If you use other resolvers as well, take `-rps-per-resolver 700`, so that these get the rest, up to 700 each. Each client has these limits for itself, so with several busy users, choose a smaller number or use resolvers of several providers. Quad9 also stopped answering for a while. More `-udp-workers` can make a tunnel faster when the resolver is far away, but it also reaches such a limit sooner.

## Resolvers that take only short names

Many resolvers drop queries with names of more than 101 characters, and answer with an error or not at all. With the default of [`-max-qname-len`](client-flags.md#length-of-the-names), `101`, no name is longer. Some need even shorter names: they take at most 60 characters and 5 labels, and drop all others without an answer. If the client does not connect through a resolver that otherwise works, try `-max-qname-len 80`, and then `61`. With 61:

- Names have at most 60 characters. The tunnel domain can have up to 14 characters, or 11 if the server accepts only client IDs of 4 bytes, and up to 4 labels for the resolvers above.
- Downloads work, but a query has room for only 1 to 7 bytes of data. An upload of 20 kB takes thousands of queries, so with few queries per second, it takes many minutes. Update the server to v0.4.2 or later for this: older ones can end the session in the middle of such an upload. Use a tunnel domain that is as short as possible: five characters less can make 4 bytes out of 1. Since v0.4.1, the client uses [client IDs of 2 bytes](upgrading.md#queries-with-little-room) then, which leaves 2 bytes more for data.
- With [several domains](#several-domains), use only ones of the same, short length, because all queries have to fit the longest one. In a test in a restricted network, a download brought about 230 to 310 kB/s with a domain of 10 characters alone. Together with one that was 4 characters longer, it was 0 to 160 kB/s, and most small requests beside it took too long.
- Do not set a low `-rps`: with 100 queries per second, at most 100 to 700 bytes per second go up, often half of that, and a website may not open at all while something is downloaded.
- Make the names short only for the resolver that needs it. In a network with such a limit, 3 kB took 7 to 14 seconds through the provider's own resolver with `61`, but did not arrive within 30 seconds through `1.1.1.1` with the same setting. That one takes longer names, so use the default there.

Bytes of data that fit into a query:

| Tunnel domain | With `-max-qname-len 61` | With the default, `101` |
|---|---|---|
| 10 characters | 3 | 26 |
| 12 characters | 2 | 24 |
| 14 characters | 1 | 23 |
| 15 characters | does not fit | 22 |
| 20 characters | does not fit | 19 |
| 30 characters | does not fit | 13 |

The characters count with the dots. With `61`, these numbers are for client IDs of 2 bytes, which the client uses then since v0.4.1.

The client logs how much fits into a query as `effective MTU`, which is 24 bytes more than the number in the table, for example 50 instead of 26. `effective MTU` must be at least 25 bytes, otherwise the client exits with an error that says what helps. Below 48, a query has room for only one acknowledgement, which makes downloads slower. With the default, a tunnel domain of up to 13 characters leaves room for 48.

> **How to calculate it:** (`-max-qname-len` - domain) * 63/64 * 5/8 - 5, rounded down after each step. The domain counts with its length and 1 more, so 14 for `t.example.com`. With the default of 101, the steps are 87, 85, 53, 48. In the place of the 5 at the end, it is 3 with client IDs of 2 bytes, and 13 with `-dnstt-compat`. The client uses 2 bytes by itself if the result with 5 is below 30. With `-max-num-labels`, the result of the second step is at most 63 for each label.

## Faster uploads with long names

Where long names get through, `-max-qname-len 253` on the client makes uploads several times as fast, for example of pictures and videos. A query then has room for about five times as much data, and for more than that with a longer tunnel domain. The server needs no other setting. Measured with v0.4.0 on both sides, over UDP, 100 kB up:

| Resolver | default | `-max-qname-len 253` |
|---|---|---|
| `8.8.8.8`, with `-rps 700` | 9 to 11 s | 3 s |
| `1.1.1.1` | 26 s or more | 6 to 10 s |
| another public resolver | 13 s | 4 s |

- Downloads took about a quarter longer. Small requests took as long as before.
- If the client does not connect with it, or uploads hang, the resolver drops such names: go back to the default.

## Record types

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

The bytes in a packet are those with the default `-mtu`; the server logs them as `effective MTU`. With the types that have the data in a name, 2 of these bytes stay free for [repeated data](protocol.md#repeated-data). Some of the types with 929 have room for up to 7 bytes more. They have the same size so that later clients can use several of them in one session. With `cname`, `ns`, `mx`, `srv` and `ptr`, a larger `-mtu` makes no difference, and the tunnel domain can have up to 118 characters. If the server has several domains, the longest one counts for all.

If `-mtu` is too small or the domain too long for a type, the server answers only the others, and logs which ones clients cannot use. Below 377, it does not start.

Connecting with `a` or `ns` takes one to two seconds, and longer when queries get lost. Some resolvers ask for these types by themselves, so the server waits for a few queries until it is sure that they are from a client.

> **Compatibility:** The types `a` and `aaaa` need v0.3.0 or later on both sides, because resolvers change the order of the records and older versions could not restore it. The types `null` and `caa` need v0.2.8 or later on both sides. The types `private`, `https` and `ptr`, and the numbers, need v0.4.0 or later on both sides. Servers before v0.4.0 answer only one type, that of their own `-record-type`, by default `txt`. dnstt and VayDNS before v0.2.4 know only `txt`.

> **Deprecated:** `-record-type` on the server still limits it to one type. Leave it out: clients with that type go on working, and others can use another one. Set it only if a type does not work without it. With `a`, `aaaa` and `ns`, that can happen when many queries with other types arrive for the names of a client, for example because its resolver sends them by itself. With `cname`, `mx`, `srv` and `ptr`, it takes many more such queries. We know of no resolver that sends so many. All other types always keep working. If all your clients use the same record type, you can keep this setting, but take it out before you [move to v0.5](upgrading.md#moving-to-v05).

## Notes on resolver software

- With `-dot` and `-tcp`, use a resolver that can answer queries out of order ([RFC 7766, section 7](https://www.rfc-editor.org/rfc/rfc7766#section-7)). CoreDNS, dnsmasq (in many home routers), and dnsdist without `maxInFlight` answer the queries of a connection one after another. With `-tcp`, the client then uses more connections, which can be enough if such a resolver is very close to the tunnel server. Otherwise, and with `-dot`, most transfers time out.
- With `-dot` and `-tcp`, BIND works on at most 23 queries of a connection at the same time, and PowerDNS Recursor by default on 10. When the tunnel server is far away from such a resolver, uploads are much slower than with `-udp`, although the client uses more connections for longer ones.
- BIND 9.11 mixes up the queries of a connection when it gets more than 23 at a time. With `-tcp`, this disturbs a transfer for some seconds, until the client sends fewer.
- With `-tcp`, Unbound (1.26) holds back an answer until the one before has arrived, so small requests take one more round trip to the resolver.
- BIND 9.11 accepts only 512 bytes over UDP at first and after lost packets. Open TCP port 53 of the server for it: without TCP, small requests can then take more than a second.
- `-record-type ns` behind BIND 9.18 or 9.20 needs `-max-num-labels 1` on the client if the server is older than v0.4.0 or has a `-record-type` itself. This more than halves the upload speed.
- `-record-type caa` does not work through CoreDNS and AdGuard dnsproxy, because they remove backslashes from the data. Use `https`, `null` or `private` there.
- OpenDNS answers about half of the queries for `null` and `private` without data. The client asks again, so these types work there, but slowly. `txt`, `https` and `cname` have no such problem.
- Unbound with `qname-minimisation-strict: yes`, which is not its default, needs v0.4.0 or later on the server and `-max-num-labels 1` on the client. Otherwise, the client cannot connect, or uploads fail. Who already uses `-record-type a` on both sides there can also keep it like that.
- After the server was down for some minutes, Unbound can take another ten minutes until it asks the server again. BIND does so within seconds, and Knot Resolver too if TCP port 53 of the server is open.
