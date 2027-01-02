# Troubleshooting

If DNSTM runs your server, `sudo dnstm tunnel logs -t TAG` shows the log of the server, and [Change settings with DNSTM](run-a-server.md#change-settings-with-dnstm) says how to change its flags.

## First checks

- When the client has reached the server, both logs say `session … ready`. If not, the log of the client says after about 15 seconds what to check.
- Try the address of the server instead of a resolver, as in [step 3](getting-started.md#3-run-the-server) of Getting started. If that works, the fault is in the [DNS zone](dns-setup.md#dns-zone), [port 53](dns-setup.md#port-53) or the resolver.
- Try another resolver, or [several](resolvers.md#several-resolvers). Some take only [short names](resolvers.md#resolvers-that-take-only-short-names).
- Try another [record type](resolvers.md#record-types) on the client, for example `-record-type https`, in case the network filters TXT records.

## The client does not connect

The log of the client says why, as far as it can know:

| In the log | What to do |
| --- | --- |
| `no answer from the resolver` | If the client asks your server directly: is it running, and is its UDP port open in the firewall? Otherwise, try another resolver or another [transport](client-flags.md#transport). If the resolver works otherwise, try `-max-qname-len 80`, and then `61`, see [Resolvers that take only short names](resolvers.md#resolvers-that-take-only-short-names). |
| `no connection to the resolver: …`, or `the connection to the resolver does not work: …` | The address is wrong, or the network blocks this resolver or this [transport](client-flags.md#transport). Try another one. If the line has `x509` or `certificate`, look at the date and time of this device. A router also needs the package with CA certificates, `ca-bundle` on OpenWrt. `-udp` and `-tcp` need neither. |
| `the resolver gets no answer from the tunnel server`, or `the DoH resolver gets no answer …` | Check that the server is running, and look at the [DNS zone](dns-setup.md#dns-zone) and at [port 53](dns-setup.md#port-53). |
| `the domain or the record type is wrong, or the answers are forged` | Check `-domain` on both sides, and `-record-type`: a server that has this flag, or is older than v0.4.0, answers only one type. If both are right, try another resolver, or `-doh` or `-dot`. |
| `the server does not answer the record type …` | Leave `-record-type` out on the server, or update it to v0.4.0 or later, see [Record types](resolvers.md#record-types). |
| `the resolver refuses to work for this client or for this domain`, or `the DoH resolver refuses this client, or so many requests` | Use another resolver. |
| `the answers do not come from the tunnel server …` | They may be forged, or the resolver does not support the record type. Try `-doh` or `-dot`, another [record type](resolvers.md#record-types), or another resolver. With `a` or `aaaa`, update a server older than v0.3.0. |
| `the server has received the handshake, but its answer has not arrived` | Check the public key that the client uses. If it is right, the resolver may lose too many packets or drop long names: try another one, or a smaller `-max-qname-len`. |
| `the server answers (… times), but not to the handshake` | The resolver may take only short names: try `-max-qname-len 80`, and then `61`, see [Resolvers that take only short names](resolvers.md#resolvers-that-take-only-short-names). Or it loses too many packets: try another one. Or the two sides do not fit together: look at `-dnstt-compat` and `-clientid-size` on both, see [dnstt compatibility](upgrading.md#dnstt-compatibility) and [Client IDs](upgrading.md#client-ids). A server from v0.5 on needs a client of v0.5 or later. |
| `the domain … leads to another server than the others` | The client works without this domain. All of them have to lead to the same server and the same tunnel, see [Several domains](resolvers.md#several-domains). |
| `the server of the domain … answers, but not to this tunnel` | This domain probably leads to another server than the others. Check its [DNS records](dns-setup.md#dns-zone), and leave the domain out if that is so. If it is the right server, it probably has `-dnstt-compat`, or a `-clientid-size` other than 2 or 4: take the flag out there and on all its clients at the same time, see [Moving to v0.5](upgrading.md#moving-to-v05). Clients that still have it cannot connect any more. For a server of dnstt, use `dnstt-client`. |
| `the domain … is too long beside …`, or `the domain … is long` | All queries have to fit the longest domain. Leave it out, or use domains of about the same length, see [Several domains](resolvers.md#several-domains). |
| `there is no DoH resolver at this address, or the network wants a login first` | Check the URL after `-doh`, or log in to the network. |

Other reasons:

- **Queries arrive at the server, but no client connects:** the server may answer from another of its addresses, see [A server with several IP addresses](dns-setup.md#a-server-with-several-ip-addresses).
- **It worked before the server was down for some minutes:** some resolvers take up to ten minutes until they ask the server again, see [Notes on resolver software](resolvers.md#notes-on-resolver-software). If TCP port 53 of the server is closed, it can be an hour or more, see [Port 53](dns-setup.md#port-53).
- **It takes 10 seconds or more to connect with `-doh` or `-dot`:** try `-utls Firefox`, see [TLS fingerprinting](client-flags.md#tls-fingerprinting).

## It works in one network, but not in another

The network may block the resolver, or filter or change DNS messages. Try these one after another:

1. Another resolver, for example the one of that network, also with a smaller [`-max-qname-len`](resolvers.md#resolvers-that-take-only-short-names).
2. Another [transport](client-flags.md#transport): `-doh` or `-dot` if they can be reached, or `-tcp` if only UDP is affected.
3. Another [record type](resolvers.md#record-types), for example `-record-type https`.
4. Another domain. Some networks silently drop DNS messages with certain words, so choose a neutral [domain](dns-setup.md#dns-zone). A server can have [several](dns-setup.md#several-domains), and a client can use them [together](resolvers.md#several-domains).

## It connects, but no website opens

- **`connect upstream: …` in the log of the server:** the server cannot reach the program at `-upstream`. Check that the program is running and that the address is right.
- **No such line:** the program at `-upstream` must be a proxy for browsing, and the browser must use the address after `-listen` as a proxy of the same type, see [Proxies](proxies.md). If the proxy has a login, as the one of DNSTM, `curl` works but browsers do not, see [Browsing](run-a-server.md#browsing). If the proxy is right, large answers may not get through: see the next section.

## It connects, but downloads stop

- Use a smaller [`-mtu`](tuning.md#payload-sizes) on the server, for example `512`.
- Open port 53 of the server for TCP as well: a resolver that accepts only small answers over UDP gets the larger ones over TCP.
- Update the server if it is older than the client: with a server before v0.4.0, a long download of a new client can stand still, see [Updating to v0.4.0](upgrading.md#updating-to-v040).
- Some networks silently drop answers with certain bytes in a row. With `https`, `null`, `caa`, `private` and the numbers from `65280` to `65534`, the server cannot send the data in [another form](protocol.md#repeated-data), so try `txt`, or `aaaa` with a server of v0.4.1 or later. If you use `a` or `aaaa` already, update the server to v0.4.1 or later.

## It works for a while, and then nothing gets through

- **The resolver has a limit.** A public resolver may stop answering for a domain when it gets too many queries, Google for example for about 15 minutes. Use another resolver for that time. To avoid it, try `-rps 700` on the client, or with several resolvers `-rps-per-resolver 700`, see [Limits of public resolvers](resolvers.md#limits-of-public-resolvers). Several domains that are registered separately help as well, see [Several domains](resolvers.md#several-domains).
- **You use several resolvers, and one has stopped.** The others may accept only small answers. Update the server to v0.4.1 or later, and open its TCP port 53. If the port cannot be opened, use `-mtu 512` on the server, see [Several resolvers](resolvers.md#several-resolvers).
- **The machine of the server was restarted.** The rules that send port 53 to the server are gone then, unless you have saved them, see [Port 53](dns-setup.md#port-53).
- **The server was restarted and has no key file.** It makes a new key at each start, and the clients have the old one. Use `-privkey-file`, see [Key management](security.md#key-management).
- **The table of connections is full,** on this computer or in the router, see [When the table of connections is full](tuning.md#when-the-table-of-connections-is-full).

## It is slow

- **Everything:** try another resolver. If it is far away, more `-udp-workers` can help, but then the client also reaches the [limit of a resolver](resolvers.md#limits-of-public-resolvers) sooner.
- **Now slow, now fast, or some connections fail:** if the name of your server (`tns`) has an AAAA record, remove it, see [IPv6](dns-setup.md#ipv6).
- **Websites, while a download is running:** update the server to v0.4.1 or later, and then the clients, see [Websites load slowly beside a download](tuning.md#websites-load-slowly-beside-a-download).
- **Websites, while something is uploaded:** update the client to v0.4.3 or later. Fewer packets of the uploads then wait in front of a new connection, and answers get to the program sooner. The server can stay as it is.
- **Uploads:** a query has little room for data, and a long tunnel domain leaves even less. Try `-max-qname-len 253`, see [Faster uploads with long names](resolvers.md#faster-uploads-with-long-names). Use a short domain, and do not set a lower `-max-qname-len` than the resolver needs, see [Resolvers that take only short names](resolvers.md#resolvers-that-take-only-short-names).
- **Uploads that break off,** with few queries per second, with `-max-qname-len 61` or with many losses: update the server to v0.4.2 or later. Older ones can end the session although data still arrives. The client can stay as it is, if it has v0.4.1 or later.
- **Downloads that break off after an outage of up to 2 minutes,** or stand still for many seconds: update the server to v0.4.2 or later. The client can stay as it is, if it has v0.4.1 or later.
- **Only some resolvers are slow with downloads:** these may fetch large answers only over TCP. Update the server to v0.4.1 or later, and open its [TCP port 53](dns-setup.md#port-53).
- **Downloads:** with `a`, `cname`, `ns`, `mx`, `srv` and `ptr`, an answer carries much less data than with `txt`, see [Record types](resolvers.md#record-types).
- **With `-dot` or `-tcp`:** some resolvers answer the queries of a connection one after another, see [Notes on resolver software](resolvers.md#notes-on-resolver-software).

## Messages in the log

| In the log | Meaning |
| --- | --- |
| `unusable DNS responses …: total=…` (client) | How many answers had an error, or were forged. A few are normal. If nothing gets through, try another resolver. |
| `cannot forward a connection` (client), `copy stream←upstream` or `copy upstream←stream` (server) | One connection of a program has failed. The tunnel goes on. |
| `accept streams: noise handshake` (server) | A client probably has another public key. |
| `opening UDP listener: …` (server) | With `permission denied`, this user may not use port 53, and with `address already in use`, another program has it, see [Port 53](dns-setup.md#port-53). |
| `the resolver at … has ended the connection without an answer` (client) | Only with `-tcp` and `-dot`. Now and then, this is normal. If it comes again and again, the network or the resolver disturbs these connections: try another resolver or another [transport](client-flags.md#transport). |
| `using up to 4 connections to the resolver …` (client) | This is no error, see [Transport](client-flags.md#transport). |
| `operation not permitted` (client) | A firewall rule, or the table of connections of this computer is full, see [When the table of connections is full](tuning.md#when-the-table-of-connections-is-full). |
| `resolver … does not answer, but others do` (client) | This is no error: the client uses the others, and tries this one again. With `for` and a domain in the line, it is only about this domain. If the line comes for the same domain with all resolvers, check that the server has this domain, and its [DNS records](dns-setup.md#dns-zone). Or the network blocks it. |
| `resolver … answers only short queries`, or `… has answered only short queries so far` (client) | It takes only short names, see [Resolvers that take only short names](resolvers.md#resolvers-that-take-only-short-names). |
| `resolver … loses all answers with more than … bytes of data` (client) | Use a smaller [`-mtu`](tuning.md#payload-sizes) on the server. |
| `no answer for 20s; the session goes on if one comes within …` (client) | The network or the resolver has probably failed. Open connections wait, see [What the client does by itself](client-flags.md#what-the-client-does-by-itself). When it is over, the log says `goes on: the server answers again`. |
| `session … ends, because little memory is left`, or `… ends: too many clients do not answer` (server) | After an outage, for example, many clients are silent at once. The one that has been silent the longest has to connect again, see [Memory](server-flags.md#memory). |
| `resolvers need DNS over TCP for large responses, but no query has arrived over TCP` (server) | Open port 53 for TCP as well, see [Port 53](dns-setup.md#port-53). |
| `no DNS over TCP, which some resolvers need` (server) | The server cannot use its TCP port, for example because another program has it. Free the port, or set `-tcp none`. |
| `generating a temporary one-time keypair` (server) | The server has no key file, so clients cannot connect any more after its next start. Use `-privkey-file`. |
| `permission denied` for the key file (server in a container) | See [Key files in a container](docker.md#key-files-in-a-container). |

## Programs behind the tunnel

- **`nc -N` and similar programs get no answer:** a connection through the tunnel can only be closed as a whole, see [Architecture](../README.md#architecture).
- **SSH refuses all users of the tunnel for a while:** sshd sees them as one address, see [SOCKS5 proxy (SSH)](proxies.md#socks5-proxy-ssh).

## Report a fault

Open an [issue](https://github.com/net2share/vaydns/issues) with the versions of both programs (`-v`), both commands, and both logs with `-log-level debug`. First take out domains, addresses, keys and passwords: everybody can read an issue.
