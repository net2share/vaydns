# DNS setup

**With [DNSTM](run-a-server.md), you need only the DNS zone.** It opens port 53 itself. Do not use the rules under [Port 53](#port-53) there: they would take the queries away from it.

To work with public resolvers, the server needs a domain and port 53. After that, start the client with a resolver, see [step 4](getting-started.md#4-run-the-client) of Getting started.

## DNS zone

The server acts as an authoritative nameserver, so you need a domain with an NS record pointing to it. For example, if your domain is `example.com` and your server IP is `203.0.113.2`:

| Type | Name            | Value           |
| ---- | --------------- | --------------- |
| A    | tns.example.com | 203.0.113.2     |
| NS   | t.example.com   | tns.example.com |

- `tns` is the glue record pointing to your server's IP
- `t` is the tunnel subdomain (keep it short to maximize payload space)
- `tns` must **not** be a subdomain of `t`
- Normally, `tns` should have no AAAA record, see [IPv6](#ipv6).
- Some networks silently drop DNS messages that contain certain words, for example names of well-known programs. With such a word in the domain, the tunnel does not work there. Choose a neutral one.

Queries for `*.t.example.com` will now be forwarded to your tunnel server.

**One server for each domain.** Two NS records that lead to two servers do not give you a backup: a session is only on one of them, and resolvers send its queries to both. Give a second server a domain of its own.

### Test the zone

Start the server with `-log-level debug`. Then ask a resolver, on another computer, in a network that does not filter DNS:

```sh
dig @8.8.8.8 abc1.t.example.com TXT
```

If the log of the server has a new line with `NXDOMAIN`, the query has arrived, and the zone and port 53 are right. If not, ask the server itself with `dig @203.0.113.2 abc1.t.example.com TXT`. If that arrives, the fault is in the zone, and otherwise in [port 53](#port-53) or a firewall.

## Port 53

The server needs to receive DNS on port 53. Rather than running as root, listen on an unprivileged port and redirect:

```sh
for proto in udp tcp; do
  sudo iptables -I INPUT -p $proto --dport 5300 -j ACCEPT
  sudo iptables -t nat -I PREROUTING -i eth0 -p $proto --dport 53 -j REDIRECT --to-ports 5300
  sudo ip6tables -I INPUT -p $proto --dport 5300 -j ACCEPT
  sudo ip6tables -t nat -I PREROUTING -i eth0 -p $proto --dport 53 -j REDIRECT --to-ports 5300
done
```

Replace `eth0` with your network interface. If your hosting provider has a firewall of its own, open port 53 there for UDP and TCP. The rules are gone after a restart of the machine, unless you save them, on Debian and Ubuntu for example with the package `iptables-persistent` and `sudo netfilter-persistent save`. Do not install it if you use `ufw`, because the two do not go together.

Most queries come over UDP. Resolvers use TCP for responses that are too large for them over UDP, and some also after timeouts. If TCP does not work then, a resolver such as Knot Resolver may not use the server again for an hour or more.

The server can also listen on port 53 itself, with `-udp :53`. If systemd-resolved runs on the machine, that fails with `address already in use`. Then name the address of the server, such as `-udp 203.0.113.2:53`.

If another program on the machine uses TCP port 53, add `-tcp none`, and leave `tcp` out of the rules above. Otherwise, the rules send its queries to the tunnel server. If the tunnel server listens on port 53 itself, it depends on the order of the start which of the two gets the port.

Without TCP, resolvers that accept only small responses cannot carry larger transfers. If a client uses [several resolvers](resolvers.md#several-resolvers) and only such ones are left, its session can end. If some clients use such resolvers, use [`-mtu 512`](tuning.md#payload-sizes) on the server.

## A server with several IP addresses

If the DNS record of the tunnel points to an address that is not the main one of the server, name it, for example `-udp 203.0.113.7:53`. With only `:53`, the answers can come from the main address, and resolvers ignore them. Then no client connects, although queries arrive. The rules for [port 53](#port-53) above avoid this as well.

## IPv6

Normally, leave out an AAAA record for `tns`. Without it, resolvers send all queries over IPv4. With it, they use both ways: in one of our tests, about half of the queries came over IPv6. If the server does not answer there, these queries are lost, and the tunnel is slow or fails now and then.

Only a server without a public IPv4 address needs the AAAA record, instead of the A record. Resolvers that have no IPv6 cannot reach such a server. This is only about the way from the resolver to the server: a client can use the IPv6 address of a resolver in any case.

If you want an AAAA record, all of this must be right:

- `-udp` names no IPv4 address. With `-udp 203.0.113.2:53`, the server does not listen on IPv6. With `-udp :53`, it listens on both.
- Port 53 is open for IPv6 too: in the firewall, and in the rules above if you use them.
- The server answers from the address in the record. With `-udp :53` and several IPv6 addresses, it can answer from another one, and resolvers ignore that. The rules above avoid this.

## Several domains

With DNSTM v0.9.5 or later, a VayDNS tunnel can have up to 8 domains, and clients can [use them together](resolvers.md#several-domains). `sudo dnstm tunnel domain add -t my-tunnel -d t.example.net` adds one, see [Several domains](https://net2share.com/dnstm/configuration/#several-domains) in the documentation of DNSTM. The domains of different tunnels cannot be used together, because each tunnel is a server of its own. The rest of this section is for a server set up by hand.

One server can have several domains, for example because some networks block one of them, or because resolvers limit the queries for each registered domain. Against such a limit, only domains that are registered separately help. The key is the same for all. A client can use one of them, or, since v0.4.3, [several together](resolvers.md#several-domains). Give each domain an NS record; all of them can point to the same `tns`. For domains below the same name, such as `a.t.example.com` and `b.t.example.com`, the one of `t` is enough. Then use `-domain` several times, or a file:

```sh
./vaydns-server -udp :5300 -privkey-file server.key -upstream 127.0.0.1:8000 \
  -domain t.example.com -domain t.example.net

./vaydns-server -udp :5300 -privkey-file server.key -upstream 127.0.0.1:8000 \
  -domain-file domains.txt
```

The file has one domain in each line, and comments after a `#`. The server looks at it once a second and takes changes without a restart. Write a new file and rename it to the old name (`mv`), so that the server never reads half of it. In a container, mount the directory of the file: if you mount the file itself, the container keeps the old one.

- If the new file has a mistake, or is missing, the server keeps all its domains, and the log says why. At the start, the server ends with an error instead.
- Users of the other domains notice nothing. Users of a domain that you remove lose their connection, unless their client has others as well.
- Put a new domain into the file before you add its NS record, so that no resolver remembers that its names do not exist.
- Domains must be beside each other. If one is below another, such as `a.t.example.com` and `t.example.com`, the server cannot always tell the queries for them apart, so it refuses them. Use only one of them, or domains beside each other, such as `a.t.example.com` and `b.t.example.com`. A second server does not help, because resolvers send the queries for both to the server of `t.example.com`.
- The server compares each query with all domains. With 10 domains, that takes no time that matters; with 870, a query takes up to about twice as long as with one. The file can have up to 16 kB.
- With the record types `cname`, `ns`, `mx`, `srv` and `ptr`, the longest domain decides how much data an answer has, for all users.
