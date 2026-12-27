#!/usr/bin/env bash
# Test: compatibility — the current client and server work with each other, with the
# last release and with dnstt, through recursive resolvers in wide use, and again after
# an outage of the servers.
# Usage: bash run.sh
# Examples: bash run.sh
#           RELEASE=v0.2.8 bash run.sh
set -euo pipefail
cd "$(dirname "$0")"

# All versions. That of Alpine decides those of BIND, Unbound and Knot Resolver.
export RELEASE="${RELEASE:-v0.2.9}"
export RELEASE_CLIENTID_SIZE=2 # its default; 4 since v0.3.0
export DNSTT=v1.20260501.0
export GOLANG=1.27-alpine
export ALPINE=3.25.1
export COREDNS=1.15.0
export NGINX=1.31.11-alpine

# With a name of its own, the test cannot change or remove anything else.
export COMPOSE_PROJECT_NAME="vaydns-compatibility-$$"
cleanup() { docker compose down -v --rmi local 2>/dev/null; }
trap cleanup EXIT

echo "--- Building and starting services ---"
docker compose up -d --build

names=() services=() # of the tunnels; they listen on ports 0, 1, 2 … from 7000 on

# tunnel NAME SERVICE COMMAND... starts a client in the container of a service. The
# command gets the address to listen on as its last argument.
tunnel() {
    local name=$1 service=$2 port=$((7000 + ${#names[@]}))
    shift 2
    names+=("$name")
    services+=("$service")
    docker compose exec -d "$service" sh -c "exec $* 127.0.0.1:$port >/tmp/$port.log 2>&1"
}

# check N sends a file through a tunnel, fetches it again and compares.
check() {
    local n=$1 port=$((7000 + $1)) start=$SECONDS error
    if error=$(docker compose exec -T "${services[n]}" sh -ec "
        head -c 20000 /dev/urandom >/tmp/$n
        curl -sSf --max-time 60 --retry 60 --retry-delay 1 --retry-max-time 60 --retry-all-errors \
            -o /dev/null -T /tmp/$n http://127.0.0.1:$port/ 2>/tmp/$n.err || { tail -n 1 /tmp/$n.err; exit 1; }
        curl -sSf --max-time 60 -o /tmp/$n.got http://127.0.0.1:$port/$n
        cmp /tmp/$n /tmp/$n.got" 2>&1); then
        echo "  ok      ${names[n]} ($((SECONDS - start)) s)"
    else
        echo "  FAILED  ${names[n]}: $error"
        return 1
    fi
}

# check_all N... checks these tunnels at the same time.
check_all() {
    local n pids=() failed=()
    for n in "$@"; do
        check "$n" &
        pids[n]=$!
    done
    for n in "$@"; do
        wait "${pids[n]}" || failed+=("$n")
    done
    if [ ${#failed[@]} -gt 0 ]; then
        docker compose logs "${servers[@]}"
        for n in "${failed[@]}"; do
            echo "--- Log of the client: ${names[n]} ---"
            docker compose exec -T "${services[n]}" tail -n 20 "/tmp/$((7000 + n)).log"
        done
        echo "=== FAIL (${#failed[@]} of $# tunnels) ==="
        exit 1
    fi
}

servers=(server-default server-sized server-released server-compat server-dnstt server-a server-aaaa server-tcp)
bind=192.0.2.11 unbound=192.0.2.12 knot=192.0.2.13
client="vaydns-client -pubkey-file /keys/server.pub"
size="-clientid-size $RELEASE_CLIENTID_SIZE"
for resolver in bind unbound knot; do
    udp="-udp ${!resolver}:53"
    tunnel "client current, server current, $resolver" client "$client $udp -domain default.example.com -listen"
    tunnel "client current, server current, $resolver, TCP" client "$client -tcp ${!resolver}:53 -domain default.example.com -listen"
    tunnel "client $RELEASE, server current, $resolver" client-released "$client $udp -domain sized.example.com -listen"
    tunnel "client dnstt, server current, $resolver" client-released "dnstt-client $udp -pubkey-file /keys/server.pub compat.example.com"
    [ $resolver = knot ] && continue # after timeouts, it gives up a server without DNS over TCP
    tunnel "client current, server $RELEASE, $resolver" client "$client $udp $size -domain released.example.com -listen"
    tunnel "client current, server dnstt, $resolver" client "$client $udp -dnstt-compat -domain dnstt.example.com -listen"
done
current="client current, server current, bind"
tunnel "$current, DoT" client "$client -dot $bind:853 -domain default.example.com -listen"
tunnel "$current, DoH" client "$client -doh https://$bind/dns-query -domain default.example.com -listen"
tunnel "$current, A records" client "$client -udp $bind:53 -record-type a -domain a.example.com -listen"
tunnel "$current, AAAA records" client "$client -udp $bind:53 -record-type aaaa -domain aaaa.example.com -listen"
tunnel "$current, server over TCP" client "$client -udp $bind:53 -domain tcp.example.com -listen"

echo "--- Sending 20 kB through each tunnel and fetching it again ---"
check_all "${!names[@]}"

echo "--- The same after the servers were away for 5 seconds ---"
docker compose kill "${servers[@]}"
sleep 5
docker start $(docker compose ps -a -q "${servers[@]}") >/dev/null # does not generate new keys
again=()
for n in "${!names[@]}"; do
    # With dnstt, it takes minutes until a client notices, or it does not reconnect.
    [[ ${names[n]} == *dnstt* ]] || again+=("$n")
done
check_all "${again[@]}"
echo "=== PASS ==="
