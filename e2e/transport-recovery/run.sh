#!/usr/bin/env bash
# Test: Transport recovery — stop the DNS resolver, start it again, verify that the client recovers.
# After a short outage, the session goes on. After more than two minutes, it has ended, and the client
# rebuilds the full transport stack (resolver + DNSPacketConn), not just the session layers.
set -euo pipefail
cd "$(dirname "$0")"

cleanup() { docker compose down -v 2>/dev/null; }
trap cleanup EXIT

echo "--- Building and starting services ---"
docker compose up -d --build

# Wait for tunnel to come up
echo "--- Waiting for SOCKS tunnel (up to 30s) ---"
for i in $(seq 1 30); do
    if docker compose exec -T client curl -s \
        --socks5-hostname localhost:7000 --proxy-user user:pass \
        --connect-timeout 5 --max-time 10 http://heavy/ 2>/dev/null | grep -q "Welcome to nginx"; then
        echo ""
        echo "--- Tunnel is up ---"
        break
    fi
    if [ "$i" -eq 30 ]; then
        echo ""
        docker compose logs client server
        echo "=== FAIL (tunnel not ready) ==="
        exit 1
    fi
    printf "."
    sleep 1
done

logged() { [[ $(docker compose logs client 2>&1) == *"$1"* ]]; }

# outage SECONDS stops the DNS resolver for that long. The server goes on running, only the DNS path is broken.
outage() {
    echo "--- Stopping the DNS resolver for $1 s ---"
    docker compose kill dns
    sleep "$1"
    docker start "$(docker compose ps -a -q dns)"
}

# recovered waits until a new request works, and then checks a full download.
recovered() {
    echo "--- Waiting for tunnel recovery (up to 30s) ---"
    local start=$SECONDS size
    until docker compose exec -T client curl -s \
        --socks5-hostname localhost:7000 --proxy-user user:pass \
        --connect-timeout 3 --max-time 10 http://heavy/ 2>/dev/null | grep -q "Welcome to nginx"; do
        if [ $((SECONDS - start)) -ge 30 ]; then
            docker compose logs client server
            echo "=== FAIL (no recovery within 30s) ==="
            exit 1
        fi
        sleep 1
    done
    echo "  Recovered after ~$((SECONDS - start))s"
    size=$(docker compose exec -T client curl -s --socks5-hostname localhost:7000 --proxy-user user:pass \
        --max-time 300 -w '%{size_download}' -o /dev/null http://heavy/bigfile 2>&1) || true
    if [ "$size" != 10485760 ]; then
        docker compose logs client server
        echo "=== FAIL (a download of ${size:-0} instead of 10485760 bytes after the recovery) ==="
        exit 1
    fi
}

# The client notices a short outage, but keeps the session.
outage 25
recovered
if ! logged "the session goes on if one comes" || ! logged "goes on: the server answers again" || logged "closed, reconnecting"; then
    docker compose logs client
    echo "=== FAIL (the session has to go on after a short outage) ==="
    exit 1
fi

# After two minutes, the session ends, and the client has to build up everything again.
outage 130
recovered
if ! logged "closed, reconnecting"; then
    docker compose logs client
    echo "=== FAIL (the session has to end after a long outage) ==="
    exit 1
fi
echo "=== PASS ==="
