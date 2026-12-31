#!/usr/bin/env bash
# Test: several resolvers — the client uses one over UDP and one over DoT. Each of them is
# killed during a download and comes back later. Both downloads must be complete, over the
# same session.
set -euo pipefail
cd "$(dirname "$0")"

cleanup() { docker compose down -v 2>/dev/null; }
trap cleanup EXIT

fail() {
    docker compose logs client server bind
    echo "=== FAIL ($1) ==="
    exit 1
}

# wait_for WHAT SECONDS COMMAND... waits until the command succeeds.
wait_for() {
    local what=$1 limit=$2 start=$SECONDS
    shift 2
    echo "--- Waiting for $what (up to ${limit}s) ---"
    until "$@" >/dev/null 2>&1; do
        [ $((SECONDS - start)) -lt "$limit" ] || fail "no $what"
        sleep 1
    done
    echo "  after ~$((SECONDS - start))s"
}

in_client() { docker compose exec -T client "$@"; }

# logged COUNT TEXT returns whether the client has logged the text so many times.
logged() { [ "$(docker compose logs client 2>&1 | grep -c "$2")" -ge "$1" ]; }

# logged_in_use is the same after a small download: the client tries a silent resolver only with real
# queries.
logged_in_use() {
    in_client curl -sSf --max-time 20 -r 0-999999 -o /dev/null http://127.0.0.1:7000/bigfile || fail "a small download"
    logged "$@"
}

# download_without RESOLVER TYPE downloads the file, which takes about 10 seconds, and kills the resolver
# meanwhile. When the client has noticed that, the resolver comes back.
download_without() {
    local resolver=$1 type=$2 download
    echo "--- Killing $resolver during a download ---"
    in_client sh -c 'curl -sSf --limit-rate 1M --max-time 120 http://127.0.0.1:7000/bigfile | sha256sum' >"$sums/$resolver" &
    download=$!
    sleep 2
    kill -0 "$download" 2>/dev/null || fail "the download was over before $resolver was killed"
    docker compose kill "$resolver"
    wait "$download" || fail "the download without $resolver"
    [ "$(cut -d ' ' -f 1 "$sums/$resolver")" = "$expected" ] || fail "wrong data without $resolver"
    echo "  the download is complete"
    wait_for "the report about $resolver" 60 logged_in_use 1 "resolver $type .* does not answer"
    docker compose start "$resolver"
    # It is tried again after 1, 2, 4 … seconds.
    wait_for "$resolver in use again" 60 logged_in_use 1 "resolver $type .* answers again"
}

echo "--- Building and starting services ---"
docker compose up -d --build
sums=$(mktemp -d)

wait_for "the tunnel" 60 in_client curl -sSf --max-time 10 http://127.0.0.1:7000/
wait_for "both resolvers" 30 logged 2 'msg="resolver .* works'
expected=$(docker compose exec -T heavy sha256sum /usr/share/nginx/html/bigfile | cut -d ' ' -f 1)

download_without coredns udp
download_without bind dot

if ! logged 1 'session .* ready' || logged 2 'session .* ready' || logged 1 'session .* closed'; then
    fail "the session was lost"
fi
echo "=== PASS ==="
