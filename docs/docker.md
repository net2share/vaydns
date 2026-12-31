# Docker

The image `ghcr.io/net2share/vaydns` has both programs and runs them as user 65532, not as root. From v0.4.0 on, it is for `amd64`, `arm64` and `armv7`; before, only for `amd64`.

```sh
# Keys in a volume, and the public key for the client.
docker run --rm -v vaydns-keys:/keys ghcr.io/net2share/vaydns \
  vaydns-server -gen-key -privkey-file /keys/server.key -pubkey-file /keys/server.pub
docker run --rm -v vaydns-keys:/keys ghcr.io/net2share/vaydns cat /keys/server.pub

# Server, with the upstream on another host or container.
docker run -d --restart unless-stopped -p 53:53/udp -p 53:53/tcp -v vaydns-keys:/keys ghcr.io/net2share/vaydns \
  vaydns-server -udp :53 -privkey-file /keys/server.key -domain t.example.com -upstream proxy.example:8000

# Or in the network of the host, with the upstream on the host.
docker run -d --restart unless-stopped --network host -v vaydns-keys:/keys ghcr.io/net2share/vaydns \
  vaydns-server -udp :53 -privkey-file /keys/server.key -domain t.example.com -upstream 127.0.0.1:8000
```

## Port 53 in a container

Docker's own networks let every user listen on port 53. Elsewhere, such as with `--network host` or in Podman's networks, the programs use the capability `NET_BIND_SERVICE`. So with `--cap-drop ALL`, add `--cap-add NET_BIND_SERVICE` there. `--security-opt no-new-privileges` can turn the capability off: it does in rootless Podman, and in Docker (tried with 29.10) when `--init` or a shell starts the program, though not when the program is the command of the container. Then listen on a port above 1023, such as 5300, and publish it as 53, or with `--network host`, redirect port 53 to it. Rootless Podman cannot listen on port 53 of the host unless the host allows it.

If systemd-resolved runs on the host, `-udp :53` with `--network host` fails with `address already in use`. Then name the address of the host, such as `-udp 203.0.113.2:53`.

## Key files in a container

The user in the container has to be able to read the key files. For a directory of the host: in rootful Docker, either give them to that user (`sudo chown 65532 server.key`), or run the container as their owner with `--user "$(id -u):$(id -g)"`. Neither is right for rootless Podman, where the numbers in the container are others: use `--userns keep-id --user "$(id -u):$(id -g)"` there. The working directory of the container is not writable for the user, so give `-gen-key` a path below `/keys` or another mounted directory.

## Crash reports

Some crash reports have a stack only with `--cap-drop ALL` or `--user 0`.

## Upgrading from an image before v0.3.0

Images before v0.3.0 ran as root, so the keys that they made belong to root, and the server now stops with `permission denied`. Give them to the new user once:

```sh
docker run --rm --user 0 -v vaydns-keys:/keys ghcr.io/net2share/vaydns chown -R 65532:65532 /keys
```

`--user 0` runs the container as root as before, if you need that. An image built `FROM` this one needs `USER 0` before `apk add`, and `USER 65532:65532` again after it.
