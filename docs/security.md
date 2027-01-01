# Security

## Encryption and authentication

The tunnel uses the [Noise protocol](https://noiseprotocol.org/noise.html) (`Noise_NK_25519_ChaChaPoly_BLAKE2s`) for end-to-end encryption, independent of DoH/DoT transport encryption. The NK handshake authenticates the server but not the client.

Protocol stack:

```
application data
smux              (stream multiplexing)
Noise             (encryption + authentication)
KCP               (reliable delivery over datagrams)
DNS messages
DoH / DoT / UDP / TCP
```

An observer at the resolver level can see KCP headers but cannot read smux frames or application data.

### Key management

[Step 2](getting-started.md#2-generate-keys) of Getting started saves the keys to files. If one of the files exists and is not empty, both stay as they are. `-force` replaces them. On Windows, a new file gets the permissions of its folder, not those of the one that it replaces: if you restricted those, set them again.

You can also use the keys as text. Other users of the machine can see the private key in the list of processes then, so prefer the files:

```sh
./vaydns-server -gen-key
# privkey 0123456789abcdef...
# pubkey  0000111122223333...

./vaydns-server -udp :5300 -privkey 0123456789abcdef... -domain t.example.com -upstream 127.0.0.1:8000
./vaydns-client -dot dot.example:853 -pubkey 0000111122223333... -domain t.example.com -listen 127.0.0.1:7000
```

If no key is provided, the server generates a temporary keypair on each start.

### Taking access away

The tunnel does not know who its clients are, so it cannot shut out one person. There are two ways:

- **The proxy or SSH behind the server has a login for each person:** delete that login, and end the connections of this person that are still open. The others notice nothing.
- **Otherwise, make a new key,** with `-gen-key -force` and the names of both files, restart the server, and give the new public key to everybody else. Until the restart, the server uses the old key. After it, clients with the old public key cannot connect any more. If they should not even reach the server any more, also change the domain.

## Covertness

DoH/DoT hides tunnel traffic from local network observers — they can see you're connecting to a resolver but not the tunnel destination or contents. An observer can likely infer from traffic volume that a tunnel is being used, but cannot determine the remote endpoint or read the contents. Without DoH/DoT (plaintext UDP or TCP), the tunnel is visible to anyone on the path, including its destination.

Observers between the resolver and the tunnel server (including the resolver itself) can identify the tunnel and its destination, but cannot read the encrypted contents.

An observer watching traffic leaving the tunnel server can see any unencrypted data the server forwards (e.g., to a proxy). To protect this leg, use end-to-end encryption (HTTPS, SSH, etc.) inside the tunnel.

VayDNS does not make you anonymous. Whoever runs the server can see which sites you connect to. And whoever knows the domain and the public key can connect to the program behind the server, so give them only to people who may use it, or let that program ask for a login.
