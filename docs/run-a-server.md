# Run a server

For a server that runs all the time, use [DNSTM](https://github.com/net2share/dnstm#readme), our tool for tunnel servers. It installs `vaydns-server` on a Linux server, and sets up everything around it: the keys, a proxy, a systemd service that starts again by itself, and the firewall rules for port 53.

## With DNSTM

It needs Linux with systemd, root access, and a domain with the records of the [DNS zone](dns-setup.md#dns-zone). Of that page, you need only this part: DNSTM opens port 53 itself. If your hosting provider has a firewall of its own, open port 53 there for UDP and TCP.

1. Install it on the server. It asks once whether to go on; answer with `y`.

   ```sh
   curl -sSL https://raw.githubusercontent.com/net2share/dnstm/main/install.sh |
     sudo bash
   ```

2. Add a VayDNS tunnel with the built-in SOCKS5 proxy. `my-tunnel` is a name of your choice.

   ```sh
   sudo dnstm tunnel add -t my-tunnel --transport vaydns \
     --backend socks --domain t.example.com
   ```

   `sudo dnstm` opens a menu that does the same: Tunnels → Add.

3. Show the link with everything that a client needs. The public key is behind `pubkey=`, and the login of the proxy behind `user=` and `password=`. The password ends before the `#`; the name of the tunnel follows. Give this only to people who may use the tunnel.

   ```sh
   sudo dnstm tunnel share -t my-tunnel --readable
   ```

4. On your computer, start the [client](getting-started.md#4-run-the-client), with the public key after `-pubkey`:

   ```sh
   ./vaydns-client -udp 8.8.8.8:53 -pubkey PUBLIC_KEY \
     -domain t.example.com -listen 127.0.0.1:7000
   ```

   With `-udp`, your network can see the domain of the tunnel. `-doh` and `-dot` hide it, see [Transport](client-flags.md#transport).

5. Test it, with the login of the proxy:

   ```sh
   curl --proxy socks5h://USER:PASSWORD@127.0.0.1:7000/ \
     https://wtfismyip.com/text
   ```

The [documentation of DNSTM](https://github.com/net2share/dnstm#readme) says how to run several tunnels at once, look at the logs, and update. For fast uploads from a server on a restricted network, it has [reverse tunnels](https://net2share.com/dnstm/reverse/). They might also help if that server cannot reach any DNS resolver.

## Browsing

Chrome and Firefox cannot log in to a SOCKS5 proxy, so they cannot use the proxy of the steps above. There are two ways:

**With an SSH user.** We suggest this one, because it keeps a login.

1. Open `sudo dnstm ssh-users` on the server. The first time, choose "Configure sshd hardening". It changes sshd for all logins of the server, also yours: for example at most three attempts, and no agent or X11 forwarding. Keep your session open until a new login works. Then choose "Create tunnel user". Use a long random password: sshd does not slow down wrong passwords that come through the tunnel.
2. Send the tunnel to SSH. A new one gets `--backend ssh` instead of `--backend socks` in step 2 above. In an existing one, change `"backend": "socks"` to `"backend": "ssh"` as in [Change settings with DNSTM](#change-settings-with-dnstm). The key stays the same.
3. The link for clients now needs the login of the user. This asks for the password:

   ```sh
   sudo dnstm tunnel share -t my-tunnel --readable \
     --user USER --password-stdin
   ```

4. On your computer, start the client as in step 4 of the setup above, and in a second terminal:

   ```sh
   ssh -N -D 127.0.0.1:1080 -o HostKeyAlias=t.example.com \
     -p 7000 USER@127.0.0.1
   ```

   It prints nothing and keeps running. Without `-N` it ends at once, because these users have no shell.
5. In the browser, set the SOCKS5 proxy to `127.0.0.1`, port `1080`.

These users can connect to everything that the server can reach, also to services on its `127.0.0.1` and in its private network.

**Without a login for the proxy.** This is simpler, but less safe: everyone who can use a tunnel to this proxy then gets to the internet through your server. Do it only if that is all right.

```sh
sudo dnstm backend auth -t socks --disable
```

In the browser, set the SOCKS5 proxy to the address after `-listen`, here `127.0.0.1`, port `7000`.

## Change settings with DNSTM

Where these pages name a flag of the server, such as `-mtu` or `-idle-timeout`, use the setting of DNSTM. For a new tunnel, `tunnel add` has flags with two dashes, such as `--mtu` and `--idle-timeout`. For an existing one:

1. Write the configuration to a file. Make a new one each time: loading an old one removes the tunnels that you have added since, with their keys.

   ```sh
   sudo dnstm config export -o c.json
   ```

2. Change, add or remove values in the part `vaydns` of your tunnel, for example `"mtu": 512`. The names are in the [configuration](https://net2share.com/dnstm/configuration/#vaydns) of DNSTM.
3. Load it. This restarts the tunnels.

   ```sh
   sudo dnstm config load c.json
   ```

Then delete the file, because it contains passwords. Do not change the systemd unit: DNSTM writes it again. The log of the server is in `sudo dnstm tunnel logs -t my-tunnel`.

To give a tunnel more than one domain, see [Several domains](dns-setup.md#several-domains). DNSTM has no setting for a Unix socket as the upstream, and for an `-mtu` below 512 or above 1400.

## Move a server to DNSTM

The key and the domain can stay, so your users keep their public key. They are cut off from step 1 until step 4, so do not do this over the tunnel itself.

1. Stop `vaydns-server` and its service, and keep them from starting again. If the program is `/usr/local/bin/vaydns-server`, rename it, or DNSTM goes on using this version.
2. Take away the [rules that redirect port 53](dns-setup.md#port-53), also where you have saved them: the same commands with `-D` instead of `-I`. With these rules, no query would reach DNSTM.
3. Install DNSTM, as in step 1 of the setup at the beginning of this page.
4. Give your key to the new tunnel before you add it. The file must have the name `server.key` there, or DNSTM makes a new key:

   ```sh
   sudo mkdir -p /etc/dnstm/tunnels/my-tunnel
   sudo cp YOUR_KEY_FILE /etc/dnstm/tunnels/my-tunnel/server.key
   sudo dnstm tunnel add -t my-tunnel --transport vaydns \
     --backend socks --domain t.example.com
   ```

5. Compare the public key: `sudo dnstm tunnel status -t my-tunnel`.

If you had set `-idle-timeout`, `-keepalive`, `-clientid-size`, `-dnstt-compat`, `-mtu` or `-fallback`, give `tunnel add` the same values. Leave out `-queue-size`, `-kcp-window-size` and `-queue-overflow`: they are [deprecated](upgrading.md#moving-to-v05), and the defaults are best. Leave out `-record-type` if DNSTM refuses it: from v0.4.0 on, the server answers every type without it. With `--backend socks`, the clients need the login of the new proxy. To keep your own proxy instead, for example on port 8000, add it first and use `--backend my-proxy`:

```sh
sudo dnstm backend add -t my-proxy --type custom --address 127.0.0.1:8000
```

## Without DNSTM

Set up the server by hand if DNSTM does not fit, for example without systemd or on another system than Linux: [Getting started](getting-started.md) goes through the steps. For containers, there is an [image](docker.md).

If you write a systemd unit of your own, these settings belong to `vaydns-server`:

- **`Type=notify`,** from v0.4.1 on: `systemctl start` waits until the ports are open and all files are read. With an older version, leave it out, or the start ends with a timeout. With `RestrictAddressFamilies`, allow `AF_UNIX` as well.
- **`Restart=always` with `RestartSec=5`,** and `RestartPreventExitStatus=78` from v0.4.1 on: it starts again after a fault, but not with wrong settings, see [Exit codes](server-flags.md#exit-codes).
- **`User=` with a user of its own,** who must be able to read the key file, and `AmbientCapabilities=CAP_NET_BIND_SERVICE` if it listens on port 53.
