# Run the server with systemd

An example of a unit for the server, `/etc/systemd/system/vaydns-server.service`:

```ini
[Unit]
Description=VayDNS server
Wants=network-online.target
After=network-online.target

[Service]
Type=notify
ExecStart=/usr/local/bin/vaydns-server -udp :53 -privkey-file /etc/vaydns/server.key -domain t.example.com -upstream 127.0.0.1:8000
User=vaydns
AmbientCapabilities=CAP_NET_BIND_SERVICE
Restart=always
RestartSec=5
RestartPreventExitStatus=78

[Install]
WantedBy=multi-user.target
```

- **`Type=notify`:** the server says when it is ready, that is, when its ports are open and all files are read. So `systemctl start` waits for that and shows an error if the server does not start. This needs v0.4.1. With an older version, leave the line out, or the start ends with a timeout.
- **The user** has to be there, and must be able to read the key file, for example because it is the owner:

  ```sh
  sudo useradd --system vaydns
  sudo chown vaydns /etc/vaydns/server.key
  ```

  Without the user, systemd says `status=217/USER`.
- If you use `RestrictAddressFamilies`, it needs `AF_UNIX` as well, or the message does not get through.
- `RestartPreventExitStatus=78`: see [Exit codes](#exit-codes).

## Exit codes

Unless a crash or a signal such as `Ctrl+C` ends them, both programs end with one of these:

| Code | Meaning |
|---|---|
| `0` | Stopped by `SIGTERM`, as the first process of a container and on Windows also by `Ctrl+C`, or the output of `-h`, `-v`, `-gen-key` or `-check` is complete |
| `78` | A setting is wrong, and another start does not help until somebody changes it: a flag, a value, or what is in a file, such as a key that is not one |
| `1` | Anything else, which the next start may not have: a file cannot be read, a port is taken, or a name cannot be resolved at the moment |

The message on standard error says what it was. It is at the end, but for an unknown flag, a missing value, a word instead of a number, or an argument too many, it is the first line, and the help text follows. `-gen-key` with an argument, or with a flag for a start such as `-udp`, gives only the help text. With systemd, `RestartPreventExitStatus=78` in the section `[Service]` keeps it from starting a wrongly configured server again and again.

A file that is missing gives `1`, because it may come later, for example with its disk. So with a mistake in the path of the key file, systemd goes on trying. Set a pause for that, such as `RestartSec=5`. Without one, systemd gives up after five quick starts, and the server stays off, also when the file comes later. If a file is on a disk that is mounted late, `RequiresMountsFor=/path/of/the/file` in the section `[Unit]` makes systemd wait for it.

Up to v0.4.0, a wrong setting was `1` as well, and a wrong flag `2`. A script that looks for exactly these has to change. One that only tells `0` from the rest does not.
