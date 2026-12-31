# Exit codes

Unless a crash or a signal such as `Ctrl+C` ends them, both programs end with one of these:

| Code | Meaning |
|---|---|
| `0` | Stopped by `SIGTERM`, as the first process of a container and on Windows also by `Ctrl+C`, or the output of `-h`, `-v` or `-gen-key` is complete |
| `78` | A setting is wrong, and another start does not help until somebody changes it: a flag, a value, or what is in a file, such as a key that is not one |
| `1` | Anything else, which the next start may not have: a file cannot be read, a port is taken, or a name cannot be resolved at the moment |

The message on standard error says what it was. It is at the end, but for an unknown flag, a missing value, a word instead of a number, or an argument too many, it is the first line, and the help text follows. `-gen-key` with an argument, or with a flag for a start such as `-udp`, gives only the help text. With systemd, `RestartPreventExitStatus=78` in the section `[Service]` keeps it from starting a wrongly configured server again and again.

A file that is missing gives `1`, because it may come later, for example with its disk. So with a mistake in the path of the key file, systemd goes on trying. Set a pause for that, such as `RestartSec=5`. Without one, systemd gives up after five quick starts, and the server stays off, also when the file comes later. If a file is on a disk that is mounted late, `RequiresMountsFor=/path/of/the/file` in the section `[Unit]` makes systemd wait for it.

Up to v0.4.0, a wrong setting was `1` as well, and a wrong flag `2`. A script that looks for exactly these has to change. One that only tells `0` from the rest does not.
