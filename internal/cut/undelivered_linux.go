package cut

import (
	"net"

	"golang.org/x/sys/unix"
)

// undelivered returns how many bytes the system of the program has not confirmed yet. It
// keeps those that it has confirmed for the program, also after a reset.
func undelivered(conn *net.TCPConn) (n int, ok bool) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, true // closed
	}
	err = raw.Control(func(fd uintptr) {
		if info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil && info.State == unix.BPF_TCP_CLOSE {
			return // the program is gone
		}
		n, _ = unix.IoctlGetInt(int(fd), unix.TIOCOUTQ)
	})
	return n, true
}
