package cut

import (
	"net"

	"golang.org/x/sys/unix"
)

// undelivered returns how many bytes the system of the program has not confirmed yet.
func undelivered(conn *net.TCPConn) (n int, ok bool) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, true // closed
	}
	err = raw.Control(func(fd uintptr) { n, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_NWRITE) })
	return n, true
}
