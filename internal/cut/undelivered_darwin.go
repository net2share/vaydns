package cut

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// undelivered returns how many bytes the system of the program has not confirmed yet.
func undelivered(conn syscall.Conn) (n int, ok bool) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, true // closed
	}
	err = raw.Control(func(fd uintptr) { n, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_NWRITE) })
	return n, true
}

// hasEnded would return whether the program sends no more.
func hasEnded(syscall.Conn) bool { return false }

// ReadsNoMore would return whether the program behind a Unix socket has closed its reading side.
func ReadsNoMore(*net.UnixConn) bool { return false }
