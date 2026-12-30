package cut

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// undelivered returns how many bytes the system of the program has not confirmed yet. It
// keeps those that it has confirmed for the program, also after a reset. For a Unix socket, it is
// 0 only when the program has read everything.
func undelivered(conn syscall.Conn) (n int, ok bool) {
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

// hasEnded returns whether the program behind a Unix socket sends no more, after we have closed our
// direction.
func hasEnded(conn syscall.Conn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return true // closed
	}
	fds := []unix.PollFd{{}}
	err = raw.Control(func(fd uintptr) {
		fds[0].Fd = int32(fd)
		unix.Poll(fds, 0)
	})
	return err != nil || fds[0].Revents&unix.POLLHUP != 0
}

// ReadsNoMore returns whether the program behind a Unix socket has closed its reading side. The system
// does not wake a write that waits then: only the next one fails.
func ReadsNoMore(conn *net.UnixConn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false // closed
	}
	raw.Control(func(fd uintptr) {
		err = unix.Sendto(int(fd), nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL, nil) // without data
	})
	return err == unix.EPIPE
}
