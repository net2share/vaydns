//go:build unix

package main

import (
	"net"
	"os"
	"syscall"
)

// readReply waits for a packet on conn, whose raw connection is raw, and
// returns it in a buffer that the caller gives back to replyBuffers. The
// buffer is taken only once there is something to read.
func readReply(_ net.PacketConn, raw syscall.RawConn) (buf *replyBuffer, n int, err error) {
	var readErr error
	err = raw.Read(func(fd uintptr) bool {
		buf = replyBuffers.Get().(*replyBuffer)
		for {
			n, readErr = syscall.Read(int(fd), buf[:])
			if readErr != syscall.EINTR {
				break
			}
		}
		if readErr == syscall.EAGAIN {
			replyBuffers.Put(buf)
			return false // wait
		}
		return true
	})
	if err == nil && readErr != nil {
		replyBuffers.Put(buf)
		err = os.NewSyscallError("read", readErr)
	}
	if err != nil {
		return nil, 0, err
	}
	return buf, n, nil
}
