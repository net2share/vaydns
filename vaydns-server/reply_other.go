//go:build !unix

package main

import (
	"net"
	"syscall"
)

// readReply waits for a packet on conn, whose raw connection is raw, and
// returns it in a buffer that the caller gives back to replyBuffers. The
// buffer is taken only once there is something to read.
func readReply(conn net.PacketConn, raw syscall.RawConn) (*replyBuffer, int, error) {
	// On Windows, returning false waits until a packet can be read, and
	// leaves it there.
	waited := false
	err := raw.Read(func(uintptr) bool {
		ready := waited
		waited = true
		return ready
	})
	if err != nil {
		return nil, 0, err
	}
	buf := replyBuffers.Get().(*replyBuffer)
	n, _, err := conn.ReadFrom(buf[:])
	if err != nil {
		replyBuffers.Put(buf)
		return nil, 0, err
	}
	return buf, n, nil
}
