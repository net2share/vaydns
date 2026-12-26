// Package datagram reads from sockets the same way on every system.
package datagram

import (
	"errors"
	"net"
	"syscall"
)

// WSAEMSGSIZE, a number that only Windows uses.
const errTooLong = syscall.Errno(10040)

// ReadFrom is conn.ReadFrom, but drops datagrams that are longer than p. Other
// systems cut such a datagram and return no error. Windows returns an error,
// without the source address, and the socket can be read further.
func ReadFrom(conn net.PacketConn, p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := conn.ReadFrom(p)
		if !errors.Is(err, errTooLong) {
			return n, addr, err
		}
	}
}
