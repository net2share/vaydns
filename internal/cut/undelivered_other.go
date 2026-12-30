//go:build !linux && !darwin

package cut

import (
	"net"
	"syscall"
)

// undelivered would return how many bytes the program has not got yet. On Windows, a reset
// also discards what its system has confirmed, so that would not be enough there.
func undelivered(syscall.Conn) (n int, ok bool) { return 0, false }

// hasEnded would return whether the program sends no more.
func hasEnded(syscall.Conn) bool { return false }

// ReadsNoMore would return whether the program behind a Unix socket has closed its reading side.
func ReadsNoMore(*net.UnixConn) bool { return false }
