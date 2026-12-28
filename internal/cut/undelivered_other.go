//go:build !linux && !darwin

package cut

import "net"

// undelivered would return how many bytes the program has not got yet. On Windows, a reset
// also discards what its system has confirmed, so that would not be enough there.
func undelivered(*net.TCPConn) (n int, ok bool) { return 0, false }
