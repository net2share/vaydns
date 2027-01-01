package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/net2share/vaydns/internal/cut"
)

// How long to wait at most before trying again to connect to a Unix socket that is full.
const maxFullPause = 250 * time.Millisecond

// errFull stands for "resource temporarily unavailable", which nobody would understand.
var errFull = errors.New("too many connections wait for the program behind the socket")

// upstreamConn is a connection to the upstream: a *net.TCPConn or a *net.UnixConn.
type upstreamConn interface {
	net.Conn
	CloseRead() error
	CloseWrite() error
}

// splitUpstream returns the network and the address in the value of -upstream. A Unix socket is
// "unix:" and a path with a slash. Without one, it is a port of the host "unix", as up to v0.3.0. In v0.5, "unix:" always means a socket.
func splitUpstream(upstream string) (network, address string) {
	if path, ok := strings.CutPrefix(upstream, "unix:"); ok && strings.Contains(path, "/") {
		return "unix", path
	}
	return "tcp", upstream
}

// checkSocketPath returns an error if a Unix socket with this path can never work.
func checkSocketPath(path string) error {
	if runtime.GOOS == "windows" {
		return errors.New("Unix sockets do not work on Windows") // programs do not always learn of the end of a connection
	}
	if most := len(syscall.RawSockaddrUnix{}.Path) - 1; len(path) > most {
		return fmt.Errorf("the path has %d bytes, but that of a Unix socket can have at most %d here", len(path), most)
	}
	return nil
}

// warnMissingSocket logs a warning if there is no Unix socket with this path. It may come later.
func warnMissingSocket(path string) {
	info, err := os.Stat(path)
	if err == nil && info.Mode().Type() != fs.ModeSocket {
		err = fmt.Errorf("%s is not a socket", path)
	}
	if err != nil {
		log.Warnf("the upstream cannot be reached yet: %v", err)
	}
}

// dialUpstream connects to the upstream. If too many connections already wait for the program
// behind a Unix socket, Linux does not let the next one wait as well, as with TCP, but refuses it at
// once. So this tries again for as long as a TCP connection may take.
func dialUpstream(ctx context.Context, upstream string) (upstreamConn, error) {
	ctx, cancel := context.WithTimeout(ctx, upstreamDialTimeout)
	defer cancel()
	network, address := splitUpstream(upstream)
	isFull := false
	for pause := 5 * time.Millisecond; ; pause = min(2*pause, maxFullPause) {
		conn, err := new(net.Dialer).DialContext(ctx, network, address)
		switch {
		case err == nil:
			return conn.(upstreamConn), nil
		case network == "unix" && errors.Is(err, syscall.EAGAIN):
			isFull = true
		case isFull && ctx.Err() != nil:
			return nil, errFull
		default:
			return nil, err
		}
		timer := time.NewTimer(pause)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return nil, errFull
		}
	}
}

// watchReader ends the writes to a Unix socket with an error when the program reads no more, also one
// that waits because the socket is full. The function that it returns stops that, and says whether the
// program reads no more. For TCP, the system knows nothing about it.
func watchReader(conn upstreamConn) (stop func() (readsNoMore bool)) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return func() bool { return false }
	}
	stopped := make(chan struct{})
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if cut.ReadsNoMore(unixConn) {
					conn.SetWriteDeadline(time.Now())
				}
			case <-stopped:
				return
			}
		}
	}()
	return func() bool {
		close(stopped)
		return cut.ReadsNoMore(unixConn)
	}
}
