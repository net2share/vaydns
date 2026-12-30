package main

import (
	"encoding/hex"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
)

// newTunnelTo starts a server for upstream, and returns a client for it.
func newTunnelTo(t *testing.T, upstream string, queueSize int, mode turbotunnel.QueueOverflowMode) *client.Tunnel {
	t.Helper()
	privkey, err := noise.GeneratePrivkey()
	if err != nil {
		t.Fatal(err)
	}
	dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	goRun(t, dnsConn, func() {
		run(privkey, oneDomain(testDomain), upstream, dnsConn, nil, nil, defaultIdleTimeout, defaultKeepAlive, queueSize, 100, mode, turbotunnel.WireConfig{})
	})
	tunnel := newClient(t, dnsConn.LocalAddr().String(), hex.EncodeToString(noise.PubkeyFromPrivkey(privkey)))
	tunnel.TunnelServer.Addr = testDomain
	t.Cleanup(func() { tunnel.Close() })
	return tunnel
}

// Without the upstream, connections end, and the log of the server says why.
func TestUpstreamFails(t *testing.T) {
	defer debug.SetGCPercent(debug.SetGCPercent(-1)) // it would also close a stream that is left over
	hook := recordLog(t, log.WarnLevel)
	tunnel := newTunnelTo(t, "127.0.0.1:0", 100, "") // nobody can listen on port 0
	conn := mustDial(t, tunnel)
	conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("read: %v, expected the end", err)
	}
	waitFor(t, "a message about the upstream", func() bool { return logged(hook, "connect upstream") > 0 })
}

// upstreamNetwork is "tcp" or "unix", for the upstreams of the servers in the tests.
var upstreamNetwork = "tcp"

// overEachNetwork runs test with an upstream behind TCP, and with one behind a Unix socket.
func overEachNetwork(t *testing.T, test func(*testing.T)) {
	for _, network := range []string{"tcp", "unix"} {
		t.Run(network, func(t *testing.T) {
			if network == "unix" && runtime.GOOS == "windows" {
				t.Skip("the server does not use Unix sockets here")
			}
			defer func(saved string) { upstreamNetwork = saved }(upstreamNetwork)
			upstreamNetwork = network
			test(t)
		})
	}
}

// socketConn is a *net.TCPConn or a *net.UnixConn.
type socketConn interface {
	upstreamConn
	SetReadBuffer(int) error
}

// listenUpstream returns a listener for an upstream, and the value of -upstream for it.
func listenUpstream(t *testing.T) (ln net.Listener, upstream string) {
	t.Helper()
	addr := "127.0.0.1:0"
	if upstreamNetwork == "unix" {
		addr = socketPath(t)
	}
	ln, err := net.Listen(upstreamNetwork, addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	if upstreamNetwork == "unix" {
		return ln, "unix:" + addr
	}
	return ln, ln.Addr().String()
}

// socketPath returns a path that is short enough for a Unix socket on every system.
func socketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "s")
}

func TestSplitUpstream(t *testing.T) {
	for upstream, expected := range map[string][2]string{
		"127.0.0.1:8000":  {"tcp", "127.0.0.1:8000"},
		"[::1]:8000":      {"tcp", "[::1]:8000"},
		"unix:8000":       {"tcp", "unix:8000"}, // a host in a network of containers, for example
		"unix:http":       {"tcp", "unix:http"},
		"unix:/run/a b:1": {"unix", "/run/a b:1"},
		"unix:./s":        {"unix", "./s"},
		"/run/s":          {"tcp", "/run/s"},
	} {
		if network, address := splitUpstream(upstream); network != expected[0] || address != expected[1] {
			t.Errorf("%s: %s, %s", upstream, network, address)
		}
	}
}

// The server starts without the socket, but says so. It does not start if the socket can never work.
func TestSocketAtStart(t *testing.T) {
	const started, missing = "effective MTU", "the upstream cannot be reached yet: "
	type test struct {
		upstream string
		expected string
		starts   bool
	}
	var tests []test // without a host "unix", which is looked up; see TestSplitUpstream
	if runtime.GOOS == "windows" {
		tests = append(tests, test{"unix:/s", "Unix sockets do not work on Windows", false})
	} else {
		path := socketPath(t)
		file := path + "file"
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("unix", path+"used")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		tests = append(tests,
			test{"unix:" + path + "used", started, true},
			test{"unix:" + path, missing + "stat " + path + ": ", true},
			test{"unix:" + file, missing + file + " is not a socket", true},
			test{"unix:/" + strings.Repeat("a", 200), "the path has 201 bytes, but that of a Unix socket can have at most ", false})
	}
	for _, test := range tests {
		output := runServerProgram(t, started, "-upstream "+test.upstream)
		if !strings.Contains(output, test.expected) || strings.Contains(output, started) != test.starts ||
			strings.Contains(output, missing) != strings.Contains(test.expected, missing) {
			t.Errorf("%s: expected %q, got:\n%s", test.upstream, test.expected, output)
		}
	}
}

// The socket can appear after the start of the server, and go away and come back. Only the streams
// that are opened meanwhile fail.
func TestSocketComesAndGoes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the server does not use Unix sockets here")
	}
	path := socketPath(t)
	hook := recordLog(t, log.WarnLevel)
	tunnel := newTunnelTo(t, "unix:"+path, 100, "")
	listen := func() net.Listener {
		t.Helper()
		ln, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func() { defer conn.Close(); io.Copy(conn, conn) }()
			}
		}()
		return ln
	}
	fails := func(reason string) {
		t.Helper()
		hook.Reset()
		conn := mustDial(t, tunnel)
		conn.SetReadDeadline(time.Now().Add(40 * time.Second))
		if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
			t.Errorf("read: %v, expected the end", err)
		}
		waitFor(t, "a message about the upstream", func() bool { return logged(hook, "connect upstream: dial unix "+path) > 0 })
		if logged(hook, reason) == 0 {
			t.Errorf("the log does not say %q", reason)
		}
	}
	works := func() net.Conn {
		t.Helper()
		conn := mustDial(t, tunnel)
		if err := echo(conn); err != nil {
			t.Fatal(err)
		}
		return conn
	}

	fails("no such file or directory")
	ln := listen()
	first := works()
	if os.Geteuid() != 0 { // root can use every socket
		if err := os.Chmod(path, 0); err != nil {
			t.Fatal(err)
		}
		fails("permission denied")
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close()
	if os.Geteuid() == 0 || os.Chmod(path, 0o700) == nil {
		fails("connection refused")
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	fails("no such file or directory")
	defer listen().Close()
	works()
	if err := echo(first); err != nil {
		t.Errorf("a connection from before: %v", err)
	}
}
