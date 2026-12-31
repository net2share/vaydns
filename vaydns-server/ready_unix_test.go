//go:build unix

package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// systemd learns when the server is ready, not before both ports are open, and when it stops. It is not told anything if the server does
// not start, and the server works without systemd as well.
func TestReady(t *testing.T) {
	dir, err := os.MkdirTemp("", "") // the path of a socket must be short
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "notify")
	names := []string{path}
	if runtime.GOOS == "linux" {
		names = append(names, fmt.Sprintf("@vaydns-test-%d", os.Getpid()))
	}
	start := func(t *testing.T, name string, args ...string) (*exec.Cmd, string) {
		t.Helper()
		addr := "127.0.0.1:" + freePort(t)
		cmd := exec.Command(os.Args[0], append([]string{"-udp", addr, "-domain", "t.example.com", "-privkey", strings.Repeat("01", 32),
			"-upstream", "127.0.0.1:9"}, args...)...)
		cmd.Env = append(os.Environ(), runServer+"=1", "GORACE=atexit_sleep_ms=0") // the race detector would add a second to each end
		if name != "" {
			cmd.Env = append(cmd.Env, "NOTIFY_SOCKET="+name)
		}
		cmd.Stderr = new(lockedBuffer)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		timer := time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() })
		t.Cleanup(func() { timer.Stop(); cmd.Process.Kill(); cmd.Wait() })
		return cmd, addr
	}
	isOpen := func(addr string) bool { // for TCP, which is opened after UDP
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	}
	for _, name := range names {
		t.Run(name[:1], func(t *testing.T) {
			systemd, err := net.ListenPacket("unixgram", name)
			if err != nil {
				t.Fatal(err)
			}
			defer systemd.Close()
			systemd.SetDeadline(time.Now().Add(20 * time.Second))
			next := func() string {
				buf := make([]byte, 100)
				n, _, err := systemd.ReadFrom(buf)
				if err != nil {
					return err.Error()
				}
				return string(buf[:n])
			}
			cmd, addr := start(t, name)
			if got := next(); got != "READY=1" || !isOpen(addr) {
				t.Errorf("the first message is %q, the port is open: %v", got, isOpen(addr))
			}
			cmd.Process.Signal(syscall.SIGTERM)
			if got := next(); got != "STOPPING=1" {
				t.Errorf("at the end: %q", got)
			}
			if err := cmd.Wait(); err != nil {
				t.Error(err)
			}

			// The next one does not start.
			cmd, _ = start(t, name, "-mtu", "1")
			if err := cmd.Wait(); err == nil {
				t.Error("the server ends without an error")
			}
			systemd.SetDeadline(time.Now().Add(100 * time.Millisecond))
			if got := next(); !strings.Contains(got, "timeout") {
				t.Errorf("a server that does not start says %q", got)
			}
		})
	}
	if runtime.GOOS == "linux" { // elsewhere, a full socket is an error at once
		t.Run("full socket", func(t *testing.T) { testFullNotifySocket(t, path+"-full", start) })
	}
	for name, socket := range map[string]string{"without systemd": "", "nobody is there": path + "-missing", "wrong name": "vsock:2:1"} {
		t.Run(name, func(t *testing.T) {
			cmd, addr := start(t, socket)
			waitFor(t, "the port", func() bool { return isOpen(addr) })
			if socket != "" { // systemd will end the server, and the log has to say why
				waitFor(t, "a warning", func() bool {
					return strings.Contains(cmd.Stderr.(*lockedBuffer).String(), "level=warning msg=\"cannot tell systemd that the program is ready")
				})
			}
			cmd.Process.Signal(syscall.SIGTERM)
			if err := cmd.Wait(); err != nil {
				t.Error(err)
			}
		})
	}
}

// lockedBuffer can be read while a program writes to it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// When systemd has much to do, nothing fits into its socket. The server works meanwhile, says it later, and does not end more slowly.
func testFullNotifySocket(t *testing.T, name string, start func(t *testing.T, name string, args ...string) (*exec.Cmd, string)) {
	systemd, err := net.ListenPacket("unixgram", name)
	if err != nil {
		t.Fatal(err)
	}
	defer systemd.Close()
	fill := func() {
		conn, err := net.Dial("unixgram", name)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		for err == nil {
			conn.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
			_, err = conn.Write([]byte("STATUS=of another service"))
		}
	}
	fill()
	cmd, addr := start(t, name)
	query, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer query.Close()
	const question = "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01t\x07example\x03com\x00\x00\x02\x00\x01"
	for began, answered := time.Now(), false; !answered; {
		if time.Since(began) > 15*time.Second { // it would try for 30 seconds to tell systemd
			t.Fatal("the server does not answer")
		}
		query.Write([]byte(question))
		query.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		_, err := query.Read(make([]byte, 2000))
		answered = err == nil
		if errors.Is(err, syscall.ECONNREFUSED) { // it is not there yet
			time.Sleep(10 * time.Millisecond)
		}
	}
	time.Sleep(200 * time.Millisecond) // the server has to go on trying
	// As soon as there is room, systemd gets it.
	systemd.SetReadDeadline(time.Now().Add(20 * time.Second))
	for buf := make([]byte, 100); ; {
		n, _, err := systemd.ReadFrom(buf)
		if err != nil {
			t.Fatalf("READY=1 has not come: %v", err)
		}
		if string(buf[:n]) == "READY=1" {
			break
		}
	}

	// The fastest of some ends, because the computer can be busy.
	fastest := time.Minute
	for range 4 {
		fill()
		began := time.Now()
		cmd.Process.Signal(syscall.SIGTERM)
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
		fastest = min(fastest, time.Since(began))
		if fastest < 800*time.Millisecond {
			return
		}
		cmd, addr = start(t, name)
		waitFor(t, "the port", func() bool { conn, err := net.Dial("tcp", addr); return err == nil && conn.Close() == nil })
	}
	t.Errorf("the end takes %v", fastest)
}
