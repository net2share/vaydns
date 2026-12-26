//go:build unix

package main

import (
	"bufio"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestStop(t *testing.T) {
	for _, s := range []os.Signal{os.Interrupt, syscall.SIGTERM} {
		cmd := exec.Command(os.Args[0], "-udp", "127.0.0.1:9", "-domain", "t.example.com",
			"-pubkey", strings.Repeat("01", 32), "-listen", "127.0.0.1:0")
		cmd.Env = append(os.Environ(), runClient+"=1")
		stderr, err := cmd.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		timer := time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() })
		lines := bufio.NewScanner(stderr)
		for lines.Scan() && !strings.Contains(lines.Text(), "transport config") {
		}
		if err := cmd.Process.Signal(s); err != nil {
			t.Fatal(err)
		}
		for lines.Scan() {
		}
		// SIGINT ends a program that is not PID 1 as a signal does.
		err = cmd.Wait()
		status := cmd.ProcessState.Sys().(syscall.WaitStatus)
		if s == syscall.SIGTERM && err != nil || s == os.Interrupt && !(status.Signaled() && status.Signal() == syscall.SIGINT) {
			t.Errorf("%v: %v", s, err)
		}
		timer.Stop()
	}
}

func TestUnreadablePubkey(t *testing.T) {
	_, err := os.Open("/etc/shadow")
	if os.Geteuid() == 0 || !os.IsPermission(err) {
		t.Skip("there is no file of another user that cannot be read")
	}
	cmd := exec.Command(os.Args[0], "-udp", "127.0.0.1:9", "-domain", "t.example.com",
		"-pubkey-file", "/etc/shadow", "-listen", "127.0.0.1:0")
	cmd.Env = append(os.Environ(), runClient+"=1")
	out, _ := cmd.CombinedOutput()
	if !strings.Contains(string(out), "/etc/shadow belongs to user ") {
		t.Errorf("got %s", out)
	}
}
