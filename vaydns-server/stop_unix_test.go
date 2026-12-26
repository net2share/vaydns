//go:build unix

package main

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/net2share/vaydns/internal/process"
)

func TestStop(t *testing.T) {
	for _, s := range []os.Signal{os.Interrupt, syscall.SIGTERM} {
		cmd := exec.Command(os.Args[0], "-udp", "127.0.0.1:0", "-domain", "t.example.com",
			"-privkey", strings.Repeat("01", 32), "-upstream", "127.0.0.1:9")
		cmd.Env = append(os.Environ(), runServer+"=1")
		stderr, err := cmd.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		timer := time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() })
		lines := bufio.NewScanner(stderr)
		for lines.Scan() && !strings.Contains(lines.Text(), "effective MTU") {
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

func TestAccessHint(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may read everything")
	}
	run := func(args ...string) string {
		cmd := exec.Command(os.Args[0], args...)
		cmd.Env = append(os.Environ(), runServer+"=1")
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	// A file of another user that others cannot read. It is root, which a user
	// namespace may show under another number.
	owner := func(name string) string {
		info, err := os.Stat(name)
		if err != nil {
			t.Skip(err)
		}
		return fmt.Sprintf("%s belongs to user %d", name, info.Sys().(*syscall.Stat_t).Uid)
	}
	if _, err := os.Open("/etc/shadow"); os.IsPermission(err) {
		out := run("-udp", "127.0.0.1:0", "-domain", "t.example.com", "-upstream", "127.0.0.1:9", "-privkey-file", "/etc/shadow")
		if !strings.Contains(out, owner("/etc/shadow")) || !strings.Contains(out, "chown ") {
			t.Errorf("reading a file: %s", out)
		}
	}
	// As if a file could not be made there.
	hint := process.AccessHint(&fs.PathError{Op: "open", Path: "/etc/vaydns-test.key", Err: syscall.EACCES})
	if !strings.Contains(hint, "the directory "+owner("/etc")) || strings.Contains(hint, "chown") {
		t.Errorf("making a file: %q", hint)
	}

	// A file of one's own has other reasons.
	name := filepath.Join(t.TempDir(), "server.key")
	if err := os.WriteFile(name, []byte("key\n"), 0); err != nil { // not even for its owner
		t.Fatal(err)
	}
	_, err := os.Open(name)
	if hint := process.AccessHint(err); err == nil || hint != "" {
		t.Errorf("own file: %v, %q", err, hint)
	}
	if hint := process.AccessHint(os.ErrNotExist); hint != "" {
		t.Errorf("got %q", hint)
	}
}
