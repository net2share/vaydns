package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// The client listens on a port below 1024 with a capability that it is permitted
// to have, but that is not effective when it starts, as in the container image.
// That is tried in namespaces of its own, which not every system allows, and
// needs a build without cgo.
func TestListenOnLowPort(t *testing.T) {
	const env = "VAYDNS_TEST_LOW_PORT"
	if os.Getenv(env) != "" {
		header := struct{ version, pid uint32 }{version: 0x20080522}
		var data [2]struct{ effective, permitted, inheritable uint32 }
		if _, _, errno := syscall.Syscall(syscall.SYS_CAPGET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data[0])), 0); errno != 0 {
			t.Skip(errno)
		}
		data[0].effective &^= 1 << 10 // cap_net_bind_service
		if _, _, errno := syscall.AllThreadsSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data[0])), 0); errno != 0 {
			t.Skip(errno)
		}
		os.Args = []string{os.Args[0], "-udp", "127.0.0.1:9", "-domain", "t.example.com",
			"-pubkey", strings.Repeat("01", 32), "-listen", ":80"}
		main()
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestListenOnLowPort$", "-test.v")
	cmd.Env = append(os.Environ(), env+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}
	out, err := os.Create(filepath.Join(t.TempDir(), "output"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Skip("no namespaces: ", err)
	}
	ended := make(chan struct{})
	go func() {
		cmd.Wait()
		close(ended)
	}()
	defer func() {
		cmd.Process.Kill()
		<-ended
	}()

	// It logs nothing when it listens, so look at the sockets of its network.
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); {
		for _, table := range []string{"tcp", "tcp6"} {
			sockets, _ := os.ReadFile(fmt.Sprintf("/proc/%d/net/%s", cmd.Process.Pid, table))
			for _, line := range strings.Split(string(sockets), "\n") {
				if f := strings.Fields(line); len(f) > 3 && strings.HasSuffix(f[1], ":0050") && f[3] == "0A" {
					return // listening on port 80
				}
			}
		}
		select {
		case <-ended:
			deadline = time.Now()
		case <-time.After(10 * time.Millisecond):
		}
	}
	p, _ := os.ReadFile(out.Name())
	if strings.Contains(string(p), "--- SKIP") {
		t.Skip(string(p))
	}
	t.Errorf("not listening: %s", p)
}
