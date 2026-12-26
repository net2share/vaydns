package main

import (
	"bufio"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// The server listens on a port below 1024 with a capability that it is permitted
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
		os.Args = []string{os.Args[0], "-udp", ":53", "-domain", "t.example.com",
			"-privkey", strings.Repeat("01", 32), "-upstream", "127.0.0.1:9"}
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
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Skip("no namespaces: ", err)
	}
	timer := time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() })
	defer timer.Stop()
	defer cmd.Wait()
	defer cmd.Process.Kill()

	var out string
	for lines := bufio.NewScanner(output); lines.Scan(); {
		line := lines.Text()
		out += line + "\n"
		if strings.Contains(line, "--- SKIP") {
			t.Skip(out)
		}
		if strings.Contains(line, "effective MTU") {
			return // listening
		}
	}
	t.Errorf("not listening: %s", out)
}
