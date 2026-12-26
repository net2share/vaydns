package process

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A program with a capability from its file shows the stack of a panic. Only
// root can give a file such a capability.
func TestTracebackWithFileCapability(t *testing.T) {
	const env = "VAYDNS_TEST_PANIC"
	if os.Getenv(env) != "" {
		if _, data, _ := capabilities(); data[0].permitted&(1<<capNetBindService) == 0 {
			fmt.Println("no capability")
			return
		}
		panic("as asked")
	}
	if os.Geteuid() != 0 {
		t.Skip("only root can try this")
	}
	// Another user has to get there. Only the directory made here is opened to
	// them: what is above it stays as it is.
	dir, err := os.MkdirTemp("", "vaydns-test")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	program, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, "program")
	if err := os.WriteFile(name, program, 0755); err != nil {
		t.Fatal(err)
	}
	// cap_net_bind_service=p, as the kernel stores it.
	capability := []byte{0, 0, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	if err := syscall.Setxattr(name, "security.capability", capability, 0); err != nil {
		t.Skip("cannot set a capability: ", err)
	}
	cmd := exec.Command(name, "-test.run=^TestTracebackWithFileCapability$")
	cmd.Env = append(os.Environ(), env+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65532, Gid: 65532}}
	out, err := cmd.CombinedOutput()
	// A directory above that is closed to that user, or a user namespace
	// without them.
	if errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EINVAL) {
		t.Skip("cannot run as another user here: ", err)
	}
	if strings.Contains(string(out), "no capability") {
		t.Skip("the file system takes no capabilities (nosuid)")
	}
	if err == nil || !strings.Contains(string(out), "goroutine ") || !strings.Contains(string(out), "traceback_linux_test.go") {
		t.Errorf("no stack: %v, %s", err, out)
	}
}
