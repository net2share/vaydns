package process

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// The test changes its capabilities, in a user namespace where it has them all,
// which not every system allows. It needs a build without cgo.
func TestRaiseNetBindService(t *testing.T) {
	const env = "VAYDNS_TEST_CAPS"
	if os.Getenv(env) != "" {
		testRaise(t)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestRaiseNetBindService$", "-test.v")
	cmd.Env = append(os.Environ(), env+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState == nil || strings.Contains(string(out), "--- SKIP") {
		t.Skipf("cannot be tried here: %v %s", err, out)
	}
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

func testRaise(t *testing.T) {
	const bit = 1 << capNetBindService
	header := capHeader{version: capVersion3}
	get := func() (data [2]capData) {
		if _, _, errno := syscall.Syscall(syscall.SYS_CAPGET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data[0])), 0); errno != 0 {
			t.Skip(errno)
		}
		return data
	}
	set := func(data [2]capData) {
		if _, _, errno := syscall.AllThreadsSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data[0])), 0); errno != 0 {
			t.Skip(errno) // with cgo
		}
	}
	data := get()
	data[0].effective &^= bit
	set(data)

	// Threads that exist before, each held by a goroutine.
	const threads = 10
	raise := make(chan struct{})
	effective := make(chan uint32)
	ready := make(chan struct{})
	for range threads {
		go func() {
			runtime.LockOSThread()
			ready <- struct{}{}
			<-raise
			effective <- get()[0].effective & bit
		}()
		<-ready
	}
	RaiseNetBindService()
	close(raise)
	for range threads {
		if <-effective == 0 {
			t.Error("not effective on every thread")
		}
	}

	// Where it is not permitted, nothing changes.
	data = get()
	data[0].effective &^= bit
	data[0].permitted &^= bit
	set(data)
	RaiseNetBindService()
	if get()[0].effective&bit != 0 {
		t.Error("effective without permission")
	}
}
