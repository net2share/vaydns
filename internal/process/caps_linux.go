package process

import (
	"os"
	"runtime/debug"
	"syscall"
	"unsafe"
)

const (
	capVersion3       = 0x20080522
	capNetBindService = 10
)

type capHeader struct {
	version uint32
	pid     int32
}

type capData struct{ effective, permitted, inheritable uint32 }

// capabilities returns those of the calling thread.
func capabilities() (capHeader, [2]capData, syscall.Errno) {
	header := capHeader{version: capVersion3}
	var data [2]capData
	_, _, errno := syscall.Syscall(syscall.SYS_CAPGET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data[0])), 0)
	return header, data, errno
}

// A binary that gets a capability from its file, as in the container image,
// makes the Go runtime treat the process like a set-user-ID one: it takes
// GOTRACEBACK to be "none", whatever the environment says, and a panic shows no
// stack. These programs have nothing to hide in one, so this restores the
// default for panics. A GOTRACEBACK from the environment stays without effect,
// and there is still no stack on SIGQUIT or on a fatal error of the runtime: it
// ends such a process before it looks at the level.
func init() {
	_, data, errno := capabilities()
	if errno == 0 && data[0].permitted&(1<<capNetBindService) != 0 && os.Geteuid() != 0 && os.Getenv("GOTRACEBACK") == "none" {
		debug.SetTraceback("single")
	}
}

// RaiseNetBindService makes the capability to listen on ports below 1024
// effective where the program is permitted to have it but does not yet. That is
// so for a binary with the file capability cap_net_bind_service=p, as in the
// container image. Unlike with =ep, such a binary also starts where the
// capability is not to be had.
func RaiseNetBindService() {
	header, data, errno := capabilities()
	const bit = 1 << capNetBindService
	if errno != 0 || data[0].permitted&bit == 0 || data[0].effective&bit != 0 {
		return
	}
	data[0].effective |= bit
	// Capabilities belong to a thread, so all of them have to do this. That is
	// not possible with cgo; then listening reports the error.
	syscall.AllThreadsSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data[0])), 0)
}
