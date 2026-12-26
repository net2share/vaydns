package process

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

// asPID1 starts the program in a process namespace of its own, which not every
// system allows.
func asPID1() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWPID,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}
}

func TestExitOnSignalAsPID1(t *testing.T) {
	probe := exec.Command("/bin/true")
	probe.SysProcAttr = asPID1()
	if err := probe.Run(); err != nil {
		t.Skip("no namespaces: ", err)
	}
	for _, s := range []os.Signal{os.Interrupt, syscall.SIGTERM} {
		state, logged := signalled(t, "plain", asPID1(), s)
		if state.ExitCode() != 0 || !strings.Contains(logged, "stopping: "+s.String()) {
			t.Errorf("%v: %v, %s", s, state, logged)
		}
	}
	// An ignored SIGINT stays ignored.
	state, logged := signalled(t, "ignore-int", asPID1(), os.Interrupt, syscall.SIGTERM)
	if state.ExitCode() != 0 || !strings.Contains(logged, "stopping: terminated") {
		t.Errorf("ignored: %v, %s", state, logged)
	}
}
