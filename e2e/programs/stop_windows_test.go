package programs

import (
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

const suffix = ".exe"

// prepare gives the program a process group of its own, so that stop does not
// reach the test as well.
func prepare(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
}

// stop is Ctrl+Break. The system ignores Ctrl+C for a process group.
func stop(p *os.Process) error {
	return windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(p.Pid))
}
