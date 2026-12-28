//go:build unix

package programs

import (
	"os"
	"os/exec"
	"syscall"
)

const suffix = ""

func prepare(*exec.Cmd) {}

func stop(p *os.Process) error { return p.Signal(syscall.SIGTERM) }
