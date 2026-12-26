//go:build unix

package process

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
)

// With this environment variable, the test program waits for a signal.
const waitFor = "VAYDNS_TEST_SIGNAL"

type stuck struct{}

func (stuck) Write([]byte) (int, error) { select {} }

func TestMain(m *testing.M) {
	mode := os.Getenv(waitFor)
	if mode == "" {
		os.Exit(m.Run())
	}
	switch mode {
	case "ignore-int":
		signal.Ignore(os.Interrupt)
	case "stuck-log":
		log.SetOutput(stuck{})
	}
	ExitOnSignal()
	fmt.Println("ready")
	time.Sleep(time.Minute)
	os.Exit(3)
}

// signalled sends the signals to a program that waits in this mode, and returns
// how it ended and what it wrote.
func signalled(t *testing.T, mode string, attr *syscall.SysProcAttr, signals ...os.Signal) (*os.ProcessState, string) {
	t.Helper()
	cmd := exec.Command(os.Args[0])
	cmd.SysProcAttr = attr
	cmd.Env = append(os.Environ(), waitFor+"="+mode)
	var logged bytes.Buffer
	cmd.Stderr = &logged
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	timer := time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() })
	defer timer.Stop()
	if line, err := bufio.NewReader(stdout).ReadString('\n'); line != "ready\n" {
		t.Fatalf("got %q, %v", line, err)
	}
	for _, s := range signals {
		if err := cmd.Process.Signal(s); err != nil {
			t.Fatal(err)
		}
	}
	cmd.Wait()
	return cmd.ProcessState, logged.String()
}

// signalOf returns the signal that ended the program, or -1.
func signalOf(state *os.ProcessState) syscall.Signal {
	if status := state.Sys().(syscall.WaitStatus); status.Signaled() {
		return status.Signal()
	}
	return -1
}

func TestExitOnSignal(t *testing.T) {
	state, logged := signalled(t, "plain", nil, syscall.SIGTERM)
	if state.ExitCode() != 0 || !strings.Contains(logged, "stopping: terminated") {
		t.Errorf("SIGTERM: %v, %s", state, logged)
	}
	// As long as it is not PID 1, SIGINT ends it.
	if state, _ := signalled(t, "plain", nil, os.Interrupt); signalOf(state) != syscall.SIGINT {
		t.Errorf("SIGINT: %v", state)
	}
}

func TestExitDespiteStuckLog(t *testing.T) {
	if state, _ := signalled(t, "stuck-log", nil, syscall.SIGTERM); state.ExitCode() != 0 {
		t.Errorf("got %v", state)
	}
}
