// Package process has what the client and the server program share.
package process

import (
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"
)

// ExitOnSignal ends the program with status 0 on SIGTERM, and on SIGINT where it
// is PID 1, as in a container: the status would be 130 otherwise. Elsewhere,
// SIGINT ends the program as before, so that a shell that runs it in a loop stops
// too. Windows has no such difference: Ctrl+C, Ctrl+Break and the end of the
// console or the system all end with status 0. The system closes the sockets, and
// nothing waits for the other end.
//
// A SIGINT that was ignored when the program started, as it is for some
// background jobs, stays ignored.
func ExitOnSignal() {
	signals := []os.Signal{syscall.SIGTERM}
	if (os.Getpid() == 1 || runtime.GOOS == "windows") && !signal.Ignored(os.Interrupt) {
		signals = append(signals, os.Interrupt)
	}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, signals...)
	go func() {
		s := <-ch
		// Nothing may keep the program, not even a log that nobody reads.
		time.AfterFunc(time.Second, func() { os.Exit(0) })
		stopping()
		log.Infof("stopping: %v", s)
		os.Exit(0)
	}()
}
