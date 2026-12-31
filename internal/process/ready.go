package process

import (
	"net"
	"os"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
)

// notifySocket is where systemd wants to hear from a service with Type=notify, or nil.
var notifySocket atomic.Pointer[string]

const (
	// readyTimeout is how long Ready tries. When systemd has much to do, nothing fits into its socket for a while. It gives a service
	// 90 seconds for its start.
	readyTimeout = 30 * time.Second
	// stoppingTimeout is short: the end of the program must not wait for this.
	stoppingTimeout = 100 * time.Millisecond
)

// Ready tells systemd that this program does its work now, and ExitOnSignal will tell it when the program stops. It does not wait until
// systemd has got that. Without systemd, or without Type=notify in the unit, it does nothing. See sd_notify(3).
func Ready() {
	name := os.Getenv("NOTIFY_SOCKET")
	os.Unsetenv("NOTIFY_SOCKET") // it is not for programs that this one starts
	if name == "" {
		return
	}
	notifySocket.Store(&name)
	go func() {
		if err := notify(name, "READY=1", readyTimeout); err != nil {
			log.Warnf("cannot tell systemd that the program is ready, so it may soon end it: %v", err)
		}
	}()
}

// stopping tells systemd that this program ends, if Ready was called.
func stopping() {
	if name := notifySocket.Load(); name != nil {
		if err := notify(*name, "STOPPING=1", stoppingTimeout); err != nil {
			log.Debugf("cannot tell systemd that the program stops: %v", err)
		}
	}
}

func notify(name, state string, timeout time.Duration) error {
	conn, err := net.Dial("unixgram", name) // a name that begins with @ is an abstract one, for package net as for systemd
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	_, err = conn.Write([]byte(state))
	return err
}
