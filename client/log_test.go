package client

import (
	"errors"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"

	"github.com/net2share/vaydns/turbotunnel"
)

// Without an answer from the server, no session is ready. The log names the
// settings to check, but only once.
func TestLogWithoutServer(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	resolver, err := NewResolver(ResolverTypeUDP, silent.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	resolver.UDPSharedSocket = true
	server, err := NewTunnelServer("t.example.com", strings.Repeat("01", 32))
	if err != nil {
		t.Fatal(err)
	}
	tunnel, err := NewTunnel(resolver, server)
	if err != nil {
		t.Fatal(err)
	}
	tunnel.HandshakeTimeout = 20 * time.Millisecond
	tunnel.ReconnectMinDelay = 10 * time.Millisecond
	done := make(chan struct{})
	failures := 0
	hook := logtest.NewGlobal()
	log.AddHook(hookFunc(func(message string) { // called by ListenAndServe
		if strings.Contains(message, "session creation failed") {
			if failures++; failures == 4 {
				close(done)
				runtime.Goexit() // it cannot be stopped in another way
			}
		}
	}))
	go tunnel.ListenAndServe("127.0.0.1:0")
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("no session attempts")
	}
	// Nor is one ready for a program that takes the steps itself.
	steps, err := NewTunnel(resolver, server)
	if err != nil {
		t.Fatal(err)
	}
	defer steps.Close()
	if err := errors.Join(steps.InitiateResolverConnection(), steps.InitiateDNSPacketConn(server.Addr), steps.InitiateKCPConn(server.MTU)); err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]int{
		"session creation failed": 4,
		"ready":                   0,
		"check that":              1,
	} {
		if n := logLines(hook, text); n != want {
			t.Errorf("%d messages with %q, expected %d", n, text, want)
		}
	}
}

// While the network is down, every query of every worker fails.
func TestUDPWarnings(t *testing.T) {
	for name, failure := range map[string]error{"no socket": syscall.ENETUNREACH, "not sent": nil} {
		t.Run(name, func(t *testing.T) {
			var failures atomic.Int32
			addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)} // nothing can be sent to port 0
			hook := logtest.NewGlobal()
			conn, _, err := NewUDPPacketConn(addr, func(string, string, syscall.RawConn) error {
				failures.Add(1)
				return failure
			}, 50, time.Second, true, 100, turbotunnel.QueueOverflowDrop)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			// send lets the workers send queries until done returns true.
			send := func(done func() bool) {
				t.Helper()
				for start := time.Now(); !done(); time.Sleep(time.Millisecond) {
					conn.WriteTo([]byte("query"), addr)
					if time.Since(start) > 20*time.Second {
						t.Fatalf("%d failures, %d warnings", failures.Load(), logLines(hook, "udp worker"))
					}
				}
			}
			send(func() bool { return failures.Load() >= 100 })
			if n := logLines(hook, "udp worker"); n != 1 {
				t.Errorf("%d warnings for %d failures", n, failures.Load())
			}
			conn.warning.Lock()
			conn.lastWarning = conn.lastWarning.Add(-networkErrorWarnInterval)
			conn.warning.Unlock()
			send(func() bool { return logLines(hook, "udp worker") == 2 })
		})
	}
}
