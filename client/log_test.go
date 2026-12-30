package client

import (
	"context"
	"errors"
	"net"
	"regexp"
	"slices"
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
	failures := 0
	hook := logtest.NewGlobal()
	log.AddHook(hookFunc(func(message string) {
		if strings.Contains(message, "session creation failed") {
			if failures++; failures == 4 {
				go tunnel.Close()
			}
		}
	}))
	done := make(chan error, 1)
	go func() { done <- tunnel.ListenAndServe("127.0.0.1:0") }()
	mustEndWith(t, done, net.ErrClosed)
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
		"ready":              0,
		"client ID size 4 (": 1,
	} {
		if n := logLines(hook, text); n != want {
			t.Errorf("%d messages with %q, expected %d", n, text, want)
		}
	}
}

// Without a network, each attempt over DoH says why it has failed, and the error of the requests
// is logged only once in a while, as a warning.
func TestLogDoHWithoutNetwork(t *testing.T) {
	const failure, reason = "session creation failed", "no network in this test"
	tunnel := dohTunnel(t, "http://192.0.2.1", nil)
	tunnel.Resolver.DialContext = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New(reason)
	}
	tunnel.HandshakeTimeout = 100 * time.Millisecond
	tunnel.ReconnectMinDelay = 10 * time.Millisecond
	tunnel.ReconnectMaxDelay = 10 * time.Millisecond
	failures := 0
	hook := logtest.NewGlobal()
	log.AddHook(hookFunc(func(message string) {
		if strings.Contains(message, failure) && strings.Contains(message, reason) {
			if failures++; failures == 5 {
				go tunnel.Close()
			}
		}
	}))
	done := make(chan error, 1)
	go func() { done <- tunnel.ListenAndServe("127.0.0.1:0") }()
	mustEndWith(t, done, net.ErrClosed)
	requests := 0
	for _, entry := range hook.AllEntries() {
		if !strings.Contains(entry.Message, reason) {
			continue
		}
		if entry.Level < log.WarnLevel {
			t.Errorf("level %v: %s", entry.Level, entry.Message)
		}
		if strings.HasPrefix(entry.Message, "cannot send to the resolver") {
			requests++
		}
	}
	if requests != 1 {
		t.Errorf("%d lines about requests that failed, expected 1", requests)
	}
}

// While the client waits because a DoH resolver has asked for it, the log must say so, and
// not blame the settings. It names those to check in every other pause.
func TestLogDuringPause(t *testing.T) {
	tunnel := dohTunnel(t, "http://127.0.0.1:9", nil)
	tunnel.HandshakeTimeout = 20 * time.Millisecond
	tunnel.ReconnectMinDelay = 10 * time.Millisecond
	tunnel.ReconnectMaxDelay = 10 * time.Millisecond
	limit := &dohLimit{urlString: tunnel.Resolver.ResolverAddr, notBefore: time.Now().Add(time.Hour), asked: true}
	tunnel.dohLimits = map[string]*dohLimit{limit.urlString: limit}
	hook := logtest.NewGlobal()
	done := make(chan error, 1)
	go func() { done <- tunnel.ListenAndServe("127.0.0.1:0") }()
	const failure, hint = "session creation failed", "client ID size 4 ("
	eventually(t, "too few messages", func() bool { return logLines(hook, failure) >= 4 })
	reason := regexp.MustCompile(`the client waits for the DoH resolver, which has refused requests \((1h0m0|59m[0-9]+)s left\)`)
	starts := 0
	for _, entry := range hook.AllEntries() {
		at := reason.FindStringIndex(entry.Message)
		if at != nil && at[0] == 0 {
			starts++
		}
		if strings.Contains(entry.Message, hint) || strings.Contains(entry.Message, failure) && at == nil {
			t.Errorf("logged during the pause: %s", entry.Message)
		}
	}
	if starts < 2 {
		t.Errorf("%d messages when a connection starts", starts)
	}
	limit.lock.Lock()
	limit.asked = false
	limit.lock.Unlock()
	eventually(t, "the settings to check are not named", func() bool { return logLines(hook, hint) == 1 })
	failures := logLines(hook, failure)
	eventually(t, "too few messages after that", func() bool { return logLines(hook, failure) >= failures+4 })
	tunnel.Close()
	mustEndWith(t, done, net.ErrClosed)
	entries := hook.AllEntries()
	for _, entry := range entries[slices.IndexFunc(entries, func(e *log.Entry) bool { return strings.Contains(e.Message, hint) }):] {
		if reason.MatchString(entry.Message) {
			t.Errorf("logged in another pause: %s", entry.Message)
		}
	}
}

// While the network is down, every query of every worker fails.
func TestUDPWarnings(t *testing.T) {
	for name, failure := range map[string]error{"no socket": syscall.ENETUNREACH, "not sent": nil} {
		t.Run(name, func(t *testing.T) {
			var failures atomic.Int32
			addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
			query := make([]byte, 1<<16) // too long for a datagram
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
					conn.WriteTo(query, addr)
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
