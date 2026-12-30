package main

import (
	"encoding/hex"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
)

// The log of the client says when a session is ready. When a session ends that
// did work, the settings are right, so there is no hint to check them.
func TestClientLog(t *testing.T) {
	privkey, err := noise.GeneratePrivkey()
	if err != nil {
		t.Fatal(err)
	}
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dnsConn.Close()
	goRun(t, dnsConn, func() {
		run(privkey, oneDomain(domain), "127.0.0.1:9", dnsConn, nil, nil, defaultIdleTimeout, defaultKeepAlive,
			100, 100, turbotunnel.QueueOverflowDrop, turbotunnel.WireConfig{ClientIDSize: turbotunnel.DefaultClientIDSize})
	})

	resolver, err := client.NewResolver(client.ResolverTypeUDP, dnsConn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err := client.NewTunnelServer("t.example.com", hex.EncodeToString(noise.PubkeyFromPrivkey(privkey)))
	if err != nil {
		t.Fatal(err)
	}
	resolver.UDPSharedSocket = true
	tunnel, err := client.NewTunnel(resolver, server)
	if err != nil {
		t.Fatal(err)
	}
	tunnel.IdleTimeout = time.Second
	tunnel.KeepAlive = 100 * time.Millisecond
	tunnel.ReconnectMinDelay = 10 * time.Millisecond

	tunnel.HandshakeTimeout = 500 * time.Millisecond

	hook := logtest.NewGlobal()
	done := make(chan struct{})
	failures := 0
	log.AddHook(hookFunc(func(message string) { // called by the goroutine that connects
		if strings.Contains(message, "session creation failed") {
			if failures++; failures == 2 {
				tunnel.Close()
			}
		}
	}))
	count := func(text string) int {
		n := 0
		for _, entry := range hook.AllEntries() {
			if strings.Contains(entry.Message, text) {
				n++
			}
		}
		return n
	}
	go func() {
		defer close(done)
		tunnel.ListenAndServe("127.0.0.1:0")
	}()
	for deadline := time.Now().Add(20 * time.Second); count(" ready") < 2; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no session")
		}
	}
	dnsConn.Close()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("no attempts to reconnect")
	}
	for text, want := range map[string]int{
		"listening on 127.0.0.1:": 1,
		" ready":                  2, // by the server and by the client
		"session creation failed": 2,
		"check that":              0,
	} {
		if n := count(text); n != want {
			t.Errorf("%d messages with %q, expected %d", n, text, want)
		}
	}
}

// A download that the user cancels is no warning, also without a Logger.
func TestLogCancelledDownload(t *testing.T) {
	serverAddr, pubkey := newServer(t, func(conn net.Conn) { io.Copy(conn, neverEnding{}) })
	tunnel := newPath(t, "UDP", serverAddr, pubkey).newTunnel(t)
	tunnel.Logger = nil
	hook := recordLog(t, log.DebugLevel)
	addr := freeAddr(t)
	go tunnel.ListenAndServe(addr)
	conn := dialLocal(t, "tcp", addr)
	if _, err := io.ReadFull(conn, make([]byte, 10000)); err != nil {
		t.Fatal(err)
	}
	conn.(*net.TCPConn).SetLinger(0) // the end is a reset
	conn.Close()
	waitFor(t, "the end of the download in the log", func() bool { return logged(hook, " copy ") > 0 })
	for _, entry := range hook.AllEntries() {
		if entry.Level <= log.WarnLevel && strings.Contains(entry.Message, " copy ") {
			t.Errorf("level %v: %s", entry.Level, entry.Message)
		}
	}
}

type neverEnding struct{}

func (neverEnding) Read(p []byte) (int, error) { return len(p), nil }

type hookFunc func(message string)

func (hookFunc) Levels() []log.Level           { return log.AllLevels }
func (f hookFunc) Fire(entry *log.Entry) error { f(entry.Message); return nil }
