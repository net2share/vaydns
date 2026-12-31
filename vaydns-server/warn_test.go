package main

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/dns"
)

// recordLog records what is logged during the test, down to level. A test does not wait for the sessions of its server, and they can write
// their last lines later. So this waits for those of the tests before.
func recordLog(t *testing.T, level log.Level) *logtest.Hook {
	t.Helper()
	waitFor(t, "the end of the sessions of earlier tests", func() bool { return !hasSessions() })
	logger := log.StandardLogger()
	oldLevel := log.GetLevel()
	oldHooks := logger.ReplaceHooks(log.LevelHooks{})
	t.Cleanup(func() { log.SetLevel(oldLevel); logger.ReplaceHooks(oldHooks) })
	log.SetLevel(level)
	return logtest.NewGlobal()
}

// hasSessions returns whether any server in this process has a session or a stream.
func hasSessions() bool {
	stacks := make([]byte, 1<<22)
	stacks = stacks[:runtime.Stack(stacks, true)]
	return bytes.Contains(stacks, []byte("vaydns-server.acceptSessions.func")) || bytes.Contains(stacks, []byte("vaydns-server.acceptStreams.func"))
}

func logged(hook *logtest.Hook, text string) (n int) {
	for _, entry := range hook.AllEntries() {
		if strings.Contains(entry.Message, text) {
			n++
		}
	}
	return n
}

// reset forgets the warnings of other tests.
func (w *limitedWarning) reset() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.last = time.Time{}
}

// passTime makes it as if its interval had passed since the last warning.
func (w *limitedWarning) passTime() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.last = w.last.Add(-cmp.Or(w.interval, warnInterval))
}

// expectOne calls fail several times, and expects one message with text, and one more
// once the interval of w has passed. The others are expected at debug level.
func expectOne(t *testing.T, hook *logtest.Hook, w *limitedWarning, text string, fail func()) {
	t.Helper()
	log.SetLevel(log.DebugLevel)
	w.reset()
	for round := 1; round <= 2; round++ {
		for range 5 {
			fail()
		}
		warnings, debug := 0, 0
		for _, entry := range hook.AllEntries() {
			switch {
			case !strings.Contains(entry.Message, text):
			case entry.Level <= log.InfoLevel:
				warnings++
			case entry.Level == log.DebugLevel:
				debug++
			}
		}
		if warnings != round || debug != 4*round {
			t.Errorf("%q: %d warnings and %d at debug level, expected %d and %d", text, warnings, debug, round, 4*round)
		}
		w.passTime()
	}
}

// A session is ready once its handshake has worked.
func TestSessionReadyAfterHandshake(t *testing.T) {
	hook := recordLog(t, log.InfoLevel)
	srv := newTestServer(t, 10*time.Second)
	log.SetLevel(log.InfoLevel) // newTestServer lowers it
	queueKCP(srv.ttConn, firstPacket(7), "ab")
	waitFor(t, "a session", func() bool {
		srv.sessions.mu.Lock()
		defer srv.sessions.mu.Unlock()
		return len(srv.sessions.pending) == 1
	})
	time.Sleep(100 * time.Millisecond)
	if n := logged(hook, "ready"); n != 0 {
		t.Errorf("%d sessions ready without a handshake", n)
	}
	mustConnect(t, newClientConn(t, srv, "cd"))
	waitFor(t, "the line", func() bool { return logged(hook, "ready") > 0 })
	if n := logged(hook, "ready"); n != 1 {
		t.Errorf("%d sessions ready, expected 1", n)
	}
}

func TestHandshakeWarnings(t *testing.T) {
	hook := recordLog(t, log.DebugLevel)
	srv := newTestServer(t, 10*time.Second)
	log.SetLevel(log.DebugLevel) // to see when a session has ended, also the first
	conv := uint32(0)
	// fail starts a session with a message that is no handshake, and waits
	// until it has ended.
	fail := func() {
		conv++
		p := append(firstPacket(conv)[:kcp.IKCP_OVERHEAD], 0, 1, 'x')
		p[20] = 3 // the length of the data
		queueKCP(srv.ttConn, p, "ab")
		closed := fmt.Sprintf("session %08x closed", conv)
		waitFor(t, "the end of the session", func() bool { return logged(hook, closed) > 0 })
	}
	// Sessions of earlier tests may end meanwhile, with other errors.
	expectOne(t, hook, &srv.sessions.handshakeWarning, "noise handshake: noise: message is too short", fail)
}

// failingConn is a socket that cannot send.
type failingConn struct {
	net.PacketConn
	err   error
	calls atomic.Int32
}

func (c *failingConn) WriteTo([]byte, net.Addr) (int, error) {
	c.calls.Add(1)
	if c.err == nil {
		return 0, errors.New("no way")
	}
	return 0, c.err
}

// SyscallConn fails too.
func (c *failingConn) SyscallConn() (syscall.RawConn, error) {
	return nil, errors.New("no raw connection")
}

func TestResponseWarnings(t *testing.T) {
	query, err := dns.MessageFromWireFormat(testQuery(t, []byte("ab")))
	if err != nil {
		t.Fatal(err)
	}
	resp, _ := responseFor(&query, testDomain)
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
	send := func(failure error) {
		err := sendResponse(&failingConn{err: failure}, newClientPaths(nil), &record{Resp: resp, Addr: addr})
		if err != nil {
			t.Fatal(err)
		}
	}
	hook := recordLog(t, log.InfoLevel)
	expectOne(t, hook, &responseWarning, "WriteTo error", func() { send(nil) })
	expectOne(t, hook, &temporaryResponseWarning, "WriteTo temporary error", func() { send(syscall.EAGAIN) })

	// One kind does not hide the other.
	hook = recordLog(t, log.InfoLevel)
	responseWarning.reset()
	temporaryResponseWarning.reset()
	send(nil)
	send(syscall.EAGAIN)
	if n, m := logged(hook, "WriteTo error"), logged(hook, "WriteTo temporary error"); n != 1 || m != 1 {
		t.Errorf("%d and %d messages, expected one of each", n, m)
	}
}

func TestFallbackSendWarnings(t *testing.T) {
	hook := recordLog(t, log.InfoLevel)
	server, client := udpPair(t)
	m := NewFallbackManager(server, client.LocalAddr())
	t.Cleanup(m.sessions.DeleteAll)
	tooLong := make([]byte, 70000)
	expectOne(t, hook, &m.sendWarning, "fallback write to", func() {
		m.HandlePacket(tooLong, client.LocalAddr())
	})
}

func TestFallbackReadWarnings(t *testing.T) {
	hook := recordLog(t, log.InfoLevel)
	server, client := udpPair(t)
	m := NewFallbackManager(server, client.LocalAddr())
	expectOne(t, hook, &m.readWarning, "fallback read from", func() {
		conn := listenUDP(t, "127.0.0.1:0")
		conn.SetReadDeadline(time.Now().Add(-time.Second))
		m.forwardReplies(conn, client.LocalAddr())
	})
}

func TestFallbackReplyWarnings(t *testing.T) {
	hook := recordLog(t, log.InfoLevel)
	server := &failingConn{}
	to := listenUDP(t, "127.0.0.1:0")
	m := NewFallbackManager(server, to.LocalAddr())
	proxy := listenUDP(t, "127.0.0.1:0")
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.forwardReplies(proxy, to.LocalAddr())
	}()
	defer func() { proxy.Close(); <-done }()
	replies := int32(0)
	expectOne(t, hook, &m.replyWarning, "fallback write to client", func() {
		replies++
		if _, err := to.WriteTo([]byte("reply"), proxy.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "the reply", func() bool { return server.calls.Load() == replies })
		time.Sleep(10 * time.Millisecond)
	})
}

// A socket without a raw connection is not used.
func TestFallbackRawConnWarnings(t *testing.T) {
	hook := recordLog(t, log.InfoLevel)
	server, client := udpPair(t)
	m := NewFallbackManager(server, client.LocalAddr())
	expectOne(t, hook, &m.readWarning, "no raw connection", func() {
		m.forwardReplies(&failingConn{}, client.LocalAddr())
	})
}

// Anyone can send packets from many addresses, so a fallback session is only
// logged at debug level.
func TestFallbackSessionLog(t *testing.T) {
	hook := recordLog(t, log.DebugLevel)
	server, client := udpPair(t)
	m := NewFallbackManager(server, client.LocalAddr())
	m.HandlePacket([]byte("junk"), client.LocalAddr())
	m.sessions.DeleteAll()
	waitFor(t, "the end of the forwarder", func() bool { return logged(hook, "ending fallback") > 0 })
	for _, entry := range hook.AllEntries() {
		if strings.Contains(entry.Message, "fallback session") || strings.Contains(entry.Message, "reply forwarder") {
			if entry.Level != log.DebugLevel {
				t.Errorf("%s: %s", entry.Level, entry.Message)
			}
		}
	}
}
