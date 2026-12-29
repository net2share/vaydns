package main

import (
	"bytes"
	"errors"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
)

func listenUDP(t *testing.T, address string) net.PacketConn {
	t.Helper()
	conn, err := net.ListenPacket("udp", address)
	if err != nil && strings.Contains(address, "[::1]") {
		t.Skip(err) // no IPv6
	} else if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// forwarders counts the running calls of forwardReplies.
func forwarders() int {
	buf := make([]byte, 1<<25)
	return strings.Count(string(buf[:runtime.Stack(buf, true)]), ").forwardReplies(")
}

func TestFallbackLimit(t *testing.T) {
	level := log.GetLevel()
	logger := log.StandardLogger()
	hooks := logger.ReplaceHooks(log.LevelHooks{})
	t.Cleanup(func() { log.SetLevel(level); logger.ReplaceHooks(hooks) })
	log.SetLevel(log.WarnLevel)
	recorded := test.NewGlobal()
	warnings := func() (n int) {
		for _, entry := range recorded.AllEntries() {
			if entry.Level == log.WarnLevel && strings.Contains(entry.Message, "fallback sessions") {
				n++
			}
		}
		return n
	}
	// Those of earlier tests end on their own time.
	waitFor(t, "no forwarders", func() bool { return forwarders() == 0 })
	manager := NewFallbackManager(listenUDP(t, "127.0.0.1:0"), listenUDP(t, "127.0.0.1:0").LocalAddr())
	t.Cleanup(func() {
		manager.sessions.DeleteAll()
		waitFor(t, "the forwarders to end", func() bool { return forwarders() == 0 })
	})
	client := func(i int) *net.UDPAddr { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 1000 + i} }
	// A busy system may have no memory for a socket. Then the client has to send again.
	send := func(i int) {
		t.Helper()
		for range 50 {
			manager.HandlePacket([]byte("packet"), client(i))
			if manager.sessions.Has(NewAddrKey(client(i))) { // does not count as use
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("no session for client %d", i)
	}
	socket := func(i int) net.PacketConn {
		for key, item := range manager.sessions.Items() { // does not count as use
			if key == NewAddrKey(client(i)) {
				return item.Value()
			}
		}
		return nil
	}
	heap := func() uint64 {
		runtime.GC()
		runtime.GC() // empties the pool
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		return stats.HeapAlloc
	}

	before := heap()
	for i := range maxFallbackSessions {
		send(i)
	}
	if n := manager.sessions.Len(); n != maxFallbackSessions {
		t.Fatalf("%d sessions", n)
	}
	waitFor(t, "the forwarders", func() bool { return forwarders() == maxFallbackSessions })
	// With a buffer each, they would take 256 MB.
	if after := heap(); after > before+128<<20 {
		t.Errorf("%d sessions take %d MB", maxFallbackSessions, (after-before)>>20)
	}

	if n := warnings(); n != 0 {
		t.Errorf("%d warnings before the limit", n)
	}

	// The first client is heard from again, so the second is now the one that
	// has been silent the longest.
	first, second := socket(0), socket(1)
	send(0)
	send(maxFallbackSessions)
	if n := manager.sessions.Len(); n != maxFallbackSessions {
		t.Errorf("%d sessions", n)
	}
	if socket(0) != first || socket(1) != nil || socket(maxFallbackSessions) == nil {
		t.Error("the wrong session made room")
	}
	waitFor(t, "the socket to be closed", func() bool {
		_, err := second.WriteTo(nil, second.LocalAddr())
		return errors.Is(err, net.ErrClosed)
	})
	waitFor(t, "its forwarder to end", func() bool { return forwarders() == maxFallbackSessions })

	// The limit is warned of, but not for every newcomer.
	manager.fullWarning.last = time.Now()
	send(maxFallbackSessions + 1)
	if n := warnings(); n != 1 {
		t.Errorf("%d warnings", n)
	}
	manager.fullWarning.passTime()
	send(maxFallbackSessions + 2)
	if n := warnings(); n != 2 {
		t.Errorf("%d warnings 10 s later", n)
	}
}

// A session can expire and still be there, until the cache removes it. A packet
// then makes a new one, and the old socket is closed.
func TestFallbackExpiredSession(t *testing.T) {
	manager := NewFallbackManager(listenUDP(t, "127.0.0.1:0"), listenUDP(t, "127.0.0.1:0").LocalAddr())
	t.Cleanup(manager.sessions.DeleteAll)
	client := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 1000}
	// Stop the removal of expired sessions, once it runs.
	manager.sessions.Set(UDPAddrKey{}, listenUDP(t, "127.0.0.1:0"), time.Nanosecond)
	waitFor(t, "the cleaner", func() bool { return manager.sessions.Metrics().Evictions == 1 })
	manager.sessions.Stop()

	old := listenUDP(t, "127.0.0.1:0")
	manager.sessions.Set(NewAddrKey(client), old, time.Nanosecond)
	waitFor(t, "the session to expire", func() bool { return !manager.sessions.Has(NewAddrKey(client)) })
	manager.HandlePacket([]byte("packet"), client)
	if item := manager.sessions.Get(NewAddrKey(client)); item == nil || item.Value() == old {
		t.Fatal("no new session")
	}
	waitFor(t, "the old socket to be closed", func() bool {
		_, err := old.WriteTo(nil, old.LocalAddr())
		return errors.Is(err, net.ErrClosed)
	})
}

// Replies are passed on as they are, however long.
func TestFallbackForwards(t *testing.T) {
	for _, test := range []struct {
		host    string
		longest int
	}{{"127.0.0.1", 65507}, {"[::1]", 65527}} {
		t.Run(test.host, func(t *testing.T) {
			main := listenUDP(t, test.host+":0")
			server := listenUDP(t, test.host+":0")
			client := listenUDP(t, test.host+":0")
			manager := NewFallbackManager(main, server.LocalAddr())
			t.Cleanup(manager.sessions.DeleteAll)
			read := func(conn net.PacketConn) ([]byte, net.Addr) {
				t.Helper()
				buf := make([]byte, 1<<17)
				conn.SetReadDeadline(time.Now().Add(10 * time.Second))
				n, addr, err := conn.ReadFrom(buf)
				if err != nil {
					t.Fatal(err)
				}
				return buf[:n], addr
			}

			manager.HandlePacket([]byte("hello"), client.LocalAddr())
			got, proxy := read(server)
			if string(got) != "hello" {
				t.Fatalf("the server got %q", got)
			}
			reply := func(p []byte) {
				t.Helper()
				if _, err := server.WriteTo(p, proxy); err != nil {
					t.Fatal(err)
				}
			}
			check := func(p []byte) {
				t.Helper()
				got, from := read(client)
				if !bytes.Equal(got, p) || from.String() != main.LocalAddr().String() {
					t.Fatalf("got %d bytes from %v, expected %d", len(got), from, len(p))
				}
			}
			for _, size := range []int{1, test.longest, 0, 2000, test.longest, 3} {
				p := bytes.Repeat([]byte{byte(size)}, size)
				reply(p)
				check(p)
			}
			// Several that wait to be read.
			for i := range 20 {
				reply([]byte{byte(i)})
			}
			for i := range 20 {
				check([]byte{byte(i)})
			}
		})
	}
}
