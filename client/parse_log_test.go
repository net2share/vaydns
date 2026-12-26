package client

import (
	"net"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// scriptedConn is a transport whose reads return what is put on messages, or an
// error for nil.
type scriptedConn struct {
	net.PacketConn
	messages chan []byte
}

func (c scriptedConn) ReadFrom(p []byte) (int, net.Addr, error) {
	m, ok := <-c.messages
	if !ok {
		return 0, nil, net.ErrClosed
	}
	if m == nil {
		return 0, nil, syscall.ENETUNREACH
	}
	return copy(p, m), turbotunnel.DummyAddr{}, nil
}

func (scriptedConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }

// Anyone who can send to the client's socket can send messages that do not
// parse. That must not hide a warning about the network.
func TestParseWarnings(t *testing.T) {
	level := log.GetLevel()
	log.SetLevel(log.DebugLevel)
	defer log.SetLevel(level)
	synctest.Test(t, func(t *testing.T) { // time passes without waiting
		hook := logtest.NewGlobal()
		transport := scriptedConn{messages: make(chan []byte)}
		domain := dns.Name{[]byte("t"), []byte("test")}
		conn := NewDNSPacketConn(transport, turbotunnel.DummyAddr{}, domain, nil, 0, 0,
			turbotunnel.WireConfig{ClientIDSize: 2}, nil, dns.RRTypeTXT, 8, turbotunnel.QueueOverflowDrop)
		defer close(transport.messages)
		defer conn.Close()

		// expect checks how many lines with text there are at level.
		expect := func(level log.Level, text string, want int) {
			t.Helper()
			synctest.Wait()
			n := 0
			for _, entry := range hook.AllEntries() {
				if entry.Level == level && strings.Contains(entry.Message, text) {
					n++
				}
			}
			if n != want {
				t.Errorf("%d %s messages with %q, expected %d", n, level, text, want)
			}
		}
		junk := func() {
			for range 5 {
				transport.messages <- []byte("junk")
			}
		}
		junk()
		transport.messages <- nil
		junk()
		expect(log.WarnLevel, "MessageFromWireFormat", 1)
		expect(log.DebugLevel, "MessageFromWireFormat", 9)
		expect(log.WarnLevel, "ReadFrom", 1)
		time.Sleep(networkErrorWarnInterval)
		junk()
		expect(log.WarnLevel, "MessageFromWireFormat", 2)
		expect(log.DebugLevel, "MessageFromWireFormat", 13)
	})
}
