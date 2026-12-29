package main

import (
	"encoding/binary"
	"net"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"

	"github.com/net2share/vaydns/turbotunnel"
)

// badAddrs is a connection where some packets that are not DNS come from an address that is
// not of UDP. With a fallback, the server does not expect that.
type badAddrs struct {
	net.PacketConn
	left int
}

func (c *badAddrs) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.left--; c.left >= 0 {
		return copy(p, "secret"), turbotunnel.DummyAddr{}, nil
	}
	return c.PacketConn.ReadFrom(p)
}

// If a packet makes the server panic, it only drops this packet. Many of them are one line in
// the log.
func TestPanicOfQuery(t *testing.T) {
	hook := recordLog(t, log.DebugLevel)
	panicWarning.passTime()
	panicExpected.Store(true)
	defer panicExpected.Store(false)
	privkey, _ := newKey(t)
	server, client := udpPair(t)
	fallback, _ := udpPair(t)
	goRun(t, server, func() {
		run(privkey, oneDomain(testDomain), "127.0.0.1:9", &badAddrs{server, 1000}, nil, fallback.LocalAddr().(*net.UDPAddr),
			defaultIdleTimeout, defaultKeepAlive, 100, 100, turbotunnel.QueueOverflowDrop, turbotunnel.WireConfig{})
	})
	if _, err := client.Write(queryWith(t, []byte("abcd1234"))); err != nil {
		t.Fatal(err)
	}
	client.SetReadDeadline(time.Now().Add(20 * time.Second))
	if _, err := client.Read(make([]byte, 4096)); err != nil {
		t.Fatalf("no answer after the panic: %v", err)
	}
	checkPanicLog(t, hook, "HandlePacket")
}

// checkPanicLog fails if there is not one line about panics, with the name of the function.
func checkPanicLog(t *testing.T, hook *logtest.Hook, function string) {
	t.Helper()
	var lines []string
	for _, entry := range hook.AllEntries() {
		if strings.Contains(entry.Message, "mistake in the program") {
			lines = append(lines, entry.Level.String()+" "+entry.Message)
		}
	}
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "error ") || !strings.Contains(lines[0], function) || strings.Contains(lines[0], "secret") {
		t.Errorf("%d lines in the log:\n%s", len(lines), strings.Join(lines, "\n"))
	}
}

// badListener is a listener whose connections panic when recvLoop asks for the address for the
// first time.
type badListener struct{ net.Listener }

func (l badListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	return &badConn{Conn: conn}, err
}

type badConn struct {
	net.Conn
	asked atomic.Bool
}

func (c *badConn) RemoteAddr() net.Addr {
	if strings.Contains(string(debug.Stack()), ".recvLoop(") && !c.asked.Swap(true) {
		panic("secret")
	}
	return c.Conn.RemoteAddr()
}

func TestPanicOfQueryOverTCP(t *testing.T) {
	hook := recordLog(t, log.DebugLevel)
	panicWarning.passTime()
	panicExpected.Store(true)
	defer panicExpected.Store(false)
	privkey, _ := newKey(t)
	server, _ := udpPair(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	goRun(t, server, func() {
		run(privkey, oneDomain(testDomain), "127.0.0.1:9", server, badListener{ln}, nil,
			defaultIdleTimeout, defaultKeepAlive, 100, 100, turbotunnel.QueueOverflowDrop, turbotunnel.WireConfig{})
	})
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	query := queryWith(t, []byte("abcd1234"))
	query = append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)
	if _, err := conn.Write(query); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the panic", func() bool { return logged(hook, "mistake in the program") > 0 })
	if _, err := conn.Write(query); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	if _, err := conn.Read(make([]byte, 4096)); err != nil {
		t.Fatalf("no answer after the panic: %v", err)
	}
	checkPanicLog(t, hook, "RemoteAddr")
}
