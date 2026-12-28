package client

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// badLogger keeps warnings and errors, and panics when it gets a message for debugging. The
// client has one for every answer that does not parse, except for the first.
type badLogger struct {
	mu    sync.Mutex
	lines []string
}

func (l *badLogger) Debugf(string, ...any)             { panic("secret") }
func (l *badLogger) Infof(string, ...any)              {}
func (l *badLogger) Warnf(format string, args ...any)  { l.add("warning: "+format, args) }
func (l *badLogger) Errorf(format string, args ...any) { l.add("error: "+format, args) }

func (l *badLogger) add(format string, args []any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

// check fails if there is not one error, with the name of the function, and as many warnings.
func (l *badLogger) check(t *testing.T, function string, warnings int) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	errors := 0
	for _, line := range l.lines {
		switch {
		case strings.Contains(line, "secret"):
			t.Errorf("a part of the answer is in the log: %s", line)
		case strings.HasPrefix(line, "warning: "):
			warnings--
		case strings.Contains(line, "panic in the handling of an answer") && strings.Contains(line, function):
			errors++
		}
	}
	if errors != 1 || warnings != 0 {
		t.Errorf("%d errors, expected 1, and %d warnings less than expected:\n%s", errors, warnings, strings.Join(l.lines, "\n"))
	}
}

// answerList is a connection with some answers and no more.
type answerList struct {
	net.PacketConn // its other methods are not used
	answers        chan []byte
}

func (l *answerList) ReadFrom(p []byte) (int, net.Addr, error) {
	answer, ok := <-l.answers
	if !ok {
		return 0, nil, net.ErrClosed
	}
	return copy(p, answer), turbotunnel.DummyAddr{}, nil
}

func (l *answerList) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }

// If an answer makes the client panic, it only drops this answer. Many of them are one line in
// the log, and other limits do not start again.
func TestPanicOfAnswer(t *testing.T) {
	panicExpected.Store(true)
	defer panicExpected.Store(false)
	answerPanics = rarely{}
	domain := dns.Name{[]byte("t"), []byte("test")}
	message := answersWith(t, "abcd", domain, payloadOf(ackPacket(testConv)))[dns.RRTypeTXT]
	answer, err := message.WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	transport, logger := &answerList{answers: make(chan []byte)}, new(badLogger)
	conn := NewDNSPacketConn(transport, turbotunnel.DummyAddr{}, domain, nil, 0, 0, turbotunnel.WireConfig{ClientIDSize: 4}, &ForgedStats{log: logger}, dns.RRTypeTXT, 8, turbotunnel.QueueOverflowDrop)
	defer time.AfterFunc(20*time.Second, func() { conn.Close() }).Stop()
	for range 100 {
		transport.answers <- []byte("secret")
	}
	transport.answers <- answer
	if n, _, err := conn.ReadFrom(make([]byte, 100)); n != len(ackPacket(testConv)) {
		t.Errorf("after the panics: %d bytes, %v", n, err)
	}
	conn.Close()
	close(transport.answers)
	logger.check(t, "recvLoop", 1)

	// With UDP, there is a check before.
	logger = new(badLogger)
	answerPanics = rarely{}
	udp := &UDPPacketConn{forgedStats: &ForgedStats{log: logger}, isAnswer: new(answerFilter)}
	for range 100 {
		if _, ok := udp.usable([]byte("secret")); ok {
			t.Fatal("an answer that has caused a panic is used")
		}
	}
	if _, ok := udp.usable(answer); !ok {
		t.Error("the next answer is not used")
	}
	logger.check(t, "usable", 0)
}
