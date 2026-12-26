package client

import (
	"context"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

var noRoute = &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("sendto", syscall.ENETUNREACH)}

// failingConn is a transport whose first reads and writes fail.
type failingConn struct {
	net.PacketConn
	err           error
	reads, writes atomic.Int32 // how many will fail
}

func (c *failingConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.reads.Add(-1) >= 0 {
		return 0, nil, c.err
	}
	return c.PacketConn.ReadFrom(p)
}

func (c *failingConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.writes.Add(-1) >= 0 {
		return 0, c.err
	}
	return c.PacketConn.WriteTo(p, addr)
}

// newFailingDNSConn returns a DNSPacketConn, its transport, whose first reads and
// writes fail with err, and the resolver that it talks to.
func newFailingDNSConn(t *testing.T, err error, reads, writes int32) (*DNSPacketConn, *failingConn, net.PacketConn) {
	t.Helper()
	var conns [2]net.PacketConn
	for i := range conns {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		conns[i] = conn
	}
	transport, resolver := &failingConn{PacketConn: conns[0], err: err}, conns[1]
	transport.reads.Store(reads)
	transport.writes.Store(writes)
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	conn := NewDNSPacketConn(transport, resolver.LocalAddr(), domain, nil, 0, 0,
		turbotunnel.WireConfig{ClientIDSize: 2}, nil, dns.RRTypeTXT, 100, turbotunnel.QueueOverflowDrop)
	t.Cleanup(func() { conn.Close() })
	return conn, transport, resolver
}

// While the network is down, sending fails. The connection must work again when
// the network is back.
func TestDNSPacketConnNetworkError(t *testing.T) {
	conn, _, resolver := newFailingDNSConn(t, noRoute, 3, 3)
	for i := 0; i < 4; i++ {
		if _, err := conn.WriteTo([]byte("message"), resolver.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}

	var buf [4096]byte
	resolver.SetReadDeadline(time.Now().Add(20 * time.Second))
	n, addr, err := resolver.ReadFrom(buf[:])
	if err != nil {
		t.Fatalf("no query after the network errors: %v", err)
	}
	message, err := dns.MessageFromWireFormat(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	message.Flags = 0x8400
	question := message.Question[0]
	message.Answer = []dns.RR{{
		Name:  question.Name,
		Type:  question.Type,
		Class: question.Class,
		Data:  dns.EncodeRDataTXT(append([]byte{0, 6}, "answer"...)),
	}}
	message.Additional = nil
	response, err := message.WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.WriteTo(response, addr); err != nil {
		t.Fatal(err)
	}

	answer := make(chan string, 1)
	go func() {
		n, _, err := conn.ReadFrom(buf[:])
		if err != nil {
			answer <- err.Error()
			return
		}
		answer <- string(buf[:n])
	}()
	select {
	case got := <-answer:
		if got != "answer" {
			t.Errorf("received %q", got)
		}
	case <-time.After(20 * time.Second):
		t.Error("no answer after the network errors")
	}
	if n := len(conn.TransportErrors()); n != 0 {
		t.Errorf("%d transport errors", n)
	}
}

// Errors of the transport itself must still be reported.
func TestDNSPacketConnTransportError(t *testing.T) {
	broken := errors.New("broken")
	for _, test := range []struct {
		name          string
		reads, writes int32
	}{{"read", 1, 0}, {"write", 0, 1}} {
		t.Run(test.name, func(t *testing.T) {
			conn, _, resolver := newFailingDNSConn(t, broken, test.reads, test.writes)
			conn.WriteTo([]byte("message"), resolver.LocalAddr())
			select {
			case err := <-conn.TransportErrors():
				if !errors.Is(err, broken) {
					t.Error(err)
				}
			case <-time.After(20 * time.Second):
				t.Error("error not reported")
			}
		})
	}
}

func TestIsNetworkError(t *testing.T) {
	for _, test := range []struct {
		err      error
		expected bool
	}{
		{noRoute, true},
		{&net.OpError{Op: "write", Err: os.NewSyscallError("sendto", syscall.EPERM)}, true},
		{&net.OpError{Op: "write", Err: os.NewSyscallError("sendto", syscall.EHOSTUNREACH)}, true},
		{&net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}, true},
		{&net.DNSError{IsTemporary: true}, true},
		{&net.OpError{Op: "write", Err: os.NewSyscallError("sendto", syscall.ENODEV)}, false},
		{&net.OpError{Op: "write", Err: os.NewSyscallError("sendto", syscall.EBADF)}, false},
		{&net.OpError{Op: "read", Err: os.NewSyscallError("recvfrom", syscall.ECONNABORTED)}, false},
		{&net.OpError{Op: "write", Err: os.NewSyscallError("sendto", syscall.ECONNRESET)}, false},
		{&net.OpError{Op: "write", Err: os.NewSyscallError("sendto", syscall.ENOTCONN)}, false},
		{&net.OpError{Op: "write", Err: os.NewSyscallError("sendto", syscall.EPIPE)}, false},
		{&net.OpError{Op: "read", Err: net.ErrClosed}, false},
		{&net.OpError{Op: "write", Err: &net.AddrError{Err: "non-IPv4 address"}}, false},
		{io.EOF, false},
		{errors.New("other"), false},
	} {
		if got := isNetworkError(test.err); got != test.expected {
			t.Errorf("%v: got %v", test.err, got)
		}
	}
}

// While the network is down, the loops must neither spin nor fill the log.
func TestDNSPacketConnNetworkErrorRate(t *testing.T) {
	hook := logtest.NewGlobal()
	start := time.Now()
	conn, transport, resolver := newFailingDNSConn(t, noRoute, math.MaxInt32, math.MaxInt32)
	for i := 0; i < 30; i++ {
		conn.WriteTo([]byte("message"), resolver.LocalAddr())
		time.Sleep(10 * time.Millisecond)
	}
	reads, writes := math.MaxInt32-transport.reads.Load(), math.MaxInt32-transport.writes.Load()
	d := time.Since(start)
	if limit := int32(d/(10*time.Millisecond)) + 1; reads < 2 || reads > limit {
		t.Errorf("%d reads in %v, expected 2 to %d", reads, d, limit)
	}
	if writes < 2 {
		t.Errorf("%d writes in %v", writes, d)
	}
	limit := int(d/networkErrorWarnInterval) + 1
	for _, prefix := range []string{"ReadFrom: ", "send: "} {
		if n := logLines(hook, prefix); n < 1 || n > limit {
			t.Errorf("%d warnings with %q in %v, expected 1 to %d", n, prefix, d, limit)
		}
	}
}

// logLines returns the number of log messages that contain text.
func logLines(hook *logtest.Hook, text string) int {
	n := 0
	for _, entry := range hook.AllEntries() {
		if strings.Contains(entry.Message, text) {
			n++
		}
	}
	return n
}

type hookFunc func(message string)

func (hookFunc) Levels() []log.Level           { return log.AllLevels }
func (f hookFunc) Fire(entry *log.Entry) error { f(entry.Message); return nil }

// checkRetries runs connect until it has logged failure 7 times, checks how long
// it waited after each of them, and returns the transports that it used. It calls
// each at every failure, with a number from 0 to 6 and the transport.
func checkRetries(t *testing.T, tunnel *Tunnel, failure string, each func(int, *transport)) []net.PacketConn {
	t.Helper()
	tunnel.HandshakeTimeout = 20 * time.Millisecond
	tunnel.ReconnectMinDelay = 10 * time.Millisecond
	tunnel.ReconnectMaxDelay = 70 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var tr transport
	var transports []net.PacketConn
	var messages []string
	var times []time.Time
	logger := log.StandardLogger()
	defer logger.ReplaceHooks(logger.ReplaceHooks(log.LevelHooks{}))
	logger.AddHook(hookFunc(func(message string) {
		if !strings.Contains(message, failure) {
			return
		}
		transports = append(transports, tr.resolverConn)
		messages = append(messages, message)
		times = append(times, time.Now())
		each(len(times)-1, &tr)
		if len(times) == 7 {
			cancel()
		}
	}))
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer tr.close()
		if _, _, err := tunnel.connect(ctx, &tr, 100, &localListener{shortPause: time.Hour}, false); err != context.Canceled {
			t.Errorf("connect returned %v", err)
		}
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatalf("too few messages with %q", failure)
	}
	if len(times) != 7 {
		t.Fatalf("%d messages with %q, expected 7", len(times), failure)
	}
	for i, delay := range []time.Duration{10, 20, 40, 70, 70, 70} {
		delay *= time.Millisecond
		if !strings.HasSuffix(messages[i], " "+delay.String()) {
			t.Errorf("message %d: %q, expected a delay of %v", i, messages[i], delay)
		}
		if d := times[i+1].Sub(times[i]); d < delay {
			t.Errorf("waited %v after failure %d, expected %v", d, i, delay)
		}
	}
	return transports
}

// A transport can die without an error, for example when a NAT forgets a
// connection. When no session comes up, the client must try a new one.
func TestNewTransportWhenSessionsFail(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0") // a resolver that never answers
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	tunnel := sharedSocketTunnel(t, silent.LocalAddr(), nil)
	transports := checkRetries(t, tunnel, "session creation failed", func(int, *transport) {})
	// The second attempt can use a connection that the first one has opened.
	for i := 1; i < len(transports); i++ {
		if isNew := transports[i] != transports[i-1]; isNew != (i%2 == 0) {
			t.Errorf("new transport after %d failures: %v", i, isNew)
		}
	}
}

// When a DoH resolver refuses requests for some time, a new transport would not
// know that and ask again too early.
func TestSameTransportWhileDoHResolverRefuses(t *testing.T) {
	var refused atomic.Bool
	srv := newDoHServer(t, "http", func(w http.ResponseWriter, _ *http.Request) {
		if refused.Swap(true) {
			answer(w)
			return
		}
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	tunnel := dohTunnel(t, srv.URL, nil)
	transports := checkRetries(t, tunnel, "session creation failed", func(i int, tr *transport) {
		for i < 5 && !tr.resolverPaused() {
			time.Sleep(time.Millisecond)
		}
		if i == 4 { // the pause ends
			conn := tr.resolverConn.(*HTTPPacketConn)
			conn.notBeforeLock.Lock()
			conn.notBefore = time.Now()
			conn.notBeforeLock.Unlock()
		}
	})
	for i := 1; i < len(transports); i++ {
		if isNew := transports[i] != transports[i-1]; isNew != (i == 5) {
			t.Errorf("new transport after %d failures: %v", i, isNew)
		}
	}
}

func TestRetryNewTransport(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}
	tunnel := sharedSocketTunnel(t, addr, func(string, string, syscall.RawConn) error {
		return errors.New("no device")
	})
	checkRetries(t, tunnel, "transport rebuild failed", func(int, *transport) {})
}

// The pauses stay short while a program is waiting.
func TestRetryWhileProgramWaits(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0") // a resolver that never answers
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	for failure, control := range map[string]func(string, string, syscall.RawConn) error{
		"session creation failed":  nil,
		"transport rebuild failed": func(string, string, syscall.RawConn) error { return errors.New("no device") },
	} {
		tunnel := sharedSocketTunnel(t, silent.LocalAddr(), control)
		tunnel.HandshakeTimeout = 10 * time.Millisecond
		tunnel.ReconnectMinDelay = 10 * time.Millisecond
		tunnel.ReconnectMaxDelay = time.Minute
		ln := newTestListener(t, 20*time.Millisecond)
		program(t, ln, "")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		failures := 0
		logger := log.StandardLogger()
		hooks := logger.ReplaceHooks(log.LevelHooks{})
		logger.AddHook(hookFunc(func(message string) {
			if strings.Contains(message, failure) {
				failures++
			}
			if failures == 12 {
				cancel()
			}
		}))
		start := time.Now()
		var tr transport
		tunnel.connect(ctx, &tr, 100, ln, false)
		tr.close()
		logger.ReplaceHooks(hooks)
		// Without the program, the last pause alone would be 10 s.
		if d := time.Since(start); d < 11*10*time.Millisecond || d > 10*time.Second {
			t.Errorf("12 times %q in %v", failure, d)
		}
	}
}

// sharedSocketTunnel returns a Tunnel that uses the UDP resolver at addr with a
// shared socket.
func sharedSocketTunnel(t *testing.T, addr net.Addr, control func(string, string, syscall.RawConn) error) *Tunnel {
	t.Helper()
	resolver, err := NewResolver(ResolverTypeUDP, addr.String())
	if err != nil {
		t.Fatal(err)
	}
	resolver.UDPSharedSocket = true
	resolver.DialerControl = control
	server, err := NewTunnelServer("t.example.com", strings.Repeat("01", 32))
	if err != nil {
		t.Fatal(err)
	}
	tunnel, err := NewTunnel(resolver, server)
	if err != nil {
		t.Fatal(err)
	}
	return tunnel
}

// waitingPacketConn closes waiting when somebody begins to wait for a packet.
type waitingPacketConn struct {
	net.PacketConn
	waiting chan struct{}
}

func (c *waitingPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	close(c.waiting)
	return c.PacketConn.ReadFrom(p)
}

// DialerControl can bind a shared socket to a device. When the device is gone,
// the client must ask DialerControl again and go on with a new socket.
func TestSharedSocketReplaced(t *testing.T) {
	resolver, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	calls := 0
	var controlErr error
	tunnel := sharedSocketTunnel(t, resolver.LocalAddr(), func(string, string, syscall.RawConn) error {
		calls++
		return controlErr
	})
	if err := tunnel.InitiateResolverConnection(); err != nil {
		t.Fatal(err)
	}
	conn := tunnel.resolverConn.(*reopeningConn)
	defer conn.Close()
	waiting := make(chan struct{})
	conn.PacketConn = &waitingPacketConn{conn.PacketConn, waiting}
	received := make(chan string, 10)
	go func() {
		defer close(received)
		var buf [100]byte
		for {
			n, _, err := conn.ReadFrom(buf[:])
			if err != nil {
				return
			}
			received <- string(buf[:n])
		}
	}()
	<-waiting // on the first socket

	// send sends a message on a socket that no longer works.
	send := func(lastReplaced time.Time) error {
		conn.SetWriteDeadline(time.Unix(1, 0))
		conn.opened = lastReplaced
		_, err := conn.WriteTo([]byte("query"), resolver.LocalAddr())
		return err
	}
	check := func(what string, err error, ok bool, expectedCalls int) {
		t.Helper()
		if (err == nil) != ok || calls != expectedCalls {
			t.Fatalf("%s: error %v and %d calls of DialerControl, expected %d", what, err, calls, expectedCalls)
		}
	}
	check("socket replaced a moment ago", send(time.Now().Add(time.Hour)), false, 1)
	controlErr = errors.New("no device")
	check("no other device", send(time.Time{}), false, 2)
	controlErr = nil
	start := time.Now()
	check("other device", send(start.Add(-time.Second)), true, 3)
	if conn.opened.Before(start) {
		t.Errorf("the time of the new socket is %v too early", start.Sub(conn.opened))
	}

	// The query must have arrived, and the reader must use the new socket.
	var buf [100]byte
	resolver.SetReadDeadline(time.Now().Add(20 * time.Second))
	n, addr, err := resolver.ReadFrom(buf[:])
	if err != nil || string(buf[:n]) != "query" {
		t.Fatalf("resolver received %q, %v", buf[:n], err)
	}
	if _, err := resolver.WriteTo([]byte("answer"), addr); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-received:
		if got != "answer" {
			t.Errorf("received %q", got)
		}
	case <-time.After(20 * time.Second):
		t.Error("no answer")
	}

	// Close must end the reader, also when the socket is being replaced.
	conn.Close()
	check("closed", send(time.Time{}), false, 4)
	select {
	case _, ok := <-received:
		if ok {
			t.Error("received something after Close")
		}
	case <-time.After(20 * time.Second):
		t.Error("reader still waits after Close")
	}
}
