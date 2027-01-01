package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
)

// scriptConn gives one result per letter: t is a temporary error, p a packet.
// After them comes the end.
type scriptConn struct {
	net.PacketConn
	script string
}

var errEnd = errors.New("end")

func (c *scriptConn) ReadFrom([]byte) (int, net.Addr, error) {
	if c.script == "" {
		return 0, nil, errEnd
	}
	next := c.script[0]
	c.script = c.script[1:]
	if next == 't' {
		return 0, nil, syscall.EMFILE
	}
	return 0, nil, nil
}

func (c *scriptConn) Close() error { return nil }

// A temporary error that lasts neither ends the server nor keeps it busy. The
// pauses grow up to a second, and start again after a packet.
func TestRecvLoopTemporaryError(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	start := time.Now()
	err := recvLoop(oneDomain(testDomain), &scriptConn{script: "tttptttttttttt"}, nil, nil, nil, nil, nil, nil, &ServerStats{}, turbotunnel.WireConfig{ClientIDSize: 2})
	took := time.Since(start)
	log.SetOutput(os.Stderr)
	if err != errEnd {
		t.Errorf("got %v", err)
	}
	var pauses []string
	for _, m := range regexp.MustCompile(`retrying in ([\w.]+)`).FindAllStringSubmatch(logged.String(), -1) {
		pauses = append(pauses, m[1])
	}
	const want = "0s 5ms 10ms 0s 5ms 10ms 20ms 40ms 80ms 160ms 320ms 640ms 1s"
	if got := strings.Join(pauses, " "); got != want {
		t.Errorf("pauses: got %s, want %s", got, want)
	}
	if took < 2290*time.Millisecond { // their sum
		t.Errorf("they took %v", took)
	}
}

// After a single error the server reads again at once.
func TestRecvLoopSingleError(t *testing.T) {
	best := time.Hour
	for range 10 {
		start := time.Now()
		recvLoop(oneDomain(testDomain), &scriptConn{script: "t"}, nil, nil, nil, nil, nil, nil, &ServerStats{}, turbotunnel.WireConfig{ClientIDSize: 2})
		best = min(best, time.Since(start))
	}
	if best >= 5*time.Millisecond { // the shortest pause
		t.Errorf("took %v", best)
	}
}

// fullConn gives one query and then an error. Its buffer is full, so WriteTo waits until Close.
type fullConn struct {
	net.PacketConn
	query           []byte
	writing, closed chan struct{}
	once            sync.Once
}

func (c *fullConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.query == nil {
		<-c.writing
		return 0, nil, errEnd
	}
	n := copy(p, c.query)
	c.query = nil
	return n, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}, nil
}

func (c *fullConn) WriteTo([]byte, net.Addr) (int, error) {
	close(c.writing)
	<-c.closed
	return 0, net.ErrClosed
}

func (c *fullConn) Close() error { c.once.Do(func() { close(c.closed) }); return nil }

// An answer that cannot be written does not keep a server that has lost its socket.
func TestRunEndsWhileWriting(t *testing.T) {
	conn := &fullConn{query: queryWith(t, pollOf("abcd", 0)), writing: make(chan struct{}), closed: make(chan struct{})}
	ended := make(chan error, 1)
	go func() {
		ended <- run(make([]byte, 32), oneDomain(testDomain), "127.0.0.1:1", conn, nil, nil, 10*time.Second, 2*time.Second, 64, 32, "", turbotunnel.WireConfig{ClientIDSize: 4})
	}()
	select {
	case err := <-ended:
		if err != errEnd {
			t.Errorf("got %v", err)
		}
	case <-time.After(10 * time.Second):
		conn.Close()
		t.Fatalf("it has not ended, only after Close: %v", <-ended)
	}
}

// Nothing that run started itself goes on after it.
func TestRunEnds(t *testing.T) {
	privkey, err := noise.GeneratePrivkey()
	if err != nil {
		t.Fatal(err)
	}
	if err := run(privkey, oneDomain(testDomain), "127.0.0.1:1", &scriptConn{}, nil, nil, 10*time.Second, 2*time.Second, 64, 32, "", turbotunnel.WireConfig{ClientIDSize: 2}); err != errEnd {
		t.Errorf("got %v", err)
	}
	buf := make([]byte, 1<<20)
	for start := time.Now(); ; time.Sleep(10 * time.Millisecond) {
		stacks := string(buf[:runtime.Stack(buf, true)])
		if !strings.Contains(stacks, "vaydns-server.run.func") {
			return
		}
		if time.Since(start) > 10*time.Second {
			t.Fatalf("still there:\n%s", stacks)
		}
	}
}
