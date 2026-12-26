package datagram

import (
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

// conn returns the errors in errs, one per read, and then a datagram.
type conn struct {
	net.PacketConn
	errs []error
}

func (c *conn) ReadFrom(p []byte) (int, net.Addr, error) {
	if len(c.errs) > 0 {
		err := c.errs[0]
		c.errs = c.errs[1:]
		return 0, nil, err
	}
	return copy(p, "next"), &net.UDPAddr{Port: 53}, nil
}

// windowsError is what Windows returns for a datagram longer than the buffer.
func windowsError() error {
	return &net.OpError{Op: "read", Net: "udp", Err: os.NewSyscallError("wsarecvfrom", syscall.Errno(10040))}
}

func TestReadFrom(t *testing.T) {
	var p [16]byte
	n, addr, err := ReadFrom(&conn{errs: []error{windowsError(), windowsError()}}, p[:])
	if err != nil || string(p[:n]) != "next" || addr == nil {
		t.Errorf("got %q from %v, %v", p[:n], addr, err)
	}
	other := errors.New("other")
	if _, _, err := ReadFrom(&conn{errs: []error{windowsError(), other}}, p[:]); err != other {
		t.Errorf("got %v", err)
	}
}

// A real socket, on the system that the test runs on.
func TestReadFromLongDatagram(t *testing.T) {
	receiver, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	sender, err := net.Dial("udp", receiver.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	for _, p := range [][]byte{make([]byte, 100), []byte("next")} {
		if _, err := sender.Write(p); err != nil {
			t.Fatal(err)
		}
	}
	receiver.SetReadDeadline(time.Now().Add(10 * time.Second))
	var p [16]byte
	for {
		n, _, err := ReadFrom(receiver, p[:])
		if err != nil {
			t.Fatal(err)
		}
		if string(p[:n]) == "next" {
			return
		}
		if n != len(p) { // cut
			t.Fatalf("got %d bytes", n)
		}
	}
}
