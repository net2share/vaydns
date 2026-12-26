package client

import (
	"bytes"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// windowsConn fails its first read as Windows does for a datagram that is longer
// than the buffer.
type windowsConn struct {
	net.PacketConn
	failed bool
}

func (c *windowsConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if !c.failed {
		c.failed = true
		return 0, nil, &net.OpError{Op: "read", Net: "udp", Err: os.NewSyscallError("wsarecvfrom", syscall.Errno(10040))}
	}
	return c.PacketConn.ReadFrom(p)
}

// longThenAnswer reads one query, and answers it with a datagram that is longer
// than the client's buffer and then with a response that carries "answer".
func longThenAnswer(t *testing.T, resolver net.PacketConn) []byte {
	t.Helper()
	resolver.SetReadDeadline(time.Now().Add(10 * time.Second))
	var buf [4096]byte
	n, addr, err := resolver.ReadFrom(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	query, err := dns.MessageFromWireFormat(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	question := query.Question[0]
	response := dns.Message{
		ID:       query.ID,
		Flags:    0x8400,
		Question: query.Question,
		Answer: []dns.RR{{
			Name:  question.Name,
			Type:  question.Type,
			Class: question.Class,
			Data:  dns.EncodeRDataTXT(append([]byte{0, 6}, "answer"...)),
		}},
	}
	answer, err := response.WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range [][]byte{make([]byte, 5000), answer} {
		if _, err := resolver.WriteTo(p, addr); err != nil {
			t.Fatal(err)
		}
	}
	return answer
}

func readPacket(t *testing.T, conn net.PacketConn) []byte {
	t.Helper()
	got := make(chan []byte, 1)
	go func() {
		var buf [4096]byte
		n, _, err := conn.ReadFrom(buf[:])
		if err == nil {
			got <- buf[:n]
		}
	}()
	select {
	case p := <-got:
		return p
	case <-time.After(10 * time.Second):
		t.Fatal("no packet")
		return nil
	}
}

// The shared socket is read on after a long datagram.
func TestDNSPacketConnLongDatagram(t *testing.T) {
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, windows := range []bool{false, true} {
		resolver, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer resolver.Close()
		transport, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer transport.Close()
		if windows {
			transport = &windowsConn{PacketConn: transport}
		}
		conn := NewDNSPacketConn(transport, resolver.LocalAddr(), domain, nil, 0, 0,
			turbotunnel.WireConfig{ClientIDSize: 2}, nil, dns.RRTypeTXT, 100, turbotunnel.QueueOverflowDrop)
		defer conn.Close()
		if _, err := conn.WriteTo([]byte("message"), resolver.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		longThenAnswer(t, resolver)
		if p := readPacket(t, conn); string(p) != "answer" {
			t.Errorf("got %q", p)
		}
	}
}

// The socket of a query is read on after a long datagram.
func TestUDPPacketConnLongDatagram(t *testing.T) {
	resolver, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	conn, _, err := NewUDPPacketConn(resolver.LocalAddr(), nil, 1, 20*time.Second, true, 100, turbotunnel.QueueOverflowDrop)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	query := dns.Message{Question: []dns.Question{{Name: dns.Name{[]byte("test")}, Type: dns.RRTypeTXT, Class: dns.ClassIN}}}
	p, err := query.WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.WriteTo(p, resolver.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	answer := longThenAnswer(t, resolver)
	if got := readPacket(t, conn); !bytes.Equal(got, answer) {
		t.Errorf("got %x", got)
	}
}
