package client

import (
	"net"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// A resolver may answer from another address than the one it is asked at. KCP
// only takes packets from the address that it sends to.
func TestDNSPacketConnOtherSourceAddress(t *testing.T) {
	var conns [3]net.PacketConn
	for i := range conns {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetReadDeadline(time.Now().Add(20 * time.Second))
		conns[i] = conn
	}
	transport, resolver, resolver2 := conns[0], conns[1], conns[2]
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	conn := NewDNSPacketConn(transport, resolver.LocalAddr(), domain, nil, 0, 0,
		turbotunnel.WireConfig{ClientIDSize: 2}, nil, dns.RRTypeTXT, 100, turbotunnel.QueueOverflowDrop)
	defer conn.Close()
	if _, err := conn.WriteTo([]byte("message"), resolver.LocalAddr()); err != nil {
		t.Fatal(err)
	}

	var buf [4096]byte
	n, addr, err := resolver.ReadFrom(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	message, err := dns.MessageFromWireFormat(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	question := message.Question[0]
	response := dns.Message{
		ID:       message.ID,
		Flags:    0x8400,
		Question: message.Question,
		Answer: []dns.RR{{
			Name:  question.Name,
			Type:  question.Type,
			Class: question.Class,
			Data:  dns.EncodeRDataTXT(append([]byte{0, 6}, "answer"...)),
		}},
	}
	p, err := response.WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolver2.WriteTo(p, addr); err != nil {
		t.Fatal(err)
	}

	time.AfterFunc(20*time.Second, func() { conn.Close() })
	n, addr, err = conn.ReadFrom(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "answer" || addr.String() != resolver.LocalAddr().String() {
		t.Errorf("received %q from %v, expected it from %v", buf[:n], addr, resolver.LocalAddr())
	}
}
