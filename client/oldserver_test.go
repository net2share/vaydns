package client

import (
	"bytes"
	"net"
	"strings"
	"testing"

	log "github.com/sirupsen/logrus"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// responses is a transport that receives some responses, and then ends.
type responses struct {
	net.PacketConn
	list [][]byte
}

func (r *responses) ReadFrom(p []byte) (int, net.Addr, error) {
	if len(r.list) == 0 {
		return 0, nil, net.ErrClosed
	}
	n := copy(p, r.list[0])
	r.list = r.list[1:]
	return n, nil, nil
}

// The records of old servers have no numbers. The log must say so, once.
func TestOldServer(t *testing.T) {
	for _, test := range []struct {
		rrType   uint16
		data     []byte
		warnings int
	}{
		{dns.RRTypeA, []byte{0, 1, 5, 0}, 1},
		{dns.RRTypeAAAA, append([]byte{0, 13}, make([]byte, 14)...), 1},
		{dns.RRTypeA, dns.EncodeRDataA([]byte{5})[0], 0},
		{dns.RRTypeA, []byte{10, 10, 34, 34}, 0}, // forged
		{dns.RRTypeTXT, []byte{0, 1, 5, 9}, 0},
	} {
		msg, err := (&dns.Message{Flags: 0x8400, Answer: []dns.RR{{Type: test.rrType, Class: dns.ClassIN, Data: test.data}}}).WireFormat()
		if err != nil {
			t.Fatal(err)
		}
		queue := turbotunnel.NewQueuePacketConn(nil, 0, 0, "")
		var out bytes.Buffer
		old := log.StandardLogger().Out
		log.SetOutput(&out)
		(&DNSPacketConn{rrType: test.rrType, QueuePacketConn: queue}).recvLoop(&responses{list: [][]byte{msg, msg}}, &dnsTransport{known: new(knownSession)}, nil)
		log.SetOutput(old)
		// Over UDP, the client must not take them for forged ones before that.
		resp, err := dns.MessageFromWireFormat(msg)
		if err != nil {
			t.Fatal(err)
		}
		if test.warnings > 0 && !isAnswer(&resp, nil, test.rrType) {
			t.Errorf("type %d, %v: counts as forged", test.rrType, test.data)
		}
		if n := strings.Count(out.String(), "server is too old"); n != test.warnings {
			t.Errorf("type %d, %v: %d warnings, expected %d", test.rrType, test.data, n, test.warnings)
		}
	}
}
