package client

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

func allPackets(buf []byte) ([][]byte, error) {
	var packets [][]byte
	r := bytes.NewReader(buf)
	for {
		p, err := nextPacket(r)
		if err != nil {
			return packets, err
		}
		packets = append(packets, p)
	}
}

func packetsEqual(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

func TestNextPacket(t *testing.T) {
	for _, test := range []struct {
		input   string
		packets [][]byte
		err     error
	}{
		{"", [][]byte{}, io.EOF},
		{"\x00", [][]byte{}, io.ErrUnexpectedEOF},
		{"\x00\x00", [][]byte{{}}, io.EOF},
		{"\x00\x00\x00", [][]byte{{}}, io.ErrUnexpectedEOF},
		{"\x00\x01", [][]byte{}, io.ErrUnexpectedEOF},
		{"\x00\x05hello\x00\x05world", [][]byte{[]byte("hello"), []byte("world")}, io.EOF},
	} {
		packets, err := allPackets([]byte(test.input))
		if !packetsEqual(packets, test.packets) || err != test.err {
			t.Errorf("%x\nreturned %x %v\nexpected %x %v",
				test.input, packets, err, test.packets, test.err)
		}
	}
}

func TestRateLimiter(t *testing.T) {
	rl := NewRateLimiter(100) // 100 rps
	if rl == nil {
		t.Fatal("expected non-nil rate limiter")
	}

	// A few pass at once, the rest evenly.
	start := time.Now()
	for i := 0; i < 50; i++ {
		rl.Wait()
	}
	if elapsed := time.Since(start); elapsed < 390*time.Millisecond || elapsed > 5*time.Second {
		t.Errorf("50 queries at 100 rps took %v, expected about 400ms", elapsed)
	}
}

func TestRateLimiterBelowOne(t *testing.T) {
	rl := NewRateLimiter(0.8)
	done := make(chan time.Duration, 1)
	go func() {
		start := time.Now()
		rl.Wait() // the first query may go out at once
		rl.Wait() // the second one after 1.25 s
		done <- time.Since(start)
	}()
	select {
	case elapsed := <-done:
		if elapsed < 1200*time.Millisecond {
			t.Errorf("2 queries at 0.8 rps took %v, expected 1.25s", elapsed)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Wait does not return")
	}
}

// Closing the connection also ends a sendLoop that waits for the rate limiter.
func TestRateLimiterClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		addr := turbotunnel.DummyAddr{}
		c := &DNSPacketConn{
			addr:            addr,
			current:         new(dnsTransport),
			QueuePacketConn: turbotunnel.NewQueuePacketConn(addr, 0, 8, ""),
		}
		c.rateLimiter.Store(NewRateLimiter(0.001))
		c.rateLimiter.Load().Wait() // the next query may pass in 1000 s
		c.WriteTo([]byte{0}, addr)
		done := make(chan struct{})
		go func() { c.sendLoop(); close(done) }()
		synctest.Wait() // for the rate limiter
		start := time.Now()
		c.Close()
		<-done
		if d := time.Since(start); d > 0 {
			t.Errorf("sendLoop returns %v after closing", d)
		}
	})
}

func TestRateLimiterNil(t *testing.T) {
	// NewRateLimiter returns nil for invalid values
	if NewRateLimiter(0) != nil {
		t.Error("expected nil for rps=0")
	}
	if NewRateLimiter(-5) != nil {
		t.Error("expected nil for negative rps")
	}

	// nil Wait() should not panic
	var rl *RateLimiter
	rl.Wait() // should be a no-op
}

// sentQuery keeps the last query that was sent.
type sentQuery struct {
	net.PacketConn
	message []byte
}

func (c *sentQuery) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.message = append([]byte(nil), p...)
	return len(p), nil
}

// The largest packet that DNSNameCapacity allows must arrive complete, in a
// name that respects both limits.
func TestLabelConstraints(t *testing.T) {
	for _, tc := range []struct {
		maxQnameLen  int
		maxNumLabels int
		domainStr    string
		wireConfig   turbotunnel.WireConfig
	}{
		{0, 0, "t.example.com", turbotunnel.WireConfig{ClientIDSize: 2}},
		{101, 0, "t.example.com", turbotunnel.WireConfig{ClientIDSize: 2}},
		{0, 1, "d.example.org", turbotunnel.WireConfig{ClientIDSize: 2}},
		{200, 2, "short.io", turbotunnel.WireConfig{ClientIDSize: 2}},
		{0, 0, "t.example.com", turbotunnel.WireConfig{ClientIDSize: 8, Compat: true}},
	} {
		domain, err := dns.ParseName(tc.domainStr)
		if err != nil {
			t.Fatalf("failed to parse domain %q: %v", tc.domainStr, err)
		}
		c := &DNSPacketConn{
			clientID:     turbotunnel.NewClientID(tc.wireConfig.ClientIDSize),
			wireConfig:   tc.wireConfig,
			domain:       domain,
			rrType:       dns.RRTypeTXT,
			maxQnameLen:  tc.maxQnameLen,
			maxNumLabels: tc.maxNumLabels,
		}
		packet := bytes.Repeat([]byte("x"), DNSNameCapacity(domain, tc.maxQnameLen, tc.maxNumLabels)-tc.wireConfig.DataOverhead())
		var sent sentQuery
		if err := c.send(&sent, packet, nil); err != nil {
			t.Errorf("%+v: %v", tc, err)
			continue
		}
		query, err := dns.MessageFromWireFormat(sent.message)
		if err != nil {
			t.Fatal(err)
		}
		name := query.Question[0].Name
		if n := len(name.WireFormat()) - 1; tc.maxQnameLen > 0 && n > tc.maxQnameLen {
			t.Errorf("%+v: name of %d bytes", tc, n)
		}
		labels, ok := name.TrimSuffix(domain)
		if !ok || (tc.maxNumLabels > 0 && len(labels) > tc.maxNumLabels) {
			t.Errorf("%+v: %d labels before the domain in %v", tc, len(labels), name)
		}
		data, err := base32Encoding.DecodeString(strings.ToUpper(string(bytes.Join(labels, nil))))
		if err != nil || !bytes.HasPrefix(data, c.clientID.Bytes()) || !bytes.HasSuffix(data, append([]byte{byte(len(packet))}, packet...)) {
			t.Errorf("%+v: packet is not complete in %v (%v)", tc, name, err)
		}
	}
}

// Over TCP, DoT and DoH, an answer can be larger than 4096 bytes. All of its packets arrive.
func TestLargeAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resolver, tr := openRecorded(TunnelServer{})
		conn := tr.dnsPacketConn
		defer close(resolver.answers)
		defer conn.Close()
		conn.WriteTo(kcpSegment(kcp.IKCP_CMD_PUSH, 0, 0, 0, "data"), tr.remoteAddr)
		synctest.Wait()
		const size, packets = 1400, 5
		var payload []byte
		for i := range packets {
			payload = append(binary.BigEndian.AppendUint16(payload, size), bytes.Repeat([]byte{byte(i)}, size)...)
		}
		question := resolver.queries[0].Question
		answer, err := (&dns.Message{Flags: 0x8180, Question: question, Answer: []dns.RR{
			{Name: question[0].Name, Type: dns.RRTypeTXT, Class: dns.ClassIN, Data: dns.EncodeRDataTXT(payload)},
		}}).WireFormat()
		if err != nil {
			t.Fatal(err)
		}
		resolver.answers <- answer
		synctest.Wait()
		time.AfterFunc(time.Second, func() { conn.Close() }) // ends ReadFrom if there is nothing
		buf := make([]byte, 2*size)
		for i := range packets {
			n, _, err := conn.ReadFrom(buf)
			if err != nil || !bytes.Equal(buf[:n], bytes.Repeat([]byte{byte(i)}, size)) {
				t.Fatalf("packet %d of an answer of %d bytes: %d bytes, %v", i, len(answer), n, err)
			}
		}
	})
}

// After leave, nothing more goes to the transport.
func TestLeave(t *testing.T) {
	conn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 10, "")
	defer conn.Close()
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	c := newDNSPacketConn(conn, turbotunnel.DummyAddr{}, domain, nil, 0, 0, turbotunnel.WireConfig{ClientIDSize: 4}, nil, 0, 10, "", nil)
	defer c.Close()
	queue := conn.OutgoingQueue(turbotunnel.DummyAddr{})
	tr, _ := c.currentTransport()
	for i := range 2 {
		for len(queue) > 0 {
			<-queue
		}
		if err := c.send(tr, []byte("data"), tr.addr); err != nil {
			t.Fatal(err)
		}
		if n := len(queue); (n > 0) != (i == 0) {
			t.Errorf("after leave %t: %d queries", i > 0, n)
		}
		l := &link{settings: &Tunnel{}, tr: transport{dnsPacketConn: c}}
		l.newResolvers(true)
	}
}
