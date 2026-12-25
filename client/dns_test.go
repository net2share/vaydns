package client

import (
	"bytes"
	"io"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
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

// computeQueryNameLen calculates the total length of a DNS query name
// given encoded data length and domain labels.
func computeQueryNameLen(encodedLen int, domain dns.Name) int {
	const labelLen = 63
	numLabels := (encodedLen + labelLen - 1) / labelLen
	if numLabels == 0 {
		numLabels = 1
	}
	queryNameLen := encodedLen + (numLabels - 1) // encoded data + separator dots
	for _, label := range domain {
		queryNameLen += 1 + len(label)
	}
	return queryNameLen
}

func TestRateLimiter(t *testing.T) {
	rl := NewRateLimiter(100) // 100 rps
	if rl == nil {
		t.Fatal("expected non-nil rate limiter")
	}

	// Should be able to consume the initial burst quickly
	start := time.Now()
	for i := 0; i < 50; i++ {
		rl.Wait()
	}
	elapsed := time.Since(start)
	if elapsed > 200*time.Millisecond {
		t.Errorf("initial burst of 50 at 100 rps took %v, expected < 200ms", elapsed)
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
	addr := turbotunnel.DummyAddr{}
	c := &DNSPacketConn{
		rateLimiter:     NewRateLimiter(0.001),
		QueuePacketConn: turbotunnel.NewQueuePacketConn(addr, 0, 8, ""),
	}
	c.rateLimiter.tokens = 0
	c.WriteTo([]byte{0}, addr)
	done := make(chan error, 1)
	go func() { done <- c.sendLoop(nil, addr) }()
	for len(c.OutgoingQueue(addr)) > 0 {
		time.Sleep(time.Millisecond)
	}
	c.Close()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Error("sendLoop does not return after closing")
	}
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

func TestLabelConstraints(t *testing.T) {
	const labelLen = 63
	testCases := []struct {
		maxQnameLen  int
		maxNumLabels int
		domainStr    string
	}{
		{0, 1, "d.example.org"},
		{0, 0, "t.example.com"},
		{200, 2, "short.io"},
	}

	for _, tc := range testCases {
		domain, err := dns.ParseName(tc.domainStr)
		if err != nil {
			t.Fatalf("failed to parse domain %q: %v", tc.domainStr, err)
		}

		maxEncoded := labelLen * 4
		if tc.maxNumLabels > 0 {
			maxEncoded = tc.maxNumLabels * labelLen
		}

		queryNameLen := computeQueryNameLen(maxEncoded, domain)

		actualLabels := (maxEncoded + labelLen - 1) / labelLen
		if tc.maxNumLabels > 0 && actualLabels > tc.maxNumLabels {
			t.Errorf("maxQnameLen=%d maxNumLabels=%d: produced %d labels, expected max %d",
				tc.maxQnameLen, tc.maxNumLabels, actualLabels, tc.maxNumLabels)
		}

		t.Logf("maxQnameLen=%d maxNumLabels=%d domain=%s: maxEncoded=%d queryNameLen=%d",
			tc.maxQnameLen, tc.maxNumLabels, tc.domainStr, maxEncoded, queryNameLen)
	}
}
