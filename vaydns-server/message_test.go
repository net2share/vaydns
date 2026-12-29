package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

// segmentLengths records how much data the KCP segments of a session have, by their numbers.
type segmentLengths struct {
	mu      sync.Mutex
	lengths map[uint32]int
}

func (s *segmentLengths) add(p []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lengths == nil {
		s.lengths = make(map[uint32]int)
	}
	for len(p) >= kcp.IKCP_OVERHEAD {
		n := int(binary.LittleEndian.Uint32(p[20:]))
		if p[4] == kcp.IKCP_CMD_PUSH {
			s.lengths[binary.LittleEndian.Uint32(p[kcp.IKCP_SN_OFFSET:])] = n
		}
		p = p[kcp.IKCP_OVERHEAD+n:]
	}
}

// inOrder returns the lengths of the first segments, up to one that is missing.
func (s *segmentLengths) inOrder() (lengths []int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		n, ok := s.lengths[uint32(len(lengths))]
		if !ok {
			return lengths
		}
		lengths = append(lengths, n)
	}
}

// The keepalives of an idle tunnel take as few packets as their size allows: their length has none of
// its own. With the default settings, a query has room for 23 bytes of data.
func TestPacketsOfIdleTunnel(t *testing.T) {
	const (
		handshake = 32 + 16    // the key and the tag
		keepalive = 2 + 8 + 16 // the length, the header of the frame and the tag
		messages  = 6
	)
	domain, err := dns.ParseName("t.example.com") // that of newServer
	if err != nil {
		t.Fatal(err)
	}
	serverAddr, pubkey := newServer(t, func(net.Conn) {})
	var fromClient, fromServer segmentLengths
	relayAddr := newRelayBothWays(t, func() string { return serverAddr }, func(query []byte) []byte {
		// not with responseFor, which uses the record type that the next test may set
		m, err := dns.MessageFromWireFormat(query)
		if err != nil {
			t.Error(err)
			return query
		}
		labels, _ := m.Question[0].Name.TrimSuffix(domain)
		payload, err := base32Encoding.DecodeString(strings.ToUpper(string(bytes.Join(labels, nil))))
		if err != nil || len(payload) == turbotunnel.DefaultClientIDSize+pollNonceLen {
			return query
		}
		for r := bytes.NewReader(payload[turbotunnel.DefaultClientIDSize:]); ; {
			p, err := nextPacket(r)
			if err != nil {
				return query
			}
			fromClient.add(p)
		}
	}, func(response []byte) []byte {
		if m, err := dns.MessageFromWireFormat(response); err == nil && len(m.Answer) == 1 {
			payload, _ := dns.DecodeRDataTXT(m.Answer[0].Data)
			for len(payload) >= 2 {
				n := 2 + int(binary.BigEndian.Uint16(payload))
				fromServer.add(payload[2:n])
				payload = payload[n:]
			}
		}
		return response
	})
	tunnel := newClient(t, relayAddr, pubkey)
	tunnel.KeepAlive = 100 * time.Millisecond
	defer tunnel.Close()
	if err := tunnel.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		from                 *segmentLengths
		handshake, keepalive []int
		messages             int
	}{
		"client": {&fromClient, []int{2, 23, 23, handshake - 2*23}, []int{23, keepalive - 23}, messages},
		"server": {&fromServer, []int{2, handshake}, []int{keepalive}, 1}, // it sends one every 2 seconds
	} {
		expected := slices.Concat(test.handshake, slices.Repeat(test.keepalive, test.messages))
		waitFor(t, "keepalives of the "+name, func() bool { return len(test.from.inOrder()) >= len(expected) })
		if got := test.from.inOrder()[:len(expected)]; !slices.Equal(got, expected) {
			t.Errorf("%s: segments with %v bytes, expected %v", name, got, expected)
		}
	}
}
