//go:build unix

package main

import (
	"bytes"
	"encoding/base32"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

// benchConn gives recvLoop n different queries of several clients, never more at a time than get answers
// soon, and takes the answers.
type benchConn struct {
	net.PacketConn
	queries [][]byte // one of each client
	number  int      // where the 8 letters in them are that differ
	next, n int
	before  func(client int) // each query
	open    chan struct{}    // as many as there are queries without an answer
	done    chan struct{}
	answers int
	bytes   int
}

func (c *benchConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.next == c.n {
		<-c.done
		return 0, nil, io.EOF
	}
	c.open <- struct{}{}
	client := c.next % len(c.queries)
	c.before(client)
	q := c.queries[client]
	var number [5]byte
	binary.BigEndian.PutUint32(number[1:], uint32(c.next))
	lowerBase32.Encode(q[c.number:], number[:])
	binary.BigEndian.PutUint16(q, uint16(c.next))
	c.next++
	return copy(p, q), benchAddr, nil
}

func (c *benchConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.bytes += len(p)
	<-c.open
	if c.answers++; c.answers == c.n {
		close(c.done)
	}
	return len(p), nil
}

var (
	lowerBase32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
	benchAddr   = &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 5353}
)

// BenchmarkQueries measures the processor time for each query from recvLoop to its answer, without the
// kernel, KCP and all behind it. It does not depend much on other programs, unlike the time that a
// download takes. Use it with -cpu 1.
func BenchmarkQueries(b *testing.B) {
	saved := recordType
	defer func() { recordType = saved }()
	recordType = allTypes
	for _, test := range []struct {
		name     string
		up, down int // the data in each query and in each answer, in bytes
	}{{"download", 0, 900}, {"upload", 90, 0}} {
		b.Run(test.name, func(b *testing.B) {
			served, err := newDomains([]dns.Name{testDomain})
			if err != nil {
				b.Fatal(err)
			}
			const clients = 50
			ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, "")
			defer ttConn.Close()
			go func() {
				for p := make([]byte, 2000); ; {
					if _, _, err := ttConn.ReadFrom(p); err != nil {
						return
					}
				}
			}()
			conn := &benchConn{n: b.N, open: make(chan struct{}, clients), done: make(chan struct{})}
			ids := make([]turbotunnel.ClientID, clients)
			for i := range clients {
				ids[i] = turbotunnel.ClientID(binary.BigEndian.AppendUint16(nil, uint16(i)))
				cmd := byte(kcp.IKCP_CMD_ACK)
				if test.up > 0 {
					cmd = kcp.IKCP_CMD_PUSH
				}
				packet := kcpSegment(7, cmd, 0, 0, test.up)
				payload := append(append([]byte(ids[i]), byte(len(packet))), packet...)
				// The number is in full groups of 5 bytes behind the packet, where no other packet begins.
				payload = append(payload, 0xff)
				for len(payload)%5 != 0 {
					payload = append(payload, 0)
				}
				at := len(payload) / 5 * 8
				query := benchQuery(b, append(payload, make([]byte, 5)...))
				conn.queries, conn.number = append(conn.queries, query), 12+1+at+at/63
			}
			answers := make([][]byte, clients)
			for i := range answers {
				answers[i] = kcpSegment(7, kcp.IKCP_CMD_ACK, 0, 0, 0)
				if test.down > 0 {
					answers[i] = kcpSegment(7, kcp.IKCP_CMD_PUSH, 0, 0, test.down)
				}
			}
			var sn uint32
			conn.before = func(client int) {
				p := bytes.Clone(answers[client])
				binary.LittleEndian.PutUint32(p[12:], sn/clients)
				sn++
				ttConn.WriteTo(p, ids[client])
			}
			paths, ch := newClientPaths(nil), make(chan *record, 100)
			go sendLoops(conn, paths, ttConn, newSessionTable(time.Minute), ch)
			defer close(ch)
			b.ReportAllocs()
			b.ResetTimer()
			start := processTime()
			if err := recvLoop(served, conn, ttConn, newRecentAnswers(), paths, newShortNames(), ch, nil, &ServerStats{}, turbotunnel.WireConfig{ClientIDSize: 2}); err != io.EOF {
				b.Fatal(err)
			}
			b.StopTimer()
			b.ReportMetric(float64(processTime()-start)/float64(b.N), "cpu-ns/op")
			b.ReportMetric(float64(conn.bytes)/float64(b.N), "answer-B")
		})
	}
}

// benchQuery is a TXT query with payload in labels of 63 letters.
func benchQuery(b *testing.B, payload []byte) []byte {
	var labels [][]byte
	for encoded := []byte(strings.ToLower(base32Encoding.EncodeToString(payload))); len(encoded) > 0; {
		n := min(63, len(encoded))
		labels, encoded = append(labels, encoded[:n]), encoded[n:]
	}
	name, err := dns.NewName(append(labels, testDomain...))
	if err != nil {
		b.Fatal(err)
	}
	query := &dns.Message{
		Flags:      0x0100,
		Question:   []dns.Question{{Name: name, Type: dns.RRTypeTXT, Class: dns.ClassIN}},
		Additional: []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 4096}},
	}
	buf, err := query.WireFormat()
	if err != nil {
		b.Fatal(err)
	}
	return buf
}

func processTime() time.Duration {
	var u syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &u)
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}
