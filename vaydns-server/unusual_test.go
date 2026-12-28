package main

import (
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"runtime/debug"
	"testing"

	log "github.com/sirupsen/logrus"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/dnstest"
	"github.com/net2share/vaydns/turbotunnel"
)

// unusualQueries is a connection with n queries that are not quite right.
type unusualQueries struct {
	r    *rand.Rand
	n    int
	from []net.Addr
	good []dns.Message
	last []byte
}

func (q *unusualQueries) ReadFrom(p []byte) (int, net.Addr, error) {
	if q.n--; q.n < 0 {
		return 0, nil, net.ErrClosed
	}
	q.last = dnstest.Change(q.r, q.good[q.r.IntN(len(q.good))])
	return copy(p, q.last), q.from[q.r.IntN(len(q.from))], nil
}

// discard is a connection for the responses. It has no other methods.
type discard struct{ net.PacketConn }

func (discard) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }

// Whatever anybody sends, the server must neither stop nor send something that is no response.
func TestUnusualQueries(t *testing.T) {
	defer func(saved uint16) { recordType = saved }(recordType)
	recordLog(t, log.PanicLevel)
	log.SetOutput(io.Discard)
	conn, _ := net.Pipe()
	defer conn.Close()
	udp := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
	for _, config := range []struct {
		recordType uint16
		wire       turbotunnel.WireConfig
	}{
		{dns.RRTypeTXT, turbotunnel.WireConfig{}},
		{dns.RRTypeTXT, turbotunnel.WireConfig{ClientIDSize: 2}},
		{dns.RRTypeTXT, turbotunnel.WireConfig{ClientIDSize: 8, Compat: true}},
		{dns.RRTypeCNAME, turbotunnel.WireConfig{}},
		{dns.RRTypeAAAA, turbotunnel.WireConfig{}},
	} {
		recordType = config.recordType
		seed := rand.Uint64()
		queries := &unusualQueries{r: rand.New(rand.NewPCG(seed, 0)), n: 2000, from: []net.Addr{udp, &tcpConn{Conn: conn}}}
		for _, payload := range [][]byte{[]byte("abcd1234"), dataPayload("abcd", firstPacket(1)), dataPayload("ab", firstPacket(1))} {
			query, err := dns.MessageFromWireFormat(queryWith(t, payload))
			if err != nil {
				t.Fatal(err)
			}
			queries.good = append(queries.good, query)
		}
		func() {
			name := fmt.Sprintf("record type %d, %+v, seed %d", config.recordType, config.wire, seed)
			defer func() {
				if v := recover(); v != nil {
					t.Fatalf("%s: %v after the query %x\n%s", name, v, queries.last, debug.Stack())
				}
			}()
			ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
			defer ttConn.Close()
			ch, paths := make(chan *record, queries.n), newClientPaths(nil)
			recvLoop(testDomain, queries, ttConn, newRecentAnswers(), paths, newShortNames(), ch, nil, &ServerStats{}, config.wire)
			close(ch)
			for rec := range ch {
				if rec.Answer != nil {
					rec.Answer.ready, rec.Answer.payload = true, make([]byte, 10)
				}
				if _, tcp := rec.Addr.(*tcpConn); tcp {
					rec.Addr = udp
				}
				if err := sendResponse(discard{}, paths, rec, testDomain); err != nil {
					t.Error(err)
				}
				buf, err := rec.Resp.WireFormat()
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if resp, err := dns.MessageFromWireFormat(buf); err != nil || resp.Flags&0x8000 == 0 {
					t.Errorf("%s: not a response: %x, %v", name, buf, err)
				}
			}
		}()
	}
}
