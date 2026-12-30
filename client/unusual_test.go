package client

import (
	"math/rand/v2"
	"net"
	"runtime/debug"
	"testing"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/dnstest"
	"github.com/net2share/vaydns/turbotunnel"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

// answersWith returns an answer of the server for each record type.
func answersWith(t *testing.T, id turbotunnel.ClientID, domain dns.Name, payload []byte) map[uint16]dns.Message {
	t.Helper()
	inName := func(encode func([]byte, dns.Name) ([]byte, error)) [][]byte {
		data, err := encode(payload, domain)
		if err != nil {
			t.Fatal(err)
		}
		return [][]byte{data}
	}
	answers := make(map[uint16]dns.Message)
	for rrType, records := range map[uint16][][]byte{
		dns.RRTypeTXT: {dns.EncodeRDataTXT(payload)}, dns.RRTypeNULL: {dns.EncodeRDataNULL(payload)}, dns.RRTypeCAA: {dns.EncodeRDataCAA(payload)},
		dns.RRTypeA: dns.EncodeRDataA(payload), dns.RRTypeAAAA: dns.EncodeRDataAAAA(payload),
		dns.RRTypeCNAME: inName(dns.EncodeRDataCNAME), dns.RRTypeNS: inName(dns.EncodeRDataNS), dns.RRTypeMX: inName(dns.EncodeRDataMX), dns.RRTypeSRV: inName(dns.EncodeRDataSRV),
		dns.RRTypePRIVATE: {dns.EncodeRDataNULL(payload)}, dns.RRTypeHTTPS: {dns.EncodeRDataHTTPS(payload)}, dns.RRTypePTR: inName(dns.EncodeRDataCNAME),
	} {
		answer := *answerTo(id, nil)
		answer.Question[0].Type, answer.Question[0].Class = rrType, dns.ClassIN
		answer.Additional = []dns.RR{{Type: dns.RRTypeOPT, Class: 1232}}
		for _, data := range records {
			answer.Answer = append(answer.Answer, dns.RR{Name: answer.Question[0].Name, Type: rrType, Class: dns.ClassIN, TTL: 60, Data: data})
		}
		answers[rrType] = answer
	}
	return answers
}

// unusualAnswers is a connection with n answers that are not quite right.
type unusualAnswers struct {
	net.PacketConn // its other methods are not used
	r              *rand.Rand
	n              int
	good           dns.Message
	last           []byte
}

func (a *unusualAnswers) ReadFrom(p []byte) (int, net.Addr, error) {
	if a.n--; a.n < 0 {
		return 0, nil, net.ErrClosed
	}
	a.last = dnstest.Change(a.r, a.good)
	return copy(p, a.last), turbotunnel.DummyAddr{}, nil
}

// Whatever a resolver sends, or somebody in its name, the client must not stop.
func TestUnusualAnswers(t *testing.T) {
	logger, _ := logtest.NewNullLogger()
	logger.SetLevel(log.PanicLevel)
	domain := dns.Name{[]byte("t"), []byte("test")}
	search, _, _ := newTestSearch(new(idMemory))
	for rrType, good := range answersWith(t, search.ids[0], domain, payloadOf(ackPacket(testConv), ackPacket(testConv+1))) {
		seed := rand.Uint64()
		answers := &unusualAnswers{r: rand.New(rand.NewPCG(seed, 0)), n: 1500, good: good}
		func() {
			defer func() {
				if v := recover(); v != nil {
					t.Fatalf("record type %d, seed %d: %v after the answer %x\n%s", rrType, seed, v, answers.last, debug.Stack())
				}
			}()
			search.start(testConv)
			c := &DNSPacketConn{domain: domain, rrType: rrType, search: search, forgedStats: &ForgedStats{log: logger}, pollChan: make(chan struct{}, 1),
				QueuePacketConn: turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")}
			defer c.Close()
			if err := c.recvLoop(answers, &dnsTransport{known: new(knownSession)}, turbotunnel.DummyAddr{}); err != net.ErrClosed {
				t.Errorf("record type %d: %v", rrType, err)
			}
			for answers.n = 500; answers.n > 0; { // these come before, for UDP
				buf := make([]byte, 4096)
				n, _, _ := answers.ReadFrom(buf)
				if resp, err := dns.MessageFromWireFormat(buf[:n]); err == nil {
					isAnswer(&resp, domain, rrType)
					canBeAnswer(&resp)
				}
			}
		}()
	}
}
