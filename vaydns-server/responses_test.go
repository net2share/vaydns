package main

import (
	"testing"

	"github.com/net2share/vaydns/dns"
)

// Some resolvers do not take an answer without AA (0x0400), and if a response got an answer,
// two servers could answer each other forever.
func TestResponseFor(t *testing.T) {
	name := append(dns.Name{[]byte("MFrGG")}, testDomain...) // resolvers may change the case
	const response, noError = 0x8000, 0x8400
	for what, test := range map[string]struct {
		change   func(query *dns.Message)
		flags    uint16 // of the response, or 0 for none
		payload  string
		ednsCode uint32
	}{
		"query":               {func(*dns.Message) {}, noError, "abc", 0},
		"response":            {func(m *dns.Message) { m.Flags |= 0x8000 }, 0, "", 0},
		"another type":        {func(m *dns.Message) { m.Question[0].Type = recordType + 1 }, noError | dns.RcodeNameError, "", 0},
		"another domain":      {func(m *dns.Message) { m.Question[0].Name = name[:2] }, response | dns.RcodeNameError, "", 0},
		"not base32":          {func(m *dns.Message) { m.Question[0].Name = append(dns.Name{[]byte("a-b")}, testDomain...) }, noError | dns.RcodeNameError, "", 0},
		"two questions":       {func(m *dns.Message) { m.Question = append(m.Question, m.Question[0]) }, response | dns.RcodeFormatError, "", 0},
		"another operation":   {func(m *dns.Message) { m.Flags |= 2 << 11 }, noError | dns.RcodeNotImplemented, "", 0},
		"another EDNS":        {func(m *dns.Message) { m.Additional[0].TTL = 1 << 16 }, response, "", 1 << 24}, // BADVERS
		"two records of EDNS": {func(m *dns.Message) { m.Additional = append(m.Additional, m.Additional[0]) }, response | dns.RcodeFormatError, "", 0},
	} {
		query := &dns.Message{
			ID:         0x1234,
			Flags:      0x0100,
			Question:   []dns.Question{{Name: name, Type: recordType, Class: dns.ClassIN}},
			Additional: []dns.RR{{Type: dns.RRTypeOPT, Class: 4096}},
		}
		test.change(query)
		resp, payload := responseFor(query, testDomain)
		if test.flags == 0 {
			if resp != nil {
				t.Errorf("%s: answered", what)
			}
			continue
		}
		if resp == nil || resp.ID != query.ID || resp.Flags != test.flags || len(resp.Question) != len(query.Question) || string(payload) != test.payload {
			t.Errorf("%s: response %+v with %q, expected flags %04x and %q", what, resp, payload, test.flags, test.payload)
		} else if len(resp.Additional) != 1 || int(resp.Additional[0].Class) != maxUDPPayload || resp.Additional[0].TTL != test.ednsCode {
			t.Errorf("%s: EDNS %+v", what, resp.Additional)
		}
	}
}
