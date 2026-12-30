package main

import (
	"testing"

	"github.com/net2share/vaydns/dns"
)

// The largest response with A or AAAA records must not be larger than the limit, but
// use it, unless it has as many records as resolvers accept.
func TestMultiRRSize(t *testing.T) {
	defer func(saved uint16) { recordType = saved }(recordType)
	labels := [][]byte{make([]byte, 63), make([]byte, 63), make([]byte, 63), make([]byte, 61)}
	name, err := dns.NewName(labels)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		qtype       uint16
		limit       int
		size, bytes int
	}{
		{dns.RRTypeA, 1232, 59, 175},
		{dns.RRTypeA, 1241, 59, 175},
		{dns.RRTypeA, 1242, 60, 178}, // an exact fit
		{dns.RRTypeA, 4096, 100, 298},
		{dns.RRTypeAAAA, 1232, 33, 493},
		{dns.RRTypeAAAA, 4096, 100, 1498},
		{dns.RRTypeAAAA, 300, 0, 0},
	} {
		recordType = test.qtype
		encode := dns.EncodeRDataA
		if test.qtype == dns.RRTypeAAAA {
			encode = dns.EncodeRDataAAAA
		}
		n := maxPayload(recordType, test.limit, maxNameLen, nil)
		if n != test.bytes {
			t.Errorf("type %d, %d bytes: room for %d bytes, expected %d", test.qtype, test.limit, n, test.bytes)
		}
		if n == 0 {
			continue
		}
		if records := len(encode(make([]byte, n))); records != test.size {
			t.Errorf("type %d, %d bytes: %d records, expected %d", test.qtype, test.limit, records, test.size)
		}
		query := &dns.Message{ID: 1, Question: []dns.Question{{Name: name, Type: test.qtype, Class: dns.ClassIN}},
			Additional: []dns.RR{{Type: dns.RRTypeOPT, Class: 4096}}}
		resp, _ := responseFor(query, dns.Name{})
		if err := encodeResponsePayload(&record{Resp: resp}, make([]byte, n), nil); err != nil {
			t.Fatal(err)
		}
		if buf, err := resp.WireFormat(); err != nil || len(buf) > test.limit {
			t.Errorf("type %d: response of %d bytes, %v, expected at most %d", test.qtype, len(buf), err, test.limit)
		}
	}
}
