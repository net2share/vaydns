// Package dnstest makes unusual DNS messages out of normal ones, for tests of what reads
// messages from the network. A panic there ends the whole program.
package dnstest

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"slices"

	"github.com/net2share/vaydns/dns"
)

// Change returns the wire format of m after one to three random changes.
func Change(r *rand.Rand, m dns.Message) []byte {
	m.Question = slices.Clone(m.Question)
	m.Answer, m.Additional = slices.Clone(m.Answer), slices.Clone(m.Additional)
	n := 1 + r.IntN(3)
	for range n {
		changeMessage(r, &m)
	}
	buf, err := m.WireFormat()
	if err != nil {
		return nil
	}
	if r.IntN(2) == 0 {
		buf = changeBytes(r, buf)
	}
	return buf
}

func changeMessage(r *rand.Rand, m *dns.Message) {
	records := []*[]dns.RR{&m.Answer, &m.Authority, &m.Additional}[r.IntN(3)]
	number := []uint16{0, 1, 2, 5, 12, 16, 28, 41, 255, 512, 1232, 4096, 65535, uint16(r.Uint32())}[r.IntN(14)]
	switch r.IntN(12) {
	case 0:
		m.Flags = uint16(r.Uint32())
	case 1:
		m.Flags ^= 1 << r.IntN(16)
	case 2:
		m.Question = nil
	case 3:
		m.Question = append(m.Question, m.Question...)
	case 4:
		if len(m.Question) > 0 {
			m.Question[0].Name = changeName(r, m.Question[0].Name)
		}
	case 5:
		if len(m.Question) > 0 {
			m.Question[0].Type = number
		}
	case 6:
		*records = nil
	case 7:
		if len(*records) > 0 {
			*records = append(*records, (*records)[r.IntN(len(*records))])
		}
	case 8:
		*records = append(*records, dns.RR{Type: number, Class: uint16(r.Uint32()), TTL: r.Uint32(), Data: make([]byte, r.IntN(20))})
	default:
		if len(*records) == 0 {
			return
		}
		rr := &(*records)[r.IntN(len(*records))]
		switch r.IntN(5) {
		case 0:
			rr.Name = changeName(r, rr.Name)
		case 1:
			rr.Type = number
		case 2:
			rr.Class = number // the size, in an OPT record
		case 3:
			rr.TTL = 1 << r.IntN(32) // there, also the version
		case 4:
			rr.Data = changeBytes(r, rr.Data)
		}
	}
}

func changeName(r *rand.Rand, name dns.Name) dns.Name {
	name = slices.Clone(name)
	switch i := r.IntN(6); {
	case i == 0 || len(name) == 0:
		return dns.Name{bytes.Repeat([]byte{byte(r.Uint32())}, 1+r.IntN(63))}
	case i == 1:
		return name[r.IntN(len(name)+1):]
	case i == 2:
		return name[:r.IntN(len(name)+1)]
	case i == 3:
		return slices.Insert(name, r.IntN(len(name)+1), []byte("label"))
	default:
		label := &name[r.IntN(len(name))]
		if *label = changeBytes(r, *label); len(*label) == 0 || len(*label) > 63 {
			*label = []byte("x")
		}
		return name
	}
}

func changeBytes(r *rand.Rand, p []byte) []byte {
	p = bytes.Clone(p)
	switch i := r.IntN(5); {
	case i == 0 || len(p) == 0:
		return append(p, make([]byte, r.IntN(4))...)
	case i == 1:
		return p[:r.IntN(len(p))]
	case i == 2 && len(p) >= 12: // the numbers of questions and records, if p is a message
		binary.BigEndian.PutUint16(p[4+2*r.IntN(4):], uint16(r.IntN(4)))
	case i == 3:
		p[r.IntN(len(p))] ^= 1 << r.IntN(8)
	default:
		p[r.IntN(len(p))] = byte(r.Uint32())
	}
	return p
}
