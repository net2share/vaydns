package dns

import (
	"bytes"
	"encoding/hex"
	"io"
	"slices"
	"strings"
	"testing"
)

func TestParseRecordType(t *testing.T) {
	for name, expected := range map[string]uint16{
		"txt": 16, "NULL": 10, "cname": 5, "a": 1, "aaaa": 28, "mx": 15, "ns": 2, "srv": 33, "caa": 257,
		"private": 65399, "https": 65, "Ptr": 12, "65280": 65280, "65400": 65400, "65534": 65534,
	} {
		if got, err := ParseRecordType(name); got != expected || err != nil {
			t.Errorf("%s: %d, %v", name, got, err)
		}
	}
	const expected = `unknown record type "svcb": must be one of: txt, cname, null, a, aaaa, mx, ns, srv, caa, private, https, ptr, or a number for private use from 65280 to 65534`
	if got, err := ParseRecordType("svcb"); err == nil || err.Error() != expected {
		t.Errorf("svcb: %d, %v", got, err)
	}
	for _, s := range []string{"", "0", "16", "65279", "65535", "65536", "130936", "-65400", "0xff78", "65400.0", " 65400"} {
		if got, err := ParseRecordType(s); err == nil {
			t.Errorf("%q: %d", s, got)
		}
	}
}

func TestRDataHTTPS(t *testing.T) {
	for _, p := range [][]byte{{}, {0}, []byte("payload"), bytes.Repeat([]byte{0xff}, 1000), make([]byte, 65535-httpsOverhead)} {
		rdata := EncodeRDataHTTPS(p)
		if len(rdata) != len(p)+httpsOverhead {
			t.Errorf("%d bytes for %d", len(rdata), len(p))
		}
		if got, err := DecodeRDataHTTPS(rdata); err != nil || !bytes.Equal(got, p) {
			t.Errorf("%d bytes: got %d, %v", len(p), len(got), err)
		}
	}
	// Resolvers and tools know this form as: 1 . key65280="abc"
	if got := hex.EncodeToString(EncodeRDataHTTPS([]byte("abc"))); got != "0001"+"00"+"ff00"+"0003"+"616263" {
		t.Errorf("got %s", got)
	}
}

func TestDecodeRDataHTTPS(t *testing.T) {
	const data, alpn = "\xff\x00\x00\x02hi", "\x00\x01\x00\x03\x02h2"
	for _, test := range []struct {
		name  string
		rdata string
		err   error // if nil, the payload is "hi"
	}{
		{"ours", "\x00\x01\x00" + data, nil},
		{"another priority", "\x00\x07\x00" + data, nil},
		{"with a target", "\x00\x01\x01a\x07example\x00" + data, nil},
		{"with parameters around it", "\x00\x01\x00" + alpn + data + "\xff\x01\x00\x01x", nil},
		{"of a web server", "\x00\x01\x00" + alpn + "\x00\x04\x00\x04\x0a\x0a\x22\x22", errNoHTTPSKey},
		{"an alias", "\x00\x00\x01a\x07example\x00", errNoHTTPSKey},
		{"empty", "", io.ErrUnexpectedEOF},
		{"no target", "\x00\x01", io.ErrUnexpectedEOF},
		{"half a target", "\x00\x01\x05abc", io.ErrUnexpectedEOF},
		{"a target without its end", "\x00\x01\x03abc", io.ErrUnexpectedEOF},
		{"a shortened target", "\x00\x01\xc0\x0c" + data, ErrReservedLabelType},
		{"half a parameter", "\x00\x01\x00" + alpn[:3], io.ErrUnexpectedEOF},
		{"a parameter that is too long", "\x00\x01\x00\xff\x00\x00\x03hi", io.ErrUnexpectedEOF},
		{"another parameter that is too long", "\x00\x01\x00\x00\x01\xff\xff" + data, io.ErrUnexpectedEOF},
	} {
		got, err := DecodeRDataHTTPS([]byte(test.rdata))
		if err != test.err || err == nil && string(got) != "hi" {
			t.Errorf("%s: %q, %v, expected %v", test.name, got, err, test.err)
		}
	}
}

// Resolvers shorten the name in the data of these types with a pointer to an earlier one. In HTTPS
// and private records, the bytes stay as they are, also if they look like a pointer.
func TestReadShortenedNames(t *testing.T) {
	domain := mustParseName("t.example.com")
	payload := []byte("some data")
	full, err := EncodeRDataCNAME(payload, domain)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		rrType  uint16
		shorten bool
	}{{RRTypeCNAME, true}, {RRTypeNS, true}, {RRTypePTR, true}, {RRTypeHTTPS, false}, {RRTypePRIVATE, false}, {RRTypeNULL, false}} {
		m := Message{Question: []Question{{Name: append(Name{[]byte("x")}, domain...), Type: test.rrType, Class: ClassIN}}}
		// The domain begins after the header and the first label, at 12 + 2.
		short := append(bytes.Clone(full[:len(full)-len(domain.WireFormat())]), 0xc0, 12+2)
		m.Answer = []RR{{Name: m.Question[0].Name, Type: test.rrType, Class: ClassIN, TTL: 60, Data: short}}
		// Something behind it shows that the reader goes on at the right place.
		m.Additional = []RR{{Type: RRTypeOPT, Class: 1232}}
		buf, err := m.WireFormat()
		if err != nil {
			t.Fatal(err)
		}
		got, err := MessageFromWireFormat(buf)
		if err != nil || len(got.Additional) != 1 || got.Additional[0].Class != 1232 {
			t.Fatalf("type %d: %+v, %v", test.rrType, got, err)
		}
		expected := short
		if test.shorten {
			expected = full
			if data, err := DecodeRDataCNAME(got.Answer[0].Data, domain); err != nil || !bytes.Equal(data, payload) {
				t.Errorf("type %d: %q, %v", test.rrType, data, err)
			}
		}
		if !bytes.Equal(got.Answer[0].Data, expected) {
			t.Errorf("type %d: data %x, expected %x", test.rrType, got.Answer[0].Data, expected)
		}
	}
}

// FuzzMessage: whatever a message is, reading it does not fail badly, and what it says is still the
// same after it was written and read again.
func FuzzMessage(f *testing.F) {
	name := mustParseName("abc.t.example.com")
	inName, err := EncodeRDataCNAME([]byte("payload"), name[1:])
	if err != nil {
		f.Fatal(err)
	}
	for rrType, data := range map[uint16][]byte{
		RRTypeTXT: EncodeRDataTXT([]byte("payload")), RRTypeNULL: []byte("payload"), RRTypePRIVATE: []byte("payload"),
		RRTypeCAA: EncodeRDataCAA([]byte("payload")), RRTypeHTTPS: EncodeRDataHTTPS([]byte("payload")),
		RRTypeCNAME: inName, RRTypeNS: inName, RRTypePTR: append(bytes.Clone(inName[:len(inName)-len(name[1:].WireFormat())]), 0xc0, 12+4), // shortened
		RRTypeMX: append([]byte{0, 0}, inName...), RRTypeSRV: append(make([]byte, 6), inName...),
	} {
		m := Message{ID: 1, Flags: 0x8400, Question: []Question{{name, rrType, ClassIN}},
			Answer: []RR{{name, rrType, ClassIN, 60, data}}, Additional: []RR{{Type: RRTypeOPT, Class: 1232}}}
		buf, err := m.WireFormat()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(buf)
		f.Add(buf[:len(buf)/2])
	}
	f.Add([]byte("0000\x00\x01\x00\x01\x00\x00\x00\x01\x00000\x01\xc01\x00\f000000\x00\x0f\f000000000000\xc00\x000000\x00000\x00\x00"))
	// A pointer to nothing in the data stays as it is, but it can point to a name in the new message.
	damaged := func(rr RR) bool {
		skip, ok := map[uint16]int{RRTypeCNAME: 0, RRTypeNS: 0, RRTypePTR: 0, RRTypeMX: 2, RRTypeSRV: 6}[rr.Type]
		if !ok || len(rr.Data) <= skip {
			return false
		}
		_, err := NameFromWireFormat(rr.Data[skip:])
		return err != nil
	}
	f.Fuzz(func(t *testing.T, buf []byte) {
		m, err := MessageFromWireFormat(buf)
		if err != nil || slices.ContainsFunc(slices.Concat(m.Answer, m.Authority, m.Additional), damaged) {
			return
		}
		again, err := m.WireFormat()
		if err == ErrIntegerOverflow { // names in the data can be longer than before
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if got, err := MessageFromWireFormat(again); err != nil || !messagesEqual(&got, &m) {
			t.Errorf("%x: %+v, after writing %x: %+v, %v", buf, m, again, got, err)
		}
	})
}

// FuzzRData: the data of a record is read without a panic, whatever it is, and a payload is the same
// after it was encoded and decoded.
func FuzzRData(f *testing.F) {
	for _, s := range []string{"", "\x00", "\x00\x01\x00\xff\x00\x00\x02hi", "\x00\x01\x00\x00\x01\x00\x03\x02h2", "\x00\x05issuehi",
		"\x02hi", "\x03abc\x01t\x07example\x03com\x00", strings.Repeat("\x01a", 130)} {
		f.Add([]byte(s))
	}
	domain := mustParseName("t.example.com")
	f.Fuzz(func(t *testing.T, p []byte) {
		for _, decode := range []func([]byte) ([]byte, error){DecodeRDataTXT, DecodeRDataNULL, DecodeRDataCAA, DecodeRDataHTTPS} {
			if got, err := decode(p); err == nil && len(got) > len(p) {
				t.Errorf("%d bytes from %d", len(got), len(p))
			}
		}
		for _, decode := range []func([]byte, Name) ([]byte, error){DecodeRDataCNAME, DecodeRDataNS, DecodeRDataMX, DecodeRDataSRV} {
			decode(p, domain)
		}
		if len(p) <= 65535-httpsOverhead {
			if got, err := DecodeRDataHTTPS(EncodeRDataHTTPS(p)); err != nil || !bytes.Equal(got, p) {
				t.Errorf("https: %x becomes %x, %v", p, got, err)
			}
		}
		if rdata, err := EncodeRDataCNAME(p, domain); err == nil {
			if got, err := DecodeRDataCNAME(rdata, domain); err != nil || !bytes.Equal(got, p) {
				t.Errorf("ptr: %x becomes %x, %v", p, got, err)
			}
		}
	})
}
