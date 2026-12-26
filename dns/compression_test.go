package dns

import (
	"bytes"
	"testing"
)

func mustNewName(labels ...string) Name {
	var name Name
	for _, label := range labels {
		name = append(name, []byte(label))
	}
	return name
}

func TestWriteNameCompression(t *testing.T) {
	builder := newMessageBuilder()
	for _, test := range []struct {
		name     Name
		expected string
	}{
		{mustNewName("a", "example", "com"), "\x01a\x07example\x03com\x00"}, // at offsets 0, 2, 10
		{mustNewName("a", "example", "com"), "\xc0\x00"},                    // 15
		{mustNewName("b", "example", "com"), "\x01b\xc0\x02"},               // 17
		{mustNewName("com"), "\xc0\x0a"},                                    // 21
		{mustNewName("b", "example", "com"), "\xc0\x11"},                    // 23
		{mustNewName(), "\x00"},                                             // 25
		// A label with a dot is not the same as two labels.
		{mustNewName("example.com"), "\x0bexample.com\x00"}, // 26
		{mustNewName("example", "com"), "\xc0\x02"},         // 39
		// Names are compared with their exact bytes.
		{mustNewName("COM"), "\x03COM\x00"},                                 // 41
		{mustNewName("\x03com", "com"), "\x04\x03com\xc0\x0a"},              // 46
		{mustNewName("\x00", "\xff"), "\x01\x00\x01\xff\x00"},               // 53
		{mustNewName("c", "\x00", "\xff"), "\x01c\xc0\x35"},                 // 58
		{mustNewName("d", "b", "example", "com"), "\x01d\xc0\x11"},          // 62
		{mustNewName("d", "b", "example", "com"), "\xc0\x3e"},               // 66
		{mustNewName("e", "example", "org"), "\x01e\x07example\x03org\x00"}, // 68
	} {
		before := len(builder.Bytes())
		builder.WriteName(test.name)
		if got := builder.Bytes()[before:]; string(got) != test.expected {
			t.Errorf("%v at offset %d: expected %+q, got %+q", test.name, before, test.expected, got)
		}
	}
}

// A compression pointer has 14 bits.
func TestWriteNameCompressionFarAway(t *testing.T) {
	for _, test := range []struct {
		offset   int
		expected string
	}{
		{0x3fff, "\xff\xff"},
		{0x4000, "\x01a\x00"},
	} {
		builder := newMessageBuilder()
		builder.w.Write(make([]byte, test.offset))
		builder.WriteName(mustNewName("a"))
		before := len(builder.Bytes())
		builder.WriteName(mustNewName("a"))
		if got := builder.Bytes()[before:]; string(got) != test.expected {
			t.Errorf("name at offset %#x: expected %+q, got %+q", test.offset, test.expected, got)
		}
	}
}

func TestNewNameLength(t *testing.T) {
	label := func(n int) []byte { return bytes.Repeat([]byte("a"), n) }
	for _, test := range []struct {
		labels   [][]byte
		expected error
	}{
		{nil, nil},
		{[][]byte{label(63), label(63), label(63), label(61)}, nil}, // 255 octets with the root label
		{[][]byte{label(63), label(63), label(63), label(62)}, ErrNameTooLong},
		{bytes.SplitAfter(label(127), []byte("a"))[:127], nil}, // 127 labels of 1 octet
		{bytes.SplitAfter(label(128), []byte("a"))[:128], ErrNameTooLong},
		{[][]byte{label(64)}, ErrLabelTooLong},
		{[][]byte{label(1), {}, label(1)}, ErrZeroLengthLabel},
	} {
		if _, err := NewName(test.labels); err != test.expected {
			t.Errorf("%d labels: expected %v, got %v", len(test.labels), test.expected, err)
		}
	}
}

// Every message that is built or parsed calls NewName several times.
func TestNewNameAllocates(t *testing.T) {
	labels := mustNewName("a", "example", "com")
	if n := testing.AllocsPerRun(100, func() { NewName(labels) }); n != 0 {
		t.Errorf("%v allocations", n)
	}
}
