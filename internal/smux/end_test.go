package smux

import (
	"io"
	"testing"
)

// Read looks for data first, and then for the end of the stream. When both arrive in between,
// the data still comes first.
func TestDataBeforeEnd(t *testing.T) {
	config := DefaultConfig()
	config.Version = 2
	s := newStream(1, config.MaxFrameSize, &Session{config: config})
	p := make([]byte, 10)
	if _, err := s.tryReadV2(p); err != ErrWouldBlock {
		t.Fatal(err)
	}
	data := defaultAllocator.Get(4)
	copy(*data, "last")
	s.pushBytes(data)
	s.fin()
	if err := s.waitRead(); err != nil {
		t.Fatalf("the end comes before the last data: %v", err)
	}
	if n, err := s.Read(p); err != nil || string(p[:n]) != "last" {
		t.Errorf("read %q, %v", p[:n], err)
	}
	if n, err := s.Read(p); n != 0 || err != io.EOF {
		t.Errorf("read %d bytes, %v, expected the end", n, err)
	}
}
