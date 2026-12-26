package smux

import (
	"io"
	"net"
	"testing"
	"time"
)

// When the peer closes a stream, it takes no more data. A Write that waits for it must
// end then, and later ones as well.
func TestWriteAfterPeerClosed(t *testing.T) {
	config := DefaultConfig()
	config.Version = 2
	a, b := net.Pipe()
	server, err := Server(a, config)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := Client(b, config)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	writer, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() {
		_, err := writer.Write(make([]byte, 100*config.MaxStreamBuffer))
		ended <- err
	}()
	reader, err := server.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(reader, make([]byte, 1000)); err != nil {
		t.Fatal(err)
	}
	reader.Close()
	select {
	case err := <-ended:
		if err == nil {
			t.Error("no error")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Write has not ended")
	}
	writer.SetWriteDeadline(time.Now().Add(20 * time.Second))
	if _, err := writer.Write([]byte("x")); err != io.EOF {
		t.Errorf("the next Write: %v", err)
	}
}
