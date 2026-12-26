package noise

import (
	"io"
	"net"
	"runtime"
	"testing"
	"time"
)

// Close ends the reading goroutine, also while it holds data that nobody has
// read.
func TestCloseWithUnreadData(t *testing.T) {
	before := runtime.NumGoroutine()

	a, b := net.Pipe()
	privkey, err := GeneratePrivkey()
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan error, 1)
	var client, server io.ReadWriteCloser
	go func() {
		var err error
		server, err = NewServer(b, privkey)
		ch <- err
	}()
	client, err = NewClient(a, PubkeyFromPrivkey(privkey))
	if err != nil {
		t.Fatal(err)
	}
	if err := <-ch; err != nil {
		t.Fatal(err)
	}

	// The write returns when the client has taken the message.
	if _, err := server.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}

	// The goroutine of the server ends because the transport is closed.
	deadline := time.Now().Add(10 * time.Second)
	for runtime.NumGoroutine() > before {
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutines are left", runtime.NumGoroutine()-before)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
