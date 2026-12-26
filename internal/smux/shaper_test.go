package smux

import (
	"io"
	"net"
	"testing"
	"time"
)

// slowConn writes about 1 MB/s.
type slowConn struct{ net.Conn }

func (c slowConn) Write(p []byte) (int, error) {
	time.Sleep(time.Duration(len(p)) * time.Microsecond)
	return c.Conn.Write(p)
}

// A stream must not wait as long as others are busy.
func TestSmallRequestBesideDownloads(t *testing.T) {
	// Answers "d" with endless data, and everything else with one byte.
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				kind := make([]byte, 1)
				io.ReadFull(conn, kind)
				for err := error(nil); kind[0] == 'd' && err == nil; {
					_, err = conn.Write(make([]byte, 32768))
				}
				conn.Write(kind)
				io.Copy(io.Discard, conn)
			}()
		}
	}()

	// The server is a proxy to it.
	config := DefaultConfig()
	config.Version = 2
	config.MaxFrameSize = 4096
	a, b := net.Pipe()
	server, err := Server(slowConn{a}, config)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		for {
			stream, err := server.AcceptStream()
			if err != nil {
				return
			}
			go func() {
				conn, err := net.Dial("tcp", upstream.Addr().String())
				if err != nil {
					return
				}
				go io.Copy(conn, stream)
				io.Copy(stream, conn)
			}()
		}
	}()

	client, err := Client(b, config)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for i := 0; i < 4; i++ {
		stream, err := client.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		stream.Write([]byte("d"))
		go io.Copy(io.Discard, stream)
	}
	time.Sleep(time.Second)

	start := time.Now()
	stream, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	stream.SetDeadline(start.Add(10 * time.Second))
	stream.Write([]byte("s"))
	if _, err := io.ReadFull(stream, make([]byte, 1)); err != nil {
		t.Fatalf("no answer after %v: %v", time.Since(start), err)
	}
	t.Logf("answer after %v", time.Since(start))
}
