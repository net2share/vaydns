package smux

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// heldConn passes on what is written to it, but Write returns only when it gets a result, as if
// the goroutine did not run for so long.
type heldConn struct {
	net.Conn
	results chan error
	closed  chan struct{}
}

func (c *heldConn) Write(p []byte) (int, error) {
	c.Conn.Write(p)
	select {
	case err := <-c.results:
		return len(p), err
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *heldConn) Close() error {
	close(c.closed)
	return c.Conn.Close()
}

// The peer can answer, and even close the stream, before OpenStream returns: what it has sent is
// there then. If the stream does not open after all, nothing of it is left.
func TestAnswerBeforeStreamIsOpen(t *testing.T) {
	errWrite := errors.New("the write has failed")
	for _, version := range []byte{1, 2} {
		for _, test := range []struct {
			name string
			then func(client *Session, conn *heldConn, peer net.Conn)
			err  error
		}{
			{"opens", func(_ *Session, conn *heldConn, _ net.Conn) { conn.results <- nil }, nil},
			{"sending fails", func(_ *Session, conn *heldConn, _ net.Conn) { conn.results <- errWrite }, errWrite},
			{"session closed", func(client *Session, _ *heldConn, _ net.Conn) { client.Close() }, io.ErrClosedPipe},
			{"peer gone", func(_ *Session, conn *heldConn, peer net.Conn) {
				peer.Close()
				synctest.Wait()
				conn.results <- nil
			}, io.EOF},
			{"timeout", func(*Session, *heldConn, net.Conn) {}, ErrTimeout},
		} {
			t.Run(fmt.Sprintf("v%d, %s", version, test.name), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a, peer := net.Pipe()
					defer peer.Close()
					conn := &heldConn{a, make(chan error, 1), make(chan struct{})}
					config := DefaultConfig()
					config.Version, config.KeepAliveDisabled = int(version), true
					client, err := Client(conn, config)
					if err != nil {
						t.Fatal(err)
					}
					defer client.Close()

					go func() {
						hdr := make([]byte, headerSize)
						if _, err := io.ReadFull(peer, hdr); err != nil {
							t.Error(err)
							return
						}
						greeting := append(hdr[:headerSize:headerSize], "greeting"...)
						greeting[1] = cmdPSH
						binary.LittleEndian.PutUint16(greeting[2:], 8)
						peer.Write(greeting)
						hdr[1] = cmdFIN
						peer.Write(hdr)
						synctest.Wait() // until the client has handled that
						test.then(client, conn, peer)
						if test.err == nil {
							conn.results <- nil // for the window update and the end of version 2
							io.Copy(io.Discard, peer)
						}
					}()
					stream, err := client.OpenStream()
					if err != test.err {
						t.Fatalf("error %v, expected %v", err, test.err)
					}
					if err == nil {
						stream.SetReadDeadline(time.Now().Add(time.Minute))
						if data, err := io.ReadAll(struct{ io.Reader }{stream}); string(data) != "greeting" || err != nil {
							t.Errorf("read %q, %v", data, err)
						}
						client.streamClosed(stream.ID())
					}
					client.streamLock.Lock()
					defer client.streamLock.Unlock()
					if n := len(client.streams); n > 0 {
						t.Errorf("%d streams are left", n)
					}
					if n := atomic.LoadInt32(&client.bucket); n != int32(config.MaxReceiveBuffer) {
						t.Errorf("room for %d bytes, expected %d", n, config.MaxReceiveBuffer)
					}
				})
			})
		}
	}
}
