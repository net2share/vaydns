package noise

import (
	"bytes"
	"encoding/hex"
	"io"
	"testing"
)

// This is the first message that v0.2.9 sends to the server with the private key 0101... If
// the server does not take it, no released client can connect any more. Tests with the client
// and the server of today do not show that.
const firstMessage = "003092d425030b1f7d8241ac5a09ad93782059474b6a02d6d673b5991f383d13930022ef1b9a99d116224329d367cfa14b63"

type recordedConn struct {
	io.Reader
	bytes.Buffer
}

func (c *recordedConn) Read(p []byte) (int, error) { return c.Reader.Read(p) }
func (c *recordedConn) Close() error               { return nil }

func TestReleasedClient(t *testing.T) {
	message, err := hex.DecodeString(firstMessage)
	if err != nil {
		t.Fatal(err)
	}
	conn := &recordedConn{Reader: bytes.NewReader(message)}
	if _, err := NewServer(conn, bytes.Repeat([]byte{1}, KeyLen)); err != nil {
		t.Error(err)
	}
	if n := conn.Len(); n != len(message) {
		t.Errorf("an answer of %d bytes, expected %d", n, len(message))
	}
	// The key of the server is a part of the handshake: another server cannot answer.
	conn = &recordedConn{Reader: bytes.NewReader(message)}
	if _, err := NewServer(conn, bytes.Repeat([]byte{2}, KeyLen)); err == nil || conn.Len() != 0 {
		t.Errorf("a server with another key answered: %v", err)
	}
}
