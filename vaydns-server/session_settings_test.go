package main

import (
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
)

// listenKCP returns a server that does not accept sessions yet, its listener and its key.
func listenKCP(t *testing.T) (*testServer, *kcp.Listener, []byte) {
	t.Helper()
	privkey, err := noise.GeneratePrivkey()
	if err != nil {
		t.Fatal(err)
	}
	sessions := newSessionTable(time.Minute)
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, "")
	ln, err := kcp.ServeConn(nil, 0, 0, sessionPacketConn{ttConn, sessions})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close(); ttConn.Close() })
	return &testServer{ttConn, sessions, noise.PubkeyFromPrivkey(privkey)}, ln, privkey
}

// A session has the window and the keepalive of the server's settings. Clients give up a
// session in which nothing arrives.
func TestSessionSettings(t *testing.T) {
	const window, keepAlive = 200, 50 * time.Millisecond
	srv, ln, privkey := listenKCP(t)
	go acceptSessions(ln, srv.sessions, privkey, testMTU, "127.0.0.1:0", keepAlive, window)

	// KCP acknowledges the packet each time, and says how many it still takes. The one that it
	// has got may count. At first, the settings are not there yet.
	const id = turbotunnel.ClientID("window")
	waitFor(t, "a window as in the settings", func() bool {
		queueKCP(srv.ttConn, firstPacket(7), id)
		select {
		case p := <-srv.ttConn.OutgoingQueue(id):
			n := binary.LittleEndian.Uint16(p[6:])
			return n == window || n == window-1
		case <-time.After(20 * time.Second):
			t.Fatal("no acknowledgement")
			return false
		}
	})

	rw, err := handshake(t, newClientConn(t, srv, "idle"), 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer time.AfterFunc(20*time.Second, func() { rw.Close() }).Stop()
	start := time.Now()
	if _, err := io.ReadFull(rw, make([]byte, 8)); err != nil { // the header of an smux frame
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second { // the default is 10 s
		t.Errorf("a keepalive after %v, expected %v", d, keepAlive)
	}
}

// A client has only some time for the handshake, but after it, the session has all the time.
func TestTimeForHandshake(t *testing.T) {
	srv, ln, privkey := listenKCP(t)
	ln.SetDeadline(time.Now().Add(time.Minute))
	accept := func(timeout time.Duration) (io.ReadWriteCloser, error) {
		conn, err := ln.AcceptKCP()
		if err != nil {
			t.Fatal(err)
		}
		srv.sessions.add(conn)
		t.Cleanup(func() { srv.sessions.remove(conn); conn.Close() })
		defer time.AfterFunc(20*time.Second, func() { conn.Close() }).Stop()
		return serverNoiseHandshake(conn, srv.sessions, privkey, timeout)
	}

	queueKCP(srv.ttConn, firstPacket(7), "silent")
	start := time.Now()
	if _, err := accept(10 * time.Millisecond); !errors.Is(err, errHandshake) || time.Since(start) > 15*time.Second {
		t.Errorf("a silent client: %v after %v", err, time.Since(start))
	}

	for timeout := 100 * time.Millisecond; ; timeout *= 2 { // on a busy machine, it may be too short
		client := newClientConn(t, srv, timeout.String())
		go func() {
			if rw, err := handshake(t, client, 20*time.Second); err == nil {
				time.Sleep(timeout + 50*time.Millisecond)
				rw.Write([]byte("data"))
			}
		}()
		rw, err := accept(timeout)
		if err == nil {
			_, err = io.ReadFull(rw, make([]byte, len("data")))
		}
		if err == nil {
			return
		}
		if timeout > 5*time.Second {
			t.Fatal(err)
		}
	}
}
