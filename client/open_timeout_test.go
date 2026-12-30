package client

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/internal/smux"
	"github.com/net2share/vaydns/turbotunnel"
)

// While the connection takes no data, a stream cannot be opened. Then the program waits for
// OpenStreamTimeout or its context, and a stream that opens after that does not stay open.
func TestOpenStreamTimeout(t *testing.T) {
	// KCP has goroutines outside of the bubble. This is only for the number of the session.
	queue := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, "")
	defer queue.Close()
	number, err := kcp.NewConn2(turbotunnel.DummyAddr{}, nil, 0, 0, queue)
	if err != nil {
		t.Fatal(err)
	}
	defer number.Close()
	open := func() (*smux.Stream, error) { return nil, smux.ErrTimeout }
	if _, err := openStream(t.Context(), 1, time.Minute, open); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the time limit of smux: %v", err)
	}
	synctest.Test(t, func(t *testing.T) {
		clientConn, serverConn := net.Pipe()
		defer serverConn.Close()
		sess, err := smux.Client(clientConn, new(Tunnel).smuxConfig())
		if err != nil {
			t.Fatal(err)
		}
		defer sess.Close()
		l := &link{settings: &Tunnel{OpenStreamTimeout: 3 * time.Second}}
		s := &session{Session: sess, conn: number, live: newLiveness()}

		start := time.Now()
		_, _, err = l.open(t.Context(), s, logrusLogger, false)
		if d := time.Since(start); d != 3*time.Second || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("after %v: %v", d, err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		start = time.Now()
		_, _, err = l.open(ctx, s, logrusLogger, false)
		if d := time.Since(start); d != time.Second || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("with a context for 1 s, after %v: %v", d, err)
		}

		go io.Copy(io.Discard, serverConn)
		time.Sleep(time.Second)
		if n := sess.NumStreams(); n != 0 {
			t.Errorf("%d streams are open", n)
		}
	})
}
