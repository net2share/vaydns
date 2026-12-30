package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/net2share/vaydns/internal/smux"
)

var limitClients atomic.Int32

// limitClient is a client with a ClientID of its own.
func limitClient(t *testing.T, srv *testServer) *clientConn {
	return newClientConn(t, srv, fmt.Sprintf("lim%05d", limitClients.Add(1)))
}

// warnings counts the warnings that contain text.
type warnings struct {
	text   string
	levels []log.Level
	n      atomic.Int32
}

func (w *warnings) Levels() []log.Level { return w.levels }

func (w *warnings) Fire(e *log.Entry) error {
	if strings.Contains(e.Message, w.text) {
		w.n.Add(1)
	}
	return nil
}

// countWarnings counts them until the test ends, and with more levels, those
// messages too. The server of the test logs only errors, so this is for after it
// has started.
func countWarnings(t *testing.T, text string, more ...log.Level) *warnings {
	w := &warnings{text: text, levels: append(more, log.WarnLevel)}
	hooks := log.StandardLogger().ReplaceHooks(make(log.LevelHooks))
	log.AddHook(w)
	level, out := log.GetLevel(), log.StandardLogger().Out
	log.SetLevel(slices.Max(w.levels))
	log.SetOutput(io.Discard)
	t.Cleanup(func() {
		log.StandardLogger().ReplaceHooks(hooks)
		log.SetLevel(level)
		log.SetOutput(out)
	})
	return w
}

// checkRefused opens a stream and checks that the server closes it: its end comes
// at once, long before the deadline.
func checkRefused(t *testing.T, sess *smux.Session) {
	t.Helper()
	stream, err := sess.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	stream.SetReadDeadline(time.Now().Add(time.Minute))
	if _, err := stream.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("got %v, expected that the server closes the stream", err)
	}
}

// limitServer is a server with a small limit and an echo service as the upstream.
func limitServer(t *testing.T, streams int) *testServer {
	t.Helper()
	table := newSessionTable(time.Minute)
	table.maxStreams = streams
	return startServer(t, time.Minute, table, func(c socketConn) {
		io.Copy(c, c)
		c.Close()
	})
}

func TestStreamLimit(t *testing.T) {
	const limit = 4
	srv := limitServer(t, limit)
	handlers := countHandlers()
	warned := countWarnings(t, "which is the limit")
	sess := fastSession(t, limitClient(t, srv))

	// One below the limit and at it.
	var streams []*smux.Stream
	for range limit {
		streams = append(streams, mustEcho(t, sess))
	}
	// Above it, again and again, with one line in the log.
	for range 3 {
		checkRefused(t, sess)
	}
	if n := warned.n.Load(); n != 1 {
		t.Errorf("%d warnings, expected 1", n)
	}
	// Those that are open and another client are not affected.
	for _, stream := range streams {
		if err := echoes(stream, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	other := fastSession(t, limitClient(t, srv))
	for range limit {
		mustEcho(t, other)
	}
	for _, stream := range streams {
		stream.Close()
	}
	// The places are free again, round after round.
	for range 3 {
		waitFor(t, "the handlers to end", func() bool { return handlers() == limit })
		for i := range limit {
			streams[i] = mustEcho(t, sess)
		}
		checkRefused(t, sess)
		for _, stream := range streams {
			stream.Close()
		}
	}
}

// Streams whose upstream fails or breaks off free their places too.
func TestStreamLimitAfterBrokenStreams(t *testing.T) {
	const limit = 3
	table := newSessionTable(time.Minute)
	table.maxStreams = limit
	srv := startServer(t, time.Minute, table, func(c socketConn) {
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err == nil && string(b) != "requ" {
			c.Write(b)
			io.Copy(c, c)
		} else {
			c.(*net.TCPConn).SetLinger(0) // a reset
		}
		c.Close()
	})
	handlers := countHandlers()
	sess := fastSession(t, limitClient(t, srv))
	for range 4 {
		for range limit {
			stream := open(t, sess) // sends "request", which the upstream answers with a reset
			stream.SetReadDeadline(time.Now().Add(time.Minute))
			if _, err := stream.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("got %v", err)
			}
			stream.Close()
		}
		waitFor(t, "the handlers to end", func() bool { return handlers() == 0 })
	}
	for range limit {
		mustEcho(t, sess)
	}
	checkRefused(t, sess)
}

// Many streams at once, and never more than the limit.
func TestStreamLimitAtOnce(t *testing.T) {
	const limit, tries = 8, 40
	srv := limitServer(t, limit)
	sess := fastSession(t, limitClient(t, srv))

	var accepted atomic.Int32
	var wg sync.WaitGroup
	for range tries {
		wg.Go(func() {
			stream, err := sess.OpenStream()
			if err != nil {
				t.Error(err)
				return
			}
			switch err := echoes(stream, time.Minute); err {
			case nil:
				accepted.Add(1) // and stays open
			case io.EOF:
				stream.Close()
			default:
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := accepted.Load(); n != limit {
		t.Errorf("%d streams are open, expected %d", n, limit)
	}
}

// Refused streams are closed without keeping the next ones waiting, also when nothing
// gets through to the client, so that no close can end.
func TestStreamLimitOnStalledPath(t *testing.T) {
	const downloads, extra = 4, 20 // together more than KCP takes
	table := newSessionTable(time.Minute)
	table.maxStreams = downloads
	blocked := make(chan struct{}, downloads)
	srv := startServer(t, time.Minute, table, func(c socketConn) {
		data := make([]byte, 32<<10)
		for said := false; ; {
			c.SetWriteDeadline(time.Now().Add(time.Second))
			if _, err := c.Write(data); errors.Is(err, os.ErrDeadlineExceeded) {
				if !said {
					said = true
					blocked <- struct{}{}
				}
			} else if err != nil {
				return
			}
		}
	})
	refused := countWarnings(t, "which is the limit", log.DebugLevel)
	c := limitClient(t, srv)
	sess := fastSession(t, c)
	open := func() {
		if _, err := sess.OpenStream(); err != nil {
			t.Fatal(err)
		}
	}
	for range downloads {
		open()
	}
	c.deaf.Store(true)
	for range downloads { // until the server can send nothing more
		select {
		case <-blocked:
		case <-time.After(2 * time.Minute):
			t.Fatal("the downloads go on")
		}
	}
	for range extra {
		open()
	}
	waitFor(t, "the server to refuse all", func() bool { return refused.n.Load() == extra })
}
