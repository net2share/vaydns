package smux

import (
	"bytes"
	"io"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"
)

// blockedConn writes only when it gets a turn.
type blockedConn struct {
	net.Conn
	turns  chan struct{}
	closed chan struct{}
}

func (c *blockedConn) Write(p []byte) (int, error) {
	select {
	case <-c.turns:
		return c.Conn.Write(p)
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

// newStreamPair returns both ends of a stream whose peer has a small window.
func newStreamPair(t *testing.T) (writer, reader *Stream) {
	t.Helper()
	writer, reader, _ = newBlockedPair(t)
	close(writer.sess.conn.(*blockedConn).turns)
	return writer, reader
}

// newBlockedPair is the same, but the writer needs a turn for each frame.
func newBlockedPair(t *testing.T) (writer, reader *Stream, turns chan<- struct{}) {
	t.Helper()
	config := DefaultConfig()
	config.Version = 2
	config.MaxStreamBuffer = 65536
	a, b := net.Pipe()
	server, err := Server(a, config)
	if err != nil {
		t.Fatal(err)
	}
	conn := &blockedConn{b, make(chan struct{}, 1), make(chan struct{})}
	client, err := Client(conn, config)
	if err != nil {
		t.Fatal(err)
	}
	conn.turns <- struct{}{} // for the frame that opens the stream
	if writer, err = client.OpenStream(); err != nil {
		t.Fatal(err)
	}
	if reader, err = server.AcceptStream(); err != nil {
		t.Fatal(err)
	}
	// This also keeps the streams: smux closes one that nobody uses any more.
	t.Cleanup(func() {
		close(conn.closed)
		client.Close()
		server.Close()
		runtime.KeepAlive(reader)
		runtime.KeepAlive(writer)
	})
	return writer, reader, conn.turns
}

// Several goroutines can write to a stream, as to any net.Conn: no Write fails, none waits
// forever, and the data of one is not in the middle of that of another.
func TestParallelWrites(t *testing.T) {
	for range 20 {
		testParallelWrites(t)
	}
}

func testParallelWrites(t *testing.T) {
	const writers, writes, size = 4, 50, 40000 // more than a frame
	writer, reader := newStreamPair(t)
	reader.SetReadDeadline(time.Now().Add(20 * time.Second))
	var wg sync.WaitGroup
	defer wg.Wait()
	defer writer.Close()
	for i := range writers {
		wg.Go(func() {
			for range writes {
				if _, err := writer.Write(bytes.Repeat([]byte{byte(i)}, size)); err != nil {
					t.Errorf("Write: %v", err)
					reader.SetReadDeadline(time.Now())
					return
				}
			}
		})
	}
	mixed := 0
	block := make([]byte, size)
	for n := range writers * writes {
		if _, err := io.ReadFull(reader, block); err != nil {
			t.Fatalf("no more data after %d of %d writes: %v", n, writers*writes, err)
		}
		if !bytes.Equal(block, bytes.Repeat(block[:1], size)) {
			mixed++
		}
	}
	wg.Wait() // before Close, which ends them with an error
	if mixed > 0 {
		t.Fatalf("the data of several writes is mixed (%d of %d)", mixed, writers*writes)
	}
}

// When nobody reads, a deadline ends every Write that waits, and so does Close.
func TestParallelWritesEnd(t *testing.T) {
	for name, end := range map[string]func(*Stream){
		"deadline": func(s *Stream) { s.SetWriteDeadline(time.Now()) },
		"close":    func(s *Stream) { s.Close() },
	} {
		for range 10 {
			writer, _ := newStreamPair(t)
			if _, err := writer.Write(make([]byte, initialPeerWindow)); err != nil { // as much as the peer takes
				t.Fatal(err)
			}
			const writers = 3
			errs := make(chan error, writers)
			for range writers {
				go func() { _, err := writer.Write([]byte("x")); errs <- err }()
			}
			select {
			case err := <-errs:
				t.Fatalf("%s: does not wait: %v", name, err)
			case <-time.After(10 * time.Millisecond):
			}
			end(writer)
			for i := range writers {
				select {
				case err := <-errs:
					if err == nil {
						t.Errorf("%s: no error", name)
					}
				case <-time.After(20 * time.Second):
					t.Fatalf("%s: %d of %d writes still wait", name, writers-i, writers)
				}
			}
		}
	}
}

// While another goroutine sends much data, a Write ends at its deadline and after Close, not
// only when it is its turn: on a slow path, and on one that stands still.
func TestSecondWrite(t *testing.T) {
	const timeout = 200 * time.Millisecond
	deadline := func(s *Stream) { s.SetWriteDeadline(time.Now().Add(timeout)) }
	for _, test := range []struct {
		name          string
		before, after func(*Stream) // the second Write has begun
		slow          bool
		err           error
	}{
		{"deadline before, slow", deadline, nil, true, ErrTimeout},
		{"deadline before, stands still", deadline, nil, false, ErrTimeout},
		{"deadline after, slow", nil, deadline, true, ErrTimeout},
		{"deadline after, stands still", nil, deadline, false, ErrTimeout},
		{"close before, slow", func(s *Stream) { go s.Close(); <-s.GetDieCh() }, nil, true, io.ErrClosedPipe},
		{"close before, stands still", func(s *Stream) { go s.Close(); <-s.GetDieCh() }, nil, false, io.ErrClosedPipe},
		{"close after, slow", nil, func(s *Stream) { go s.Close() }, true, io.ErrClosedPipe},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			writer, reader, turns := newBlockedPair(t)
			go io.Copy(io.Discard, struct{ io.Reader }{reader})
			done := make(chan struct{})
			defer close(done)
			if test.slow {
				go func() {
					for {
						select {
						case turns <- struct{}{}:
							time.Sleep(1500 * time.Millisecond)
						case <-done:
							return
						}
					}
				}()
			}
			go writer.Write(make([]byte, initialPeerWindow)) // takes 12 seconds, or for ever
			for writer.writeLock.TryLock() {                 // until it has begun
				writer.writeLock.Unlock()
				time.Sleep(time.Millisecond)
			}
			if test.before != nil {
				test.before(writer)
			}
			start := time.Now()
			ended := make(chan error, 1)
			go func() {
				n, err := writer.Write([]byte("x"))
				if n != 0 {
					t.Errorf("%d bytes written", n)
				}
				ended <- err
			}()
			if test.after != nil {
				time.Sleep(20 * time.Millisecond)
				test.after(writer)
			}
			select {
			case err := <-ended:
				if err != test.err {
					t.Errorf("error %v, expected %v", err, test.err)
				}
				if took := time.Since(start); test.err == ErrTimeout && took < timeout/2 { // the clock of Windows can be behind
					t.Errorf("ended after %v, before the deadline", took)
				}
			case <-time.After(10 * time.Second):
				t.Error("still waits")
			}
		})
	}
}

// A new deadline counts from then on, and after one that has passed, a Write sends nothing.
func TestWriteDeadlines(t *testing.T) {
	writer, reader := newStreamPair(t)
	writer.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
	writer.SetWriteDeadline(time.Now().Add(time.Hour))
	time.Sleep(60 * time.Millisecond)
	if _, err := writer.Write([]byte("x")); err != nil {
		t.Errorf("a deadline that has been replaced: %v", err)
	}
	for _, test := range []struct {
		deadline time.Time
		err      error
	}{
		{time.Now().Add(-time.Second), ErrTimeout},
		{time.Time{}, nil},
		{time.Now().Add(time.Hour), nil},
		{time.Now(), ErrTimeout},
		{time.Now(), ErrTimeout},
		{time.Now().Add(time.Hour), nil},
	} {
		writer.SetWriteDeadline(test.deadline)
		for range 20 {
			if n, err := writer.Write([]byte("x")); err != test.err || (n == 1) != (err == nil) {
				t.Fatalf("deadline %v: %d bytes, %v", test.deadline, n, err)
			}
		}
	}
	writer.Close()
	if data, err := io.ReadAll(struct{ io.Reader }{reader}); len(data) != 1+3*20 || err != nil {
		t.Errorf("%d bytes have arrived, expected 61 (%v)", len(data), err)
	}
}

// When Close comes during a Write, either all its data arrives, or there is an error.
func TestWriteAndClose(t *testing.T) {
	const size = 5*32768 + 1 // some frames
	lost := 0
	for i := range 300 {
		writer, reader := newStreamPair(t)
		ended := make(chan error, 1)
		go func() { _, err := writer.Write(make([]byte, size)); ended <- err }()
		go func() {
			time.Sleep(time.Duration(i) * time.Microsecond)
			writer.Close()
		}()
		data, _ := io.ReadAll(struct{ io.Reader }{reader})
		if err := <-ended; err == nil && len(data) < size {
			lost++
		}
	}
	if lost > 0 {
		t.Errorf("%d of 300 writes returned no error although data is lost", lost)
	}
}
