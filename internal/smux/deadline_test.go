package smux

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// pathConn is a connection whose path can stand still. It remembers what was sent, also after Close.
type pathConn struct {
	*io.PipeReader               // what the peer sends
	still          chan struct{} // has an element while the path stands still
	err            error         // if set, Write sends one half and fails
	gap            time.Duration // each Write takes so long
	writes         atomic.Int32  // that have begun

	mu   sync.Mutex
	sent []byte
}

func (c *pathConn) Write(p []byte) (n int, err error) {
	c.writes.Add(1)
	c.still <- struct{}{}
	<-c.still
	time.Sleep(c.gap)
	if c.err != nil {
		p = p[:len(p)/2]
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, p...)
	return len(p), c.err
}

func (c *pathConn) Close() error { return nil }

// frames returns the commands and the data that were sent for a stream.
func (c *pathConn) frames(stream *Stream) (cmds, data []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for p := c.sent; len(p) >= headerSize; {
		hdr := rawHeader(p[:headerSize])
		p = p[headerSize:]
		content := p[:min(int(hdr.Length()), len(p))]
		p = p[len(content):]
		if hdr.StreamID() == stream.ID() {
			cmds = append(cmds, hdr.Cmd())
			if hdr.Cmd() == cmdPSH {
				data = append(data, content...)
			}
		}
	}
	return cmds, data
}

// newPath returns two streams over a path, and what the peer sends with.
func newPath(t *testing.T, version int) (conn *pathConn, s *Session, streams [2]*Stream, peer io.Writer) {
	r, w := io.Pipe()
	conn = &pathConn{PipeReader: r, still: make(chan struct{}, 1)}
	config := DefaultConfig()
	config.Version, config.KeepAliveDisabled = version, true
	s, err := Client(conn, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close(); w.Close() })
	for i := range streams {
		if streams[i], err = s.OpenStream(); err != nil {
			t.Fatal(err)
		}
	}
	return conn, s, streams, w
}

// waiting returns the frames of a stream that wait in the queue.
func waiting(s *Session, stream *Stream) (frames []*writeRequest) {
	s.sq.mu.Lock()
	defer s.sq.mu.Unlock()
	for _, r := range s.sq.waiting {
		if r.frame.sid == stream.ID() {
			frames = append(frames, r)
		}
	}
	return frames
}

// written is what Write has returned.
type written struct {
	n   int
	err error
}

func (w written) String() string { return fmt.Sprintf("(%d, %v)", w.n, w.err) }

// write writes size times c, and changes the buffer as soon as Write has returned, like a program
// that uses it again.
func write(stream *Stream, c byte, size int) <-chan written {
	ended := make(chan written, 1)
	go func() {
		p := bytes.Repeat([]byte{c}, size)
		n, err := stream.Write(p)
		copy(p, bytes.Repeat([]byte("X"), size))
		ended <- written{n, err}
	}()
	return ended
}

// The peer gets exactly what Write has reported, however it has ended, and the program can change
// its data then.
func TestDataAfterWrite(t *testing.T) {
	const frame = 32768
	errPath := errors.New("the path has failed")
	for _, test := range []struct {
		name          string
		size          int // of the first Write
		end           func(*pathConn, *Session, [2]*Stream)
		first, second written // the first has a frame on the path, the second waits behind it
	}{
		{"deadline", 2 * frame, setDeadlines, written{frame, ErrTimeout}, written{0, ErrTimeout}},
		{"deadline, last frame", frame, setDeadlines, written{frame, nil}, written{0, ErrTimeout}},
		{"session closed", 2 * frame, closeSession, written{frame, io.ErrClosedPipe}, written{0, io.ErrClosedPipe}},
		{"session closed, last frame", frame, closeSession, written{frame, io.ErrClosedPipe}, written{0, io.ErrClosedPipe}},
		{"path fails", 2 * frame, func(conn *pathConn, _ *Session, _ [2]*Stream) {
			conn.err = errPath
			<-conn.still
		}, written{(frame+headerSize)/2 - headerSize, errPath}, written{0, errPath}},
	} {
		for _, version := range []int{1, 2} {
			t.Run(fmt.Sprintf("%s, v%d", test.name, version), func(t *testing.T) {
				for range 20 { // select takes any case that is ready
					synctest.Test(t, func(t *testing.T) {
						conn, s, streams, _ := newPath(t, version)
						conn.still <- struct{}{}
						first := write(streams[0], 'a', test.size)
						synctest.Wait()
						second := write(streams[1], 'b', 1000)
						synctest.Wait()
						test.end(conn, s, streams)
						results := [2]written{<-first, <-second}
						if expected := [2]written{test.first, test.second}; results != expected {
							t.Errorf("Write returned %v, expected %v", results, expected)
						}
						if conn.err == nil {
							<-conn.still
						}
						synctest.Wait()
						for i, c := range []byte("ab") {
							_, data := conn.frames(streams[i])
							if good := bytes.Count(data, []byte{c}); good != results[i].n || good != len(data) {
								t.Errorf("stream %c: Write has reported %d bytes, but %d were sent, %d of them changed",
									c, results[i].n, len(data), len(data)-good)
							}
						}
					})
				}
			})
		}
	}
}

func setDeadlines(_ *pathConn, _ *Session, streams [2]*Stream) {
	for _, stream := range streams {
		stream.SetWriteDeadline(time.Now().Add(time.Second))
	}
}

func closeSession(_ *pathConn, s *Session, _ [2]*Stream) { s.Close() }

// If the deadline comes while sendLoop copies the data, Write waits for that, but not for the path.
// If the frame has been sent by then, its result counts.
func TestWriteWaitsForCopy(t *testing.T) {
	conn, s, streams, _ := newPath(t, 2)
	conn.still <- struct{}{}
	before := conn.writes.Load()
	write(streams[1], 'b', 1)
	for conn.writes.Load() == before {
		time.Sleep(time.Millisecond)
	}
	result := write(streams[0], 'a', 1000)
	for len(waiting(s, streams[0])) == 0 {
		time.Sleep(time.Millisecond)
	}
	request := waiting(s, streams[0])[0]
	request.mu.Lock() // like take
	streams[0].SetWriteDeadline(time.Now())
	select {
	case <-result:
		request.mu.Unlock()
		t.Fatal("Write has ended while its data was in use")
	case <-time.After(50 * time.Millisecond):
	}
	errPath := errors.New("the path has failed")
	request.claimed = true
	request.result <- writeResult{100, errPath}
	request.mu.Unlock()
	if r := <-result; r != (written{100, errPath}) {
		t.Errorf("Write returned %v", r)
	}
	<-conn.still
}

// However many writes have reached their deadline, the stream works when the path goes on. They
// take up neither the window of the peer nor the queue.
func TestManyDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, s, streams, _ := newPath(t, 2)
		conn.still <- struct{}{}
		other := write(streams[1], 'b', 1)
		synctest.Wait()
		for i := range 3 * maxShaperSize {
			streams[0].SetWriteDeadline(time.Now().Add(time.Millisecond))
			if r := <-write(streams[0], 'a', 1000); r != (written{0, ErrTimeout}) {
				t.Errorf("write %d returned %v", i, r)
				break
			}
		}
		if n := len(waiting(s, streams[0])); n > 1 {
			t.Errorf("%d cancelled frames are in the queue", n)
		}
		for _, r := range waiting(s, streams[0]) {
			if r.frame.data != nil {
				t.Error("the queue still has the data of a write that has ended")
				break
			}
		}
		<-conn.still
		<-other
		streams[0].SetWriteDeadline(time.Now().Add(time.Minute))
		if r := <-write(streams[0], 'a', initialPeerWindow); r != (written{initialPeerWindow, nil}) {
			t.Errorf("the last write returned %v", r)
		}
		if err := streams[0].Close(); err != nil {
			t.Error(err)
		}
		synctest.Wait()
		cmds, data := conn.frames(streams[0])
		if bytes.Count(data, []byte("a")) != initialPeerWindow || len(data) != initialPeerWindow {
			t.Errorf("%d bytes were sent, %d of them unchanged, expected %d", len(data), bytes.Count(data, []byte("a")), initialPeerWindow)
		}
		if cmds[len(cmds)-1] != cmdFIN {
			t.Error("the end of the stream was not sent")
		}
	})
}

// The end of a stream still goes out if nobody waits for it any more. The window update is not needed any more then.
func TestFramesThatStay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, _, streams, peer := newPath(t, 2)
		conn.still <- struct{}{}
		other := write(streams[1], 'b', 1)
		synctest.Wait()
		stream := streams[0]
		hdr := []byte{2, cmdPSH, 5, 0, 0, 0, 0, 0}
		binary.LittleEndian.PutUint32(hdr[4:], stream.ID())
		peer.Write(append(hdr, "hello"...))
		stream.SetDeadline(time.Now().Add(time.Second))
		if n, err := stream.Read(make([]byte, 10)); n != 5 || err != nil {
			t.Errorf("Read returned %d, %v", n, err)
		}
		if r := <-write(stream, 'a', 1000); r != (written{0, ErrTimeout}) {
			t.Errorf("Write returned %v", r)
		}
		if err := stream.Close(); err != ErrTimeout {
			t.Errorf("Close: %v", err)
		}
		<-conn.still
		<-other
		synctest.Wait()
		if cmds, _ := conn.frames(stream); !bytes.Equal(cmds, []byte{cmdSYN, cmdFIN}) {
			t.Errorf("the commands %v were sent, expected %v", cmds, []byte{cmdSYN, cmdFIN})
		}
	})
}

// A program whose deadline is shorter than the wait for its turn sends something with each turn if
// it goes on. The cancelled requests cost neither its own turns nor time on the path.
func TestDeadlinesBesideUploads(t *testing.T) {
	const uploads, turns = 8, 20
	synctest.Test(t, func(t *testing.T) {
		conn, s, streams, _ := newPath(t, 2)
		conn.gap = time.Second
		done := make(chan struct{})
		for range uploads {
			upload, err := s.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			upload.Write(make([]byte, firstBytes)) // what comes after this has no priority
			go func() {
				for {
					select {
					case <-done:
						return
					default:
						if _, err := upload.Write(make([]byte, 100)); err != nil {
							return // the test has failed, and the session is closed
						}
					}
				}
			}()
		}
		streams[0].Write(make([]byte, firstBytes))
		start, before, timeouts, sent := time.Now(), conn.writes.Load(), 0, 0
		for time.Since(start) < turns*(uploads+1)*time.Second {
			streams[0].SetWriteDeadline(time.Now().Add(2500 * time.Millisecond))
			switch r := <-write(streams[0], 'a', 100); r {
			case written{100, nil}:
				sent++
			case written{0, ErrTimeout}:
				timeouts++
			default:
				t.Fatalf("Write returned %v", r)
			}
		}
		took, frames := int(time.Since(start)/time.Second), int(conn.writes.Load()-before)
		close(done)
		time.Sleep((uploads + 2) * time.Second) // until all is sent
		if _, data := conn.frames(streams[0]); len(data) != firstBytes+100*sent || bytes.Contains(data, []byte("X")) {
			t.Errorf("%d bytes were sent, expected %d unchanged ones", len(data), firstBytes+100*sent)
		}
		if sent < turns-2 || timeouts < turns {
			t.Errorf("%d writes were sent in %d turns, %d timeouts", sent, turns, timeouts)
		}
		t.Logf("%d writes, %d timeouts, %d frames in %d seconds", sent, timeouts, frames, took)
		if frames < took-2 {
			t.Errorf("only %d frames in %d seconds", frames, took)
		}
	})
}

// Read sends a window update also when its deadline has passed, and it does not wait longer than
// that for the queue.
func TestUpdateAfterReadDeadline(t *testing.T) {
	for _, full := range []bool{false, true} {
		t.Run(fmt.Sprintf("queue full: %v", full), func(t *testing.T) {
			repeat := 20 // select takes any case that is ready
			if full {
				repeat = 3 // it takes longer
			}
			for range repeat {
				synctest.Test(t, func(t *testing.T) {
					conn, s, streams, peer := newPath(t, 2)
					if full {
						conn.still <- struct{}{}
						for i := range 2*maxShaperSize + 10 {
							other := newStream(uint32(1000+i), 1, s)
							go other.Write([]byte("b"))
						}
						synctest.Wait()
						if len(s.shaper) < maxShaperSize {
							t.Fatal("the queue is not full")
						}
					}
					hdr := []byte{2, cmdPSH, 5, 0, 0, 0, 0, 0}
					binary.LittleEndian.PutUint32(hdr[4:], streams[0].ID())
					peer.Write(append(hdr, "hello"...))
					synctest.Wait()
					start := time.Now()
					streams[0].SetReadDeadline(start)
					if n, err := streams[0].Read(make([]byte, 10)); n != 5 || time.Since(start) > 0 {
						t.Errorf("Read returned %d, %v after %v", n, err, time.Since(start))
					}
					if full {
						<-conn.still
					}
					synctest.Wait()
					if cmds, _ := conn.frames(streams[0]); !bytes.Equal(cmds, []byte{cmdSYN, cmdUPD}) {
						t.Errorf("the commands %v were sent, expected %v", cmds, []byte{cmdSYN, cmdUPD})
					}
				})
			}
		})
	}
}

// When the peer ends a Write, that reports what it has sent before.
func TestPeerEndsWrite(t *testing.T) {
	for _, test := range []struct {
		frame []byte
		err   error
	}{
		{[]byte{2, cmdFIN, 0, 0, 0, 0, 0, 0}, io.EOF},
		{[]byte{2, cmdUPD, szCmdUPD, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0, 0, 0, 4, 0}, ErrConsumed}, // more than it got
	} {
		synctest.Test(t, func(t *testing.T) {
			_, _, streams, peer := newPath(t, 2)
			result := write(streams[0], 'a', initialPeerWindow+1)
			synctest.Wait() // for more window
			binary.LittleEndian.PutUint32(test.frame[4:], streams[0].ID())
			peer.Write(test.frame)
			if r := <-result; r != (written{initialPeerWindow, test.err}) {
				t.Errorf("Write returned %v, expected %v", r, written{initialPeerWindow, test.err})
			}
		})
	}
}

// Deadlines that come at any moment, also while sendLoop copies a frame, neither lose nor change
// or repeat data for a program that goes on after them.
func TestDeadlinesWhileSending(t *testing.T) {
	const size = 1 << 24
	pattern := make([]byte, 251*300)
	for i := range pattern {
		pattern[i] = byte(i % 251)
	}
	writer, reader := newStreamPair(t)
	done := make(chan struct{})
	var wg sync.WaitGroup
	defer wg.Wait()
	defer writer.sess.Close()
	defer close(done)
	wg.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-done:
				return
			default:
			}
			time.Sleep(time.Duration(i%50) * time.Microsecond)
			writer.SetWriteDeadline(time.Now())
			writer.SetWriteDeadline(time.Time{})
		}
	})
	timeouts, partial := 0, 0
	wg.Go(func() {
		p := make([]byte, 70000) // three frames
		for sent := 0; sent < size; {
			p := p[:min(len(p), size-sent)]
			copy(p, pattern[sent%251:])
			n, err := writer.Write(p)
			clear(p)
			sent += n
			if err != nil && err != ErrTimeout {
				t.Error(err)
				return
			}
			if err != nil {
				timeouts++
				if n > 0 {
					partial++
				}
			} else if n < len(p) {
				t.Errorf("%d of %d bytes written, but no error", n, len(p))
			}
		}
		writer.SetWriteDeadline(time.Time{})
		writer.Close()
	})
	reader.SetReadDeadline(time.Now().Add(60 * time.Second))
	got := 0
	for p := make([]byte, 50000); ; {
		n, err := reader.Read(p)
		if !bytes.Equal(p[:n], pattern[got%251:][:n]) {
			t.Fatalf("other data after %d bytes", got)
		}
		got += n
		if err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("after %d of %d bytes: %v", got, size, err)
		}
	}
	if got != size {
		t.Errorf("%d bytes have arrived, expected %d", got, size)
	}
	t.Logf("%d timeouts, %d of them after a part of the data", timeouts, partial)
}
