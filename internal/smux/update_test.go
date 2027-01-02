package smux

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"testing"
	"testing/synctest"
	"time"
)

// frameFor returns a frame of the peer.
func frameFor(cmd byte, sid uint32, data string) []byte {
	hdr := []byte{2, cmd, byte(len(data)), 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(hdr[4:], sid)
	return append(hdr, data...)
}

// updates returns what the window updates said that were sent for a stream.
func (c *pathConn) updates(stream *Stream) (consumed []uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for p := c.sent; len(p) >= headerSize; {
		hdr := rawHeader(p[:headerSize])
		content := p[headerSize : headerSize+int(hdr.Length())]
		p = p[headerSize+len(content):]
		if hdr.Cmd() == cmdUPD && hdr.StreamID() == stream.ID() {
			consumed = append(consumed, binary.LittleEndian.Uint32(content))
		}
	}
	return consumed
}

// readers are the two ways to read a stream. Each writes what it has read to w until there is an error.
var readers = map[string]func(w io.Writer, stream *Stream) error{
	"Read": func(w io.Writer, stream *Stream) error {
		for buf := make([]byte, 100); ; {
			n, err := stream.Read(buf)
			w.Write(buf[:n])
			if err != nil {
				return err
			}
		}
	},
	"WriteTo": func(w io.Writer, stream *Stream) error {
		_, err := stream.WriteTo(w)
		return err
	},
}

// The reader gets everything that has arrived, also while the window update for the first piece cannot leave. That one goes out later.
func TestReaderDoesNotWaitForUpdate(t *testing.T) {
	for name, read := range readers {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				conn, _, streams, peer := newPath(t, 2)
				conn.still <- struct{}{}
				other := write(streams[1], 'b', 1) // a download, which has taken all room
				synctest.Wait()
				var got bytes.Buffer
				go read(&got, streams[0])
				peer.Write(frameFor(cmdPSH, streams[0].ID(), "hello "))
				peer.Write(frameFor(cmdPSH, streams[0].ID(), "world"))
				synctest.Wait()
				if s := got.String(); s != "hello world" {
					t.Errorf("while the path stands still, the reader has %q", s)
				}
				<-conn.still
				<-other
				synctest.Wait()
				if updates := conn.updates(streams[0]); len(updates) != 1 || updates[0] < uint32(len("hello ")) {
					t.Errorf("updates %v", updates)
				}
			})
		})
	}
}

// However much a peer sends while the path stands still, a stream has only one window update in the queue, and that one has the newest number.
func TestUpdatesCatchUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, s, streams, peer := newPath(t, 2)
		conn.still <- struct{}{}
		other := write(streams[1], 'b', 1)
		synctest.Wait()
		go io.Copy(io.Discard, streams[0])
		go io.Copy(io.Discard, streams[1])
		piece := string(make([]byte, 200))
		pieces := 5 * s.config.MaxStreamBuffer / len(piece)
		for range pieces {
			peer.Write(frameFor(cmdPSH, streams[0].ID(), piece))
		}
		peer.Write(frameFor(cmdPSH, streams[1].ID(), "x"))
		synctest.Wait()
		if n, m := len(waiting(s, streams[0])), len(waiting(s, streams[1])); n != 1 || m != 1 {
			t.Errorf("%d and %d frames wait, expected one for each stream", n, m)
		}
		<-conn.still
		<-other
		synctest.Wait()
		total, half := uint32(pieces*len(piece)), uint32(s.config.MaxStreamBuffer/2)
		if updates := conn.updates(streams[0]); len(updates) != 1 || updates[0] > total || updates[0] <= total-half-uint32(len(piece)) {
			t.Errorf("updates %v after %d bytes", updates, total)
		}
	})
}

// A peer that opens streams, sends something and ends them, but takes nothing, leaves no window updates behind.
func TestNoUpdatesOfClosedStreams(t *testing.T) {
	const count = 3 * maxShaperSize // more than the queue has room for
	synctest.Test(t, func(t *testing.T) {
		r, peer := io.Pipe()
		conn := &pathConn{PipeReader: r, still: make(chan struct{}, 1)}
		conn.still <- struct{}{}
		config := DefaultConfig()
		config.Version, config.KeepAliveDisabled = 2, true
		s, err := Server(conn, config)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { s.Close(); peer.Close(); <-conn.still }()
		go func() {
			for i := range uint32(count) {
				peer.Write(frameFor(cmdSYN, 2*i+1, ""))
				peer.Write(frameFor(cmdPSH, 2*i+1, "hello"))
				peer.Write(frameFor(cmdPSH, 2*i+1, "world"))
			}
		}()
		for range count {
			stream, err := s.AcceptStream()
			if err != nil {
				t.Fatal(err)
			}
			if n, err := stream.Read(make([]byte, 5)); n != 5 || err != nil {
				t.Fatalf("Read returned %d, %v", n, err)
			}
			go stream.Close()
			synctest.Wait()
			// What is left can still be read, and that says nothing to the peer either.
			stream.numRead = 0 // as if it was the first piece
			stream.Read(make([]byte, 5))
		}
		time.Sleep(2 * openCloseTimeout)
		updates := 0
		s.sq.mu.Lock()
		for _, r := range s.sq.waiting {
			if r.frame.cmd == cmdUPD {
				updates++
			}
		}
		s.sq.mu.Unlock()
		if updates > 0 {
			t.Errorf("%d window updates of %d closed streams wait", updates, count)
		}
	})
}

// When the session ends while an update waits, the reader first gets what has arrived, and then the error.
func TestReaderLearnsOfTheEnd(t *testing.T) {
	errPath := errors.New("the path is gone")
	for name, read := range readers {
		for reason, end := range map[string]struct {
			end func(s *Session, peer *io.PipeWriter)
			err error
		}{
			"read error": {func(_ *Session, peer *io.PipeWriter) { peer.CloseWithError(errPath) }, errPath},
			"closed":     {func(s *Session, _ *io.PipeWriter) { s.Close() }, io.ErrClosedPipe},
		} {
			t.Run(name+", "+reason, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					conn, s, streams, peer := newPath(t, 2)
					conn.still <- struct{}{}
					write(streams[1], 'b', 1)
					synctest.Wait()
					for _, piece := range []string{"hello ", "big ", "world"} {
						peer.Write(frameFor(cmdPSH, streams[0].ID(), piece))
					}
					var got bytes.Buffer
					ended := make(chan error, 1)
					go func() { ended <- read(&got, streams[0]) }()
					synctest.Wait()
					end.end(s, peer.(*io.PipeWriter))
					synctest.Wait()
					select {
					case err := <-ended:
						if !errors.Is(err, end.err) || got.String() != "hello big world" {
							t.Errorf("read %q, %v", got.String(), err)
						}
					default:
						t.Error("the reader still waits")
					}
					<-conn.still
				})
			})
		}
	}
}

// A long transfer does not stand still when its updates are late: the other direction is a download that takes all room.
func TestTransferBesideDownload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		config := DefaultConfig()
		config.Version, config.KeepAliveDisabled = 2, true
		server, err := Server(slowConn{a}, config)
		if err != nil {
			t.Fatal(err)
		}
		client, err := Client(b, config)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { client.Close(); server.Close(); time.Sleep(time.Second) }() // until the last frame is through
		go func() {
			for {
				stream, err := server.AcceptStream()
				if err != nil {
					return
				}
				go io.Copy(io.Discard, stream)
				go func() {
					for buf := make([]byte, 10_000); ; {
						if _, err := stream.Write(buf); err != nil {
							return
						}
					}
				}()
			}
		}()
		download := mustOpen(t, client)
		go io.Copy(io.Discard, download)
		upload := mustOpen(t, client)
		go io.Copy(io.Discard, upload)
		upload.SetWriteDeadline(time.Now().Add(time.Minute))
		if n, err := upload.Write(make([]byte, 20*config.MaxStreamBuffer)); err != nil {
			t.Errorf("only %d bytes were sent: %v", n, err)
		}
	})
}

// The writer behind WriteTo fails just when an update is due, and then somebody else reads the rest, as in the server when its program takes no
// more. The peer still has to learn of all that is read.
func TestUpdateAfterFailedWriter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, s, streams, peer := newPath(t, 2)
		const size = 200
		total := 0
		failing := writerFunc(func(p []byte) (int, error) {
			if total += len(p); total-size >= s.config.MaxStreamBuffer/2 { // the first piece has had its own
				return 0, io.ErrShortWrite
			}
			return len(p), nil
		})
		ended := make(chan error, 1)
		go func() {
			_, err := streams[0].WriteTo(failing)
			ended <- err
		}()
		for range s.config.MaxStreamBuffer/2/size + 2 {
			peer.Write(frameFor(cmdPSH, streams[0].ID(), string(make([]byte, size))))
		}
		if err := <-ended; err != io.ErrShortWrite {
			t.Errorf("WriteTo: %v", err)
		}
		synctest.Wait()
		if updates := conn.updates(streams[0]); len(updates) == 0 || updates[len(updates)-1] != uint32(total) {
			t.Errorf("updates %v after %d bytes", updates, total)
		}
	})
}

type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// When streams are closed and their updates leave a full queue, new frames get into it at once, and not only when it is empty.
func TestRoomAfterDroppedUpdates(t *testing.T) {
	const data, updates = maxShaperSize/2 - 10, maxShaperSize/2 + 50
	synctest.Test(t, func(t *testing.T) {
		r, peer := io.Pipe()
		conn := &pathConn{PipeReader: r, still: make(chan struct{}, 1)}
		conn.still <- struct{}{}
		config := DefaultConfig()
		config.Version, config.KeepAliveDisabled = 2, true
		s, err := Server(conn, config)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { s.Close(); peer.Close(); <-conn.still; time.Sleep(time.Minute) }()
		go func() {
			for i := range uint32(data + updates) {
				peer.Write(frameFor(cmdSYN, 2*i+1, ""))
			}
		}()
		var streams []*Stream
		for range data + updates {
			stream, err := s.AcceptStream()
			if err != nil {
				t.Fatal(err)
			}
			streams = append(streams, stream)
		}
		for _, stream := range streams[:updates] {
			peer.Write(frameFor(cmdPSH, stream.ID(), "hello"))
			stream.Read(make([]byte, 5))
		}
		for _, stream := range streams[updates:] {
			write(stream, 'a', 100)
		}
		synctest.Wait()
		if n := s.sq.Len(); n < maxShaperSize {
			t.Fatalf("only %d frames wait", n)
		}
		for _, stream := range streams[:updates] {
			go stream.Close()
		}
		synctest.Wait()
		if n := s.sq.Len(); n < maxShaperSize { // the ends of these streams wait
			t.Errorf("only %d frames are in the queue, although others wait for it", n)
		}
		runtime.KeepAlive(streams) // smux closes those that nobody uses any more
	})
}
