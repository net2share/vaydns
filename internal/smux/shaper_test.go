package smux

import (
	"encoding/binary"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// overhead is about what a frame takes on the path besides its data.
const overhead = 64

// ratePath sends rate bytes per second, and counts them for each stream, both with what a frame
// takes besides its data.
type ratePath struct {
	*io.PipeReader
	rate int
	mu   sync.Mutex
	sent map[uint32]int
}

func (c *ratePath) Write(p []byte) (int, error) {
	size := len(p) - headerSize + overhead
	time.Sleep(time.Duration(size) * time.Second / time.Duration(c.rate))
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent[binary.LittleEndian.Uint32(p[4:])] += size
	return len(p), nil
}

// count returns the bytes of streams, and those of all.
func (c *ratePath) count(streams []*Stream) (each []int, all int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range streams {
		each = append(each, c.sent[s.ID()])
	}
	for _, n := range c.sent {
		all += n
	}
	return each, all
}

// onRatePath calls f with a session over a path with a fake clock.
func onRatePath(t *testing.T, rate int, f func(*testing.T, *Session, *ratePath)) {
	synctest.Test(t, func(t *testing.T) {
		r, w := io.Pipe()
		path := &ratePath{PipeReader: r, rate: rate, sent: make(map[uint32]int)}
		config := DefaultConfig()
		config.Version, config.KeepAliveDisabled, config.MaxFrameSize = 2, true, 4096-headerSize
		s, err := Client(path, config)
		if err != nil {
			t.Fatal(err)
		}
		defer time.Sleep(time.Hour) // until all goroutines have ended
		defer w.Close()
		defer s.Close()
		f(t, s, path)
	})
}

// upload returns streams that send pieces of these sizes without end, to a peer that reads all.
func upload(t *testing.T, s *Session, pieces ...int) (streams []*Stream) {
	for _, size := range pieces {
		stream := mustOpen(t, s)
		streams = append(streams, stream)
		go func() {
			for piece := make([]byte, size); ; {
				n, err := stream.Write(piece)
				if err != nil {
					return
				}
				stream.update(stream.peerConsumed+uint32(n), 1<<20)
			}
		}()
	}
	return streams
}

func mustOpen(t *testing.T, s *Session) *Stream {
	t.Helper()
	stream, err := s.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	return stream
}

// Beside uploads, each step of a new connection waits only for the frame that is on its way, and
// key presses in an old one sometimes for another one. That is the case as long as new connections
// need less than two thirds of the path. The uploads share the rest equally.
func TestNewConnectionBesideUploads(t *testing.T) {
	const rate, uploads, largest = 12_000, 8, 4096 - headerSize + overhead
	onRatePath(t, rate, func(t *testing.T, s *Session, path *ratePath) {
		streams := upload(t, s, slices.Repeat([]int{32768}, uploads)...)
		time.Sleep(time.Minute) // until they have sent more than their first data
		var steps, waited time.Duration
		frame := largest * time.Second / rate
		wait := func(what string, size int, f func()) {
			t.Helper()
			start := time.Now()
			f()
			took := time.Since(start) - time.Duration(size+overhead)*time.Second/rate
			if took > 2*frame+frame/10 {
				t.Errorf("%s: waited %v, as long as %.1f frames", what, took, float64(took)/float64(frame))
			}
			steps++
			waited += took
		}
		terminal := mustOpen(t, s)
		terminal.Write(make([]byte, firstBytes))
		before, allBefore := path.count(streams)
		start := time.Now()
		for time.Since(start) < 3*time.Minute {
			var stream *Stream
			wait("open", 0, func() { stream = mustOpen(t, s) })
			for _, size := range []int{4, 27, 25, 1800, 700} { // SOCKS with a login, TLS, HTTP
				time.Sleep(311 * time.Millisecond)
				wait("new connection", size, func() { stream.Write(make([]byte, size)) })
			}
			stream.Close()
			wait("key press", 52, func() { terminal.Write(make([]byte, 52)) })
		}
		took := time.Since(start)
		if waited/steps > frame {
			t.Errorf("a step waited %v on average, longer than for one frame", waited/steps)
		}
		after, all := path.count(streams)
		for i := range after {
			after[i] -= before[i]
		}
		t.Logf("bytes of the uploads: %v", after)
		if slices.Max(after)-slices.Min(after) > 2*largest {
			t.Error("the uploads do not get the same")
		}
		if expected := int(took.Seconds() * rate); all-allBefore < expected-largest {
			t.Errorf("%d bytes were sent, expected %d", all-allBefore, expected)
		}
	})
}

// That is also the case while the uploads begin, soon after their first frames.
func TestNewConnectionWhileUploadsBegin(t *testing.T) {
	const rate, uploads, largest = 12_000, 8, 4096 - headerSize + overhead
	onRatePath(t, rate, func(t *testing.T, s *Session, _ *ratePath) {
		upload(t, s, slices.Repeat([]int{32768}, uploads)...)
		time.Sleep((uploads + 1) * largest * time.Second / rate)
		start := time.Now()
		stream := mustOpen(t, s)
		for _, size := range []int{4, 27, 25, 1800, 700} {
			stream.Write(make([]byte, size))
		}
		if took, most := time.Since(start), 7*largest*time.Second/rate; took > most {
			t.Errorf("waited %v, expected at most %v", took, most)
		}
	})
}

// Uploads share the path by bytes, whatever the size of their pieces. Beside many other streams,
// they get a certain part of it, and each of them the same.
func TestUploadsGetTheirShare(t *testing.T) {
	const rate = 12_000
	connection := func(sizes ...int) func(*Session) {
		return func(s *Session) {
			for !s.IsClosed() {
				if stream, err := s.OpenStream(); err == nil {
					for _, size := range sizes {
						stream.Write(make([]byte, size))
						time.Sleep(300 * time.Millisecond) // for the answer
					}
					stream.Close()
				}
			}
		}
	}
	page := func(s *Session) { // all at the same time
		for ; !s.IsClosed(); time.Sleep(20 * time.Second) {
			if stream, err := s.OpenStream(); err == nil {
				for range 5 {
					stream.Write(make([]byte, 100))
					time.Sleep(300 * time.Millisecond)
				}
				stream.Close()
			}
		}
	}
	bytes := func(s *Session) {
		for stream, err := s.OpenStream(); err == nil; {
			_, err = stream.Write([]byte("x"))
		}
	}
	for _, test := range []struct {
		name     string
		pieces   []int
		others   int // at any time
		other    func(*Session)
		together float64 // the part of the path that they get at least
		least    float64 // what each of them gets at least, compared with the average
	}{
		{"pieces of different sizes", []int{32768, 32768, 32768, 1448}, 0, nil, 0.99, 0.8},
		{"one request after the other", slices.Repeat([]int{32768}, 8), 1, connection(4, 27, 25, 350), 0.9, 0.95},
		{"pages with 30 connections", slices.Repeat([]int{32768}, 4), 30, page, 0.75, 0.95},
		{"30 requests", slices.Repeat([]int{32768}, 8), 30, connection(4, 27, 25, 350), 0.3, 0.95},
		{"port scanner with 100 connections", slices.Repeat([]int{32768}, 8), 100, connection(4, 10), 0.27, 0.95},
		{"port scanner with 500 connections", slices.Repeat([]int{32768}, 8), 500, connection(4, 10), 0.27, 0.95},
		{"30 streams of single bytes", slices.Repeat([]int{32768}, 8), 30, bytes, 0.2, 0.95},
	} {
		t.Run(test.name, func(t *testing.T) {
			onRatePath(t, rate, func(t *testing.T, s *Session, path *ratePath) {
				streams := upload(t, s, test.pieces...)
				time.Sleep(time.Minute)
				for range test.others {
					go test.other(s)
				}
				time.Sleep(time.Minute)
				before, _ := path.count(streams)
				const minutes = 5
				time.Sleep(minutes * time.Minute)
				after, _ := path.count(streams)
				sum := 0
				for i := range after {
					after[i] -= before[i]
					sum += after[i]
				}
				together := float64(sum) / (minutes * 60 * rate)
				t.Logf("%.0f %% of the path, bytes of each: %v", together*100, after)
				if together < test.together {
					t.Errorf("the uploads get %.2f of the path, expected at least %.2f", together, test.together)
				}
				for i, n := range after {
					if least := test.least * float64(sum) / float64(len(after)); float64(n) < least {
						t.Errorf("upload %d has sent %d bytes, expected at least %.0f", i, n, least)
					}
				}
			})
		})
	}
}

// Key presses in an old connection do not wait for each upload either when many new connections
// take most of the path.
func TestKeyPressBesideManyConnections(t *testing.T) {
	const rate = 12_000
	onRatePath(t, rate, func(t *testing.T, s *Session, _ *ratePath) {
		upload(t, s, slices.Repeat([]int{32768}, 8)...)
		terminal := mustOpen(t, s)
		terminal.Write(make([]byte, firstBytes))
		for range 100 {
			go func() {
				for stream, err := s.OpenStream(); err == nil; stream, err = s.OpenStream() {
					stream.Write(make([]byte, 10))
					time.Sleep(300 * time.Millisecond)
					stream.Close()
				}
			}()
		}
		time.Sleep(time.Minute)
		const presses = 100
		var waited time.Duration
		for range presses {
			start := time.Now()
			terminal.Write(make([]byte, 52))
			waited += time.Since(start) / presses
			time.Sleep(time.Second)
		}
		if waited > time.Second {
			t.Errorf("a key press waited %v on average", waited)
		}
	})
}

// Within a stream, the end comes after the data, but a window update need not wait for it. The end of
// a stream without data that waits goes first.
func TestOrderInStream(t *testing.T) {
	frame := func(cmd byte, sid uint32, size int, class CLASSID) *writeRequest {
		f := newFrame(2, cmd, sid)
		f.data = make([]byte, size)
		return &writeRequest{class: class, frame: f, size: int64(size + frameCost)}
	}
	sq := NewShaperQueue()
	other := frame(cmdPSH, 1, 4088, CLSDATA)
	data := frame(cmdPSH, 3, 4088, CLSDATA)
	end := frame(cmdFIN, 3, 0, CLSDATA)
	update := frame(cmdUPD, 3, szCmdUPD, CLSCTRL)
	otherEnd := frame(cmdFIN, 5, 0, CLSDATA)
	for _, req := range []*writeRequest{other, data, end, update, otherEnd} {
		sq.Push(req)
	}
	var order []*writeRequest
	for req, ok := sq.Pop(); ok; req, ok = sq.Pop() {
		order = append(order, req)
	}
	if !slices.Equal(order, []*writeRequest{update, otherEnd, other, data, end}) {
		t.Error("wrong order")
	}
}

// With more streams than the queue holds, a new one does not wait until it is empty.
func TestMoreStreamsThanRoom(t *testing.T) {
	const rate, uploads = 40 << 20, maxShaperSize + 100
	onRatePath(t, rate, func(t *testing.T, s *Session, _ *ratePath) {
		upload(t, s, slices.Repeat([]int{4088}, uploads)...)
		time.Sleep(time.Second) // until they have sent more than their first data
		start := time.Now()
		mustOpen(t, s).Write([]byte("x"))
		if frames := int(time.Since(start) * rate / 4096 / time.Second); frames > maxShaperSize/2 {
			t.Errorf("waited for %d frames", frames)
		}
	})
}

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

// roomConn is a connection that has room for the next frame when somebody says so.
type roomConn struct {
	net.Conn
	room chan struct{}
}

func (c roomConn) WaitForRoom(closed <-chan struct{}) {
	select {
	case <-c.room:
	case <-closed:
	}
}

// The next frame is chosen when the connection has room, not before. Otherwise, a small request waits for a frame that has less right
// to go first.
func TestChoiceWhenThereIsRoom(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer b.Close()
		config := DefaultConfig()
		config.Version, config.KeepAliveDisabled = 2, true
		s, err := Client(roomConn{a, make(chan struct{}, 10)}, config)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		room := s.conn.(roomConn).room
		go s.writeFrameInternal(newFrameWith(cmdPSH, 1, 1000), nil, CLSDATA)
		synctest.Wait() // it could go now, but there is no room
		go s.writeFrameInternal(newFrameWith(cmdPSH, 3, 10), nil, CLSCTRL)
		synctest.Wait()
		for i, expected := range []uint32{3, 1} {
			room <- struct{}{}
			var header rawHeader
			if _, err := io.ReadFull(b, header[:]); err != nil {
				t.Fatal(err)
			}
			if _, err := io.CopyN(io.Discard, b, int64(header.Length())); err != nil {
				t.Fatal(err)
			}
			if header.StreamID() != expected {
				t.Errorf("frame %d is of stream %d, expected %d", i, header.StreamID(), expected)
			}
		}
	})
}

func newFrameWith(cmd byte, sid uint32, length int) Frame {
	f := newFrame(2, cmd, sid)
	f.data = make([]byte, length)
	return f
}

// Of full frames, which an upload has, one large one goes first, or some small ones, also after a small answer. The server has large
// ones, the client small ones.
func TestFullFramesThatGoFirst(t *testing.T) {
	for _, test := range []struct {
		frameSize, size int
		before          uint32
		expected        CLASSID
	}{
		{4088, 4088, 0, CLSCTRL},
		{4088, 4088, 100, CLSCTRL},
		{4088, 4088, 2056, CLSCTRL},
		{4088, 4088, 4088, CLSDATA},
		{4088, 2000, 4088, CLSCTRL},
		{2040, 2040, 0, CLSCTRL},
		{2040, 2040, 2040, CLSCTRL},
		{2040, 2040, 4080, CLSDATA},
		{2040, 2000, 4080, CLSCTRL},
	} {
		s := &stream{frameSize: test.frameSize, numWritten: test.before}
		if class := s.class(test.size); class != test.expected {
			t.Errorf("%d bytes after %d, with frames of %d: class %v, expected %v", test.size, test.before, test.frameSize, class, test.expected)
		}
	}
}

// A frame never takes the place of a cancelled one if there is another frame of its stream behind that.
func TestOrderAfterCancel(t *testing.T) {
	frame := func(cmd byte, size int) *writeRequest {
		f := newFrame(2, cmd, 3)
		f.data = make([]byte, size)
		return &writeRequest{class: CLSDATA, frame: f, size: int64(size + frameCost)}
	}
	sq := NewShaperQueue()
	cancelled, waits, last := frame(cmdPSH, 1000), frame(cmdPSH, 100), frame(cmdPSH, 10)
	sq.Push(cancelled)
	sq.Push(waits)
	cancelled.cancel()
	sq.Push(last)
	var order []*writeRequest
	for {
		req, ok := sq.Pop()
		if !ok {
			break
		}
		if !req.cancelled() {
			order = append(order, req)
		}
	}
	if !slices.Equal(order, []*writeRequest{waits, last}) {
		t.Errorf("%d frames, or in another order than they came", len(order))
	}
}
