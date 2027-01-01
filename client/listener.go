package client

import (
	"cmp"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/net2share/vaydns/internal/cut"
	"github.com/net2share/vaydns/internal/smux"
)

const (
	// shortReconnectDelay is the longest pause before the next attempt to
	// connect while a local program is waiting.
	shortReconnectDelay = 5 * time.Second

	// maxWaiting is how many connections a forwarder accepts while there is no
	// session. All others stay in the queue of the operating system.
	maxWaiting = 100

	// Connections of that queue may have waited for long, also after an error of accept.
	// It is empty when none has come for waitedTime, which is long enough for a busy
	// machine. waitedLimit is for a client that always gets new ones.
	waitedTime  = 200 * time.Millisecond
	waitedLimit = 10 * time.Second
)

// forwarder is one call of Serve or ListenAndServe.
type forwarder struct {
	link  *link
	ln    net.Listener
	close func() // closes ln, see closeOnce
	log   logger

	open       atomic.Int32  // connections that have been accepted
	acceptLog  rarely        // about errors of ln
	maxWaiting int           // maxWaiting, except in tests
	room       chan struct{} // has a value for each connection that waits for a session
	queued     time.Time     // when connections had to stay in the queue of the system last, or zero if that is empty
}

// serve forwards connections until ctx or the link has ended, or until ln fails. It returns
// the reason.
func (f *forwarder) serve(ctx context.Context) error {
	defer f.link.remove(f)
	defer f.close()
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil) // closes all connections
	defer context.AfterFunc(f.link.ctx, func() { cancel(context.Cause(f.link.ctx)) })()
	defer context.AfterFunc(ctx, f.close)()

	f.link.mu.Lock()
	f.link.start()
	f.link.mu.Unlock()
	f.room = make(chan struct{}, positiveOr(f.maxWaiting, maxWaiting))
	for {
		conn, waited, err := f.next(ctx)
		if f.link.ctx.Err() != nil { // then the error of ln is only a consequence
			if err == nil {
				conn.Close()
			}
			return context.Cause(f.link.ctx)
		}
		switch {
		case ctx.Err() != nil:
			if err == nil {
				conn.Close()
			}
			return context.Cause(ctx)
		case err == nil:
			f.open.Add(1)
			go f.handle(ctx, conn, waited)
		case isTemporary(err):
			// For example, too many open files. This can last long, so do not warn
			// each time.
			logf := f.log.Debugf
			if f.acceptLog.ok() {
				logf = f.log.Warnf
			}
			logf("%v; retrying in %v", err, f.link.settings.SessionCheckInterval)
			pause(ctx, f.link.settings.SessionCheckInterval)
			f.queued = time.Now()
			<-f.room
		default:
			return err
		}
	}
}

func isTemporary(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Temporary()
}

// next accepts the next connection, which has a place in f.room then. It also has one after
// an error. waited reports whether the connection may have waited for long.
func (f *forwarder) next(ctx context.Context) (conn net.Conn, waited bool, err error) {
	select {
	case f.room <- struct{}{}:
	default:
		// Nobody knows whether more programs wait behind these.
		f.link.addWaiting(1)
		select {
		case f.room <- struct{}{}:
		case <-ctx.Done():
		}
		f.link.addWaiting(-1)
		f.queued = time.Now()
	}
	start := time.Now()
	conn, err = f.accept()
	if !f.queued.IsZero() && (time.Since(start) >= waitedTime || time.Since(f.queued) >= waitedLimit) {
		f.queued = time.Time{}
	}
	return conn, !f.queued.IsZero(), err
}

// accept is like f.ln.Accept, but it already returns an error about too many open files when
// fewer than reservedFiles more files can be opened. Sockets that only wait for a late DNS
// answer, and those of idle workers, make room first.
func (f *forwarder) accept() (net.Conn, error) {
	conn, err := f.tryAccept()
	if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
		if conns := f.link.transport().udpConns(); len(conns) > 0 {
			for _, c := range conns {
				c.closeLate()
			}
			conn, err = f.tryAccept()
		}
	}
	return conn, err
}

func (f *forwarder) tryAccept() (net.Conn, error) {
	if err := checkFreeFiles(f.link.transport().reservedFiles(int(f.open.Load()))); err != nil {
		return nil, &net.OpError{Op: "accept", Net: f.ln.Addr().Network(), Addr: f.ln.Addr(), Err: err}
	}
	return f.ln.Accept()
}

// transport returns the present connection to the resolver, which may be none.
func (l *link) transport() *transport {
	l.mu.Lock()
	defer l.mu.Unlock()
	tr := l.tr
	return &tr
}

// reservedFiles returns how many more files must be left for the connection to
// the resolver when there are the given number of local connections. Over UDP,
// every busy worker needs a file for its socket. If there
// are too few for that, the workers get as many as the local connections.
func (tr *transport) reservedFiles(locals int) int {
	const least = 16
	conns := tr.udpConns()
	if len(conns) == 0 {
		return least
	}
	workers, sockets := 0, 0
	for _, c := range conns {
		workers += c.numWorkers
		sockets += int(c.sockets.Load())
	}
	return min(max(least, locals), workers) - sockets
}

// udpConns returns the connections to the resolvers that use a socket for each query.
func (tr *transport) udpConns() []*UDPPacketConn {
	switch c := tr.resolverConn.(type) {
	case *UDPPacketConn:
		return []*UDPPacketConn{c}
	case *manyConn:
		return c.udpConns()
	}
	return nil
}

// checkFreeFiles returns an error if fewer than n more files can be opened.
func checkFreeFiles(n int) error {
	for ; n > 0; n -= 2 {
		r, w, err := os.Pipe()
		if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
			return errors.Unwrap(err)
		}
		if err == nil {
			defer r.Close()
			defer w.Close()
		}
	}
	return nil
}

// handle forwards a connection through a stream and closes it. If there is no session, or
// if it ends before the stream is open, it waits for the next one. In an outage, it waits for the
// end of that.
func (f *forwarder) handle(ctx context.Context, local net.Conn, waited bool) {
	guard := cut.NewGuard(local)
	// The local program may have stopped reading, which would block the copy.
	defer context.AfterFunc(ctx, func() { guard.Close() })()
	defer guard.Close()
	leaveRoom := sync.OnceFunc(func() { <-f.room })
	defer leaveRoom()
	defer f.open.Add(-1) // before leaveRoom, so that there are never more than maxWaiting

	var from io.Reader = local
	var early *earlyReader
	for {
		s, ready := f.link.current()
		var ended <-chan struct{}
		if s != nil {
			if next := s.live.nextPacket(); f.link.isSilent(s) {
				s, ready, ended = nil, next, s.CloseChan()
			}
		}
		if early == nil && (s == nil || waited) {
			early = newEarlyReader(local)
			from = early
			if waited && s != nil {
				d := 10 * time.Millisecond // enough for what has arrived
				if runtime.GOOS == "windows" {
					d = 30 * time.Millisecond // its clock can be 16 ms behind
				}
				early.wait(d)
			}
		}
		if s == nil && !f.wait(ctx, early, ready, ended) && ctx.Err() != nil {
			return
		}
		if early != nil {
			if _, useful := early.state(); !useful { // the program has given up
				guard.Finished()
				return
			}
		}
		if s == nil {
			continue
		}
		leaveRoom()
		stream, release, err := f.link.open(ctx, s, f.log)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if s.IsClosed() || f.link.isSilent(s) {
				continue
			}
			f.log.Warnf("cannot forward a connection: %v", err)
			return
		}
		name := streamName(s.conn.GetConv(), stream)
		f.log.Debugf("%s ready", name)
		forward(ctx, local, guard, from, stream, func(format string, args ...any) {
			f.log.Debugf(name+" "+format, args...) // such as a download that the user has cancelled
		})
		stream.Close()
		release()
		f.log.Debugf("%s closed", name)
		return
	}
}

// current returns the session, or nil and a channel that is closed when there is one.
func (l *link) current() (*session, <-chan struct{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.live()
}

// wait waits until ready or sessionEnded is closed. It returns false if there is no reason to wait any more.
func (f *forwarder) wait(ctx context.Context, early *earlyReader, ready, sessionEnded <-chan struct{}) bool {
	f.link.addWaiting(1)
	counted := true
	defer func() {
		if counted {
			f.link.addWaiting(-1)
		}
	}()
	for ended := early.ended; ; {
		select {
		case <-ready:
			return true
		case <-sessionEnded:
			return true
		case <-ended:
			open, useful := early.state()
			if !useful {
				return false
			}
			if !open { // what it has sent can wait for the usual pause
				f.link.addWaiting(-1)
				counted = false
			}
			ended = nil
		case <-ctx.Done():
			return false
		}
	}
}

// pause waits for the given time, but not longer than until ctx is done.
func pause(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

// forward copies data in both directions between a local connection and a stream, until both
// have ended. It reads from the reader from, not from local. If the stream ends although the
// server has not finished, it delivers what has arrived and then resets the connection, or, if
// guard is nil, ends it like any other. It does not wait for the program when ctx is done.
func forward(ctx context.Context, local net.Conn, guard *cut.Guard, from io.Reader, stream *smux.Stream, logf func(format string, args ...any)) {
	var wg sync.WaitGroup
	var ended atomic.Bool // whether the program has ended the connection, and with it the stream
	wg.Go(func() {
		src := &cut.Reader{R: from}
		_, err := io.Copy(stream, src)
		if shouldLogCopyError(err) {
			logf("copy stream←local: %v", err)
		}
		if err != nil && src.Err == nil {
			return // the stream has ended, but the program may not have got everything yet
		}
		ended.Store(true)
		if c, ok := local.(interface{ CloseRead() error }); ok {
			c.CloseRead()
		}
		stream.Close()
	})
	wg.Go(func() {
		localErr, streamErr := cut.Copy(local, stream)
		if err := cmp.Or(localErr, streamErr); shouldLogCopyError(err) {
			logf("copy local←stream: %v", err)
		}
		if streamErr != nil && !ended.Load() && guard != nil {
			guard.WaitDelivered(ctx)
			guard.Close()
			return
		}
		if localErr == nil && guard != nil {
			guard.Finished()
		}
		endLocal(local)
	})
	wg.Wait()
}

// endLocal tells the local program that there is no more data, and does not wait for more
// from it.
func endLocal(local net.Conn) {
	write, ok1 := local.(interface{ CloseWrite() error })
	read, ok2 := local.(interface{ CloseRead() error })
	if ok1 {
		write.CloseWrite()
	}
	if ok2 {
		read.CloseRead()
		local.SetReadDeadline(time.Now()) // on Windows, CloseRead does not end a Read that waits
	} else {
		local.Close()
	}
}

// earlyLimit is how much an earlyReader reads while nobody takes it.
const earlyLimit = 4096

// earlyReader reads from the connection of a program while there is no session. That shows
// when the program gives up. Later, it returns the same data. Unlike with deadlines, that
// works with every net.Conn.
type earlyReader struct {
	conn  net.Conn
	ended chan struct{} // closed when it does not read by itself any more

	mu      sync.Mutex
	data    []byte
	err     error
	taken   bool          // whether somebody reads
	arrived chan struct{} // gets a value when there is something new
}

func newEarlyReader(conn net.Conn) *earlyReader {
	r := &earlyReader{conn: conn, ended: make(chan struct{}), arrived: make(chan struct{}, 1)}
	go r.run()
	return r
}

func (r *earlyReader) run() {
	defer close(r.ended)
	buf := make([]byte, earlyLimit)
	for n := 0; ; {
		m, err := r.conn.Read(buf[n:])
		r.mu.Lock()
		r.data = append(r.data, buf[n:n+m]...)
		n += m
		r.err = err
		end := err != nil || r.taken || n == len(buf)
		r.mu.Unlock()
		select {
		case r.arrived <- struct{}{}:
		default:
		}
		if end {
			return
		}
	}
}

func (r *earlyReader) Read(p []byte) (int, error) {
	for {
		r.mu.Lock()
		r.taken = true
		if len(r.data) > 0 || len(p) == 0 {
			n := copy(p, r.data)
			r.data = r.data[n:]
			r.mu.Unlock()
			return n, nil
		}
		r.mu.Unlock()
		select {
		case <-r.arrived:
		case <-r.ended:
			r.mu.Lock()
			more, err := len(r.data) > 0, r.err
			r.mu.Unlock()
			if more {
				continue
			}
			if err != nil {
				return 0, err
			}
			return r.conn.Read(p)
		}
	}
}

// wait waits until the program has given up, but not longer than for the time d.
func (r *earlyReader) wait(d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-r.ended:
	case <-timer.C:
	}
}

// state reports whether the program is still there (or has sent so much that the end
// cannot be seen yet), and whether there is a reason to forward the connection. There is
// none when the program has closed it (or its sending side, which the tunnel cannot tell
// the server) and has sent nothing before, or only the greeting of SOCKS 5, which is
// useless without the rest.
func (r *earlyReader) state() (open, useful bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err == nil {
		return true, true
	}
	greeting := len(r.data) > 1 && r.data[0] == 5 && len(r.data) == 2+int(r.data[1])
	return false, len(r.data) > 0 && !greeting
}
