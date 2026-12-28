// Package cut makes sure that a program does not take a part of a transfer for all of it.
//
// When a connection ends, a program sees the same whether the other side has finished or the
// tunnel in between is gone. Only a reset says that something is missing. TCP has it, Unix
// sockets do not: there, a program sees an error only if it was sending something.
package cut

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"time"
)

// Guard makes every end of a connection a reset until Finished is called, also when the
// process ends for whatever reason.
type Guard struct {
	conn     net.Conn
	tcp      *net.TCPConn // conn or what is below it, for example below TLS; nil if it is not TCP
	finished atomic.Bool
}

func NewGuard(conn net.Conn) *Guard {
	g := &Guard{conn: conn}
	for below := conn; g.tcp == nil; {
		switch c := below.(type) {
		case *net.TCPConn:
			g.tcp = c
			c.SetLinger(0)
		case interface{ NetConn() net.Conn }: // such as *tls.Conn
			below = c.NetConn()
		default:
			return g
		}
	}
	return g
}

// Finished says that nothing is missing. It must be called before the connection is closed,
// also before CloseWrite.
func (g *Guard) Finished() {
	g.finished.Store(true)
	if g.tcp != nil {
		g.tcp.SetLinger(-1)
	}
}

// Close closes the connection, with a reset if Finished was not called.
func (g *Guard) Close() error {
	if g.tcp != nil && !g.finished.Load() {
		g.tcp.Close() // first, because TLS has a message for a regular end
	}
	return g.conn.Close()
}

// WaitDelivered waits until the program has got what was written to the connection, because
// a reset discards the rest. It may take as long as the program wants, but ends with ctx.
func (g *Guard) WaitDelivered(ctx context.Context) {
	if g.tcp == nil {
		return // a Unix socket keeps everything
	}
	for d := time.Millisecond; ; d = min(2*d, time.Second) {
		n, ok := undelivered(g.tcp)
		if ok && n == 0 {
			return
		}
		if !ok { // nobody knows, so give the program some time
			d = time.Second
		}
		timer := time.NewTimer(d)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return
		}
		if !ok {
			return
		}
	}
}

// Copy copies all data from a stream of smux to dst until the end of the stream, which is no
// error. Unlike io.Copy, it does not forget what has arrived when the session has ended. It
// returns the errors of both sides, of which one is nil.
func Copy(dst io.Writer, src interface {
	io.Reader
	io.WriterTo
}) (dstErr, srcErr error) {
	w := &writer{w: dst}
	_, err := src.WriteTo(w)
	for buf := []byte(nil); err != io.EOF && w.err == nil; {
		if buf == nil {
			buf = make([]byte, 32*1024)
		}
		var n int
		n, err = src.Read(buf)
		if n > 0 {
			w.Write(buf[:n])
		} else if err != nil && err != io.EOF {
			return nil, err
		}
	}
	return w.err, nil
}

type writer struct {
	w   io.Writer
	err error
}

func (w *writer) Write(p []byte) (n int, err error) {
	n, w.err = w.w.Write(p)
	return n, w.err
}

// Reader remembers the last error of R, also the end. After io.Copy, it tells which side has
// failed.
type Reader struct {
	R   io.Reader
	Err error
}

func (r *Reader) Read(p []byte) (n int, err error) {
	n, r.Err = r.R.Read(p)
	return n, r.Err
}
