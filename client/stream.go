package client

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/smux"
)

// errStreamClosed is also the error that closed streams had up to v0.2.9.
var errStreamClosed = fmt.Errorf("%w (%w)", net.ErrClosed, io.ErrClosedPipe)

// streamConn is an smux stream with addresses and with the errors of package net.
type streamConn struct {
	*smux.Stream
	local, remote streamAddr
	release       func() // to be called after Close, or nil
}

func newStreamConn(stream *smux.Stream, conv uint32, domain dns.Name) *streamConn {
	return &streamConn{
		Stream: stream,
		local:  streamAddr(fmt.Sprintf("%08x:%d", conv, stream.ID())), // as in the log
		remote: streamAddr(net.JoinHostPort(domain.String(), "0")),
	}
}

// streamAddr has the form host:port, because some programs split it, such as
// golang.org/x/crypto/ssh/knownhosts.
type streamAddr string

func (streamAddr) Network() string  { return "vaydns" }
func (a streamAddr) String() string { return string(a) }

func (c *streamConn) LocalAddr() net.Addr  { return c.local }
func (c *streamConn) RemoteAddr() net.Addr { return c.remote }

func (c *streamConn) Read(p []byte) (int, error) {
	n, err := c.Stream.Read(p)
	return n, c.opError("read", err)
}

func (c *streamConn) Write(p []byte) (int, error) {
	n, err := c.Stream.Write(p)
	return n, c.opError("write", err)
}

func (c *streamConn) Close() error {
	err := c.Stream.Close()
	if c.release != nil {
		c.release()
	}
	return c.opError("close", err)
}

// WriteTo is what io.Copy calls. It returns nil at the end of the stream, and an
// error of w as it is.
func (c *streamConn) WriteTo(w io.Writer) (int64, error) {
	dst := &errWriter{w: w}
	n, err := c.Stream.WriteTo(dst)
	if dst.err != nil {
		return n, dst.err
	}
	if err == io.EOF {
		return n, nil
	}
	return n, c.opError("read", err)
}

// opError turns an error of smux into one like those of package net. io.EOF stays:
// it means that the server has closed the stream, also when Write returns it.
func (c *streamConn) opError(op string, err error) error {
	switch {
	case err == nil || err == io.EOF:
		return err
	case err == smux.ErrTimeout:
		err = os.ErrDeadlineExceeded
	case errors.Is(err, io.ErrClosedPipe):
		err = errStreamClosed
	case !errors.Is(err, net.ErrClosed): // the session is lost, or a faulty server has made the stream unusable
		err = fmt.Errorf("%w (%w)", net.ErrClosed, err)
	}
	return &net.OpError{Op: op, Net: c.local.Network(), Source: c.local, Addr: c.remote, Err: err}
}

// errWriter remembers the error of w.
type errWriter struct {
	w   io.Writer
	err error
}

func (w *errWriter) Write(p []byte) (n int, err error) {
	n, w.err = w.w.Write(p)
	return n, w.err
}

// streamName is the name of a stream in the log.
func streamName(conv uint32, stream *smux.Stream) string {
	return fmt.Sprintf("stream %08x:%d", conv, stream.ID())
}
