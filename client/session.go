package client

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/internal/smux"
)

// session is a session that Connect, Dial, Serve and ListenAndServe share.
type session struct {
	*smux.Session
	conn   *kcp.UDPSession
	live   *liveness
	broken <-chan error  // gets an error when the transport has failed
	places chan struct{} // has a value for every open stream, or nil without MaxStreams
	began  time.Time
}

// wait waits until the session or ctx has ended, and returns the reason.
func (s *session) wait(ctx context.Context, log logger) error {
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-s.CloseChan():
		return s.live.reason()
	case err := <-s.broken:
		log.Warnf("session %08x transport error: %v", s.conn.GetConv(), err)
		return fmt.Errorf("the connection to the resolver has failed: %w", err)
	}
}

func (s *session) close() {
	s.Session.Close()
	s.conn.Close()
}

// open opens a stream in the session s. The caller must call release after it has closed the
// stream. With careful, the stream is not from a session that is probably dead.
func (l *link) open(ctx context.Context, s *session, log logger, careful bool) (stream *smux.Stream, release func(), err error) {
	release = func() {}
	if s.places != nil {
		if err := l.waitForPlace(ctx, s, log); err != nil {
			return nil, nil, err
		}
		release = sync.OnceFunc(func() { <-s.places })
	}
	// smux does not wait for an answer when it opens a stream, so that also works when
	// nobody is there any more. If the server is suspiciously quiet, wait for its answer
	// to the stream. That takes as long as the path does.
	var heard <-chan struct{}
	if careful {
		heard = l.suspicious(s)
	}
	conv := s.conn.GetConv()
	s.live.use() // the frame for a new stream has no data, so smux would not count as in use
	stream, err = openStream(ctx, conv, l.settings.OpenStreamTimeout, s.OpenStream)
	if err == nil {
		if err = l.waitForLife(ctx, s, heard); err != nil {
			go stream.Close() // may take as long as the session does not answer
		}
	}
	if err != nil {
		release()
		return nil, nil, err
	}
	return stream, release, nil
}

// suspicious returns nil if the server has sent something lately. Otherwise, it may be gone,
// and the result is closed when the next packet arrives.
func (l *link) suspicious(s *session) <-chan struct{} {
	if s.live.silence() <= l.quietTime() {
		return nil
	}
	return s.live.nextPacket()
}

// waitForLife waits until heard is closed, unless it is nil.
func (l *link) waitForLife(ctx context.Context, s *session, heard <-chan struct{}) error {
	if heard == nil {
		return nil
	}
	conv := s.conn.GetConv()
	select {
	case <-heard:
		return nil
	case <-s.CloseChan():
		return fmt.Errorf("session %08x is lost: %w", conv, s.live.reason())
	case <-ctx.Done():
		return fmt.Errorf("session %08x does not answer: %w", conv, context.Cause(ctx))
	}
}

// quietTime returns after how long without data the server may be gone. Usually, it sends
// something every KeepAlive. Servers before v0.2.7 are silent for up to 10 seconds, so the
// silence alone does not mean that it is.
func (l *link) quietTime() time.Duration {
	const longest = 365 * 24 * time.Hour // so that the result does not overflow
	return min(l.settings.effectiveKeepAlive(), longest) * 5 / 2
}

// waitForPlace waits until fewer than MaxStreams streams are open, and takes the place.
func (l *link) waitForPlace(ctx context.Context, s *session, log logger) error {
	select {
	case s.places <- struct{}{}:
		return nil
	default:
	}
	if l.fullLog.ok() {
		log.Warnf("%d streams are open, which is the limit (MaxStreams); more connections wait until one of them ends", cap(s.places))
	}
	select {
	case s.places <- struct{}{}:
		return nil
	case <-s.CloseChan():
		return fmt.Errorf("session %08x is lost: %w", s.conn.GetConv(), s.live.reason())
	case <-ctx.Done():
		return fmt.Errorf("%d streams are open, which is the limit (MaxStreams): %w", cap(s.places), context.Cause(ctx))
	}
}

// openStream opens an smux stream with a timeout. If the open succeeds after the timeout or
// the end of ctx, the late stream is closed to avoid leaking capacity.
func openStream(ctx context.Context, conv uint32, timeout time.Duration, open func() (*smux.Stream, error)) (*smux.Stream, error) {
	type result struct {
		stream *smux.Stream
		err    error
	}
	ch := make(chan result, 1)
	go func() {
		s, err := open()
		ch <- result{s, err}
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	var err error
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, fmt.Errorf("session %08x opening stream: %w", conv, r.err)
		}
		return r.stream, nil
	case <-timer.C:
		err = timeoutError(fmt.Sprintf("session %08x opening stream: timed out after %v", conv, timeout))
	case <-ctx.Done():
		err = fmt.Errorf("session %08x opening stream: %w", conv, context.Cause(ctx))
	}
	go func() {
		if r := <-ch; r.stream != nil {
			r.stream.Close()
		}
	}()
	return nil, err
}

// errSessionClosed is the reason for the end of a session if there is no other.
var errSessionClosed = errors.New("it was closed")
