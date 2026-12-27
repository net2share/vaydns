package client

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/net2share/vaydns/dns"
)

// breakingConn is a connection through a proxy that can stop working in several ways.
type breakingConn struct {
	*plainConn
	broken *atomic.Pointer[string] // how
	end    chan struct{}           // closed when Read has to return
}

func (c *breakingConn) Read(p []byte) (int, error) {
	type result struct {
		n   int
		err error
	}
	read := make(chan result, 1)
	go func() {
		n, err := c.plainConn.Read(p)
		read <- result{n, err}
	}()
	select {
	case r := <-read:
		return r.n, r.err
	case <-c.end:
		c.plainConn.conn.SetReadDeadline(time.Unix(1, 0))
		<-read
		return 0, io.EOF
	}
}

func (c *breakingConn) Write(p []byte) (int, error) {
	switch *c.broken.Load() {
	case "WriteTo fails":
		return 0, errors.New("the proxy has forgotten the connection")
	case "silent", "ReadFrom fails":
		return len(p), nil
	}
	return c.plainConn.Write(p)
}

// A shared connection from DialContext is replaced when it breaks, whether it says so or
// not, and who waits in ReadFrom goes on with the new one.
func TestSharedConnReplaced(t *testing.T) {
	for _, how := range []string{"WriteTo fails", "ReadFrom fails", "silent"} {
		t.Run(how, func(t *testing.T) {
			resolver := udpResolver(t, txtAnswer)
			var dials, open atomic.Int32
			works := ""
			var first *breakingConn
			conn := mustConnect(t, Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: resolver.LocalAddr().String(), UDPSharedSocket: true,
				DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					n := dials.Add(1)
					if n == 2 {
						return nil, errors.New("the proxy is not back yet")
					}
					conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
					if err != nil {
						return nil, err
					}
					c := &breakingConn{newPlainConn(conn, &open), new(atomic.Pointer[string]), make(chan struct{})}
					c.broken.Store(&works)
					if n == 1 {
						first = c
					}
					return c, nil
				}})
			shared := conn.(*resolverConn).PacketConn.(*redialingConn)
			ids := make(chan uint16, 100)
			readerDone := make(chan struct{})
			go func() {
				defer close(readerDone)
				p := make([]byte, 4096)
				for {
					n, _, err := conn.ReadFrom(p)
					if err != nil {
						if !errors.Is(err, net.ErrClosed) {
							t.Errorf("ReadFrom returned %v", err)
						}
						return
					}
					if message, err := dns.MessageFromWireFormat(p[:n]); err == nil {
						ids <- message.ID
					}
				}
			}()
			receive := func(id uint16) {
				t.Helper()
				select {
				case got := <-ids:
					if got != id {
						t.Fatalf("answer %d instead of %d", got, id)
					}
				case <-time.After(20 * time.Second):
					t.Fatalf("no answer to query %d", id)
				}
			}
			// earlier lets the time pass that has to be between two dials, and that
			// a silent connection still gets.
			earlier := func() {
				shared.mu.Lock()
				defer shared.mu.Unlock()
				shared.dialed = shared.dialed.Add(-time.Second)
				if !shared.waiting.IsZero() {
					shared.waiting = shared.waiting.Add(-lateAnswerTime)
				}
			}
			noDial := func(n int32) {
				t.Helper()
				shared.mu.Lock()
				defer shared.mu.Unlock()
				if shared.dialing || dials.Load() != n {
					t.Errorf("%d dials, expected %d", dials.Load(), n)
				}
			}

			mustWriteTo(t, conn, testQuery(t, 1, dns.RRTypeTXT))
			receive(1)
			earlier()
			mustWriteTo(t, conn, testQuery(t, 2, dns.RRTypeTXT))
			receive(2)
			noDial(1) // it works

			first.broken.Store(&how)
			shared.mu.Lock()
			shared.dialed = time.Now() // not again within a second
			shared.mu.Unlock()
			if how == "ReadFrom fails" {
				close(first.end)
				eventually(t, "the error is not noticed", func() bool {
					shared.mu.Lock()
					defer shared.mu.Unlock()
					return shared.failed
				})
			}
			mustWriteTo(t, conn, testQuery(t, 3, dns.RRTypeTXT))
			noDial(1)
			for n := int32(2); n <= 3; n++ { // the first attempt fails
				earlier()
				mustWriteTo(t, conn, testQuery(t, 4, dns.RRTypeTXT))
				eventually(t, "no attempt to replace the connection", func() bool {
					shared.mu.Lock()
					defer shared.mu.Unlock()
					return dials.Load() == n && !shared.dialing
				})
			}
			// The new connection begins without the past of the old one, and errors
			// of that do not count for it.
			old := &dialedConn{Conn: first}
			shared.done(old, true, errors.New("old"))
			shared.done(old, false, errors.New("old"))
			shared.mu.Lock()
			if shared.failed || !shared.waiting.IsZero() {
				t.Errorf("the new connection begins with failed %v, waiting since %v", shared.failed, shared.waiting)
			}
			shared.mu.Unlock()
			mustWriteTo(t, conn, testQuery(t, 5, dns.RRTypeTXT))
			receive(5)
			earlier()
			mustWriteTo(t, conn, testQuery(t, 6, dns.RRTypeTXT))
			receive(6)
			noDial(3)
			eventually(t, "the old connection is still open", func() bool { return open.Load() == 1 })
			conn.Close()
			mustWait(t, readerDone)
			eventually(t, "a connection is still open after Close", func() bool { return open.Load() == 0 })
		})
	}
}

// quickConn is a connection whose answer is read before WriteTo returns.
type quickConn struct {
	net.PacketConn
	answers chan struct{}
	isRead  chan struct{}
}

func (c *quickConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.answers <- struct{}{}
	<-c.isRead
	return len(p), nil
}

func (c *quickConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.answers
	return 1, nil, nil
}

// An answer that is read so early counts for its query. Otherwise, the connection would
// seem to be silent.
func TestSharedConnQuickAnswer(t *testing.T) {
	quick := &quickConn{answers: make(chan struct{}), isRead: make(chan struct{})}
	conn := newRedialingConn(context.Background(), quick, nil)
	defer conn.cancel()
	go func() {
		conn.ReadFrom(nil)
		close(quick.isRead)
	}()
	conn.WriteTo([]byte("query"), nil)
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if !conn.waiting.IsZero() {
		t.Error("the connection still waits for the answer")
	}
}

// A program with several resolvers must not wait for a DialContext that hangs. Close ends
// that, and closes a connection that comes too late.
func TestSharedConnHangingDial(t *testing.T) {
	var dials, open atomic.Int32
	dialing := make(chan struct{})
	conn := mustConnect(t, Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: "127.0.0.1:9", UDPSharedSocket: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if dials.Add(1) == 2 {
				close(dialing)
				<-ctx.Done()
				if ctx.Err() != context.Canceled {
					t.Errorf("Close does not end the call: %v", ctx.Err())
				}
			}
			conn, other := net.Pipe()
			other.Close() // so that sending fails
			return newPlainConn(conn, &open), nil
		}})
	shared := conn.(*resolverConn).PacketConn.(*redialingConn)
	shared.dialed = time.Time{}  // more than a second ago
	mustReturn(t, func() error { // DialContext returns only after Close
		for range 3 {
			mustWriteTo(t, conn, []byte("query"))
		}
		return nil
	})
	mustWait(t, dialing)
	shared.mu.Lock()
	shared.dialed = time.Time{}
	shared.mu.Unlock()
	mustWriteTo(t, conn, []byte("query"))
	shared.mu.Lock()
	if !shared.dialed.IsZero() {
		t.Error("DialContext is called again while it hangs")
	}
	shared.mu.Unlock()
	conn.Close()
	if _, err := conn.WriteTo([]byte("query"), nil); !errors.Is(err, net.ErrClosed) {
		t.Errorf("WriteTo returned %v after Close", err)
	}
	if err := mustReturn(t, func() error { _, _, err := conn.ReadFrom(make([]byte, 100)); return err }); !errors.Is(err, net.ErrClosed) {
		t.Errorf("ReadFrom returned %v after Close", err)
	}
	eventually(t, "a connection is still open", func() bool {
		shared.mu.Lock()
		defer shared.mu.Unlock()
		return !shared.dialing && open.Load() == 0
	})
	if n := dials.Load(); n != 2 {
		t.Errorf("%d dials, expected 2", n)
	}
}

// unwritableConn is a connection that cannot send.
type unwritableConn struct{ net.Conn }

func (unwritableConn) Write([]byte) (int, error) { return 0, errors.New("the core is down") }

// The connections of Connect can be used by several goroutines at once, also while they
// are replaced. A log hook of the program may close them.
func TestSharedConnInParallel(t *testing.T) {
	hooks := log.StandardLogger().ReplaceHooks(log.LevelHooks{})
	defer log.StandardLogger().ReplaceHooks(hooks)
	for name, r := range map[string]Resolver{
		"DialContext": {DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
			return unwritableConn{conn}, err
		}},
		"DialerControl": {DialerControl: func(string, string, syscall.RawConn) error { return nil }},
	} {
		t.Run(name, func(t *testing.T) {
			r.ResolverType, r.ResolverAddr, r.UDPSharedSocket = ResolverTypeUDP, "127.0.0.1:9", true
			conn := mustConnect(t, r)
			setTime := func() {}
			switch conn := conn.(*resolverConn).PacketConn.(type) {
			case *redialingConn:
				setTime = func() { conn.mu.Lock(); conn.dialed = time.Time{}; conn.mu.Unlock() }
				log.AddHook(hookFunc(func(string) { conn.Close() }))
			case *reopeningConn:
				setTime = func() { conn.lock.Lock(); conn.opened = time.Time{}; conn.lock.Unlock() }
			}
			tooLong := make([]byte, 1<<16) // so that sending fails
			var wg sync.WaitGroup
			for range 4 {
				wg.Go(func() {
					for range 50 {
						setTime()
						conn.WriteTo(tooLong, nil)
					}
				})
			}
			wg.Go(func() { conn.ReadFrom(make([]byte, 100)) })
			time.AfterFunc(50*time.Millisecond, func() { conn.Close() })
			mustReturn(t, func() error { wg.Wait(); return nil })
		})
	}
}
