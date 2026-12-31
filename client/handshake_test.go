package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

// These tests use a resolver that accepts TCP connections and then stays
// silent, as some networks and overloaded resolvers do.

// long is much more than any dial here takes when it does not hang, and less than
// the default limit, so that a dial that hangs is noticed.
const long = 5 * time.Second

func setTLSHandshakeTimeout(t *testing.T, d time.Duration) {
	old := tlsHandshakeTimeout.Swap(int64(d))
	t.Cleanup(func() { tlsHandshakeTimeout.Store(old) })
}

// mustReturn runs f and fails the test if f does not return.
func mustReturn(t *testing.T, f func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return err
	case <-time.After(20 * time.Second):
		t.Fatal("still waiting for a silent resolver after 20 seconds")
		return nil
	}
}

// silentListener leaves the connections for which silent returns true without
// an answer. Connections are counted from 1.
type silentListener struct {
	net.Listener
	silent func(n int) bool

	mu   sync.Mutex
	n    int
	held []net.Conn
}

func (l *silentListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		l.mu.Lock()
		l.n++
		silent := l.silent(l.n)
		if silent {
			l.held = append(l.held, conn)
		}
		l.mu.Unlock()
		if !silent {
			return conn, nil
		}
	}
}

func (l *silentListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, conn := range l.held {
		conn.Close()
	}
	return l.Listener.Close()
}

func (l *silentListener) accepted() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.n
}

func newSilentServer(t *testing.T, http2 bool, silent func(n int) bool, handler http.HandlerFunc) (*httptest.Server, *silentListener) {
	srv := httptest.NewUnstartedServer(handler)
	ln := &silentListener{Listener: srv.Listener, silent: silent}
	srv.Listener = ln
	srv.EnableHTTP2 = http2
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, ln
}

func TestDoTHandshakeTimeout(t *testing.T) {
	setTLSHandshakeTimeout(t, 200*time.Millisecond)
	// Without a call to Accept, the kernel still completes the TCP
	// handshake, but nobody answers.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	for name, id := range map[string]*utls.ClientHelloID{
		"crypto/tls": nil,
		"uTLS":       &utls.HelloFirefox_120,
	} {
		t.Run(name, func(t *testing.T) {
			resolver, err := NewResolver(ResolverTypeDOT, ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			resolver.UTLSClientHelloID = id
			server, err := NewTunnelServer("t.example.com", strings.Repeat("01", 32))
			if err != nil {
				t.Fatal(err)
			}
			tunnel, err := NewTunnel(resolver, server)
			if err != nil {
				t.Fatal(err)
			}
			err = mustReturn(t, tunnel.InitiateResolverConnection)
			if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), ln.Addr().String()) {
				t.Errorf("got error %v, expected a timeout that names %v", err, ln.Addr())
			}
		})
	}
}

func TestDoHHandshakeTimeout(t *testing.T) {
	setTLSHandshakeTimeout(t, 500*time.Millisecond)
	for name, http2 := range map[string]bool{"HTTP/1.1": false, "HTTP/2": true} {
		t.Run(name, func(t *testing.T) {
			srv, ln := newSilentServer(t, http2, func(n int) bool { return n%2 == 1 },
				func(w http.ResponseWriter, r *http.Request) {})
			rt := NewUTLSRoundTripper(&utls.Config{InsecureSkipVerify: true}, &utls.HelloFirefox_120)
			get := func() error {
				req, err := http.NewRequest("GET", srv.URL, nil)
				if err != nil {
					return err
				}
				resp, err := rt.RoundTrip(req)
				if err != nil {
					return err
				}
				defer resp.Body.Close()
				if want := map[bool]int{false: 1, true: 2}[http2]; resp.ProtoMajor != want {
					t.Errorf("got %s", resp.Proto)
				}
				_, err = io.Copy(io.Discard, resp.Body)
				return err
			}
			// The first connection goes through makeRoundTripper, later
			// ones through the dial callback of the inner transport.
			for _, dial := range []string{"first", "later"} {
				if err := mustReturn(t, get); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("%s dial: got error %v, expected a timeout", dial, err)
				}
				if err := mustReturn(t, get); err != nil {
					t.Fatalf("%s dial: the next connection must work: %v", dial, err)
				}
				rt.inner.(interface{ CloseIdleConnections() }).CloseIdleConnections()
			}
			if n := ln.accepted(); n != 4 {
				t.Errorf("got %d connections, expected 4", n)
			}
		})
	}
}

// A silent connection must not keep other requests from opening their own.
func TestDoHDialsInParallel(t *testing.T) {
	holding, release := make(chan struct{}), make(chan struct{})
	srv, ln := newSilentServer(t, false, func(n int) bool { return n == 2 },
		func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/hold" {
				close(holding)
				<-release
			}
		})
	defer close(release)
	rt := NewUTLSRoundTripper(&utls.Config{InsecureSkipVerify: true}, &utls.HelloFirefox_120)
	get := func(path string) <-chan error {
		done := make(chan error, 1)
		go func() {
			req, err := http.NewRequest("GET", srv.URL+path, nil)
			if err == nil {
				var resp *http.Response
				if resp, err = rt.RoundTrip(req); err == nil {
					resp.Body.Close()
				}
			}
			done <- err
		}()
		return done
	}
	waitForConn := func(n int) {
		t.Helper()
		for i := 0; ln.accepted() < n; i++ {
			if i == 2000 {
				t.Fatalf("no connection %d", n)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	get("/hold") // keeps connection 1 busy
	<-holding
	get("/") // hangs on connection 2
	waitForConn(2)
	select {
	case err := <-get("/"): // needs connection 3
		if err != nil {
			t.Error(err)
		}
	case <-time.After(long):
		t.Error("the request waits for the handshake of another one")
	}
}

// Dials go on when another connection serves their request. They must not pile up
// when they hang, and the requests must go on over the connections that work.
func TestDoHLimitsConnections(t *testing.T) {
	setTLSHandshakeTimeout(t, time.Minute)
	const good = 4 // connections that work
	plain := newDoHTransport(nil).(*http.Transport)
	plain.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	plain.TLSHandshakeTimeout = time.Minute
	for name, rt := range map[string]http.RoundTripper{
		"crypto/tls": plain,
		"uTLS":       NewUTLSRoundTripper(&utls.Config{InsecureSkipVerify: true}, &utls.HelloFirefox_120),
	} {
		t.Run(name, func(t *testing.T) {
			srv, ln := newSilentServer(t, false, func(n int) bool { return n > good },
				func(w http.ResponseWriter, r *http.Request) { time.Sleep(time.Millisecond) })
			var senders sync.WaitGroup
			for i := 0; i < requestsPerConn; i++ {
				senders.Add(1)
				go func() {
					defer senders.Done()
					for j := 0; j < 50; j++ {
						req, err := http.NewRequest("GET", srv.URL, nil)
						if err != nil {
							t.Error(err)
							return
						}
						resp, err := rt.RoundTrip(req)
						if err != nil {
							t.Error(err)
							return
						}
						resp.Body.Close()
					}
				}()
			}
			senders.Wait()
			// On a slow computer net/http may close a good connection
			// and replace it.
			if n := ln.accepted(); n > 16+good {
				t.Errorf("got %d connections, expected at most %d", n, 16+good)
			}
		})
	}
}

func TestDialTLSVerifiesCertificate(t *testing.T) {
	srv, _ := newSilentServer(t, false, func(int) bool { return false },
		func(w http.ResponseWriter, r *http.Request) {})
	conn, err := dialTLS(context.Background(), directDial, "tcp", srv.Listener.Addr().String())
	if err == nil {
		conn.Close()
	}
	if unknown := (x509.UnknownAuthorityError{}); !errors.As(err, &unknown) {
		t.Errorf("got error %v, expected an unknown authority", err)
	}
}

func TestDialTLSEndsWithContext(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := dialTLS(ctx, directDial, "tcp", ln.Addr().String()); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got error %v, expected a timeout", err)
	}
	if d := time.Since(start); d > long {
		t.Errorf("the dial ended after %v", d)
	}
	// ctx has ended now, so there must not even be a TCP connection.
	if _, err := dialTLS(ctx, directDial, "tcp", ln.Addr().String()); err == nil || strings.Contains(err.Error(), "handshake") {
		t.Errorf("got error %v, expected none about the handshake", err)
	}
}

func TestFailedHandshakeClosesConnection(t *testing.T) {
	for name, dial := range map[string]func(addr string) error{
		"crypto/tls": func(addr string) error {
			_, err := dialTLS(context.Background(), directDial, "tcp", addr)
			return err
		},
		"uTLS": func(addr string) error {
			_, err := UTLSDialContext(context.Background(), "tcp", addr, nil, &utls.HelloFirefox_120)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			result := make(chan error, 1)
			go func() { result <- dial(ln.Addr().String()) }()
			conn, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			io.WriteString(conn, "this is not TLS\n")
			if err := <-result; err == nil {
				t.Error("no error")
			}
			conn.SetReadDeadline(time.Now().Add(long))
			if _, err := io.Copy(io.Discard, conn); errors.Is(err, os.ErrDeadlineExceeded) {
				t.Error("the connection is still open")
			}
		})
	}
}

// notedConn notes that the program of the tunnel gets its connection back.
type notedConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *notedConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// The first request makes a connection to see whether the resolver speaks HTTP/2. If it ends before it uses the
// connection, and there is no other request, the connection is closed with the others.
func TestUTLSClosesFirstConnection(t *testing.T) {
	for _, proto := range []string{"HTTP/1.1", "HTTP/2"} {
		srv := newDoHServer(t, proto, slowAnswer)
		var conns []*notedConn
		dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := directDial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			conns = append(conns, &notedConn{Conn: conn})
			return conns[len(conns)-1], nil
		}
		rt := newUTLSRoundTripper(&utls.Config{InsecureSkipVerify: true}, newTLSHello(&utls.HelloFirefox_120, nil), dial, func() http.RoundTripper { return newDoHTransport(nil) })
		ctx, cancel := context.WithCancel(t.Context())
		req, err := http.NewRequestWithContext(ctx, "GET", srv.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		if rt.inner, err = rt.makeRoundTripper(req); err != nil {
			t.Fatal(err)
		}
		cancel()
		if _, err := rt.RoundTrip(req); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: %v", proto, err)
		}
		if len(conns) != 1 {
			t.Fatalf("%s: %d connections", proto, len(conns))
		}
		for end := time.Now().Add(long); !conns[0].closed.Load(); time.Sleep(10 * time.Millisecond) {
			if rt.CloseIdleConnections(); time.Now().After(end) {
				t.Fatalf("%s: the connection is still open", proto)
			}
		}
	}
}

// A request must end in time also while it waits for an HTTP/2 dial. The dial itself
// goes on for later requests, until the handshake times out.
func TestDoHRequestEndsDuringDial(t *testing.T) {
	srv, _ := newSilentServer(t, true, func(n int) bool { return n != 2 },
		func(w http.ResponseWriter, r *http.Request) {})
	rt := NewUTLSRoundTripper(&utls.Config{InsecureSkipVerify: true}, &utls.HelloFirefox_120)
	get := func(timeout time.Duration) error {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, "GET", srv.URL, nil)
		if err != nil {
			return err
		}
		resp, err := rt.RoundTrip(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	mustEnd := func() {
		t.Helper()
		start := time.Now()
		if err := get(200 * time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("got error %v, expected a timeout", err)
		}
		if d := time.Since(start); d > long {
			t.Errorf("the request ended after %v", d)
		}
	}
	mustEnd() // the first connection goes through makeRoundTripper
	if err := get(time.Minute); err != nil {
		t.Fatal(err)
	}
	rt.inner.(interface{ CloseIdleConnections() }).CloseIdleConnections()
	mustEnd()
}

// uTLS writes to the config that it gets, and dials run in parallel.
func TestUTLSDialContextKeepsConfig(t *testing.T) {
	srv, _ := newSilentServer(t, false, func(int) bool { return false },
		func(w http.ResponseWriter, r *http.Request) {})
	config := &utls.Config{ServerName: "example.com", InsecureSkipVerify: true}
	conn, err := UTLSDialContext(context.Background(), "tcp", srv.Listener.Addr().String(), config, &utls.HelloFirefox_120)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if config.NextProtos != nil || config.MaxVersion != 0 || config.CurvePreferences != nil {
		t.Error("the handshake changed the config of the caller")
	}
}
