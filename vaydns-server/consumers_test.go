package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"github.com/net2share/vaydns/client"
)

// These are the ways in which known programs use the library, each as short as it can be. They
// must go on compiling and working.

// A program that tests resolvers needs one stream of each. Closing it closes the tunnel.
type testedConn struct {
	net.Conn
	tunnel *client.Tunnel
}

func (c testedConn) Close() error { return c.tunnel.Close() }

func tryResolver(ctx context.Context, resolver client.Resolver, server client.TunnelServer) (net.Conn, error) {
	tunnel := &client.Tunnel{Resolver: resolver, TunnelServer: server, Logger: slog.New(slog.DiscardHandler)}
	if err := tunnel.Connect(ctx); err != nil {
		tunnel.Close()
		return nil, err
	}
	stream, err := tunnel.Dial(ctx)
	if err != nil {
		tunnel.Close()
		return nil, err
	}
	return testedConn{stream, tunnel}, nil
}

// A VPN app takes the first resolver that works, protects all sockets, and serves a listener
// that it has already. It must never fail silently.
func startVPN(ctx context.Context, resolvers []client.Resolver, server client.TunnelServer, protect func(fd uintptr) bool, ln net.Listener, status func(string)) (*client.Tunnel, error) {
	var failures []error
	for _, resolver := range resolvers {
		resolver.DialerControl = func(_, _ string, c syscall.RawConn) error {
			protected := false
			if err := c.Control(func(fd uintptr) { protected = protect(fd) }); err != nil || !protected {
				return errors.Join(errors.New("the socket is not protected"), err)
			}
			return nil
		}
		tunnel := &client.Tunnel{Resolver: resolver, TunnelServer: server, OnState: func(state client.State, err error) {
			status(fmt.Sprint(state, " ", err))
		}}
		probe, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := tunnel.Connect(probe)
		cancel()
		if err != nil {
			tunnel.Close()
			failures = append(failures, fmt.Errorf("%s: %w", resolver.ResolverAddr, err))
			continue
		}
		go tunnel.Serve(ctx, ln)
		return tunnel, nil
	}
	return nil, errors.Join(failures...)
}

// A bridge logs in at the local side first, then through the tunnel, for each connection.
func bridge(ctx context.Context, tunnel *client.Tunnel, ln net.Listener, logInLocal, logInRemote func(net.Conn) error) error {
	for {
		local, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer local.Close()
			if logInLocal(local) != nil {
				return
			}
			stream, err := tunnel.Dial(ctx)
			if err != nil {
				return
			}
			defer stream.Close()
			if logInRemote(stream) != nil {
				return
			}
			go func() { io.Copy(stream, local); stream.Close() }()
			io.Copy(local, stream)
		}()
	}
}

// A proxy core opens every connection itself, and has a text of its own for a wrong key.
func coreDialer(dial func(ctx context.Context, network, address string) (net.Conn, error), resolver client.Resolver, server client.TunnelServer) (*client.Tunnel, func(context.Context) (net.Conn, error)) {
	resolver.DialContext = dial
	tunnel := &client.Tunnel{Resolver: resolver, TunnelServer: server, Logger: slog.New(slog.DiscardHandler)}
	return tunnel, func(ctx context.Context) (net.Conn, error) {
		conn, err := tunnel.Dial(ctx)
		var failed *client.ConnectError
		if errors.As(err, &failed) && failed.Acknowledged {
			return nil, errors.New("wrong key")
		}
		return conn, err
	}
}

// Another core has a pool of resolvers, which is a net.PacketConn. When it gets other ones, new
// streams use a new tunnel, and the old tunnel ends with its last stream.
type pooledTunnel struct {
	newTunnel func() *client.Tunnel
	mu        sync.Mutex
	current   *countedTunnel
}

type countedTunnel struct {
	*client.Tunnel
	streams int
	retired bool
}

type pooledStream struct {
	net.Conn
	close func()
}

func (s *pooledStream) Close() error { defer s.close(); return s.Conn.Close() }

func (p *pooledTunnel) dial(ctx context.Context) (net.Conn, error) {
	p.mu.Lock()
	if p.current == nil {
		p.current = &countedTunnel{Tunnel: p.newTunnel()}
	}
	tunnel := p.current
	tunnel.streams++
	p.mu.Unlock()
	leave := sync.OnceFunc(func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if tunnel.streams--; tunnel.retired && tunnel.streams == 0 {
			tunnel.Close()
		}
	})
	conn, err := tunnel.Dial(ctx)
	if err != nil {
		leave()
		return nil, err
	}
	return &pooledStream{conn, leave}, nil
}

func (p *pooledTunnel) renew() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if old := p.current; old != nil {
		if old.retired = true; old.streams == 0 {
			old.Close()
		}
	}
	p.current = nil
}

// A client with several resolvers takes the next one after three failures.
func nextResolver(resolvers []client.Resolver, server client.TunnelServer) *client.Tunnel {
	var current atomic.Int64
	failures := 0
	return &client.Tunnel{
		TunnelServer: server,
		Resolver: client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
			return resolvers[int(current.Load())%len(resolvers)].PacketConn(ctx)
		}},
		OnState: func(state client.State, _ error) {
			if state == client.StateConnected {
				failures = 0
			} else if failures++; failures%3 == 0 {
				current.Add(1)
			}
		},
	}
}

// An app opens a port and shows the log.
func openPort(ctx context.Context, addr string, tunnel *client.Tunnel, line func(string)) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	tunnel.Logger = slog.New(slog.NewTextHandler(lineWriter(line), nil))
	return tunnel.Serve(ctx, ln)
}

type lineWriter func(string)

func (w lineWriter) Write(p []byte) (int, error) { w(string(p)); return len(p), nil }

func TestConsumers(t *testing.T) {
	serverAddr, pubkey := newEchoServer(t)
	good, dead := newPath(t, "UDP", serverAddr, pubkey), newPath(t, "UDP", serverAddr, pubkey)
	dead.silent.Store(true)
	server, err := client.NewTunnelServer("t.example.com", pubkey)
	if err != nil {
		t.Fatal(err)
	}
	listen := func() net.Listener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		return ln
	}

	t.Run("resolver test", func(t *testing.T) {
		conn, err := tryResolver(within(t), good.resolver, server)
		if err != nil {
			t.Fatal(err)
		}
		echoWorks(t, conn)
		conn.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		var failed *client.ConnectError
		if _, err := tryResolver(ctx, dead.resolver, server); !errors.As(err, &failed) || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("a dead resolver: %v", err)
		}
	})

	t.Run("VPN app", func(t *testing.T) {
		var protected atomic.Int32
		status := make(chan string, 100)
		ln := listen()
		tunnel, err := startVPN(t.Context(), []client.Resolver{dead.resolver, good.resolver}, server,
			func(uintptr) bool { protected.Add(1); return true }, ln, func(s string) { status <- s })
		if err != nil {
			t.Fatal(err)
		}
		defer tunnel.Close()
		echoWorks(t, dialLocal(t, "tcp", ln.Addr().String()))
		if protected.Load() == 0 {
			t.Error("no socket was protected")
		}
		if s := <-status; !strings.HasPrefix(s, "connected") && !strings.HasPrefix(s, "disconnected no session") {
			t.Errorf("the status is %q", s)
		}
	})

	t.Run("bridge", func(t *testing.T) {
		tunnel := good.newTunnel(t)
		ln := listen()
		hello := func(conn net.Conn) error { _, err := io.ReadFull(conn, make([]byte, 5)); return err }
		go bridge(t.Context(), tunnel, ln, hello, func(conn net.Conn) error {
			if _, err := conn.Write([]byte("login")); err != nil {
				return err
			}
			return hello(conn)
		})
		conn := dialLocal(t, "tcp", ln.Addr().String())
		conn.Write([]byte("hello"))
		echoWorks(t, conn)
	})

	t.Run("proxy core", func(t *testing.T) {
		tunnel, dial := coreDialer((&net.Dialer{}).DialContext, good.resolver, server)
		defer tunnel.Close()
		conn, err := dial(within(t))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		echoWorks(t, conn)
	})

	t.Run("resolver pool", func(t *testing.T) {
		pool := pooledTunnel{newTunnel: func() *client.Tunnel { return good.newTunnel(t) }}
		first, err := pool.dial(within(t))
		if err != nil {
			t.Fatal(err)
		}
		old := pool.current
		pool.renew()
		second, err := pool.dial(within(t))
		if err != nil {
			t.Fatal(err)
		}
		echoWorks(t, first)
		echoWorks(t, second)
		first.Close()
		if _, err := old.Dial(t.Context()); !errors.Is(err, net.ErrClosed) {
			t.Errorf("the old tunnel is still open: %v", err)
		}
		echoWorks(t, second)
	})

	t.Run("next resolver", func(t *testing.T) {
		tunnel := nextResolver([]client.Resolver{dead.resolver, good.resolver}, server)
		tunnel.HandshakeTimeout = 500 * time.Millisecond
		tunnel.ReconnectMinDelay = 10 * time.Millisecond
		defer tunnel.Close()
		ln := listen()
		go tunnel.Serve(t.Context(), ln)
		echoWorks(t, dialLocal(t, "tcp", ln.Addr().String()))
	})

	t.Run("port and log", func(t *testing.T) {
		lines := make(chan string, 1000)
		addr := freeAddr(t)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- openPort(ctx, addr, good.newTunnel(t), func(line string) { lines <- line }) }()
		echoWorks(t, dialLocal(t, "tcp", addr))
		if line := <-lines; !strings.Contains(line, "tunnel=t.example.com") {
			t.Errorf("the log begins with %q", line)
		}
		cancel()
		if err := <-done; err != context.Canceled {
			t.Errorf("returned %v", err)
		}
	})
}

// The example of the guide: a web page through a SOCKS5 proxy behind the server.
func TestWebThroughSOCKS(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "a web page of "+r.Host) }))
	defer site.Close()
	socks := &socksProxy{hosts: map[string]string{"example.com:80": site.Listener.Addr().String()}}
	serverAddr, pubkey := newServer(t, func(conn net.Conn) { socks.serve(conn) })
	tunnel := newPath(t, "UDP", serverAddr, pubkey).newTunnel(t)
	dialer, err := proxy.SOCKS5("tcp", "behind the tunnel", nil, socksDialer{tunnel})
	if err != nil {
		t.Fatal(err)
	}
	browser := http.Client{Transport: &http.Transport{DialContext: dialer.(proxy.ContextDialer).DialContext}, Timeout: 20 * time.Second}
	defer browser.CloseIdleConnections()
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			resp, err := browser.Get("http://example.com/")
			if err != nil {
				t.Error(err)
				return
			}
			defer resp.Body.Close()
			if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "a web page of example.com" {
				t.Errorf("got %q and %v", body, err)
			}
		})
	}
	wg.Wait()
}

type socksDialer struct{ tunnel *client.Tunnel }

func (d socksDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	return d.tunnel.Dial(ctx)
}

func (d socksDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}
