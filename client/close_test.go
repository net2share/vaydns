package client

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
)

// closeOften closes the tunnel several times at once, while others use it.
func closeOften(tunnel *Tunnel) {
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { tunnel.Close() })
		wg.Go(func() { tunnel.OpenStream() })
	}
	wg.Wait()
}

// udpWorkers returns how many workers of UDP connections are running.
func udpWorkers() int {
	buf := make([]byte, 1<<22)
	return strings.Count(string(buf[:runtime.Stack(buf, true)]), "client.(*UDPPacketConn).sendLoop(")
}

// logged returns a channel that is closed when a message with text is logged.
func logged(text string) <-chan struct{} {
	ch := make(chan struct{})
	var once sync.Once
	log.AddHook(hookFunc(func(message string) {
		if strings.Contains(message, text) {
			once.Do(func() { close(ch) })
		}
	}))
	return ch
}

// logrusHandler passes on the messages of a Tunnel.Logger to logrus.
type logrusHandler struct{ slog.Handler }

func (logrusHandler) Enabled(context.Context, slog.Level) bool { return true }
func (logrusHandler) Handle(_ context.Context, r slog.Record) error {
	log.Info(r.Message)
	return nil
}

// unreachableServer is a tunnel whose client cannot get further than a certain
// step, because the resolver is silent or refuses connections.
type unreachableServer struct {
	name    string
	tunnel  *Tunnel
	waiting <-chan struct{} // closed when the client waits in that step
}

func unreachableServers(t *testing.T) []unreachableServer {
	t.Helper()
	newTunnel := func(resolverType ResolverType, addr string) *Tunnel {
		resolver, err := NewResolver(resolverType, addr)
		if err != nil {
			t.Fatal(err)
		}
		server, err := NewTunnelServer("t.example.com", strings.Repeat("01", 32))
		if err != nil {
			t.Fatal(err)
		}
		tunnel, err := NewTunnel(resolver, server)
		if err != nil {
			t.Fatal(err)
		}
		tunnel.Logger = slog.New(logrusHandler{}) // for logged
		tunnel.HandshakeTimeout = time.Hour
		tunnel.ReconnectMinDelay = time.Hour
		tunnel.ReconnectMaxDelay = time.Hour
		return tunnel
	}
	setTLSHandshakeTimeout(t, time.Hour)
	hooks := log.StandardLogger().ReplaceHooks(log.LevelHooks{})
	t.Cleanup(func() { log.StandardLogger().ReplaceHooks(hooks) })

	dialing := make(chan struct{})
	silentTLS, _ := newSilentServer(t, false, func(n int) bool {
		if n == 1 {
			close(dialing)
		}
		return true
	}, http.NotFound)

	silentUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { silentUDP.Close() })
	handshake := make(chan struct{})
	go func() {
		silentUDP.ReadFrom(make([]byte, 4096))
		close(handshake)
	}()

	dialingTCP := make(chan struct{})
	var once sync.Once
	noConnection := newTunnel(ResolverTypeTCP, "127.0.0.1:53")
	noConnection.Resolver.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		once.Do(func() { close(dialingTCP) })
		<-ctx.Done()
		return nil, ctx.Err()
	}
	noTransport := newTunnel(ResolverTypeDOT, "127.0.0.1:853")
	noTransport.Resolver.DialerControl = func(string, string, syscall.RawConn) error { return syscall.ECONNREFUSED }
	noSession := newTunnel(ResolverTypeUDP, silentUDP.LocalAddr().String())
	noSession.HandshakeTimeout = 10 * time.Millisecond
	return []unreachableServer{
		{"TLS handshake", newTunnel(ResolverTypeDOT, silentTLS.Listener.Addr().String()), dialing},
		{"noise handshake", newTunnel(ResolverTypeUDP, silentUDP.LocalAddr().String()), handshake},
		{"TCP connection", noConnection, dialingTCP},
		{"pause without a transport", noTransport, logged("transport rebuild failed")},
		{"pause without a session", noSession, logged("session creation failed")},
	}
}

// mustEndWith waits until a call has returned an error that wraps expected.
func mustEndWith(t *testing.T, call <-chan error, expected error) {
	t.Helper()
	select {
	case err := <-call:
		if !errors.Is(err, expected) {
			t.Errorf("returned %v, expected %v", err, expected)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("still running after 20 seconds")
	}
}

func mustWait(t *testing.T, waiting <-chan struct{}) {
	t.Helper()
	select {
	case <-waiting:
	case <-time.After(20 * time.Second):
		t.Fatal("the client does not try to connect")
	}
}

// mustListen returns a listener on this computer.
func mustListen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// freeAddr returns an address that was free a moment ago.
func freeAddr(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func TestCloseEndsListenAndServe(t *testing.T) {
	for _, test := range unreachableServers(t) {
		t.Run(test.name, func(t *testing.T) {
			addr := freeAddr(t)
			workers := udpWorkers()
			done := make(chan error, 1)
			go func() { done <- test.tunnel.ListenAndServe(addr) }()
			mustWait(t, test.waiting)
			test.tunnel.Close()
			// The address is free at once, and the tunnel can start again.
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			ln.Close()
			again := make(chan error, 1)
			go func() { again <- test.tunnel.ListenAndServe(addr) }()
			mustEndWith(t, done, net.ErrClosed)
			eventually(t, "the client does not listen again", func() bool {
				conn, err := net.Dial("tcp", addr)
				if err == nil {
					conn.Close()
				}
				return err == nil
			})
			closeOften(test.tunnel)
			mustEndWith(t, again, net.ErrClosed)
			eventually(t, "UDP workers are left", func() bool { return udpWorkers() <= workers })
			if test.tunnel.link != nil {
				t.Error("something is left")
			}
		})
	}
}

// Close just before the client begins to listen: the address must stay free.
func TestCloseBeforeListen(t *testing.T) {
	tunnel := unreachableServers(t)[1].tunnel
	addr := freeAddr(t)
	var other net.Listener // of the program that uses the address next
	log.AddHook(hookFunc(func(message string) {
		if !strings.Contains(message, "effective MTU") {
			return
		}
		tunnel.Close()
		var err error
		if other, err = net.Listen("tcp", addr); err != nil {
			t.Error(err)
		}
	}))
	done := make(chan error, 1)
	go func() { done <- tunnel.ListenAndServe(addr) }()
	mustEndWith(t, done, net.ErrClosed)
	if other == nil {
		t.Fatal("the client did not begin")
	}
	other.Close()
}

// A client that starts again at once must listen, or end, but not hang because Close
// has closed its new listener.
func TestCloseDuringRestart(t *testing.T) {
	tunnel := unreachableServers(t)[1].tunnel
	tunnel.Resolver.UDPSharedSocket = true // starts faster
	addr := freeAddr(t)
	stop := make(chan struct{})
	var client sync.WaitGroup
	client.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				tunnel.ListenAndServe(addr)
			}
		}
	})
	for range 1000 {
		closeOften(tunnel)
		eventually(t, "nothing listens", func() bool {
			conn, err := net.Dial("tcp", addr)
			if err == nil {
				conn.Close()
			}
			return err == nil
		})
	}
	close(stop)
	ended := make(chan struct{})
	go func() { client.Wait(); close(ended) }()
	eventually(t, "the client does not end", func() bool {
		tunnel.Close()
		select {
		case <-ended:
			return true
		default:
			return false
		}
	})
}

// Close does not wait for a DNS server that does not answer.
func TestCloseDuringLookup(t *testing.T) {
	if !inOwnProcess(t) {
		return
	}
	for _, test := range []struct{ name, resolver, listen string }{
		{"resolver", "resolver.example:53", "127.0.0.1:0"},
		{"local address", "127.0.0.1:53", "listen.example:0"},
	} {
		t.Run(test.name, func(t *testing.T) {
			resolver := net.DefaultResolver
			defer func() { net.DefaultResolver = resolver }()
			waiting, end := make(chan struct{}), make(chan struct{})
			defer close(end)
			var once sync.Once
			net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
				once.Do(func() { close(waiting) })
				<-end
				return nil, errors.New("no DNS server")
			}}
			tunnel := unreachableServers(t)[1].tunnel
			tunnel.Resolver.ResolverAddr = test.resolver
			done := make(chan error, 1)
			go func() { done <- tunnel.ListenAndServe(test.listen) }()
			mustWait(t, waiting)
			tunnel.Close()
			mustEndWith(t, done, net.ErrClosed)
		})
	}
}

func TestServeContext(t *testing.T) {
	stop := errors.New("stop")
	for _, test := range unreachableServers(t) {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(context.Background())
			done := make(chan error, 1)
			go func() { done <- test.tunnel.Serve(ctx, mustListen(t)) }()
			mustWait(t, test.waiting)
			cancel(stop)
			mustEndWith(t, done, stop)
			go func() { done <- test.tunnel.Serve(ctx, mustListen(t)) }()
			mustEndWith(t, done, stop)
		})
	}
}

// Close must also end the single steps, and must not leave anything open that a
// step returns too late.
func TestCloseDuringStep(t *testing.T) {
	servers := unreachableServers(t)
	steps := func(tunnel *Tunnel) error {
		return errors.Join(tunnel.InitiateResolverConnection(), tunnel.InitiateDNSPacketConn(tunnel.TunnelServer.Addr),
			tunnel.InitiateKCPConn(0), tunnel.InitiateNoiseChannel())
	}
	for _, test := range servers[:3] {
		t.Run(test.name, func(t *testing.T) {
			// A log hook of the program may use the tunnel.
			log.AddHook(hookFunc(func(string) { test.tunnel.OpenStream() }))
			done := make(chan error, 1)
			go func() { done <- steps(test.tunnel) }()
			mustWait(t, test.waiting)
			closeOften(test.tunnel)
			mustEndWith(t, done, net.ErrClosed)
			if tr := test.tunnel.transport; tr.resolverConn != nil || tr.dnsPacketConn != nil || test.tunnel.kcpConn != nil || test.tunnel.noiseChannel != nil {
				t.Errorf("not closed: %+v", tr)
			}
		})
	}
}

// A step that ends after Close must close what it has opened.
func TestCloseBeforeStepEnds(t *testing.T) {
	tunnel := unreachableServers(t)[1].tunnel
	tunnel.Resolver.UDPSharedSocket = true
	var socket syscall.RawConn
	tunnel.Resolver.DialerControl = func(_, _ string, c syscall.RawConn) error {
		socket = c
		return tunnel.Close()
	}
	if err := tunnel.InitiateResolverConnection(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("returned %v", err)
	}
	if err := socket.Control(func(uintptr) {}); err == nil {
		t.Error("the socket is still open")
	}
}
