package client

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// The tests against a real server are in vaydns-server/connect_test.go.

// nothingLeft waits until all that tunnels have started has ended, so that the next test can
// change something that they use, such as http.DefaultTransport.
func nothingLeft(t *testing.T) {
	t.Helper()
	eventually(t, "a tunnel is still running", func() bool {
		buf := make([]byte, 1<<22)
		stacks := string(buf[:runtime.Stack(buf, true)])
		return !slices.ContainsFunc([]string{"(*link).run(", "(*UDPPacketConn).sendLoop(", "(*HTTPPacketConn).sendLoop(", "(*HTTPPacketConn).exchange("},
			func(function string) bool { return strings.Contains(stacks, "client."+function) })
	})
}

// A link has all settings of its tunnel. This fails for a new field that copySettings does
// not know.
func TestCopySettings(t *testing.T) {
	tunnel := new(Tunnel)
	v := reflect.ValueOf(tunnel).Elem()
	var fields []string
	for i := range v.NumField() {
		field := v.Type().Field(i)
		if !field.IsExported() || field.Name == "Resolver" || field.Name == "TunnelServer" {
			continue
		}
		fields = append(fields, field.Name)
		switch f := v.Field(i); f.Kind() {
		case reflect.Int, reflect.Int64:
			f.SetInt(int64(i + 1))
		case reflect.String:
			f.SetString(field.Name)
		case reflect.Func:
			f.Set(reflect.ValueOf(func(State, error) {}))
		case reflect.Pointer:
			f.Set(reflect.New(f.Type().Elem()))
		default:
			t.Fatalf("unknown kind of field %s", field.Name)
		}
	}
	tunnel.Resolver.ResolverAddr, tunnel.TunnelServer.PubKey = "addr", "key"
	settings := tunnel.copySettings()
	c := reflect.ValueOf(settings).Elem()
	for _, name := range fields {
		if got, want := fmt.Sprint(c.FieldByName(name)), fmt.Sprint(v.FieldByName(name)); got != want {
			t.Errorf("%s: got %s, expected %s", name, got, want)
		}
	}
	if settings.Resolver.ResolverAddr != "addr" || settings.TunnelServer.PubKey != "key" {
		t.Error("the resolver or the server is missing")
	}

	// What the tunnel has learned about its resolvers is not in the copy.
	if tunnel.dohLimit("url") != settings.dohLimit("url") {
		t.Error("the copy has a DoH limit of its own")
	}
	first, err := settings.fingerprintList("addr", DefaultFingerprints, logrusLogger)
	if err != nil {
		t.Fatal(err)
	}
	if second, _ := tunnel.copySettings().fingerprintList("addr", DefaultFingerprints, logrusLogger); second != first {
		t.Error("the fingerprint is forgotten")
	}
}

// The zero value works, and an impossible setting is an error of each call. After it is
// corrected, the tunnel can be used.
func TestConnectSettings(t *testing.T) {
	defer nothingLeft(t)
	for name, call := range map[string]func(*Tunnel, context.Context) error{
		"Check": func(tunnel *Tunnel, ctx context.Context) error {
			if err := tunnel.Check(); err != nil {
				return err
			}
			<-ctx.Done() // like the others with correct settings
			return ctx.Err()
		},
		"Connect": (*Tunnel).Connect,
		"Dial":    func(tunnel *Tunnel, ctx context.Context) error { _, err := tunnel.Dial(ctx); return err },
		"Serve": func(tunnel *Tunnel, ctx context.Context) error {
			ln := mustListen(t)
			err := tunnel.Serve(ctx, ln)
			if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
				t.Errorf("the listener is not closed: %v", err)
			}
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			var tunnel Tunnel
			if err := call(&tunnel, t.Context()); err == nil || !strings.Contains(err.Error(), "domain") {
				t.Errorf("without settings: %v", err)
			}
			withSettings(&tunnel)
			tunnel.Logger = slog.New(slog.DiscardHandler)
			tunnel.KeepAlive = -1
			if err := call(&tunnel, t.Context()); err == nil || !strings.Contains(err.Error(), "KeepAlive") {
				t.Errorf("with a negative KeepAlive: %v", err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			tunnel.KeepAlive = 0
			if err := call(&tunnel, ctx); err != context.Canceled {
				t.Errorf("with a context that has ended: %v", err)
			}
			if tunnel.link != nil {
				t.Error("something has begun")
			}
			ctx, cancel = context.WithTimeout(t.Context(), 20*time.Millisecond)
			defer cancel()
			if err := call(&tunnel, ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("with correct settings: %v", err)
			}
			if name == "Check" && tunnel.link != nil {
				t.Error("Check has begun something")
			}
			tunnel.Close()
			if err := tunnel.Check(); err != nil {
				t.Errorf("Check after Close: %v", err)
			}
			if name == "Check" {
				return
			}
			for _, ctx := range []context.Context{t.Context(), ctx} { // the second one has ended
				if err := call(&tunnel, ctx); err != errClosed {
					t.Errorf("after Close: %v", err)
				}
			}
		})
	}
}

// Close ends each call in every step, and nothing is left.
func TestCloseEndsCalls(t *testing.T) {
	for name, call := range map[string]func(*Tunnel) error{
		"Connect": func(tunnel *Tunnel) error { return tunnel.Connect(context.Background()) },
		"Dial":    func(tunnel *Tunnel) error { _, err := tunnel.Dial(context.Background()); return err },
		"Serve":   func(tunnel *Tunnel) error { return tunnel.Serve(context.Background(), mustListen(t)) },
	} {
		for i := range 4 {
			test := unreachableServers(t)[i]
			t.Run(name+" "+test.name, func(t *testing.T) {
				defer nothingLeft(t)
				if name != "Serve" && strings.HasPrefix(test.name, "pause") {
					// These calls do not wait. The first has an error of its own.
					call(test.tunnel)
				}
				done := make(chan error, 1)
				go func() { done <- call(test.tunnel) }()
				if name == "Serve" || !strings.HasPrefix(test.name, "pause") {
					mustWait(t, test.waiting)
					closeOften(test.tunnel)
					mustEndWith(t, done, net.ErrClosed)
				}
				test.tunnel.Close()
				if err := call(test.tunnel); !errors.Is(err, net.ErrClosed) {
					t.Errorf("after Close: %v", err)
				}
			})
		}
	}
}

// OnState gets all states in order, whatever it does with them.
func TestStateQueue(t *testing.T) {
	const n = 20
	hook := logtest.NewGlobal()
	var mu sync.Mutex
	var got []string
	running := false
	var q stateQueue
	link := &stateSource{log: logrusLogger}
	link.onState = func(state State, err error) {
		mu.Lock()
		if running {
			t.Error("two calls at the same time")
		}
		running = true
		got = append(got, fmt.Sprint(state, " ", err))
		i := len(got)
		mu.Unlock()
		defer func() {
			mu.Lock()
			running = false
			mu.Unlock()
		}()
		time.Sleep(time.Millisecond) // it is slower than the states come
		switch i {
		case 3:
			panic("oops")
		case 5:
			runtime.Goexit()
		}
	}
	var expected []string
	for i := range n {
		state, err := State(i%2), errors.New(fmt.Sprint(i))
		if state == StateConnected {
			err = nil
		}
		q.add(link, state, err)
		expected = append(expected, fmt.Sprint(state, " ", err))
	}
	eventually(t, "states are missing", func() bool { mu.Lock(); defer mu.Unlock(); return len(got) == n && !running })
	if !slices.Equal(got, expected) {
		t.Errorf("got %q", got)
	}
	if n := logLines(hook, "panic in OnState: oops"); n != 1 {
		t.Errorf("%d messages about the panic", n)
	}
	eventually(t, "the goroutine is still running", func() bool { q.mu.Lock(); defer q.mu.Unlock(); return !q.running })
}

// If OnState does not return, the states do not fill the memory, but the last one is there.
func TestStateQueueBlocked(t *testing.T) {
	var got []stateChange
	block, blocked := make(chan struct{}), make(chan struct{}, 2*maxStates)
	var q stateQueue
	link := &stateSource{onState: func(state State, err error) {
		blocked <- struct{}{}
		<-block
		got = append(got, stateChange{nil, state, err})
	}}
	q.add(link, StateConnected, nil)
	<-blocked
	last := errors.New("the last one")
	for range 10 * maxStates {
		q.add(link, StateDisconnected, errors.New("failed"))
	}
	q.add(link, StateConnected, nil)
	q.add(link, StateDisconnected, last)
	if n := len(q.waiting); n > maxStates+2 {
		t.Errorf("%d states wait", n)
	}
	close(block)
	eventually(t, "the goroutine is still running", func() bool { q.mu.Lock(); defer q.mu.Unlock(); return !q.running })
	n := len(got)
	if got[n-2].state != StateConnected || got[n-1] != (stateChange{nil, StateDisconnected, last}) {
		t.Errorf("the last states are %v", got[n-3:])
	}

	// After the end of a link, the states of the next one wait for the call that is still
	// running, and for the end of a session that is not closed yet. After close, nothing more
	// comes.
	block = make(chan struct{})
	for len(blocked) > 0 {
		<-blocked
	}
	idle := func() bool { q.mu.Lock(); defer q.mu.Unlock(); return !q.running }
	q.add(link, StateConnected, nil)
	<-blocked
	ended := errors.New("ended")
	q.end(link, ended)
	next := &stateSource{onState: link.onState}
	q.add(next, StateConnected, nil)
	q.add(link, StateDisconnected, last) // too late, that has been reported
	q.end(link, last)
	close(block)
	eventually(t, "the goroutine is still running", idle)
	expected := []stateChange{{nil, StateConnected, nil}, {nil, StateDisconnected, ended}, {nil, StateConnected, nil}}
	if !slices.Equal(got[n:], expected) {
		t.Errorf("after the end of a link: %v", got[n:])
	}

	block = make(chan struct{})
	for len(blocked) > 0 {
		<-blocked
	}
	n = len(got)
	q.add(next, StateDisconnected, last)
	<-blocked
	third := &stateSource{onState: link.onState}
	q.end(next, last)
	q.add(third, StateConnected, nil)
	q.close(third)
	q.add(third, StateDisconnected, last)
	close(block)
	eventually(t, "the goroutine is still running", idle)
	if len(got) != n+1 {
		t.Errorf("after close: %v", got[n:])
	}

	// A link that has no session has nothing to report at its end.
	n = len(got)
	q.end(&stateSource{onState: link.onState}, last)
	eventually(t, "the goroutine is still running", idle)
	if len(got) != n {
		t.Errorf("without a session: %v", got[n:])
	}
}

// recordSlog returns a logger and what it has written.
func recordSlog(level slog.Level) (*slog.Logger, func() string) {
	var mu sync.Mutex
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(writerFunc(func(p []byte) (int, error) {
			mu.Lock()
			defer mu.Unlock()
			return buf.Write(p)
		}), &slog.HandlerOptions{Level: level, AddSource: true})), func() string {
			mu.Lock()
			defer mu.Unlock()
			return buf.String()
		}
}

// Connect, Dial and Serve write only to Logger, or to the default logger of slog, and the
// other ways only to logrus. No secret is in the messages.
func TestLogger(t *testing.T) {
	defer nothingLeft(t)
	const password = "hunter2"
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "", http.StatusTooManyRequests) }))
	defer refusing.Close()
	untrusted := newDoHServer(t, "HTTP/1.1", http.NotFound)
	untrusted.Config.ErrorLog = stdlog.New(io.Discard, "", 0)
	newTunnel := func(addr string) *Tunnel {
		tunnel := withSettings(new(Tunnel))
		// The path and the query of a resolver can identify the user as well.
		addr = strings.Replace(addr, "://", "://user:"+password+"@", 1) + "/" + password + "?id=" + password
		tunnel.Resolver = Resolver{ResolverType: ResolverTypeDOH, ResolverAddr: addr}
		tunnel.HandshakeTimeout = 100 * time.Millisecond
		tunnel.ReconnectMinDelay = 10 * time.Millisecond
		return tunnel
	}
	for _, addr := range []string{refusing.URL, "http://" + freeAddr(t), untrusted.URL} {
		hook := logtest.NewGlobal()
		logger, messages := recordSlog(slog.LevelDebug)
		tunnel := newTunnel(addr)
		tunnel.TunnelServer.RPS = 4 // gives a warning
		tunnel.Logger = logger
		if err := tunnel.Connect(t.Context()); err == nil || strings.Contains(err.Error(), password) {
			t.Errorf("Connect returned %v", err)
		}
		if _, err := tunnel.Dial(t.Context()); err == nil || strings.Contains(err.Error(), password) {
			t.Errorf("Dial returned %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		tunnel.Serve(ctx, mustListen(t))
		tunnel.Close()
		if n := logLines(hook, hostOf(addr)); n > 0 { // others may be from an earlier test
			t.Errorf("%d messages in logrus: %v", n, hook.AllEntries())
		}
		lines := strings.Split(strings.TrimSpace(messages()), "\n")
		if len(lines) < 5 {
			t.Errorf("only %d messages", len(lines))
		}
		for _, line := range lines {
			if !strings.Contains(line, " tunnel=t.example.com") {
				t.Errorf("no tunnel in %s", line)
			}
			if strings.Contains(line, "logger.go") || !strings.Contains(line, "source=") {
				t.Errorf("wrong source in %s", line)
			}
			if strings.Contains(line, password) || strings.Contains(line, tunnel.TunnelServer.PubKey) {
				t.Errorf("a secret in %s", line)
			}
			if strings.Contains(line, "level=ERROR") {
				t.Errorf("an error that ends nothing: %s", line)
			}
		}
	}

	// The default logger is used as it is when there is a message.
	tunnel := newTunnel(refusing.URL)
	defer tunnel.Close()
	tunnel.Connect(t.Context())
	logger, messages := recordSlog(slog.LevelDebug)
	defer func(logger *slog.Logger, w io.Writer, flags int) {
		slog.SetDefault(logger)
		stdlog.SetOutput(w) // SetDefault has changed these as well
		stdlog.SetFlags(flags)
	}(slog.Default(), stdlog.Writer(), stdlog.Flags())
	slog.SetDefault(logger)
	tunnel.Connect(t.Context())
	if !strings.Contains(messages(), "session creation failed") {
		t.Error("nothing in the default logger")
	}
	warned := func() bool { // about a failed attempt
		return slices.ContainsFunc(strings.Split(messages(), "\n"), func(line string) bool {
			return strings.Contains(line, "level=WARN") && strings.Contains(line, "session creation failed")
		})
	}
	if warned() {
		t.Error("a warning about an error that Connect returns")
	}
	// Nobody waits for this one.
	quiet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer quiet.Close()
	silent := newTunnel("")
	silent.Resolver = Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: quiet.LocalAddr().String()}
	silent.HandshakeTimeout = time.Second
	defer silent.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := silent.Connect(ctx); err == nil {
		t.Error("Connect returned no error")
	}
	eventually(t, "no warning about an error that no call has returned", warned)

	// ListenAndServe writes to logrus, unless there is a Logger. The steps always do.
	hook := logtest.NewGlobal()
	logger, messages = recordSlog(slog.LevelDebug)
	slog.SetDefault(logger)
	tunnel = newTunnel(refusing.URL)
	if err := tunnel.InitiateResolverConnection(); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(tunnel.InitiateDNSPacketConn(tunnel.TunnelServer.Addr), tunnel.InitiateKCPConn(0)); err != nil {
		t.Fatal(err)
	}
	tunnel.InitiateNoiseChannel()
	done := make(chan error, 1)
	go func() { done <- tunnel.ListenAndServe("127.0.0.1:0") }()
	eventually(t, "no messages in logrus", func() bool { return logLines(hook, "session creation failed") > 0 })
	tunnel.Close()
	mustEndWith(t, done, net.ErrClosed)
	if messages() != "" {
		t.Errorf("messages in slog: %s", messages())
	}
	for _, entry := range hook.AllEntries() {
		if strings.Contains(entry.Message, password) {
			t.Errorf("a secret in %s", entry.Message)
		}
	}
	if n := logLines(hook, "session creation failed: noise handshake"); n != 0 || logLines(hook, "the DoH resolver") == 0 {
		t.Errorf("no message with the reason: %v", hook.Entries)
	}

	hook.Reset()
	tunnel.Logger = logger
	go func() { done <- tunnel.ListenAndServe("127.0.0.1:0") }()
	eventually(t, "no messages in Logger", func() bool {
		return strings.Contains(messages(), "session creation failed") && strings.Contains(messages(), "listening on")
	})
	tunnel.Close()
	mustEndWith(t, done, net.ErrClosed)
	if logLines(hook, hostOf(refusing.URL)) != 0 {
		t.Errorf("messages in logrus: %v", hook.AllEntries())
	}
	if strings.Contains(messages(), password) {
		t.Errorf("a secret in %s", messages())
	}
}

// hostOf returns the host and port of a URL. Each test has its own ones.
func hostOf(url string) string { return url[strings.LastIndex(url, "/")+1:] }

// The error says what the most frequent answers mean.
func TestConnectErrorText(t *testing.T) {
	timeout := timeoutError("timeout")
	for _, test := range []struct {
		err      ConnectError
		expected string
	}{
		{ConnectError{Err: timeout}, "no answer from the resolver"},
		{ConnectError{Err: timeout, Acknowledged: true, Answers: 3}, "has not arrived; the public key is wrong, too many packets are lost, or the resolver drops long names (see MaxQnameLen)"},
		{ConnectError{Err: timeout, Answers: 3, SERVFAIL: 9}, "it uses another client ID size or dnstt compatibility, it is v0.5 or later and needs a newer client, too many packets are lost"},
		{ConnectError{Err: timeout, SERVFAIL: 5, Other: 2}, "gets no answer from the tunnel server, which may be down or blocked, or the domain is wrong; answers: SERVFAIL=5, other=2"},
		{ConnectError{Err: timeout, NXDOMAIN: 5, SERVFAIL: 2}, "the domain or the record type is wrong, or the answers are forged; answers: SERVFAIL=2, NXDOMAIN=5"},
		{ConnectError{Err: timeout, REFUSED: 1}, "refuses to work for this client"},
		{ConnectError{Err: timeout, Other: 1}, "may be forged"},
		{ConnectError{Err: timeout, HTTPErrors: 2, ResolverErr: &httpAnswerError{502, "HTTP status 502 Bad Gateway"}}, "gets no answer from the tunnel server, which may be down or blocked, or the domain is wrong (2 times, the last one: HTTP status 502 Bad Gateway)"},
		{ConnectError{Err: timeout, HTTPErrors: 2, ResolverErr: &httpAnswerError{500, "HTTP status 500"}}, "answers with an error"},
		{ConnectError{Err: timeout, ResolverErr: syscall.ENETUNREACH}, "does not work: network is unreachable"},
	} {
		if got := test.err.Error(); !strings.HasPrefix(got, "no session with the tunnel server: ") || !strings.Contains(got, test.expected) || !strings.HasSuffix(got, " (timeout)") {
			t.Errorf("got %q, want %q", got, test.expected)
		}
		if !test.err.Timeout() || !test.err.Temporary() || !errors.Is(&test.err, os.ErrDeadlineExceeded) {
			t.Errorf("%v is not a timeout", &test.err)
		}
	}
	var _ net.Error = resolverFailed(syscall.ECONNREFUSED)
	if err := resolverFailed(syscall.ECONNREFUSED); err.Timeout() || err.Temporary() || err.Error() != "no connection to the resolver: connection refused" {
		t.Errorf("%v: timeout %v, temporary %v", err, err.Timeout(), err.Temporary())
	}
	if err := resolverFailed(syscall.EMFILE); err.Timeout() || !err.Temporary() {
		t.Errorf("%v: timeout %v, temporary %v", err, err.Timeout(), err.Temporary())
	}
}

// pipeListener gets its connections from the test.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
}

func (l pipeListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}
func (l pipeListener) Close() error   { close(l.closed); return nil }
func (l pipeListener) Addr() net.Addr { return turbotunnel.DummyAddr{} }

// The shared session rests while nobody uses it, as in TestIdleTunnelRests, and wakes up with
// the first connection.
func TestSharedSessionRests(t *testing.T) {
	for _, way := range []string{"Dial", "Serve"} {
		t.Run(way, func(t *testing.T) {
			// Not in the bubble of synctest: KCP has goroutines outside. It is only for the number.
			queue := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, "")
			defer queue.Close()
			number, _, err := new(Tunnel).openKCP(&transport{remoteAddr: turbotunnel.DummyAddr{}, dnsPacketConn: &DNSPacketConn{QueuePacketConn: queue}}, 100)
			if err != nil {
				t.Fatal(err)
			}
			synctest.Test(t, func(t *testing.T) {
				clientConn, serverConn := net.Pipe()
				defer serverConn.Close()
				go io.Copy(io.Discard, serverConn)
				var interval atomic.Int64
				live := newLiveness()
				live.conv.Store(1)
				live.setInterval = func(ms int) { interval.Store(int64(ms)) }
				tunnel := withSettings(&Tunnel{KeepAlive: time.Second, IdleTimeout: time.Minute, Logger: slog.New(slog.DiscardHandler)})
				l, err := tunnel.shareLink(useSession)
				if err != nil {
					t.Fatal(err)
				}
				defer tunnel.Close()
				sess, err := l.settings.openSmux(clientConn, live)
				if err != nil {
					t.Fatal(err)
				}
				l.session = &session{Session: sess, conn: number, live: live}
				l.running = true // it must not connect
				ln := pipeListener{make(chan net.Conn), make(chan struct{})}
				if way == "Serve" {
					go tunnel.Serve(t.Context(), ln)
				}
				keepalive := func() { // of the server
					p := append(kcpPacket(1, 0)[:kcp.IKCP_OVERHEAD], make([]byte, keepaliveLength)...)
					binary.LittleEndian.PutUint32(p[20:], keepaliveLength)
					livePacketConn{packetReader{packet: p}, live}.ReadFrom(make([]byte, len(p)))
				}
				check := func(when string, expected int64) {
					t.Helper()
					synctest.Wait()
					if ms := interval.Load(); ms != expected {
						t.Errorf("%s, KCP runs every %d ms, expected %d", when, ms, expected)
					}
				}
				for range 2 {
					keepalive()
					var conn net.Conn
					if way == "Dial" {
						if conn, err = tunnel.Dial(t.Context()); err != nil {
							t.Fatal(err)
						}
					} else {
						var remote net.Conn
						conn, remote = net.Pipe()
						ln.conns <- remote
					}
					check("with a new connection", kcpInterval)
					time.Sleep(9500 * time.Millisecond)
					check("9.5 s after that", kcpInterval)
					time.Sleep(2 * time.Second)
					check("11.5 s after that", kcpIdleInterval)
					keepalive()
					conn.Write([]byte("x"))
					check("when the program sends", kcpInterval)
					time.Sleep(11500 * time.Millisecond)
					check("11.5 s after that", kcpIdleInterval)
					conn.Close()
				}
			})
		})
	}
}

// If Open returns only after the end of the tunnel, its connection is closed and not used.
func TestOpenAfterEnd(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(t.Context())
	tunnel := openTunnel(t, func(context.Context) (net.PacketConn, error) { cancel(); return conn, nil })
	var tr transport
	if err := tunnel.resetTransport(ctx, &tr); !errors.Is(err, context.Canceled) || tr.dnsPacketConn != nil {
		t.Errorf("returned %v and %v", err, tr.dnsPacketConn)
	}
	if _, err := conn.WriteTo([]byte("x"), conn.LocalAddr()); !errors.Is(err, net.ErrClosed) {
		t.Errorf("the connection is still open: %v", err)
	}
}

// A call of Serve begins without a pause, but only if there is no session. Otherwise, the pause
// after that would be missing.
func TestServeDuringSession(t *testing.T) {
	tunnel := withSettings(new(Tunnel))
	defer tunnel.Close()
	l, err := tunnel.shareLink(useServe)
	if err != nil {
		t.Fatal(err)
	}
	if !l.newServe {
		t.Error("the first call has to wait")
	}
	s, _ := echoSession(t)
	l.newServe, l.session = false, s
	if _, err := tunnel.shareLink(useServe); err != nil || l.newServe {
		t.Errorf("returned %v, newServe is %v", err, l.newServe)
	}
	// OnState may call it before the lost session is out of the way.
	s.close()
	if _, err := tunnel.shareLink(useServe); err != nil || !l.newServe {
		t.Errorf("after the end of the session: returned %v, newServe is %v", err, l.newServe)
	}
}

// ListenAndServe says what to check only if the error does not say more itself.
func TestConnectErrorHint(t *testing.T) {
	timeout := timeoutError("timeout")
	for _, test := range []struct {
		err      ConnectError
		expected bool
	}{
		{ConnectError{Err: timeout}, true},
		{ConnectError{Err: timeout, Answers: 1}, true}, // it names the default client ID sizes
		{ConnectError{Err: timeout, Answers: 1, Acknowledged: true}, false},
		{ConnectError{Err: timeout, SERVFAIL: 1}, false},
		{ConnectError{Err: timeout, Other: 1}, false},
		{ConnectError{Err: timeout, HTTPErrors: 1}, false},
		{ConnectError{Err: timeout, ResolverErr: syscall.ENETUNREACH}, false},
		{ConnectError{Err: errPaused, ResolverErr: errPaused}, false}, // the resolver has asked for it
		{ConnectError{Err: timeout, ResolverErr: errPaused}, true},
		{*resolverFailed(syscall.ECONNREFUSED), false},
	} {
		if got := test.err.unclear(); got != test.expected {
			t.Errorf("%v: got %v", &test.err, got)
		}
	}
}

// If a TCP connection is open but nothing comes over it, the error says so.
func TestSilentConnectionInError(t *testing.T) {
	setAnswerTimeout(t, 50*time.Millisecond)
	ln := mustListen(t)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go io.Copy(io.Discard, conn)
		}
	}()
	tunnel := withSettings(new(Tunnel))
	tunnel.Resolver = Resolver{ResolverType: ResolverTypeTCP, ResolverAddr: ln.Addr().String()}
	tunnel.HandshakeTimeout = 500 * time.Millisecond
	tunnel.Logger = slog.New(slog.DiscardHandler)
	defer tunnel.Close()
	err := tunnel.Connect(t.Context())
	if expected := "the connection to the resolver does not work: no answer from the resolver at " + ln.Addr().String() + " for 50ms ("; err == nil || !strings.Contains(err.Error(), expected) {
		t.Errorf("got %v, want %q", err, expected)
	}
}

// The summary of unusable answers in the log has the same kinds as the error.
func TestForgedSummary(t *testing.T) {
	logger, messages := recordSlog(slog.LevelInfo)
	stats := &ForgedStats{log: slogLogger{logger, "t"}}
	for _, rcode := range []uint16{dns.RcodeRefused, dns.RcodeServerFailure, dns.RcodeNameError, dns.RcodeFormatError} {
		for range 3 {
			stats.Record(rcode)
		}
	}
	for total := stats.Total; !forgedInfoMilestone(total); total = stats.Total {
		stats.Record(dns.RcodeRefused)
	}
	expected := fmt.Sprintf("SERVFAIL=3, NXDOMAIN=3, REFUSED=%d, other=3", stats.REFUSED)
	if !strings.Contains(messages(), expected) {
		t.Errorf("no %q in\n%s", expected, messages())
	}
}

// Only the host of a DoH resolver is in the error for a wrong address.
func TestAddressInError(t *testing.T) {
	for _, addr := range []string{"dns.example/dns-query?secret", "dns.example/secret", "dns.example#secret", "ftp://dns.example/secret", "https://dns.example:0/a/secret?b=secret", "https://dns.example:x/secret", "https://dns.example:0?secret"} {
		tunnel := withSettings(new(Tunnel))
		tunnel.Resolver = Resolver{ResolverType: ResolverTypeDOH, ResolverAddr: addr}
		if err := tunnel.Check(); err == nil || strings.Contains(err.Error(), "secret") || !strings.Contains(err.Error(), "dns.example") {
			t.Errorf("%s: %v", addr, err)
		}
	}
}

// Errors of single local connections are nothing that a user has to know. ListenAndServe goes
// on to log them as warnings.
func TestLogLevelOfConnections(t *testing.T) {
	logger, messages := recordSlog(slog.LevelDebug)
	hook := logtest.NewGlobal()
	connectionLogf(slogLogger{logger, "t"})("cancelled")
	connectionLogf(logrusLogger)("cancelled")
	if !strings.Contains(messages(), "level=DEBUG") || hook.LastEntry().Level != log.WarnLevel {
		t.Errorf("logged as %s and %s", messages(), hook.LastEntry().Level)
	}
	slogLogger{logger, "t"}.Errorf("retry")
	if !strings.Contains(messages(), "level=WARN") {
		t.Errorf("logged as %s", messages())
	}
}

// Every attempt counts anew, also when it uses the same connection to the resolver.
func TestNewHandshakeCountsAnew(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	tunnel := sharedSocketTunnel(t, silent.LocalAddr(), nil)
	tunnel.HandshakeTimeout = 10 * time.Millisecond
	tunnel.applyDefaults()
	if err := tunnel.check(); err != nil {
		t.Fatal(err)
	}
	var tr transport
	if err := tunnel.resetTransport(t.Context(), &tr); err != nil {
		t.Fatal(err)
	}
	defer tr.close()
	tr.forgedStats.Record(2)
	tr.forgedStats.path.answer()
	tr.forgedStats.path.httpError(&httpAnswerError{429, "HTTP status 429 Too Many Requests"})
	_, err = tunnel.createSession(t.Context(), &tr, 50, func(*pathStats, *liveness) {})
	var failed *ConnectError
	if !errors.As(err, &failed) {
		t.Fatalf("returned %v", err)
	}
	if *failed != (ConnectError{Err: failed.Err}) {
		t.Errorf("got %+v", failed)
	}
}
