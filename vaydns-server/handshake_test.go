package main

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
)

// kindsOfAnswers returns which of the numbers in e are above 0.
func kindsOfAnswers(e *client.ConnectError) string {
	var kinds []string
	for name, n := range map[string]int{"answers": e.Answers, "SERVFAIL": e.SERVFAIL, "NXDOMAIN": e.NXDOMAIN, "REFUSED": e.REFUSED, "other": e.Other, "HTTP": e.HTTPErrors} {
		if n > 0 {
			kinds = append(kinds, name)
		}
	}
	if e.Acknowledged {
		kinds = append(kinds, "acknowledged")
	}
	slices.Sort(kinds)
	return strings.Join(kinds, " ")
}

// isRefused returns whether a connection was refused. On Windows, syscall.ECONNREFUSED is not
// the number that the system uses, which is WSAECONNREFUSED.
func isRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10061))
}

// failToConnect returns the error of Connect and the kinds of answers. If those are not the
// expected ones, it tries again with another tunnel, because on a busy machine they may come
// too late. A wrong client ID size can also fit by chance: an ID of 8 bytes, one of 256 times.
func failToConnect(t *testing.T, newTunnel func() *client.Tunnel, expected string) (err error, kinds string) {
	t.Helper()
	for range 5 {
		tunnel := newTunnel()
		err = tunnel.Connect(t.Context())
		tunnel.Close()
		if err == nil {
			kinds = "none, it is connected"
			continue
		}
		var failed *client.ConnectError
		if !errors.As(err, &failed) {
			t.Fatalf("returned %v", err)
		}
		if kinds = kindsOfAnswers(failed); kinds == expected {
			break
		}
	}
	return err, kinds
}

// A program can find out why there is no session, over every transport.
func TestConnectError(t *testing.T) {
	trustTestServers(t)
	serverAddr, pubkey := newEchoServer(t)
	for _, kind := range []string{"UDP", "TCP", "DoT", "DoH"} {
		for _, test := range []struct {
			name     string
			change   func(*client.Tunnel) // nil: there is no server
			kinds    string               // of answers
			expected string               // in the text
		}{
			{"no answer", nil, "", "no answer from the resolver"},
			{"wrong key", func(tunnel *client.Tunnel) { tunnel.TunnelServer.PubKey = strings.Repeat("0", 63) + "9" }, "acknowledged answers", "public key"},
			{"client ID size 8", func(tunnel *client.Tunnel) { tunnel.TunnelServer.ClientIDSize = 8 }, "answers", "client ID size"},
			{"dnstt mode", func(tunnel *client.Tunnel) { tunnel.TunnelServer.DnsttCompat = true }, "answers", "dnstt"},
			{"record type", func(tunnel *client.Tunnel) { tunnel.TunnelServer.RecordType = "cname" }, "NXDOMAIN", "record type"},
			{"new record type", func(tunnel *client.Tunnel) { tunnel.TunnelServer.RecordType = "65400" }, "NXDOMAIN", "older than v0.4.0 and does not know the record type 65400"},
			{"domain", func(tunnel *client.Tunnel) {
				tunnel.TunnelServer.Addr, _ = dns.ParseName("x.example.com")
			}, "NXDOMAIN", "domain"},
		} {
			if kind == "TCP" && test.kinds == "NXDOMAIN" {
				continue // as with DoT
			}
			t.Run(kind+" "+test.name, func(t *testing.T) {
				t.Parallel() // most of the time, it waits
				p := newPath(t, kind, serverAddr, pubkey)
				p.silent.Store(test.change == nil)
				err, kinds := failToConnect(t, func() *client.Tunnel {
					tunnel := p.newTunnel(t)
					tunnel.HandshakeTimeout = 500 * time.Millisecond
					if test.name == "wrong key" { // the server confirms the message with a later answer
						tunnel.HandshakeTimeout = 2 * time.Second
					}
					if test.change != nil {
						test.change(tunnel)
					}
					return tunnel
				}, test.kinds)
				var ne net.Error
				if !errors.Is(err, os.ErrDeadlineExceeded) || !errors.As(err, &ne) || !ne.Timeout() {
					t.Errorf("%v is not a timeout", err)
				}
				if test.change == nil && kind == "DoH" {
					// This resolver says so after 5 seconds, which is too late.
					kinds = strings.ReplaceAll(kinds, "HTTP", "")
				}
				if kinds != test.kinds || !strings.Contains(err.Error(), test.expected) {
					t.Errorf("%q: %v", kinds, err)
				}
			})
		}
	}
}

// closedAddr returns an address where nobody listens. No other test can begin to, because the
// port belongs to a connection.
func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn.LocalAddr().String()
}

// So can one whose resolver refuses it, or cannot be reached.
func TestConnectErrorOfResolver(t *testing.T) {
	trustTestServers(t)
	server, err := client.NewTunnelServer("t.example.com", strings.Repeat("01", 32))
	if err != nil {
		t.Fatal(err)
	}
	refused := errors.New("the socket is not protected")
	rcode := func(rcode uint16) client.Resolver {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		go func() {
			for buf := make([]byte, 4096); ; {
				n, addr, err := conn.ReadFrom(buf)
				if err != nil {
					return
				}
				msg, err := dns.MessageFromWireFormat(buf[:n])
				if err != nil {
					t.Error(err)
					return
				}
				msg.Flags, msg.Additional = 0x8180|rcode, nil
				if p, err := msg.WireFormat(); err == nil {
					conn.WriteTo(p, addr)
				}
			}
		}()
		return client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: conn.LocalAddr().String()}
	}
	doh := func(start func(*httptest.Server), handle http.HandlerFunc) client.Resolver {
		srv := httptest.NewUnstartedServer(handle)
		srv.EnableHTTP2 = true
		start(srv)
		t.Cleanup(srv.Close)
		return client.Resolver{ResolverType: client.ResolverTypeDOH, ResolverAddr: srv.URL + "/dns-query"}
	}
	status := func(code int) client.Resolver {
		return doh((*httptest.Server).StartTLS, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) })
	}
	shared, socket := rcode(dns.RcodeRefused), rcode(dns.RcodeServerFailure)
	shared.UDPSharedSocket = true
	socket.DialerControl = func(string, string, syscall.RawConn) error { return refused }
	untrusted := doh((*httptest.Server).StartTLS, func(http.ResponseWriter, *http.Request) {})
	untrusted.ResolverAddr = strings.Replace(untrusted.ResolverAddr, "127.0.0.1", "localhost", 1) // not in the certificate
	page := doh((*httptest.Server).StartTLS, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "<html>Welcome to our Wi-Fi") })
	login := doh((*httptest.Server).StartTLS, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:9/login", http.StatusFound)
	})
	closed := client.Resolver{ResolverType: client.ResolverTypeDOH, ResolverAddr: "https://" + closedAddr(t) + "/dns-query"}

	for _, test := range []struct {
		name     string
		resolver client.Resolver
		kinds    string
		expected []string // in the text
		cause    func(error) bool
	}{
		{"SERVFAIL", rcode(dns.RcodeServerFailure), "SERVFAIL", []string{"SERVFAIL=", "no answer from the tunnel server"}, nil},
		{"REFUSED", rcode(dns.RcodeRefused), "REFUSED", []string{"REFUSED=", "refuses to work"}, nil},
		{"REFUSED, shared socket", shared, "REFUSED", []string{"REFUSED="}, nil},
		{"FORMERR", rcode(dns.RcodeFormatError), "other", []string{"other=", "do not come from the tunnel server"}, nil},
		{"empty answers", rcode(dns.RcodeNoError), "other", []string{"other="}, nil},
		{"DialerControl", socket, "", []string{"connection to the resolver does not work", refused.Error()}, func(err error) bool { return errors.Is(err, refused) }},
		{"HTTP 429", status(http.StatusTooManyRequests), "HTTP", []string{"refuses this client", "429 Too Many Requests"}, nil},
		{"HTTP 403", status(http.StatusForbidden), "HTTP", []string{"refuses this client", "403 Forbidden"}, nil},
		{"HTTP 404", status(http.StatusNotFound), "HTTP", []string{"no DoH resolver at this address", "404 Not Found"}, nil},
		{"web page", page, "HTTP", []string{"no DoH resolver at this address", "wants a login", "text/html"}, nil},
		{"redirect to a login", login, "HTTP", []string{"no DoH resolver at this address", "without TLS"}, nil},
		{"certificate", untrusted, "", []string{"connection to the resolver does not work", "certificate"}, func(err error) bool {
			var name x509.HostnameError
			return errors.As(err, &name)
		}},
		{"port closed", closed, "", []string{"connection to the resolver does not work", "refused"}, isRefused},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			err, kinds := failToConnect(t, func() *client.Tunnel {
				tunnel := (&path{resolver: test.resolver, pubkey: server.PubKey}).newTunnel(t)
				tunnel.HandshakeTimeout = time.Second
				return tunnel
			}, test.kinds)
			if kinds != test.kinds {
				t.Errorf("%q: %v", kinds, err)
			}
			for _, text := range test.expected {
				if !strings.Contains(err.Error(), text) {
					t.Errorf("no %q in %q", text, err)
				}
			}
			if strings.Contains(err.Error(), "dns-query") || strings.Contains(err.Error(), "/login") {
				t.Errorf("a URL in %v", err)
			}
			if test.cause != nil && !test.cause(err) {
				t.Errorf("%v does not wrap its cause", err)
			}
		})
	}

	// While the client waits because the resolver has asked for it, the error says so.
	paused := doh((*httptest.Server).StartTLS, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	waiting := (&path{resolver: paused, pubkey: server.PubKey}).newTunnel(t)
	waiting.HandshakeTimeout = 300 * time.Millisecond
	waitFor(t, "the pause", func() bool {
		err := waiting.Connect(t.Context())
		return strings.Contains(err.Error(), "waits for the DoH resolver") && strings.Contains(err.Error(), "left")
	})
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if err := waiting.Connect(ctx); !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "waits for the DoH resolver") {
		t.Errorf("during a pause: %v", err)
	}

	// Over DoT, there is no handshake with the tunnel server without a connection.
	dot := client.Resolver{ResolverType: client.ResolverTypeDOT, ResolverAddr: closed.ResolverAddr[len("https://") : len(closed.ResolverAddr)-len("/dns-query")]}
	tunnel := (&path{resolver: dot, pubkey: server.PubKey}).newTunnel(t)
	err = tunnel.Connect(t.Context())
	var failed *client.ConnectError
	if !isRefused(err) || !errors.As(err, &failed) || failed.ResolverErr == nil || failed.Timeout() {
		t.Errorf("DoT: %v", err)
	}
	tcp := client.Resolver{ResolverType: client.ResolverTypeTCP, ResolverAddr: dot.ResolverAddr}
	tunnel = (&path{resolver: tcp, pubkey: server.PubKey}).newTunnel(t)
	if err := tunnel.Connect(t.Context()); !errors.As(err, &failed) || !isRefused(err) || !strings.Contains(err.Error(), "does the resolver offer DNS over TCP?") {
		t.Errorf("TCP: %v", err)
	}
	// Nor while the connection is not open yet.
	tunnel = (&path{resolver: dot, pubkey: server.PubKey}).newTunnel(t)
	tunnel.Resolver.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }
	ctx, cancel = context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := tunnel.Connect(ctx); !errors.Is(err, context.DeadlineExceeded) || !errors.As(err, &failed) || !failed.Timeout() || !strings.Contains(err.Error(), "connecting to the resolver") {
		t.Errorf("DoT, not open yet: %v", err)
	}
}
