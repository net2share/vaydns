package client

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
	utls "github.com/refraction-networking/utls"
	log "github.com/sirupsen/logrus"
)

// testQuery returns a DNS query for data.t.example.com.
func testQuery(t *testing.T, id, rrType uint16) []byte {
	t.Helper()
	name, err := dns.ParseName("data.t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	query := dns.Message{ID: id, Flags: 0x0100, Question: []dns.Question{{Name: name, Type: rrType, Class: dns.ClassIN}}}
	p, err := query.WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// testAnswer returns an answer to query with one record for each data, or nil for
// something that is not a query.
func testAnswer(query []byte, flags, rrType uint16, data ...[]byte) []byte {
	resp, err := dns.MessageFromWireFormat(query)
	if err != nil || len(resp.Question) != 1 {
		return nil
	}
	resp.Flags = 0x8180 | flags
	for _, data := range data {
		resp.Answer = append(resp.Answer, dns.RR{Name: resp.Question[0].Name, Type: rrType, Class: dns.ClassIN, Data: data})
	}
	p, err := resp.WireFormat()
	if err != nil {
		return nil
	}
	return p
}

func txtAnswer(query []byte) []byte {
	return testAnswer(query, 0, dns.RRTypeTXT, dns.EncodeRDataTXT([]byte("\x00\x04real")))
}

// udpResolver starts a resolver that sends what answer returns, if it is not nil.
func udpResolver(t *testing.T, answer func(query []byte) []byte) net.PacketConn {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		for {
			buf := make([]byte, 4096)
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if p := answer(buf[:n]); p != nil {
				conn.WriteTo(p, addr)
			}
		}
	}()
	return conn
}

// readID returns the ID of the next message of conn.
func readID(t *testing.T, conn net.PacketConn) uint16 {
	t.Helper()
	ids := make(chan uint16, 1)
	go func() {
		p := make([]byte, 4096)
		if n, _, err := conn.ReadFrom(p); err == nil && n > 2 {
			ids <- binary.BigEndian.Uint16(p)
		}
	}()
	select {
	case id := <-ids:
		return id
	case <-time.After(20 * time.Second):
		t.Fatal("no answer")
		return 0
	}
}

func mustConnect(t *testing.T, resolver Resolver) net.PacketConn {
	t.Helper()
	conn, err := resolver.PacketConn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func mustWriteTo(t *testing.T, conn net.PacketConn, p []byte) {
	t.Helper()
	if _, err := conn.WriteTo(p, nil); err != nil { // the address means nothing
		t.Fatal(err)
	}
}

// plainConn is a connection of a type that nobody knows. Its deadlines do nothing, and a
// second Close panics.
type plainConn struct {
	conn   net.Conn
	closed chan struct{}
	open   *atomic.Int32 // the number of connections that are open
}

func newPlainConn(conn net.Conn, open *atomic.Int32) *plainConn {
	open.Add(1)
	return &plainConn{conn, make(chan struct{}), open}
}

func (c *plainConn) Read(p []byte) (int, error)     { return c.conn.Read(p) }
func (c *plainConn) Write(p []byte) (int, error)    { return c.conn.Write(p) }
func (*plainConn) LocalAddr() net.Addr              { return nil }
func (*plainConn) RemoteAddr() net.Addr             { return nil }
func (*plainConn) SetDeadline(time.Time) error      { return nil }
func (*plainConn) SetReadDeadline(time.Time) error  { return errors.New("deadlines are not supported") }
func (*plainConn) SetWriteDeadline(time.Time) error { return nil }
func (c *plainConn) Close() error {
	close(c.closed)
	c.open.Add(-1)
	return c.conn.Close()
}

// keepByNumberOnly is for tests that count sockets: on a slow computer, a socket could
// be left because of the time. It must be called before the first WriteTo.
func keepByNumberOnly(conn net.PacketConn) {
	if c, ok := conn.(*UDPPacketConn); ok {
		c.keptTime = time.Hour
	}
}

// udpWays are the ways to use sockets for UDP queries.
var udpWays = []struct {
	name    string
	set     func(r *Resolver)
	sockets int32 // for three queries one after another
}{
	{"default", func(r *Resolver) {}, 1},
	{"one query", func(r *Resolver) { r.UDPQueriesPerSocket = 1 }, 3},
	{"two queries", func(r *Resolver) { r.UDPQueriesPerSocket = 2 }, 2},
	{"all queries of a worker", func(r *Resolver) { r.UDPQueriesPerSocket = -1 }, 1},
	{"shared", func(r *Resolver) { r.UDPSharedSocket = true }, 1},
}

// A connection from DialContext can have any type, and need not support deadlines.
// Neither a missing nor a late answer may stop the only worker.
func TestDialContextUDP(t *testing.T) {
	for _, way := range udpWays {
		t.Run(way.name, func(t *testing.T) {
			t.Parallel()
			resolver, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer resolver.Close()
			var dials, open atomic.Int32
			r := Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: resolver.LocalAddr().String(), UDPWorkers: 1, UDPTimeout: testUDPTimeout}
			way.set(&r)
			r.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				if network != "udp" || address != r.ResolverAddr {
					t.Errorf("DialContext got %q, %q", network, address)
				}
				dials.Add(1)
				conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return newPlainConn(conn, &open), nil
			}
			conn := mustConnect(t, r)
			keepByNumberOnly(conn)
			var first []byte // the answer to the first query, which is late
			var firstAddr net.Addr
			for id := uint16(1); id <= 3; id++ {
				mustWriteTo(t, conn, testQuery(t, id, dns.RRTypeTXT))
				resolver.SetReadDeadline(time.Now().Add(20 * time.Second))
				buf := make([]byte, 4096)
				n, addr, err := resolver.ReadFrom(buf)
				if err != nil {
					t.Fatalf("query %d does not arrive: %v", id, err)
				}
				answer := txtAnswer(buf[:n])
				if id == 1 {
					first, firstAddr = answer, addr
					continue
				}
				resolver.WriteTo(answer, addr)
				if got := readID(t, conn); got != id {
					t.Fatalf("answer %d to query %d", got, id)
				}
			}
			resolver.WriteTo(first, firstAddr)
			if got := readID(t, conn); got != 1 {
				t.Errorf("answer %d instead of the late one", got)
			}
			if n := dials.Load(); n != way.sockets {
				t.Errorf("%d connections for 3 queries, expected %d", n, way.sockets)
			}
			conn.Close()
			eventually(t, "a connection is still open", func() bool { return open.Load() == 0 })
		})
	}
}

// A connection that waits for a late answer is closed in time, without a deadline.
func TestLeaveDialedConn(t *testing.T) {
	var open atomic.Int32
	conn := mustConnect(t, Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: "127.0.0.1:9", DialContext: dialNothing})
	c := conn.(*resolverConn).PacketConn.(*UDPPacketConn)
	ours, theirs := net.Pipe()
	defer theirs.Close()
	s := &keptSocket{conn: &dialedConn{Conn: newPlainConn(ours, &open)}, failed: make(chan struct{}), waiting: []keptQuery{{}}}
	c.sockets.Add(1)
	c.leave(s, time.Now().Add(20*time.Millisecond))
	if open.Load() != 1 {
		t.Error("closed too early")
	}
	eventually(t, "the connection is still open", func() bool { return open.Load() == 0 })
	s.conn.Close() // must not close it twice
}

func dialNothing(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("no connection")
}

// icmpConn is a connected UDP socket that gets an ICMP message with every first call.
type icmpConn struct {
	net.Conn
	read, written atomic.Bool
}

func (c *icmpConn) Read(p []byte) (int, error) {
	if !c.read.Swap(true) {
		return 0, &net.OpError{Op: "read", Net: "udp", Err: os.NewSyscallError("read", syscall.ECONNREFUSED)}
	}
	return c.Conn.Read(p)
}

func (c *icmpConn) Write(p []byte) (int, error) {
	if !c.written.Swap(true) {
		return 0, &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("write", syscall.EHOSTUNREACH)}
	}
	return c.Conn.Write(p)
}

// ICMP messages, which anybody can send, must not cost a query or a connection.
func TestDialContextICMP(t *testing.T) {
	resolver := udpResolver(t, txtAnswer)
	for _, way := range udpWays {
		t.Run(way.name, func(t *testing.T) {
			var dials atomic.Int32
			r := Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: resolver.LocalAddr().String(), UDPWorkers: 1, UDPTimeout: time.Minute}
			way.set(&r)
			r.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				dials.Add(1)
				conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
				return &icmpConn{Conn: conn}, err
			}
			conn := mustConnect(t, r)
			mustWriteTo(t, conn, testQuery(t, 7, dns.RRTypeTXT))
			if id := readID(t, conn); id != 7 || dials.Load() != 1 {
				t.Errorf("answer %d after %d dials", id, dials.Load())
			}
		})
	}
}

// Every UDP worker pauses for longer and longer while DialContext fails. Only when there
// are too many open files, it tries again at once, after making room.
func TestDialContextFails(t *testing.T) {
	for name, test := range map[string]struct {
		err   error
		tries int32 // for each query
	}{
		"other error":         {errors.New("proxy is down"), 1},
		"too many open files": {&net.OpError{Op: "dial", Net: "udp", Err: os.NewSyscallError("socket", syscall.EMFILE)}, 2},
		"no connection":       {nil, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var dials atomic.Int32
			conn := mustConnect(t, Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: "127.0.0.1:9", UDPWorkers: 1,
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					dials.Add(1)
					return nil, test.err
				}})
			start := time.Now()
			for id := range uint16(4) {
				mustWriteTo(t, conn, testQuery(t, id, dns.RRTypeTXT))
			}
			eventually(t, "the worker does not go on", func() bool { return dials.Load() >= 4*test.tries })
			if d := time.Since(start); d < 350*time.Millisecond {
				t.Errorf("four queries in %v, expected pauses of 100, 200 and 400 ms on average, and at least half of that", d)
			}
			if n := dials.Load(); n != 4*test.tries {
				t.Errorf("%d dials for 4 queries, expected %d", n, 4*test.tries)
			}
		})
	}
}

// DialContext gets the address of the resolver as it is. Nobody looks up a name before:
// that would fail here, because these names do not exist.
func TestDialContextAddress(t *testing.T) {
	for _, test := range []struct {
		resolverType          ResolverType
		addr, network, dialed string
	}{
		{ResolverTypeUDP, "resolver.example:53", "udp", "resolver.example:53"},
		{ResolverTypeUDP, "[2001:db8::1]:53", "udp", "[2001:db8::1]:53"},
		{ResolverTypeTCP, "resolver.example:53", "tcp", "resolver.example:53"},
		{ResolverTypeTCP, "[2001:db8::1]:53", "tcp", "[2001:db8::1]:53"},
		{ResolverTypeDOT, "resolver.example:853", "tcp", "resolver.example:853"},
		{ResolverTypeDOT, "[2001:db8::1]:853", "tcp", "[2001:db8::1]:853"},
		{ResolverTypeDOH, "https://resolver.example/dns-query", "tcp", "resolver.example:443"},
		{ResolverTypeDOH, "http://resolver.example/dns-query", "tcp", "resolver.example:80"},
		{ResolverTypeDOH, "https://[2001:db8::1]:8443/dns-query", "tcp", "[2001:db8::1]:8443"},
		{ResolverTypeDOH, "https://2001:db8::1:8443/dns-query", "tcp", "[2001:db8::1]:8443"},
	} {
		for _, fingerprints := range []string{"none", "Firefox_120"} {
			for _, shared := range []bool{false, true} {
				got := make(chan string, 100)
				conn, err := Resolver{ResolverType: test.resolverType, ResolverAddr: test.addr, Fingerprints: fingerprints, UDPSharedSocket: shared,
					DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
						got <- network + " " + address
						return nil, errors.New("no connection")
					}}.PacketConn(context.Background())
				if err == nil {
					mustWriteTo(t, conn, testQuery(t, 1, dns.RRTypeTXT))
				}
				select {
				case got := <-got:
					if expected := test.network + " " + test.dialed; got != expected {
						t.Errorf("%s: DialContext got %s, expected %s", test.addr, got, expected)
					}
				case <-time.After(20 * time.Second):
					t.Errorf("%s: DialContext is not called", test.addr)
				}
				if err == nil {
					conn.Close()
				}
			}
		}
	}
}

// Everything that DoH does works on connections from DialContext, whatever their type
// is, and they are closed in the end.
func TestDialContextDoH(t *testing.T) {
	for _, test := range connections {
		t.Run(fmt.Sprintf("%s, fingerprint %v", test.proto, test.fingerprint != nil), func(t *testing.T) {
			srv := newDoHServer(t, test.proto, slowAnswer)
			var dials, open atomic.Int32
			scheme, _, _ := strings.Cut(srv.URL, ":")
			tunnel := dohTunnel(t, scheme+"://resolver.example/dns-query", test.fingerprint)
			tunnel.Resolver.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
				dials.Add(1)
				conn, err := (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
				if err != nil {
					return nil, err
				}
				return newPlainConn(conn, &open), nil
			}
			conn := connect(t, tunnel)
			if test.proto == "HTTP/2" {
				openAll(t, conn)
			}
			exchange(t, conn, 100)
			// The server may take a moment to notice the last ones.
			eventually(t, "not all connections are from DialContext", func() bool { return dials.Load() == srv.opened.Load() })
			if opened := srv.opened.Load(); test.proto == "HTTP/2" && opened != 4 {
				t.Errorf("%d connections", opened)
			}
			tunnel.Close()
			eventually(t, "a connection is still open", func() bool { return open.Load() == 0 })
		})
	}
}

// With a fingerprint, the first connection is made for a request, and ends with it.
func TestDialContextEndsWithRequest(t *testing.T) {
	ended := make(chan error, 100)
	conn := mustConnect(t, Resolver{ResolverType: ResolverTypeDOH, ResolverAddr: "https://127.0.0.1:9", Fingerprints: "Firefox_120",
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			start := time.Now()
			<-ctx.Done()
			if d := time.Since(start); d > 20*time.Second {
				t.Errorf("DialContext was not ended for %v", d)
			}
			ended <- ctx.Err()
			return nil, ctx.Err()
		}})
	for _, c := range conn.(*resolverConn).PacketConn.(*HTTPPacketConn).conns {
		c.client.Timeout = 50 * time.Millisecond
	}
	mustWriteTo(t, conn, testQuery(t, 1, dns.RRTypeTXT))
	select {
	case <-ended:
	case <-time.After(20 * time.Second):
		t.Error("DialContext goes on after the request")
	}
}

// strangeConn returns no message and no error at once, as some connections do after Close,
// or an error that lasts.
type strangeConn struct {
	*plainConn
	err   error
	reads atomic.Int32
}

func (c *strangeConn) Read([]byte) (int, error) {
	c.reads.Add(1)
	return 0, c.err
}

// Such a connection must not keep a processor busy, and nobody reads it after Close.
func TestDialedConnStrangeReads(t *testing.T) {
	for _, err := range []error{nil, syscall.ECONNREFUSED} {
		ours, theirs := net.Pipe()
		defer theirs.Close()
		strange := &strangeConn{plainConn: newPlainConn(ours, new(atomic.Int32)), err: err}
		conn := &dialedConn{Conn: strange}
		conn.closeAt(time.Now().Add(time.Hour))
		done := make(chan error, 1)
		go func() {
			_, _, err := conn.ReadFrom(make([]byte, 100))
			done <- err
		}()
		start := time.Now()
		eventually(t, "nobody reads", func() bool { return strange.reads.Load() >= 5 })
		if d := time.Since(start); d < 40*time.Millisecond {
			t.Errorf("5 reads in %v", d)
		}
		conn.Close()
		mustEndWith(t, done, net.ErrClosed)
		if conn.timer.Load().Stop() {
			t.Error("Close does not stop the timer")
		}
	}
}

// The TLS handshake over a connection without deadlines ends in time as well, and closes
// it once.
func TestDialContextDoTHandshake(t *testing.T) {
	setTLSHandshakeTimeout(t, 50*time.Millisecond)
	for _, fingerprints := range []string{"none", "Firefox_120"} {
		addr := dotServer(t, func(_ int, conn *net.TCPConn) { io.Copy(io.Discard, conn) }) // no answer
		var open atomic.Int32
		r := Resolver{ResolverType: ResolverTypeDOT, ResolverAddr: addr, Fingerprints: fingerprints,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return newPlainConn(conn, &open), nil
			}}
		err := mustReturn(t, func() error { _, err := r.PacketConn(context.Background()); return err })
		if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "handshake") {
			t.Errorf("returned %v", err)
		}
		if n := open.Load(); n != 0 {
			t.Errorf("%d connections are open", n)
		}
	}
}

// controlCounter is a DialerControl that counts its calls.
type controlCounter struct {
	calls   atomic.Int32
	address atomic.Value // the last one
	err     error
}

func (c *controlCounter) control(_, address string, conn syscall.RawConn) error {
	c.calls.Add(1)
	c.address.Store(address)
	if err := conn.Control(func(uintptr) {}); err != nil { // as for VpnService.protect
		return err
	}
	return c.err
}

// DialerControl is called for every socket, before anything is sent on it.
func TestDialerControl(t *testing.T) {
	refused := errors.New("not protected")
	for _, way := range udpWays {
		t.Run("UDP, "+way.name, func(t *testing.T) {
			resolver := udpResolver(t, txtAnswer)
			var c controlCounter
			r := Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: resolver.LocalAddr().String(), UDPWorkers: 1, DialerControl: c.control}
			way.set(&r)
			conn := mustConnect(t, r)
			keepByNumberOnly(conn)
			for id := range uint16(3) {
				mustWriteTo(t, conn, testQuery(t, id, dns.RRTypeTXT))
				readID(t, conn)
			}
			if n := c.calls.Load(); n != way.sockets {
				t.Errorf("%d calls, expected %d", n, way.sockets)
			}
			if address := c.address.Load(); address != ":0" { // as in the guide
				t.Errorf("called for the address %v", address)
			}
		})
	}

	t.Run("TCP", func(t *testing.T) {
		var opened atomic.Int32
		addr := dotServer(t, func(_ int, conn *net.TCPConn) { // ends each connection after one answer
			opened.Add(1)
			if query, err := readMessage(conn); err == nil {
				writeMessage(conn, txtAnswer(query))
				end(conn)
			}
		})
		var c controlCounter
		r := Resolver{ResolverType: ResolverTypeTCP, ResolverAddr: addr, DialerControl: c.control}
		conn := mustConnect(t, r)
		for id := range uint16(3) {
			mustWriteTo(t, conn, testQuery(t, id, dns.RRTypeTXT))
			readID(t, conn)
			waitForEnd(t, conn.(*resolverConn).PacketConn.(*TLSPacketConn))
		}
		if calls, opened := c.calls.Load(), opened.Load(); calls != 3 || opened != 3 {
			t.Errorf("%d calls for %d connections, expected 3", calls, opened)
		}
		c.err = refused
		if _, err := r.PacketConn(context.Background()); !errors.Is(err, refused) {
			t.Errorf("returned %v", err)
		}
		if n := opened.Load(); n != 3 {
			t.Error("connected although DialerControl returned an error")
		}
	})

	for _, id := range []*utls.ClientHelloID{nil, &utls.HelloFirefox_120} {
		for _, list := range []string{"", "none", "Firefox_120"} { // an empty one is the default or id
			t.Run(fmt.Sprintf("DoT, fingerprint %v %s", id != nil, list), func(t *testing.T) {
				srv, ln := newSilentServer(t, false, func(int) bool { return false }, http.NotFound)
				var c controlCounter
				r := Resolver{ResolverType: ResolverTypeDOT, ResolverAddr: srv.Listener.Addr().String(), UTLSClientHelloID: id, Fingerprints: list, DialerControl: c.control}
				for n := int32(1); n <= 2; n++ {
					// The certificate is not trusted, but the socket was opened.
					if _, err := r.PacketConn(context.Background()); err == nil || !strings.Contains(err.Error(), "handshake") {
						t.Fatalf("returned %v", err)
					}
					if calls := c.calls.Load(); calls != n || int(calls) != ln.accepted() {
						t.Errorf("%d calls for %d connections", calls, ln.accepted())
					}
				}
				c.err = refused
				if _, err := r.PacketConn(context.Background()); !errors.Is(err, refused) {
					t.Errorf("returned %v", err)
				}
				if n := ln.accepted(); n != 2 {
					t.Error("connected although DialerControl returned an error")
				}
			})
		}
	}

	for _, test := range connections {
		t.Run(fmt.Sprintf("DoH, %s, fingerprint %v", test.proto, test.fingerprint != nil), func(t *testing.T) {
			srv := newDoHServer(t, test.proto, slowAnswer)
			var c controlCounter
			tunnel := dohTunnel(t, srv.URL, test.fingerprint)
			tunnel.Resolver.DialerControl = c.control
			conn := connect(t, tunnel)
			if test.proto == "HTTP/2" {
				openAll(t, conn)
			}
			exchange(t, conn, 100)
			if calls, opened := c.calls.Load(), srv.opened.Load(); calls != opened {
				t.Errorf("%d calls for %d connections", calls, opened)
			}
			tunnel.Close()

			opened := srv.opened.Load()
			c.calls.Store(0)
			c.err = refused
			conn = connect(t, tunnel)
			conn.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
			eventually(t, "DialerControl is not called", func() bool { return c.calls.Load() > 0 })
			noneUnderWay(t, conn)
			tunnel.Close()
			if srv.opened.Load() != opened {
				t.Error("connected although DialerControl returned an error")
			}
		})
	}
}

// inOwnProcess runs the test again in a new process, and returns true only there. It is
// for tests that change net.DefaultResolver, which goroutines of earlier tests may still
// read.
func inOwnProcess(t *testing.T) bool {
	t.Helper()
	const variable = "VAYDNS_TEST_OWN_PROCESS"
	if os.Getenv(variable) != "" {
		return true
	}
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(program, "-test.v", "-test.timeout=2m", "-test.run=^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), variable+"=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Errorf("%v\n%s", err, output)
	} else if bytes.Contains(output, []byte("--- SKIP")) {
		t.Skipf("%s", output)
	}
	return false
}

// When the name of a resolver has several addresses, DialerControl is called for each of
// them.
func TestDialerControlAddresses(t *testing.T) {
	if !inOwnProcess(t) {
		return
	}
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	server := udpResolver(t, func(query []byte) []byte {
		switch message, _ := dns.MessageFromWireFormat(query); {
		case len(message.Question) != 1:
			return nil
		case message.Question[0].Type == dns.RRTypeA:
			return testAnswer(query, 0, dns.RRTypeA, []byte{127, 0, 0, 1})
		default:
			return testAnswer(query, 0, dns.RRTypeAAAA, net.IPv6loopback)
		}
	})
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", server.LocalAddr().String())
	}}
	for _, fingerprints := range []string{"none", "Firefox_120"} {
		for _, r := range []Resolver{
			{ResolverType: ResolverTypeTCP, ResolverAddr: "resolver.example:" + port},
			{ResolverType: ResolverTypeDOT, ResolverAddr: "resolver.example:" + port},
			{ResolverType: ResolverTypeDOH, ResolverAddr: "https://resolver.example:" + port},
		} {
			called := make(chan string, 100)
			r.Fingerprints = fingerprints
			r.DialerControl = func(_, address string, _ syscall.RawConn) error {
				called <- address
				return nil
			}
			if conn, err := r.PacketConn(context.Background()); err == nil {
				defer conn.Close()
				mustWriteTo(t, conn, testQuery(t, 1, dns.RRTypeTXT))
			}
			seen := map[string]bool{}
			for len(seen) < 2 { // nobody listens, so both are tried
				select {
				case address := <-called:
					seen[address] = true
				case <-time.After(20 * time.Second):
					t.Fatalf("%s: only called for %v", r.ResolverType, seen)
				}
			}
			if !seen["127.0.0.1:"+port] || !seen["[::1]:"+port] {
				t.Errorf("%s: called for %v", r.ResolverType, seen)
			}
		}
	}
}

// A program may have replaced or changed http.DefaultTransport. Its connections must not
// get past DialContext and DialerControl. A proxy is only used with DialerControl.
func TestDialWithTransportOfProgram(t *testing.T) {
	defer func(old http.RoundTripper) { http.DefaultTransport = old }(http.DefaultTransport)
	var proxied atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxied.Add(1)
		answer(w)
	}))
	defer proxy.Close()
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	past := func() (net.Conn, error) {
		t.Error("a connection past the function of the program")
		return nil, errors.New("wrong function")
	}
	dialing := &http.Transport{
		DialContext:       func(context.Context, string, string) (net.Conn, error) { return past() },
		Dial:              func(string, string) (net.Conn, error) { return past() },
		DialTLSContext:    func(context.Context, string, string) (net.Conn, error) { return past() },
		DialTLS:           func(string, string) (net.Conn, error) { return past() },
		ForceAttemptHTTP2: true,
	}
	other := &roundTripper{RoundTripper: dialing}
	for name, rt := range map[string]http.RoundTripper{"with functions": dialing, "of another type": other, "with a proxy": &http.Transport{Proxy: http.ProxyURL(proxyURL)}} {
		http.DefaultTransport = rt
		for _, proto := range []string{"http", "HTTP/2"} {
			for _, field := range []string{"DialContext", "DialerControl"} {
				t.Run(name+", "+proto+", "+field, func(t *testing.T) {
					srv := newDoHServer(t, proto, slowAnswer)
					proxied.Store(0)
					tunnel := dohTunnel(t, srv.URL, nil)
					var c controlCounter
					useProxy := name == "with a proxy" && field == "DialerControl"
					if useProxy && proto == "HTTP/2" {
						t.Skip("the proxy knows no CONNECT")
					}
					if field == "DialerControl" {
						tunnel.Resolver.DialerControl = c.control
					} else {
						tunnel.Resolver.DialContext = (&net.Dialer{Control: c.control}).DialContext
					}
					exchange(t, connect(t, tunnel), 1)
					tunnel.Close()
					if c.calls.Load() != 1 {
						t.Errorf("%d calls for one connection", c.calls.Load())
					}
					if (proxied.Load() == 1) != useProxy || (srv.requests.Load() == 1) == useProxy {
						t.Errorf("%d requests to the proxy, %d to the resolver", proxied.Load(), srv.requests.Load())
					}
				})
			}
		}
	}
	if n := other.requests.Load(); n != 0 {
		t.Errorf("%d requests through the transport of the program", n)
	}
}

// Close ends calls of DialContext, and closes a connection that one returns too late. That
// is no error to be logged.
func TestCloseDuringDialContext(t *testing.T) {
	logger := log.StandardLogger()
	hooks := logger.ReplaceHooks(log.LevelHooks{})
	t.Cleanup(func() { logger.ReplaceHooks(hooks) }) // after the parallel tests
	errorLogged := logged("cannot send to the resolver: ")
	resolvers := map[string]Resolver{
		"UDP": {ResolverType: ResolverTypeUDP, ResolverAddr: "127.0.0.1:9", UDPWorkers: 3},
		"DoH": {ResolverType: ResolverTypeDOH, ResolverAddr: "https://127.0.0.1:9/", Fingerprints: "none"},
		"DoH with a fingerprint": {ResolverType: ResolverTypeDOH, ResolverAddr: "https://127.0.0.1:9/",
			Fingerprints: "Firefox_120"},
		"DoH without TLS": {ResolverType: ResolverTypeDOH, ResolverAddr: "http://127.0.0.1:9/"},
	}
	for name, r := range resolvers {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var open atomic.Int32
			dialing, ended := make(chan struct{}, 100), make(chan struct{}, 100)
			r.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
				limit := dialTimeout
				if name == "UDP" {
					limit = udpDialTimeout
				}
				if end, ok := ctx.Deadline(); !ok || time.Until(end) > limit || time.Until(end) < limit/2 {
					t.Errorf("DialContext may take until %v, expected %v", end, limit)
				}
				dialing <- struct{}{}
				<-ctx.Done()
				if ctx.Err() != context.Canceled {
					t.Errorf("Close does not end the call: %v", ctx.Err())
				}
				conn, other := net.Pipe()
				other.Close()
				c := newPlainConn(conn, &open)
				ended <- struct{}{}
				return c, nil
			}
			conn := mustConnect(t, r)
			for id := range uint16(3) {
				mustWriteTo(t, conn, testQuery(t, id, dns.RRTypeTXT))
			}
			mustWait(t, dialing)
			conn.Close()
			mustWait(t, ended)
			eventually(t, "a connection is still open", func() bool { return open.Load() == 0 && len(ended) == len(dialing) })
			if conn, ok := conn.(*resolverConn).PacketConn.(*HTTPPacketConn); ok {
				requestsEnd(t, conn)
			}
			select {
			case <-errorLogged:
				t.Error("an error was logged")
			default:
			}
		})
	}
}

type contextKey struct{}

// The context of PacketConn is only for connecting. Later connections need its values, but
// not its end.
func TestConnectContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), contextKey{}, "value"))
	resolver := udpResolver(t, txtAnswer)
	var dials atomic.Int32
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if ctx.Value(contextKey{}) != "value" {
			t.Errorf("the values of the context are lost")
		}
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	conn, err := Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: resolver.LocalAddr().String(), DialContext: dial}.PacketConn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	doh := newDoHServer(t, "http", slowAnswer)
	dohConn, err := Resolver{ResolverType: ResolverTypeDOH, ResolverAddr: doh.URL, DialContext: dial}.PacketConn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer dohConn.Close()
	addr := dotServer(t, func(_ int, conn *net.TCPConn) { // ends each connection after one message
		if p, err := readMessage(conn); err == nil {
			writeAnswer(conn, p)
		}
	})
	dot, err := newTLSPacketConn(ctx, addr, dial, nil, newTCPLimit(1, false), 0, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer dot.Close()
	cancel()
	dials.Store(0)

	mustWriteTo(t, conn, testQuery(t, 1, dns.RRTypeTXT))
	readID(t, conn)
	exchange(t, dohConn, 1)
	mustEcho(t, dot, "first")
	eventually(t, "the client does not notice the end of the connection", func() bool {
		dot.connMu.Lock()
		defer dot.connMu.Unlock()
		return len(dot.conns) == 0
	})
	mustEcho(t, dot, "second")
	if n := dials.Load(); n != 3 {
		t.Errorf("%d dials after the end of the context, expected 3", n)
	}

	// PacketConn itself ends with the context.
	for _, r := range []Resolver{
		{ResolverType: ResolverTypeUDP, ResolverAddr: "127.0.0.1:9", UDPSharedSocket: true},
		{ResolverType: ResolverTypeTCP, ResolverAddr: "127.0.0.1:9"},
		{ResolverType: ResolverTypeDOT, ResolverAddr: "127.0.0.1:9", Fingerprints: "none"},
		{ResolverType: ResolverTypeDOT, ResolverAddr: "127.0.0.1:9", Fingerprints: "Firefox_120"},
	} {
		ctx, cancel := context.WithCancel(context.Background())
		r.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			cancel()
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if err := mustReturn(t, func() error { _, err := r.PacketConn(ctx); return err }); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: returned %v", r.ResolverType, err)
		}
		r.DialContext = func(context.Context, string, string) (net.Conn, error) {
			t.Errorf("%s: DialContext is called after the end of the context", r.ResolverType)
			return nil, errors.New("too late")
		}
		if _, err := r.PacketConn(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: returned %v", r.ResolverType, err)
		}
	}
}

// A field that would have no effect is an error, before anything is sent.
func TestCheckFields(t *testing.T) {
	open := func(context.Context) (net.PacketConn, error) { return nil, errors.New("called") }
	control := func(string, string, syscall.RawConn) error { return errors.New("called") }
	for _, test := range []struct {
		r        Resolver
		expected string // names of fields
	}{
		{Resolver{Open: open, ResolverType: ResolverTypeUDP}, "ResolverType Open"},
		{Resolver{Open: open, ResolverAddr: "127.0.0.1:9"}, "ResolverAddr Open"},
		{Resolver{Open: open, DialerControl: control}, "DialerControl Open"},
		{Resolver{Open: open, DialContext: dialNothing}, "DialContext Open"},
		{Resolver{Open: open, UDPAcceptErrors: true}, "UDPAcceptErrors Open"},
		{Resolver{Open: open, UTLSClientHelloID: &utls.HelloFirefox_120}, "UTLSClientHelloID Open"},
		{Resolver{Open: open, Fingerprints: "none"}, "Fingerprints Open"},
		{Resolver{Open: open, ResolverType: ResolverTypeDOH, ResolverAddr: "http://127.0.0.1:9"}, "Open client.Resolver{Open: ...} NewResolver"},
		{Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: "127.0.0.1:9", DialContext: dialNothing, DialerControl: control}, "DialerControl DialContext"},
		{Resolver{ResolverType: ResolverTypeDOH, ResolverAddr: "http://127.0.0.1:9", DialContext: dialNothing, RoundTripper: http.DefaultTransport}, "DialContext RoundTripper"},
	} {
		tunnel := withSettings(new(Tunnel))
		tunnel.Resolver = test.r
		for name, connect := range map[string]func() error{
			"ListenAndServe":             func() error { return tunnel.ListenAndServe("127.0.0.1:0") },
			"InitiateResolverConnection": tunnel.InitiateResolverConnection,
			"PacketConn":                 func() error { _, err := test.r.PacketConn(context.Background()); return err },
		} {
			err := mustReturn(t, connect)
			if err == nil || slices.ContainsFunc(strings.Fields(test.expected), func(name string) bool { return !strings.Contains(err.Error(), name) }) {
				t.Errorf("%s: got %v, expected an error with %s", name, err, test.expected)
			}
		}
	}

	// Existing programs may do this. The RoundTripper wins.
	conn, err := Resolver{ResolverType: ResolverTypeDOH, ResolverAddr: "http://127.0.0.1:9", DialerControl: control, RoundTripper: http.DefaultTransport}.PacketConn(context.Background())
	if err != nil {
		t.Error(err)
	} else {
		conn.Close()
	}
	// PacketConn checks the same settings as a tunnel.
	for expected, r := range map[string]Resolver{
		"ResolverAddr":        {ResolverType: ResolverTypeDOH, ResolverAddr: "127.0.0.1"},
		"ResolverType":        {ResolverAddr: "127.0.0.1:9"},
		"Fingerprints":        {ResolverType: ResolverTypeUDP, ResolverAddr: "127.0.0.1:9", Fingerprints: "Chorme"},
		"UDPQueriesPerSocket": {ResolverType: ResolverTypeUDP, ResolverAddr: "127.0.0.1:9", UDPQueriesPerSocket: -2},
	} {
		if _, err := r.PacketConn(context.Background()); err == nil || !strings.Contains(err.Error(), expected) {
			t.Errorf("got %v, expected an error about %s", err, expected)
		}
	}
}

// PacketConn does not know the tunnel, but must ignore forged answers as well.
func TestConnectForgedAnswers(t *testing.T) {
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("\x00\x04real")
	encode := func(f func([]byte, dns.Name) ([]byte, error)) [][]byte {
		p, err := f(payload, domain)
		if err != nil {
			t.Fatal(err)
		}
		return [][]byte{p}
	}
	for rrType, data := range map[uint16][][]byte{
		dns.RRTypeTXT:   {dns.EncodeRDataTXT(payload)},
		dns.RRTypeNULL:  {payload},
		dns.RRTypeCAA:   {dns.EncodeRDataCAA(payload)},
		dns.RRTypeA:     dns.EncodeRDataA(payload),
		dns.RRTypeAAAA:  dns.EncodeRDataAAAA(payload),
		dns.RRTypeCNAME: encode(dns.EncodeRDataCNAME),
		dns.RRTypeNS:    encode(dns.EncodeRDataNS),
		dns.RRTypeMX:    encode(dns.EncodeRDataMX),
		dns.RRTypeSRV:   encode(dns.EncodeRDataSRV),

		dns.RRTypePRIVATE: {payload},
		dns.RRTypeHTTPS:   {dns.EncodeRDataHTTPS(payload)},
		dns.RRTypePTR:     encode(dns.EncodeRDataCNAME),
	} {
		for _, perSocket := range []int{1, 10} {
			resolver, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer resolver.Close()
			r := Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: resolver.LocalAddr().String(), UDPTimeout: time.Minute, UDPQueriesPerSocket: perSocket}
			conn := mustConnect(t, r)
			mustWriteTo(t, conn, testQuery(t, 1, rrType))
			query := make([]byte, 4096)
			resolver.SetReadDeadline(time.Now().Add(20 * time.Second))
			n, addr, err := resolver.ReadFrom(query)
			if err != nil {
				t.Fatal(err)
			}
			query = query[:n]
			resolver.WriteTo(testAnswer(query, dns.RcodeNameError, rrType), addr)
			resolver.WriteTo(testAnswer(query, 0, rrType), addr) // without a record
			other := uint16(dns.RRTypeA)
			if rrType == other {
				other = dns.RRTypeTXT
			}
			resolver.WriteTo(testAnswer(query, 0, other, []byte{10, 10, 34, 34}), addr)
			resolver.WriteTo(testAnswer(query, 0, dns.RRTypeA, []byte{10, 10, 34, 34}), addr)
			if rrType != dns.RRTypeA && rrType != dns.RRTypeAAAA { // their data is enough
				resolver.WriteTo(otherName(t, testAnswer(query, 0, rrType, data...)), addr)
			}
			expected := testAnswer(query, 0, rrType, data...)
			resolver.WriteTo(expected, addr)
			got := make(chan string, 1)
			go func() {
				buf := make([]byte, 4096)
				n, _, _ := conn.ReadFrom(buf)
				got <- string(buf[:n])
			}()
			select {
			case got := <-got:
				if got != string(expected) {
					t.Errorf("type %d: got %q, expected %q", rrType, got, expected)
				}
			case <-time.After(20 * time.Second):
				t.Errorf("type %d: the real answer is ignored", rrType)
			}
		}
	}

	// With this setting, the first answer counts.
	resolver := udpResolver(t, func(query []byte) []byte { return testAnswer(query, 0, dns.RRTypeTXT) })
	conn := mustConnect(t, Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: resolver.LocalAddr().String(), UDPTimeout: time.Minute, UDPAcceptErrors: true})
	mustWriteTo(t, conn, testQuery(t, 3, dns.RRTypeTXT))
	if id := readID(t, conn); id != 3 {
		t.Errorf("got answer %d", id)
	}
}

// otherName returns answer with records of another name.
func otherName(t *testing.T, answer []byte) []byte {
	t.Helper()
	resp, err := dns.MessageFromWireFormat(answer)
	if err != nil {
		t.Fatal(err)
	}
	for i := range resp.Answer {
		resp.Answer[i].Name = dns.Name{[]byte("block"), []byte("page"), []byte("example")}
	}
	if answer, err = resp.WireFormat(); err != nil {
		t.Fatal(err)
	}
	return answer
}

// A truncated answer has no record, but there will be no other one.
func TestCanBeAnswer(t *testing.T) {
	for _, rrType := range []uint16{dns.RRTypeTXT, dns.RRTypeA, dns.RRTypeCNAME, dns.RRTypeSRV, dns.RRTypeHTTPS, dns.RRTypePTR} {
		for flags, expected := range map[uint16]bool{0: false, 0x0200: true} {
			resp, err := dns.MessageFromWireFormat(testAnswer(testQuery(t, 1, rrType), flags, rrType))
			if err != nil {
				t.Fatal(err)
			}
			if got := canBeAnswer(&resp); got != expected {
				t.Errorf("type %d, flags %#x: got %v", rrType, flags, got)
			}
		}
	}
}

// openTunnel returns a Tunnel with a transport from open.
func openTunnel(t *testing.T, open func(context.Context) (net.PacketConn, error)) *Tunnel {
	t.Helper()
	server, err := NewTunnelServer("t.example.com", strings.Repeat("01", 32))
	if err != nil {
		t.Fatal(err)
	}
	tunnel, err := NewTunnel(Resolver{Open: open}, server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tunnel.Close() })
	return tunnel
}

// Connect gets the settings of the tunnel through the context of Open. A DoH resolver can
// tell the client to wait. That also counts for the next connection.
func TestConnectInOpen(t *testing.T) {
	srv := newDoHServer(t, "http", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	doh := Resolver{ResolverType: ResolverTypeDOH, ResolverAddr: srv.URL}
	tunnel := openTunnel(t, func(ctx context.Context) (net.PacketConn, error) {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		return doh.PacketConn(ctx)
	})
	tunnel.PacketQueueSize = 3
	connect := func() *HTTPPacketConn {
		t.Helper()
		if err := tunnel.InitiateResolverConnection(); err != nil {
			t.Fatal(err)
		}
		return tunnel.resolverConn.(*resolverConn).PacketConn.(*resolverConn).PacketConn.(*HTTPPacketConn)
	}
	conn := connect()
	queue := conn.OutgoingQueue(turbotunnel.DummyAddr{})
	if cap(queue) != 3 {
		t.Errorf("a queue for %d messages, expected 3", cap(queue))
	}
	conn.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
	eventually(t, "no pause", func() bool { left, _ := conn.limit.pause(); return left > 0 })
	conn = connect()
	conn.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
	queue = conn.OutgoingQueue(turbotunnel.DummyAddr{})
	eventually(t, "the message stays in the queue", func() bool { return len(queue) == 0 })
	tunnel.Close()
	requestsEnd(t, conn)
	if n := srv.requests.Load(); n != 1 {
		t.Errorf("%d requests during the pause", n-1)
	}

	// The TLS fingerprint is chosen only once for each resolver.
	doh = Resolver{ResolverType: ResolverTypeDOH, ResolverAddr: "https://127.0.0.1:9", Fingerprints: "Chrome,Firefox"}
	list := func() *fingerprintList {
		return connect().conns[0].client.Transport.(*utlsRoundTripper).hello.fingerprints
	}
	if first := list(); first == nil || list() != first {
		t.Error("another fingerprint is chosen when the tunnel connects again")
	}
	tunnel.Close()

	// Answers that Connect ignores count for the tunnel.
	resolver := udpResolver(t, func(query []byte) []byte { return testAnswer(query, dns.RcodeNameError, dns.RRTypeTXT) })
	udp := Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: resolver.LocalAddr().String()}
	tunnel = openTunnel(t, udp.PacketConn)
	if err := tunnel.InitiateResolverConnection(); err != nil {
		t.Fatal(err)
	}
	mustWriteTo(t, tunnel.resolverConn, testQuery(t, 1, dns.RRTypeTXT))
	eventually(t, "the answer is not counted", func() bool { return atomic.LoadUint64(&tunnel.forgedStats.NXDOMAIN) == 1 })
}

// In a tunnel, the connections of Connect know its domain and record type, so forged
// records of the right type do not count either. That also holds for a connection of
// NewUDPPacketConn, and after the program has opened another one with the context of Open.
func TestForgedAnswersInOpen(t *testing.T) {
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	payload, blockPage := []byte("\x00\x04real"), dns.Name{[]byte("block"), []byte("page"), []byte("example")}
	record := func(recordType string, domain dns.Name) (data []byte) {
		var err error
		switch recordType {
		case "https":
			if domain.String() == "t.example.com" {
				data = dns.EncodeRDataHTTPS(payload)
			} else { // one of a web server
				data = []byte("\x00\x01\x00\x00\x01\x00\x03\x02h2")
			}
		case "cname", "ptr":
			data, err = dns.EncodeRDataCNAME(payload, domain)
		case "ns":
			data, err = dns.EncodeRDataNS(payload, domain)
		case "mx":
			data, err = dns.EncodeRDataMX(payload, domain)
		case "srv":
			data, err = dns.EncodeRDataSRV(payload, domain)
		default:
			data = dns.EncodeRDataTXT(payload)
		}
		if err != nil {
			t.Error(err)
		}
		return data
	}
	ways := map[string]func(ctx context.Context, r Resolver, addr net.Addr) (net.PacketConn, error){
		"Connect": func(ctx context.Context, r Resolver, _ net.Addr) (net.PacketConn, error) { return r.PacketConn(ctx) },
		"Connect, several queries for a socket": func(ctx context.Context, r Resolver, _ net.Addr) (net.PacketConn, error) {
			r.UDPQueriesPerSocket = 10
			return r.PacketConn(ctx)
		},
		"NewUDPPacketConn": func(_ context.Context, _ Resolver, addr net.Addr) (net.PacketConn, error) {
			conn, _, err := NewUDPPacketConn(addr, nil, 1, time.Minute, true, 0, "")
			return conn, err
		},
	}
	for way, open := range ways {
		for _, recordType := range []string{"txt", "cname", "ns", "mx", "srv", "ptr", "https"} {
			t.Run(way+", "+recordType, func(t *testing.T) {
				rrType, err := dns.ParseRecordType(recordType)
				if err != nil {
					t.Fatal(err)
				}
				resolver, err := net.ListenPacket("udp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer resolver.Close()
				go func() {
					buf := make([]byte, 4096)
					for {
						n, addr, err := resolver.ReadFrom(buf)
						if err != nil {
							return
						}
						query, real := buf[:n], record(recordType, domain)
						resolver.WriteTo(testAnswer(query, 0, rrType, record(recordType, blockPage)), addr)
						resolver.WriteTo(otherName(t, testAnswer(query, 0, rrType, real)), addr)
						resolver.WriteTo(testAnswer(query, 0, rrType, real), addr)
					}
				}()
				r := Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: resolver.LocalAddr().String(), UDPWorkers: 1, UDPTimeout: time.Minute}
				var openCtx context.Context
				tunnel := openTunnel(t, func(ctx context.Context) (net.PacketConn, error) {
					openCtx = ctx
					return open(ctx, r, resolver.LocalAddr())
				})
				tunnel.TunnelServer.RecordType = recordType
				if err := errors.Join(tunnel.InitiateResolverConnection(), tunnel.InitiateDNSPacketConn(domain)); err != nil {
					t.Fatal(err)
				}
				if another, err := r.PacketConn(openCtx); err != nil {
					t.Error(err)
				} else {
					defer another.Close()
				}
				tunnel.dnsPacketConn.WriteTo([]byte("data"), tunnel.remoteAddr)
				got := make(chan string, 1)
				go func(conn *DNSPacketConn) {
					buf := make([]byte, 100)
					n, _, _ := conn.ReadFrom(buf)
					got <- string(buf[:n])
				}(tunnel.dnsPacketConn)
				select {
				case got := <-got:
					if got != "real" {
						t.Errorf("got %q", got)
					}
				case <-time.After(20 * time.Second):
					t.Error("the real answer is lost")
				}
			})
		}
	}
}

// valueConn is a transport of a type that cannot be compared.
type valueConn struct {
	net.PacketConn
	onClose func()
}

func (c valueConn) Close() error {
	c.onClose()
	return c.PacketConn.Close()
}

// A program may return any type from Open, also a struct instead of a pointer to one.
func TestOpenValue(t *testing.T) {
	var closed atomic.Int32
	tunnel := openTunnel(t, func(context.Context) (net.PacketConn, error) {
		return valueConn{newQueueConn(func([]byte, chan<- []byte) error { return nil }), func() { closed.Add(1) }}, nil
	})
	for range 2 {
		for range 2 {
			if err := errors.Join(tunnel.InitiateResolverConnection(), tunnel.InitiateDNSPacketConn(tunnel.TunnelServer.Addr),
				tunnel.InitiateDNSPacketConn(tunnel.TunnelServer.Addr), tunnel.InitiateKCPConn(0)); err != nil {
				t.Fatal(err)
			}
		}
		tunnel.Close()
	}
	if n := closed.Load(); n != 4 {
		t.Errorf("%d transports closed, expected 4", n)
	}
}

// The setting for full queues also reaches the connections of Connect.
func TestConnectQueueOverflow(t *testing.T) {
	for _, r := range []Resolver{
		{ResolverType: ResolverTypeUDP, ResolverAddr: "127.0.0.1:9", UDPWorkers: 1},
		{ResolverType: ResolverTypeDOH, ResolverAddr: "http://127.0.0.1:9"},
	} {
		r.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		tunnel := openTunnel(t, r.PacketConn)
		tunnel.PacketQueueSize = 1
		tunnel.QueueOverflowMode = turbotunnel.QueueOverflowBlock
		if err := tunnel.InitiateResolverConnection(); err != nil {
			t.Fatal(err)
		}
		conn := tunnel.resolverConn
		done := make(chan error, 1)
		go func() {
			var err error
			for range 100 {
				_, err = conn.WriteTo([]byte("query"), nil)
			}
			done <- err
		}()
		select {
		case <-done:
			t.Errorf("%s: WriteTo does not wait for a place in the queue", r.ResolverType)
		case <-time.After(100 * time.Millisecond):
			tunnel.Close()
			if err := <-done; err == nil {
				t.Errorf("%s: no error after Close", r.ResolverType)
			}
		}
	}
}

// queueConn is a transport of a program. Every message that is written to it goes to
// answer, and what that sends to answers is read.
type queueConn struct {
	answer  func(query []byte, answers chan<- []byte) error
	answers chan []byte
	closed  chan struct{} // a second Close panics
}

func newQueueConn(answer func([]byte, chan<- []byte) error) *queueConn {
	return &queueConn{answer, make(chan []byte, 1000), make(chan struct{})}
}

func (c *queueConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return len(p), c.answer(slices.Clone(p), c.answers)
}

func (c *queueConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-c.closed:
		return 0, nil, net.ErrClosed
	case answer, ok := <-c.answers:
		if !ok {
			return 0, nil, io.ErrUnexpectedEOF
		}
		return copy(p, answer), nil, nil
	}
}

func (c *queueConn) Close() error                   { close(c.closed); return nil }
func (*queueConn) LocalAddr() net.Addr              { return nil }
func (*queueConn) SetDeadline(time.Time) error      { return errors.New("deadlines are not supported") }
func (*queueConn) SetReadDeadline(time.Time) error  { return errors.New("deadlines are not supported") }
func (*queueConn) SetWriteDeadline(time.Time) error { return errors.New("deadlines are not supported") }

func (c *queueConn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

// Forged and empty answers are also ignored when the transport is one of the program.
func TestOpenForgedAnswers(t *testing.T) {
	conn := newQueueConn(func(query []byte, answers chan<- []byte) error {
		answers <- []byte("this is not DNS")
		answers <- testAnswer(query, dns.RcodeNameError, dns.RRTypeTXT)
		answers <- testAnswer(query, 0, dns.RRTypeTXT)
		answers <- testAnswer(query, 0, dns.RRTypeA, []byte{10, 10, 34, 34})
		answers <- txtAnswer(query)
		return nil
	})
	tunnel := openTunnel(t, func(context.Context) (net.PacketConn, error) { return conn, nil })
	if err := errors.Join(tunnel.InitiateResolverConnection(), tunnel.InitiateDNSPacketConn(tunnel.TunnelServer.Addr)); err != nil {
		t.Fatal(err)
	}
	dnsConn := tunnel.dnsPacketConn
	dnsConn.WriteTo([]byte("data"), tunnel.remoteAddr)
	got := make(chan string, 1)
	go func() {
		buf := make([]byte, 100)
		n, _, _ := dnsConn.ReadFrom(buf)
		got <- string(buf[:n])
	}()
	select {
	case got := <-got:
		if got != "real" {
			t.Errorf("got %q", got)
		}
	case <-time.After(20 * time.Second):
		t.Error("the real answer is lost")
	}
	tunnel.Close()
	if !conn.isClosed() {
		t.Error("the transport is still open")
	}
}

// The tunnel opens another transport when one fails, and after two sessions that do not
// begin. It closes each of them, once.
func TestOpenAgain(t *testing.T) {
	broken := errors.New("broken")
	for name, answer := range map[string]func([]byte, chan<- []byte) error{
		"silent": func([]byte, chan<- []byte) error { return nil },
		"no route": func([]byte, chan<- []byte) error {
			return &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("sendto", syscall.ENETUNREACH)}
		},
		"WriteTo fails": func([]byte, chan<- []byte) error { return broken },
	} {
		t.Run(name, func(t *testing.T) {
			var mu sync.Mutex
			var conns []*queueConn
			opened := make(chan struct{})
			tunnel := openTunnel(t, func(ctx context.Context) (net.PacketConn, error) {
				mu.Lock()
				defer mu.Unlock()
				switch len(conns) {
				case 0, 2:
					conns = append(conns, nil)
					return nil, broken // another try
				case 5:
					close(opened)
				}
				conns = append(conns, newQueueConn(answer))
				return conns[len(conns)-1], nil
			})
			tunnel.HandshakeTimeout = 20 * time.Millisecond
			tunnel.ReconnectMinDelay = time.Millisecond
			tunnel.ReconnectMaxDelay = 10 * time.Millisecond
			done := make(chan error, 1)
			go func() { done <- tunnel.ListenAndServe("127.0.0.1:0") }()
			mustWait(t, opened)
			tunnel.Close()
			mustEndWith(t, done, net.ErrClosed)
			for i, conn := range conns {
				if conn != nil && !conn.isClosed() {
					t.Errorf("transport %d is still open", i)
				}
			}
		})
	}

	// The errors are those of the program.
	for _, err := range []error{broken, nil} {
		tunnel := openTunnel(t, func(context.Context) (net.PacketConn, error) { return nil, err })
		if got := tunnel.InitiateResolverConnection(); got == nil || !errors.Is(got, err) && err != nil {
			t.Errorf("got %v instead of %v", got, err)
		}
	}
}

// When the client waits because a DoH resolver has asked for it, the error of the handshake
// says so, also with PacketConn in an Open, but not while it can send to another resolver.
func TestHandshakeDuringPauseInOpen(t *testing.T) {
	doh := func(path string) Resolver {
		return Resolver{ResolverType: ResolverTypeDOH, ResolverAddr: "http://127.0.0.1:9/" + path}
	}
	udp := Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: "127.0.0.1:9"}
	for name, test := range map[string]struct {
		resolvers []Resolver
		paused    []string
		reason    bool
	}{
		"one resolver, paused":           {[]Resolver{doh("a")}, []string{"a"}, true},
		"one resolver":                   {[]Resolver{doh("a")}, nil, false},
		"both paused":                    {[]Resolver{doh("a"), doh("b")}, []string{"a", "b"}, true},
		"one of two paused":              {[]Resolver{doh("a"), doh("b")}, []string{"a"}, false},
		"paused, and one for UDP":        {[]Resolver{doh("a"), udp}, []string{"a"}, false},
		"an earlier resolver, paused":    {[]Resolver{udp}, []string{"a"}, false},
		"a transport without PacketConn": {nil, []string{"a"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			tunnel := openTunnel(t, func(ctx context.Context) (net.PacketConn, error) {
				for _, r := range test.resolvers {
					conn, err := r.PacketConn(ctx)
					if err != nil {
						return nil, err
					}
					t.Cleanup(func() { conn.Close() })
				}
				return newQueueConn(func([]byte, chan<- []byte) error { return nil }), nil
			})
			tunnel.HandshakeTimeout = 10 * time.Millisecond
			for i, path := range test.paused {
				limit := tunnel.dohLimit(doh(path).ResolverAddr)
				limit.notBefore, limit.asked = time.Now().Add(time.Duration(i+1)*time.Hour), true
			}
			if err := errors.Join(tunnel.InitiateResolverConnection(), tunnel.InitiateDNSPacketConn(tunnel.TunnelServer.Addr), tunnel.InitiateKCPConn(0)); err != nil {
				t.Fatal(err)
			}
			err := tunnel.InitiateNoiseChannel()
			if err == nil || errors.Is(err, errPaused) != test.reason {
				t.Errorf("got %v", err)
			}
			if test.reason && !strings.Contains(err.Error(), "(1h0m0s left)") && !strings.Contains(err.Error(), "(59m") {
				t.Errorf("not the shortest pause: %v", err)
			}
		})
	}
}

// With Open, the settings for our own transports are not in use, so the log leaves them out.
func TestLogSettingsWithOpen(t *testing.T) {
	hooks := log.StandardLogger().ReplaceHooks(log.LevelHooks{})
	defer log.StandardLogger().ReplaceHooks(hooks)
	var logged string
	log.AddHook(hookFunc(func(message string) { logged = message }))
	openTunnel(t, nil).logSettings(logrusLogger.Infof)
	if !strings.Contains(logged, "Fingerprints=") { // the default
		t.Errorf("without Open: %s", logged)
	}
	openTunnel(t, func(context.Context) (net.PacketConn, error) { return nil, nil }).logSettings(logrusLogger.Infof)
	if !strings.Contains(logged, "RecordType=") || strings.Contains(logged, "Fingerprints") || strings.Contains(logged, "UDP") {
		t.Errorf("with Open: %s", logged)
	}
}

// Close ends a call of Open, and closes what that still returns.
func TestCloseDuringOpen(t *testing.T) {
	for name, start := range map[string]func(*Tunnel) error{
		"InitiateResolverConnection": (*Tunnel).InitiateResolverConnection,
		"ListenAndServe":             func(tunnel *Tunnel) error { return tunnel.ListenAndServe("127.0.0.1:0") },
	} {
		t.Run(name, func(t *testing.T) {
			opening := make(chan struct{})
			conn := newQueueConn(func([]byte, chan<- []byte) error { return nil })
			tunnel := openTunnel(t, func(ctx context.Context) (net.PacketConn, error) {
				close(opening)
				<-ctx.Done()
				return conn, nil
			})
			done := make(chan error, 1)
			go func() { done <- start(tunnel) }()
			mustWait(t, opening)
			tunnel.Close()
			mustEndWith(t, done, net.ErrClosed)
			if !conn.isClosed() {
				t.Error("the transport is still open")
			}
		})
	}
}
