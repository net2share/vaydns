package client

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
	utls "github.com/refraction-networking/utls"
	log "github.com/sirupsen/logrus"
	"golang.org/x/net/http2"
)

// dohServer is a DoH resolver for tests. It counts connections and requests.
type dohServer struct {
	*httptest.Server
	opened, closed           atomic.Int32
	requests, underWay, most atomic.Int32 // most is the highest value of underWay
	mostOnOne                atomic.Int32 // the same for a single connection

	// Requests wait until so many have been under way at the same time.
	expected atomic.Int32
}

// newDoHServer starts a dohServer. proto is "http", or "HTTP/1.1" or "HTTP/2"
// for a server with TLS. With "not HTTP/2", the server offers HTTP/2, but the client
// must not use it.
func newDoHServer(t *testing.T, proto string, handler http.HandlerFunc) *dohServer {
	s := new(dohServer)
	var onOne sync.Map // *atomic.Int32 for the address of each client connection
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (r.ProtoMajor == 2) != (proto == "HTTP/2") {
			t.Errorf("got a request over %s, expected %s", r.Proto, proto)
		}
		n := s.underWay.Add(1)
		defer s.underWay.Add(-1)
		s.requests.Add(1)
		for most := s.most.Load(); n > most && !s.most.CompareAndSwap(most, n); most = s.most.Load() {
		}
		v, _ := onOne.LoadOrStore(r.RemoteAddr, new(atomic.Int32))
		n = v.(*atomic.Int32).Add(1)
		defer v.(*atomic.Int32).Add(-1)
		for most := s.mostOnOne.Load(); n > most && !s.mostOnOne.CompareAndSwap(most, n); most = s.mostOnOne.Load() {
		}
		for start := time.Now(); s.most.Load() < s.expected.Load(); time.Sleep(time.Millisecond) {
			if time.Since(start) > 10*time.Second {
				t.Errorf("only %d requests at the same time, expected %d", s.most.Load(), s.expected.Load())
				s.expected.Store(0)
			}
		}
		handler(w, r)
	}))
	s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			s.opened.Add(1)
		case http.StateClosed:
			s.closed.Add(1)
		}
	}
	if proto == "http" {
		s.Start()
	} else {
		s.EnableHTTP2 = proto != "HTTP/1.1"
		// A randomized hello can end up with a suite that HTTP/2 forbids. The
		// server of Go would end such a connection, and the test would fail by chance.
		s.Config.HTTP2 = &http.HTTP2Config{PermitProhibitedCipherSuites: true}
		s.StartTLS()
	}
	t.Cleanup(s.Close)
	return s
}

// connections are the ways to reach a DoH resolver.
var connections = []struct {
	proto       string
	fingerprint *utls.ClientHelloID
}{
	{"http", nil},
	{"HTTP/1.1", nil},
	{"HTTP/2", nil},
	{"http", &utls.HelloFirefox_120},
	{"HTTP/1.1", &utls.HelloFirefox_120},
	{"HTTP/2", &utls.HelloFirefox_120},
}

// dohTunnel returns a Tunnel that uses the resolver at url, without a session. If
// fingerprint is nil, it uses the TLS of Go.
func dohTunnel(t *testing.T, url string, fingerprint *utls.ClientHelloID) *Tunnel {
	t.Helper()
	resolver, err := NewResolver(ResolverTypeDOH, url)
	if err != nil {
		t.Fatal(err)
	}
	resolver.UTLSClientHelloID = fingerprint
	if fingerprint == nil {
		resolver.Fingerprints = "none"
	}
	server, err := NewTunnelServer("t.example.com", strings.Repeat("01", 32))
	if err != nil {
		t.Fatal(err)
	}
	tunnel, err := NewTunnel(resolver, server)
	if err != nil {
		t.Fatal(err)
	}
	return tunnel
}

// connect connects tunnel to its resolver, and accepts every certificate.
func connect(t *testing.T, tunnel *Tunnel) *HTTPPacketConn {
	t.Helper()
	if err := tunnel.InitiateResolverConnection(); err != nil {
		t.Fatal(err)
	}
	conn := tunnel.resolverConn.(*HTTPPacketConn)
	var acceptAll func(rt http.RoundTripper) http.RoundTripper
	acceptAll = func(rt http.RoundTripper) http.RoundTripper {
		switch rt := rt.(type) {
		case *http.Transport:
			if rt.TLSClientConfig == nil {
				rt.TLSClientConfig = new(tls.Config)
			}
			rt.TLSClientConfig.InsecureSkipVerify = true
		case *utlsRoundTripper:
			rt.config = &utls.Config{InsecureSkipVerify: true}
			acceptAll(rt.plain)
		}
		return rt
	}
	for _, c := range conn.conns {
		acceptAll(c.client.Transport)
	}
	if newTransport := conn.newTransport; newTransport != nil {
		conn.newTransport = func() http.RoundTripper { return acceptAll(newTransport()) }
	}
	return conn
}

// openAll sends messages until all connections work.
func openAll(t *testing.T, conn *HTTPPacketConn) {
	t.Helper()
	exchange(t, conn, 1) // with several at first, net/http would open a connection for each
	eventually(t, "not all connections are open", func() bool {
		conn.connsLock.Lock()
		defer conn.connsLock.Unlock()
		for _, c := range conn.conns {
			if !c.works(time.Now()) {
				conn.connsLock.Unlock()
				exchange(t, conn, numDoHConns*(requestsPerConn+2)) // more than some of them take
				conn.connsLock.Lock()
				return false
			}
		}
		return true
	})
}

// exchange sends n messages at once and reads n answers.
func exchange(t *testing.T, conn net.PacketConn, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := conn.WriteTo([]byte("query"), turbotunnel.DummyAddr{}); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	go func() {
		var buf [100]byte
		for i := 0; i < n; i++ {
			if _, _, err := conn.ReadFrom(buf[:]); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("no answer to some of %d messages", n)
	}
}

func answer(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/dns-message")
	w.Write([]byte{0, 0, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0}) // NOERROR
}

// slowAnswer gives the client time to send other requests at the same time.
func slowAnswer(w http.ResponseWriter, _ *http.Request) {
	time.Sleep(20 * time.Millisecond)
	answer(w)
}

// eventually waits until condition is true. what describes the opposite.
func eventually(t *testing.T, what string, condition func() bool) {
	t.Helper()
	for start := time.Now(); !condition(); time.Sleep(time.Millisecond) {
		if time.Since(start) > 20*time.Second {
			t.Fatal(what)
		}
	}
}

// noneUnderWay waits until all requests have ended.
func noneUnderWay(t *testing.T, conn *HTTPPacketConn) {
	t.Helper()
	eventually(t, "a request is still under way", func() bool {
		conn.connsLock.Lock()
		defer conn.connsLock.Unlock()
		return !slices.ContainsFunc(conn.conns, func(c *dohConn) bool { return c.underWay > 0 })
	})
}

// requestsEnd waits until sendLoop and all requests of conn have ended.
func requestsEnd(t *testing.T, conn *HTTPPacketConn) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		conn.running.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("some requests have not ended")
	}
}

// net/http has to find its HTTP/2 connection again if the brackets are missing.
func TestDoHIPv6WithoutBrackets(t *testing.T) {
	for _, fingerprint := range []*utls.ClientHelloID{nil, &utls.HelloFirefox_120} {
		t.Run(fmt.Sprintf("fingerprint %v", fingerprint != nil), func(t *testing.T) {
			ln, err := net.Listen("tcp", "[::1]:0")
			if err != nil {
				t.Skip(err)
			}
			accepted := &silentListener{Listener: ln, silent: func(int) bool { return false }}
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 2 {
					t.Errorf("got a request over %s", r.Proto)
				}
				answer(w)
			}))
			srv.Listener.Close()
			srv.Listener = accepted
			srv.EnableHTTP2 = true
			srv.StartTLS()
			defer srv.Close()

			port := ln.Addr().(*net.TCPAddr).Port
			tunnel := dohTunnel(t, fmt.Sprintf("https://::1:%d/dns-query", port), fingerprint)
			defer tunnel.Close()
			conn := connect(t, tunnel)
			for range 5 {
				exchange(t, conn, 1)
			}
			if n := accepted.accepted(); n != 1 {
				t.Errorf("%d connections for one request at a time", n)
			}
		})
	}
}

func TestBracketIPv6(t *testing.T) {
	for _, test := range [][2]string{
		{"https://2001:db8::1:443/dns-query", "https://[2001:db8::1]:443/dns-query"},
		{"https://user:secret@::1:8443/a%2Fb?c=d", "https://user:secret@[::1]:8443/a%2Fb?c=d"},
		{"https://[2001:db8::1]:443/dns-query", ""},
		{"https://[2001:db8::1]/dns-query", ""},
		{"https://resolver.example:443/dns-query", ""},
		{"https://192.0.2.1/dns-query", ""},
		{"http://:8080/", ""},
		{"http://::/dns-query", ""},
		{"https://2001:db8::1/dns-query", ""}, // no port, and refused by checkAddr
		{"other:resolver", ""},
		{"other://foo:bar:80/x", ""},
		{"%", ""},
	} {
		expected := test[1]
		if expected == "" {
			expected = test[0] // unchanged
		}
		if got := bracketIPv6(test[0]); got != expected {
			t.Errorf("%s: got %s, expected %s", test[0], got, expected)
		}
	}
}

func TestDoHParallelRequests(t *testing.T) {
	for _, test := range connections {
		t.Run(fmt.Sprintf("%s, fingerprint %v", test.proto, test.fingerprint != nil), func(t *testing.T) {
			srv := newDoHServer(t, test.proto, slowAnswer)
			tunnel := dohTunnel(t, srv.URL, test.fingerprint)
			defer tunnel.Close()
			conn := connect(t, tunnel)
			for i := 0; i < 10; i++ {
				exchange(t, conn, 1)
			}
			if opened := srv.opened.Load(); opened != 1 {
				t.Errorf("%d connections for one request at a time", opened)
			}
			expected := int32(8)
			if test.proto == "HTTP/2" {
				openAll(t, conn)
				expected = 32
			}
			srv.expected.Store(expected)
			exchange(t, conn, 100)
			if most := srv.most.Load(); most > expected {
				t.Errorf("%d requests at the same time, expected %d", most, expected)
			}
			if test.proto == "HTTP/2" {
				if opened, most := srv.opened.Load(), srv.mostOnOne.Load(); opened != 4 || most != 8 {
					t.Errorf("%d connections with %d requests at the same time, expected 4 with 8", opened, most)
				}
			}
			tunnel.transport.close()
			eventually(t, "a connection is still open", func() bool { return srv.closed.Load() == srv.opened.Load() })
		})
	}
}

// connState is the state of a dohConn for a test.
type connState struct {
	underWay         int
	answered, failed time.Duration // how long ago, or 0 for never
	silent           time.Duration // how long the oldest request has been under way, or 0
}

// connsInState returns an HTTPPacketConn with connections in the given states.
func connsInState(conns [4]connState, http2, refused bool) *HTTPPacketConn {
	c := newHTTPPacketConn([]http.RoundTripper{new(http.Transport)}, new(dohLimit), 4, 8, 1, turbotunnel.QueueOverflowDrop)
	c.newTransport = func() http.RoundTripper { return new(http.Transport) }
	c.http2 = http2
	if refused {
		c.limit.refused(time.Now())
	}
	ago := func(d time.Duration) time.Time {
		if d == 0 {
			return time.Time{}
		}
		return time.Now().Add(-d)
	}
	for i, state := range conns {
		conn := c.conns[i]
		conn.underWay, conn.last, conn.failed = state.underWay, ago(state.answered), ago(state.failed)
		if http2 {
			conn.answered = conn.last
		}
		if state.silent != 0 {
			conn.sent = []time.Time{ago(state.silent)}
		}
		if conn.last.After(c.waiting) {
			c.waiting = conn.last // there was always something to send
		}
	}
	return c
}

// next must prefer the first connection when there is little to do, distribute many
// requests, and use connections that may not work for one request at a time only.
func TestDoHNext(t *testing.T) {
	const none, s = -1, time.Second
	type state = connState
	good := func(underWay int) state { return state{underWay, time.Second, 0, 0} }
	old := state{0, workingTime + time.Second, 0, 0}
	for _, test := range []struct {
		name    string
		conns   [4]state
		http1   bool
		refused bool
		next    int
		opens   bool
	}{
		{"start", [4]state{}, true, false, 0, false},
		{"HTTP/1.1", [4]state{{underWay: 7}}, true, false, 0, false},
		{"HTTP/1.1, busy", [4]state{{underWay: 8}}, true, false, none, false},
		{"one works", [4]state{good(7)}, false, false, 0, false},
		{"one is busy", [4]state{good(8)}, false, false, 1, true},
		{"another is being opened", [4]state{good(8), {underWay: 1}}, false, false, 2, true},
		{"all are being opened", [4]state{good(8), {underWay: 1}, {underWay: 1}, {underWay: 1}}, false, false, none, false},
		{"one could not be opened", [4]state{good(8), {0, 0, time.Second, 0}}, false, false, 2, true},
		{"one could not be opened long ago", [4]state{good(8), {0, 0, retryConnTime, 0}}, false, false, 1, true},
		{"idle", [4]state{good(0), good(0), good(0), good(0)}, false, false, 0, false},
		{"not busy for some time", [4]state{good(7), good(0), good(0), good(0)}, false, false, 0, false},
		{"not busy for some time, the first one was closed", [4]state{{}, good(7), good(0), good(0)}, false, false, 1, false},
		{"busy again", [4]state{good(8), good(1), good(0), good(0)}, false, false, 2, false},
		{"fewest requests", [4]state{good(3), good(3), good(2), good(2)}, false, false, 2, false},
		{"all are busy", [4]state{good(8), good(8), good(8), good(8)}, false, false, none, false},
		{"others not used for some time", [4]state{good(3), old, old, old}, false, false, 0, false},
		{"others not used for some time, busy", [4]state{good(8), old, old, old}, false, false, 1, true},
		{"the first one is dead", [4]state{{8, workingTime, 0, 0}, good(5), good(4), good(8)}, false, false, 2, false},
		{"the first one was closed", [4]state{{}, good(5), good(4), good(8)}, false, false, 2, false},
		{"the first one was closed, busy", [4]state{{}, good(8), good(8), good(8)}, false, false, 0, true},
		{"none used for some time", [4]state{old, old, old, old}, false, false, 0, false},
		{"none works", [4]state{{underWay: 8}, old, old, old}, false, false, 1, true},
		{"refused", [4]state{good(3), good(0), good(0), good(0)}, false, true, 0, false},
		{"refused, busy", [4]state{good(8), good(0), old, old}, false, true, none, false},
		{"refused, the first one was closed", [4]state{{}, good(1), good(0), good(0)}, false, true, 1, false},
		{"refused, none works", [4]state{{underWay: 7}, old, old, old}, false, true, 0, false},
		{"refused, none works, busy", [4]state{{underWay: 8}, old, old, old}, false, true, none, false},
		{"one request is old, HTTP/1.1", [4]state{{8, s, 0, 12 * s}}, true, false, 0, false},
		{"one request is old, HTTP/1.1, refused", [4]state{{8, s, 0, 12 * s}}, true, true, 0, false},
		{"one request is old, but not enough, HTTP/1.1", [4]state{{8, s, 0, 10 * s}}, true, false, none, false},
		{"one request is old because of a pause, HTTP/1.1", [4]state{{8, s, 0, 12 * s}}, true, false, none, false},
		{"none answers, HTTP/1.1", [4]state{{8, 12 * s, 0, 12 * s}}, true, false, none, false},
		{"the requests are old and none was sent since then, HTTP/2", [4]state{{8, 25 * s, 0, 12 * s}, old, old, old}, false, false, 1, true},
	} {
		c := connsInState(test.conns, !test.http1, test.refused)
		if strings.Contains(test.name, "because of a pause") {
			c.limit.notBefore = time.Now().Add(-10 * s)
		}
		if strings.Contains(test.name, "none was sent") {
			c.waiting = time.Time{}
		}
		c.busy = time.Now().Add(-workingTime + time.Second)
		if strings.HasPrefix(test.name, "not busy") || test.name == "busy again" {
			c.busy = time.Now().Add(-workingTime)
		}
		conn, opens := c.next()
		if next := slices.Index(c.conns, conn); next != test.next || opens != test.opens {
			t.Errorf("%s: connection %d, opens %v; expected %d, %v", test.name, next, opens, test.next, test.opens)
		} else if conn != nil && conn.underWay != test.conns[next].underWay+1 {
			t.Errorf("%s: the request is not counted", test.name)
		}
		c.Close()
	}
}

// If there is no room, a domain gets a place of its own, on the connection with the latest answer.
func TestDoHOwnPlace(t *testing.T) {
	const none, s = -1, time.Second
	all := [4]connState{{8, 3 * s, 0, 0}, {8, 2 * s, 0, 0}, {20, s, 0, 0}, {8, 12 * s, 0, 12 * s}}
	for _, test := range []struct {
		name     string
		conns    [4]connState
		refused  bool
		underWay int // for the domain
		place    int
	}{
		{"the others have all places", all, false, 0, 2},
		{"less than all", all, false, 31, 2},
		{"as many as all", all, false, 32, none},
		{"only two connections work", [4]connState{{8, s, 0, 0}, {8, 2 * s, 0, 0}, {underWay: 1}, {underWay: 1}}, false, 15, 0},
		{"as many as they have", [4]connState{{8, s, 0, 0}, {8, 2 * s, 0, 0}, {underWay: 1}, {underWay: 1}}, false, 16, none},
		{"no answer yet", [4]connState{{underWay: 8}}, false, 7, 0},
		{"no answer yet, as many as the first one has", [4]connState{{underWay: 8}}, false, 8, none},
		{"refused", all, true, 7, 0},
		{"refused, as many as one has", all, true, 8, none},
	} {
		c := connsInState(test.conns, true, test.refused)
		c.waiting = time.Time{}
		c.openLane(domainAddr{domain: "a.example"})
		c.lanes[1].underWay[c.conns[0]] = test.underWay
		c.lanes[1].underWay[new(dohConn)] = 100 // on one that has died
		conn := c.ownPlace(c.lanes[1])
		if place := slices.Index(c.conns, conn); place != test.place {
			t.Errorf("%s: connection %d, expected %d", test.name, place, test.place)
		} else if conn != nil && (conn.underWay != test.conns[place].underWay+1 || c.waiting.IsZero()) {
			t.Errorf("%s: the request is not counted", test.name)
		}
		c.limit.refusing, c.limit.tried = true, time.Now()
		delete(c.lanes[1].underWay, c.conns[0])
		if c.ownPlace(c.lanes[1]) != nil {
			t.Errorf("%s: another request after a pause does not wait", test.name)
		}
		c.Close()
	}
}

// When a connection seems to have died, and the others are not enough, the client must try
// another one in its place, but not again and again.
func TestDoHProbeOne(t *testing.T) {
	const none, s = -1, time.Second
	type state = connState
	good := func(underWay int) state { return state{underWay, time.Second, 0, 0} }
	silent := func(d time.Duration) state { return state{8, d, 0, d} }
	for _, test := range []struct {
		name    string
		conns   [4]state
		http1   bool
		refused bool
		instead int
	}{
		{"one is silent", [4]state{good(8), silent(12 * s), good(8), good(8)}, false, false, 1},
		{"two are silent", [4]state{good(8), good(8), silent(12 * s), silent(12 * s)}, false, false, 2},
		{"not for long", [4]state{silent(10 * s), good(8), good(8), good(8)}, false, false, none},
		{"because of a pause", [4]state{silent(12 * s), good(8), good(8), good(8)}, false, false, none},
		{"not used for long before", [4]state{{8, 12 * s, 0, s}, good(8), good(8), good(8)}, false, false, none},
		{"it goes on with others", [4]state{{8, s, 0, 12 * s}, good(8), good(8), good(8)}, false, false, none},
		{"not busy", [4]state{{1, 25 * s, 0, 12 * s}, good(8), good(8), good(8)}, false, false, none},
		{"another attempt before", [4]state{{8, 12 * s, s, 12 * s}, good(8), good(8), good(8)}, false, false, none},
		{"refused", [4]state{silent(12 * s), good(8), good(8), good(8)}, false, true, none},
		{"HTTP/1.1, the last request has failed", [4]state{{8, 2 * s, 0, s}}, true, false, none},
		{"all are silent", [4]state{silent(5 * s), silent(12 * s), silent(12 * s), silent(12 * s)}, false, false, none},
		{"one has died", [4]state{good(8), {4, 6 * s, 0, 5 * s}, good(8), good(8)}, false, false, 1},
		{"one has died, but has no requests", [4]state{good(8), {0, 6 * s, 0, 0}, good(8), good(8)}, false, false, none},
	} {
		c := connsInState(test.conns, !test.http1, test.refused)
		if strings.Contains(test.name, "because of a pause") {
			c.limit.notBefore = time.Now().Add(-10 * s)
		}
		c.conns[0].broken = strings.HasSuffix(test.name, "has failed")
		c.conns[1].broken = strings.HasPrefix(test.name, "one has died")
		if conn := c.probe(c.lanes[0], true); conn != nil {
			t.Errorf("%s: an attempt although a connection has room", test.name)
		}
		instead := none
		if conn := c.probe(c.lanes[0], false); conn != nil {
			instead = slices.Index(c.conns, conn.instead)
		}
		if instead != test.instead {
			t.Errorf("%s: an attempt instead of connection %d, expected %d", test.name, instead, test.instead)
		}
		c.Close()
	}
}

// The client must try a new connection when there is no answer for some time, but not too
// often, and not because of a pause.
func TestDoHProbe(t *testing.T) {
	const s = time.Second
	for _, test := range []struct {
		name     string
		silence  time.Duration // on conns, or 0 for none
		patience time.Duration
		probed   time.Duration // when the last attempt began, or 0 for never
		probing  bool          // whether it is still under way
		pause    time.Duration // when the last pause ended, or 0 without one
		sent     bool
		refusing bool
		program  bool
		probe    bool
		next     time.Duration // the patience after that
	}{
		{"nothing sent", 0, 4 * s, 0, false, 0, true, false, false, false, 4 * s},
		{"not for long", 3 * s, 4 * s, 0, false, 0, true, false, false, false, 4 * s},
		{"no answer", 5 * s, 4 * s, 0, false, 0, true, false, false, true, 8 * s},
		{"no connection for the request", 5 * s, 4 * s, 0, false, 0, false, false, false, true, 8 * s},
		{"slow answers before", 5 * s, 6 * s, 0, false, 0, true, false, false, false, 6 * s},
		{"very slow answers before", 12 * s, 11 * s, 0, false, 0, true, false, false, true, 11 * s},
		{"an attempt under way", 11 * s, 8 * s, 7 * s, true, 0, true, false, false, false, 8 * s},
		{"an attempt under way for long", 13 * s, 8 * s, 9 * s, true, 0, true, false, false, true, 11 * s},
		{"an attempt just failed", 5 * s, 8 * s, s / 2, false, 0, true, false, false, false, 8 * s},
		{"an attempt failed", 6 * s, 8 * s, 3 * s / 2, false, 0, true, false, false, true, 11 * s},
		{"an attempt long ago", 3 * s, 4 * s, 60 * s, false, 0, true, false, false, false, 4 * s},
		{"after a pause", 20 * s, 4 * s, 0, false, 3 * s, true, false, false, false, 4 * s},
		{"after a pause and an attempt", 20 * s, 8 * s, 18 * s, false, s / 2, true, false, false, false, 8 * s},
		{"no answer after a pause", 20 * s, 4 * s, 0, false, 5 * s, true, false, false, true, 8 * s},
		{"another request is the first one after a pause", 20 * s, 4 * s, 0, false, 5 * s, false, true, false, false, 4 * s},
		{"transport of the program", 20 * s, 4 * s, 0, false, 0, true, false, true, false, 4 * s},
	} {
		now := time.Now()
		ago := func(d time.Duration) time.Time {
			if d == 0 {
				return time.Time{}
			}
			return now.Add(-d)
		}
		limit := &dohLimit{refusing: test.refusing, tried: now.Add(time.Hour), notBefore: ago(test.pause)}
		c := newHTTPPacketConn([]http.RoundTripper{new(http.Transport)}, limit, 4, 8, 1, turbotunnel.QueueOverflowDrop)
		if !test.program {
			c.newTransport = func() http.RoundTripper { return new(http.Transport) }
		}
		c.waiting, c.patience, c.probed = ago(test.silence), test.patience, ago(test.probed)
		if test.probing {
			c.probing = new(dohConn)
			c.lanes[0].probing = c.probing
		}
		conn := c.probe(c.lanes[0], test.sent)
		if (conn != nil) != test.probe || c.patience != test.next || conn != nil && (c.probing != conn || conn.instead != nil || slices.Contains(c.conns, conn)) {
			t.Errorf("%s: an attempt %v, then a patience of %v; expected %v, %v", test.name, conn != nil, c.patience, test.probe, test.next)
		}
		if attempt := c.probing; attempt != nil { // one request for each domain
			other := new(dohLane)
			if c.probe(other, true) != attempt || c.probe(other, true) != nil {
				t.Errorf("%s: the attempt does not get one request of another domain", test.name)
			}
		}
		c.Close()
	}
}

// The client waits twice as long for an answer as the last one took, within limits.
func TestDoHPatience(t *testing.T) {
	for _, test := range []struct{ took, expected time.Duration }{
		{0, 4 * time.Second},
		{time.Second, 4 * time.Second},
		{3 * time.Second, 6 * time.Second},
		{8 * time.Second, 11 * time.Second},
	} {
		c := newHTTPPacketConn([]http.RoundTripper{new(http.Transport)}, new(dohLimit), 1, 8, 1, turbotunnel.QueueOverflowDrop)
		c.answered(c.conns[0], time.Now().Add(-test.took))
		if c.patience.Round(time.Second) != test.expected {
			t.Errorf("%v after an answer that took %v, expected %v", c.patience, test.took, test.expected)
		}
		c.Close()
	}
}

// A new connection takes the place of what has died, unless that has had an answer first.
func TestDoHTakeOver(t *testing.T) {
	const none = -1
	for _, test := range []struct {
		name     string
		instead  int // which one the new connection is to replace, or none for an attempt of probe
		answered int // which one has had an answer since then, or none
		place    int
	}{
		{"all have died", none, none, 0},
		{"one still works", none, 2, none},
		{"one has died", 2, 1, 2},
		{"it was only slow", 2, 2, none},
	} {
		c := newHTTPPacketConn([]http.RoundTripper{new(http.Transport)}, new(dohLimit), 4, 8, 1, turbotunnel.QueueOverflowDrop)
		start := time.Now().Add(-time.Second)
		for i, conn := range c.conns {
			conn.answered = start.Add(-5 * time.Second)
			conn.last, conn.failed = conn.answered, conn.answered
			if i == test.answered {
				conn.answered = start.Add(time.Second / 2)
				conn.last = conn.answered
			}
		}
		conn := &dohConn{client: c.conns[0].client}
		if test.instead != none {
			conn.instead = c.conns[test.instead]
		}
		c.answered(conn, start)
		if place := slices.Index(c.conns, conn); place != test.place {
			t.Errorf("%s: the new one takes the place %d, expected %d", test.name, place, test.place)
		}
		for i, other := range c.conns {
			died := test.place == 0 && i > 0
			if other != conn && (other.broken != died || other.works(time.Now()) == died || other.failed.IsZero() != died) {
				t.Errorf("%s: connection %d is broken: %v, works: %v, could not be opened: %v", test.name, i, other.broken, other.works(time.Now()), !other.failed.IsZero())
			}
		}
		c.Close()
	}
}

// proxy forwards connections to a dohServer.
type proxy struct {
	net.Listener
	conns  chan net.Conn // one value for each connection of the client
	frozen atomic.Int32  // the number of the connection that gets no answers from now on, or 0
}

// newProxy starts a proxy that forwards the first connections, and leaves the others
// without an answer.
func newProxy(t *testing.T, srv *dohServer, forwarded int) *proxy {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{Listener: ln, conns: make(chan net.Conn, 100)}
	t.Cleanup(func() {
		ln.Close()
		for len(p.conns) > 0 {
			(<-p.conns).Close()
		}
	})
	go func() {
		for n := int32(1); ; n++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			p.conns <- conn
			if int(n) > forwarded {
				continue
			}
			to, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Error(err)
				return
			}
			go func() {
				io.Copy(to, conn)
				to.Close()
			}()
			go func() {
				buf := make([]byte, 10000)
				for {
					k, err := to.Read(buf)
					if err != nil {
						conn.Close()
						return
					}
					if p.frozen.Load() != n {
						conn.Write(buf[:k])
					}
				}
			}()
		}
	}()
	return p
}

// Some resolvers may not allow several connections. Then the client must not lose
// more than one message for each of them, and not try them again at once.
func TestDoHSingleConnection(t *testing.T) {
	for _, fingerprint := range []*utls.ClientHelloID{nil, &utls.HelloFirefox_120} {
		srv := newDoHServer(t, "HTTP/2", slowAnswer)
		p := newProxy(t, srv, 1)
		tunnel := dohTunnel(t, "https://"+p.Addr().String(), fingerprint)
		conn := connect(t, tunnel)
		for _, c := range conn.conns[1:] {
			c.client.Timeout = 500 * time.Millisecond
		}
		exchange(t, conn, 1)
		for i := 0; i < 100; i++ {
			conn.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
		}
		eventually(t, "more than 3 messages were lost", func() bool { return srv.requests.Load() >= 98 })
		noneUnderWay(t, conn)
		exchange(t, conn, 97) // the answers to the first ones
		exchange(t, conn, 100)
		if n := len(p.conns); n != 4 {
			t.Errorf("%d connections", n)
		}
		tunnel.Close()
	}
}

// When a connection dies without a reset, the client must not lose more messages
// than were under way on it, replace it, and close it later.
func TestDoHDeadConnection(t *testing.T) {
	for _, fingerprint := range []*utls.ClientHelloID{nil, &utls.HelloFirefox_120} {
		for _, dead := range []int32{1, 3} {
			t.Run(fmt.Sprintf("connection %d, fingerprint %v", dead, fingerprint != nil), func(t *testing.T) {
				t.Parallel()
				srv := newDoHServer(t, "HTTP/2", slowAnswer)
				p := newProxy(t, srv, 100)
				tunnel := dohTunnel(t, "https://"+p.Addr().String(), fingerprint)
				conn := connect(t, tunnel)
				conn.oldConnTime = 2 * time.Second // nothing is replaced yet
				for _, c := range conn.conns {
					c.client.Timeout = 2 * time.Second
				}
				openAll(t, conn)
				p.frozen.Store(dead)
				for i := 0; i < 100; i++ {
					conn.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
				}
				var buf [100]byte
				for i := 0; i < 92; i++ {
					conn.ReadFrom(buf[:]) // blocks if more are lost
				}
				eventually(t, "the connection is not replaced", func() bool {
					for i := 0; i < 40; i++ {
						conn.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
					}
					time.Sleep(50 * time.Millisecond)
					conn.connsLock.Lock()
					defer conn.connsLock.Unlock()
					return srv.opened.Load() == 5 && conn.conns[dead-1].works(time.Now()) && !conn.conns[dead-1].broken
				})
				eventually(t, "the old connection is still open", func() bool { return srv.closed.Load() == 1 })
				if timeout := conn.conns[dead-1].client.Timeout; timeout != 2*time.Second {
					t.Errorf("the time limit for requests is %v now", timeout)
				}
				tunnel.Close()
				eventually(t, "a connection is still open", func() bool { return srv.closed.Load() == 5 })
			})
		}
	}
}

// dyingConn stands for a connection that answers one request and then nothing.
type dyingConn struct{ requests int }

func (c *dyingConn) RoundTrip(req *http.Request) (*http.Response, error) {
	if c.requests++; c.requests > 1 {
		<-req.Context().Done()
		return nil, req.Context().Err()
	}
	w := httptest.NewRecorder()
	answer(w)
	return w.Result(), nil
}

// It is replaced even if the request that gets no answer has begun at the time of the last
// answer. That is common with the coarse clock of Windows.
func TestDoHDeadConnectionAfterAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // the clock stands still until all goroutines wait
		conn := newHTTPPacketConn([]http.RoundTripper{new(dyingConn)}, &dohLimit{urlString: "http://192.0.2.1/"}, 1, 1, 10, turbotunnel.QueueOverflowDrop)
		timeout, replaced := conn.conns[0].client.Timeout, false
		conn.newTransport = func() http.RoundTripper { replaced = true; return new(dyingConn) }
		for range 3 { // the second one gets no answer
			conn.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
		}
		time.Sleep(timeout + time.Second)
		synctest.Wait()
		if !replaced {
			t.Error("the dead connection is used again")
		}
		conn.Close()
		time.Sleep(2 * timeout) // until all goroutines have ended
	})
}

// A connection stays when the resolver resets or ignores a single request, but goes on
// with others.
func TestDoHSingleRequestFails(t *testing.T) {
	for _, fingerprint := range []*utls.ClientHelloID{nil, &utls.HelloFirefox_120} {
		var failed atomic.Int32
		srv := newDoHServer(t, "HTTP/2", func(w http.ResponseWriter, r *http.Request) {
			switch body, _ := io.ReadAll(r.Body); string(body) {
			case "reset":
				failed.Add(1)
				panic(http.ErrAbortHandler)
			case "ignored":
				defer failed.Add(1)
				<-r.Context().Done()
			default:
				answer(w)
			}
		})
		tunnel := dohTunnel(t, srv.URL, fingerprint)
		conn := connect(t, tunnel)
		conn.conns[0].client.Timeout = 500 * time.Millisecond
		exchange(t, conn, 1)
		for i := range int32(10) {
			kind := []string{"reset", "ignored"}[i%2]
			conn.WriteTo([]byte(kind), turbotunnel.DummyAddr{})
			eventually(t, "the request has not failed", func() bool {
				if kind == "ignored" {
					exchange(t, conn, 1)
				}
				return failed.Load() == i+1
			})
			noneUnderWay(t, conn)
			exchange(t, conn, 1)
		}
		if n := srv.opened.Load(); n != 1 {
			t.Errorf("fingerprint %v: %d connections", fingerprint != nil, n)
		}
		tunnel.Close()
	}
}

// The first connection is replaced as well when no other works.
func TestDoHAllConnectionsDead(t *testing.T) {
	t.Parallel()
	srv := newDoHServer(t, "HTTP/2", slowAnswer)
	p := newProxy(t, srv, 100)
	tunnel := dohTunnel(t, "https://"+p.Addr().String(), nil)
	conn := connect(t, tunnel)
	defer tunnel.Close()
	for _, c := range conn.conns {
		c.client.Timeout = time.Second
	}
	exchange(t, conn, 1)
	p.frozen.Store(1)
	conn.WriteTo([]byte("lost"), turbotunnel.DummyAddr{})
	eventually(t, "the only connection is not replaced", func() bool {
		conn.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
		time.Sleep(50 * time.Millisecond)
		conn.connsLock.Lock()
		defer conn.connsLock.Unlock()
		return srv.opened.Load() >= 2 && conn.conns[0].works(time.Now())
	})
}

// Close closes the connections also if the last requests get no answer.
func TestDoHCloseDeadConnection(t *testing.T) {
	t.Parallel()
	for _, fingerprint := range []*utls.ClientHelloID{nil, &utls.HelloFirefox_120} {
		srv := newDoHServer(t, "HTTP/2", slowAnswer)
		p := newProxy(t, srv, 100)
		tunnel := dohTunnel(t, "https://"+p.Addr().String(), fingerprint)
		conn := connect(t, tunnel)
		exchange(t, conn, 1)
		conn.conns[0].client.Timeout = 2 * time.Second // not before, because the handshake may take long
		p.frozen.Store(1)
		for range 5 {
			conn.WriteTo([]byte("lost"), turbotunnel.DummyAddr{})
		}
		eventually(t, "the requests are not sent", func() bool { return srv.requests.Load() == 6 })
		tunnel.Close()
		eventually(t, "the connection is still open", func() bool { return srv.closed.Load() == 1 })
	}
}

// An idle client uses only one connection, so that the others can be closed.
func TestDoHIdle(t *testing.T) {
	srv := newDoHServer(t, "HTTP/2", slowAnswer)
	tunnel := dohTunnel(t, srv.URL, nil)
	conn := connect(t, tunnel)
	defer tunnel.Close()
	openAll(t, conn)
	idle := func(since time.Duration) (n int) {
		noneUnderWay(t, conn)
		conn.connsLock.Lock()
		conn.busy = time.Now().Add(-since)
		conn.connsLock.Unlock()
		start := time.Now()
		for range 5 {
			exchange(t, conn, requestsPerConn-1)
			noneUnderWay(t, conn)
		}
		conn.connsLock.Lock()
		defer conn.connsLock.Unlock()
		for _, c := range conn.conns {
			if c.answered.After(start) {
				n++
			}
		}
		return n
	}
	if n := idle(workingTime); n != 1 {
		t.Errorf("an idle client uses %d connections", n)
	}
	if n := idle(0); n != numDoHConns {
		t.Errorf("a busy client uses %d connections", n)
	}
}

// All connections must have the same fingerprint, also if it is a randomized one.
func TestDoHSameFingerprint(t *testing.T) {
	for i := 0; i < 10; i++ {
		srv := newDoHServer(t, "HTTP/2", slowAnswer)
		var lock sync.Mutex
		hellos := make(map[string]int)
		srv.TLS.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			lock.Lock()
			defer lock.Unlock()
			hellos[fmt.Sprint(hello.CipherSuites, hello.SupportedCurves, hello.SignatureSchemes, hello.SupportedVersions)]++
			return nil, nil
		}
		tunnel := dohTunnel(t, srv.URL, &utls.HelloRandomizedALPN)
		openAll(t, connect(t, tunnel))
		tunnel.Close()
		lock.Lock()
		if len(hellos) != 1 {
			t.Errorf("%d different fingerprints", len(hellos))
		}
		lock.Unlock()
	}
}

// After a reconnect the client must not use the old connection again, because it
// may have died without a reset. The old one is closed, if necessary after the end
// of its last request.
func TestDoHNewConnectionAfterReconnect(t *testing.T) {
	for _, test := range connections {
		t.Run(fmt.Sprintf("%s, fingerprint %v", test.proto, test.fingerprint != nil), func(t *testing.T) {
			release := make(chan struct{})
			srv := newDoHServer(t, test.proto, func(w http.ResponseWriter, r *http.Request) {
				if body, _ := io.ReadAll(r.Body); string(body) == "slow" {
					<-release
				}
				answer(w)
			})
			tunnel := dohTunnel(t, srv.URL, test.fingerprint)
			for i := int32(1); i <= 4; i++ {
				conn := connect(t, tunnel)
				exchange(t, conn, 1)
				if n := srv.opened.Load(); n != i {
					t.Errorf("%d connections after %d times connecting", n, i)
				}
				slow := i%2 == 0
				if slow {
					conn.WriteTo([]byte("slow"), turbotunnel.DummyAddr{})
					eventually(t, "no request is under way", func() bool { return srv.underWay.Load() == 1 })
				}
				tunnel.transport.close()
				if slow {
					time.Sleep(20 * time.Millisecond)
					release <- struct{}{}
				}
				eventually(t, "an old connection is still open", func() bool { return srv.closed.Load() == i })
			}
		})
	}
}

// After Close, no more messages may be sent, and sendLoop must end.
func TestDoHClose(t *testing.T) {
	release := make(chan struct{})
	srv := newDoHServer(t, "http", func(w http.ResponseWriter, _ *http.Request) {
		<-release
		answer(w)
	})
	conn := connect(t, dohTunnel(t, srv.URL, nil))
	for i := 0; i < 100; i++ {
		conn.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
	}
	eventually(t, "fewer than 8 requests under way", func() bool { return srv.underWay.Load() == 8 })
	conn.Close()
	close(release)
	requestsEnd(t, conn)
	if n := srv.requests.Load(); n != 8 {
		t.Errorf("%d requests, but only 8 were under way at the time of Close", n)
	}

	srv = newDoHServer(t, "HTTP/2", slowAnswer)
	tunnel := dohTunnel(t, srv.URL, nil)
	conn = connect(t, tunnel)
	openAll(t, conn)
	conn.Close()
	requestsEnd(t, conn)
}

func TestDoHTransportLimits(t *testing.T) {
	// A program may have replaced http.DefaultTransport by one without a time
	// limit for idle connections.
	defer func(old http.RoundTripper) { http.DefaultTransport = old }(http.DefaultTransport)
	for own, expected := range map[int]int{0: 16, 5: 5, 50: 50} {
		http.DefaultTransport = &http.Transport{MaxConnsPerHost: own}
		tr := newDoHTransport(nil).(*http.Transport)
		if tr == http.DefaultTransport {
			t.Error("http.DefaultTransport is not copied")
		}
		if tr.IdleConnTimeout == 0 {
			t.Error("no time limit for idle connections")
		}
		if tr.MaxConnsPerHost != expected {
			t.Errorf("at most %d connections, expected %d", tr.MaxConnsPerHost, expected)
		}
	}

	srv := newDoHServer(t, "HTTP/2", slowAnswer)
	for _, tr := range []*http.Transport{{}, {MaxIdleConnsPerHost: 100}, {ForceAttemptHTTP2: true}} {
		http.DefaultTransport = tr
		conn := connect(t, dohTunnel(t, srv.URL, nil))
		exchange(t, conn, 1)
		conn.Close()
	}
	other := newDoHServer(t, "not HTTP/2", slowAnswer)
	for _, tr := range []*http.Transport{
		{TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}},
		{TLSClientConfig: new(tls.Config)},
	} {
		http.DefaultTransport = tr
		conn := connect(t, dohTunnel(t, other.URL, nil))
		exchange(t, conn, 1)
		conn.Close()
	}

	conn := connect(t, dohTunnel(t, srv.URL, &utls.HelloFirefox_120))
	defer conn.Close()
	exchange(t, conn, 1)
	if tr := conn.conns[0].client.Transport.(*utlsRoundTripper).inner.(*http2.Transport); tr.IdleConnTimeout == 0 {
		t.Error("no time limit for idle HTTP/2 connections")
	}
}

// roundTripper counts requests and calls of CloseIdleConnections.
type roundTripper struct {
	http.RoundTripper
	requests, closed atomic.Int32
}

func (rt *roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.requests.Add(1)
	return rt.RoundTripper.RoundTrip(req)
}

func (rt *roundTripper) CloseIdleConnections() { rt.closed.Add(1) }

// The client uses a transport that the program provides, but never closes its
// connections, because the program may use them elsewhere.
func TestDoHTransportOfProgram(t *testing.T) {
	defer func(old http.RoundTripper) { http.DefaultTransport = old }(http.DefaultTransport)
	srv := newDoHServer(t, "http", func(w http.ResponseWriter, r *http.Request) { answer(w) })
	for _, which := range []string{"Resolver.RoundTripper", "http.DefaultTransport"} {
		rt := &roundTripper{RoundTripper: &http.Transport{}}
		tunnel := dohTunnel(t, srv.URL, nil)
		if which == "http.DefaultTransport" {
			http.DefaultTransport = rt
		} else {
			tunnel.Resolver.RoundTripper = rt
		}
		conn := connect(t, tunnel)
		exchange(t, conn, 1)
		tunnel.Close()
		requestsEnd(t, conn)
		time.Sleep(50 * time.Millisecond) // CloseIdleConnections would be called in the background
		if n := rt.requests.Load(); n != 1 {
			t.Errorf("%s: %d requests, expected 1", which, n)
		}
		if rt.closed.Load() != 0 {
			t.Errorf("%s: its connections were closed", which)
		}
	}
}

// All requests use the transport that the program provides, also over HTTP/2.
func TestDoHTransportOfProgramHTTP2(t *testing.T) {
	srv := newDoHServer(t, "HTTP/2", slowAnswer)
	tunnel := dohTunnel(t, srv.URL, nil)
	tunnel.Resolver.RoundTripper = &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	conn := connect(t, tunnel)
	defer tunnel.Close()
	conn.conns[1].broken = true // must not lead to another transport
	openAll(t, conn)
	srv.expected.Store(32)
	exchange(t, conn, 100)
	if opened, most := srv.opened.Load(), srv.most.Load(); opened != 1 || most != 32 {
		t.Errorf("%d connections and %d requests at the same time, expected 1 and 32", opened, most)
	}
}

// With a fingerprint, the client cannot use the transport of the program, so it needs one
// of its own. It must not rely on http.DefaultTransport for that.
func TestDoHFingerprintWithTransportOfProgram(t *testing.T) {
	defer func(old http.RoundTripper) { http.DefaultTransport = old }(http.DefaultTransport)
	rt := &roundTripper{RoundTripper: http.DefaultTransport}
	http.DefaultTransport = rt
	for _, proto := range []string{"HTTP/1.1", "HTTP/2"} {
		srv := newDoHServer(t, proto, slowAnswer)
		conn := connect(t, dohTunnel(t, srv.URL, &utls.HelloFirefox_120))
		exchange(t, conn, 100)
		if tr, ok := conn.conns[0].client.Transport.(*utlsRoundTripper).inner.(*http.Transport); ok && (tr.MaxConnsPerHost != 16 || tr.IdleConnTimeout == 0) {
			t.Errorf("up to %d connections, closed after %v", tr.MaxConnsPerHost, tr.IdleConnTimeout)
		}
		conn.Close()
	}
	if n := rt.requests.Load(); n != 0 {
		t.Errorf("%d requests without the fingerprint", n)
	}
}

// A connection with another protocol than the first one cannot be used, so it must be
// closed.
func TestDoHProtocolChange(t *testing.T) {
	defer debug.SetGCPercent(debug.SetGCPercent(-1)) // the garbage collector would close it, too
	for proto, next := range map[string]string{"HTTP/1.1": "h2", "HTTP/2": "http/1.1"} {
		srv := newDoHServer(t, proto, slowAnswer)
		var changed atomic.Bool
		other := srv.TLS.Clone()
		other.NextProtos = []string{next}
		srv.TLS.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
			if changed.Load() {
				return other, nil
			}
			return nil, nil
		}
		client := http.Client{Transport: NewUTLSRoundTripper(&utls.Config{InsecureSkipVerify: true}, &utls.HelloFirefox_120)}
		post := func() error {
			resp, err := client.Post(srv.URL, "", nil)
			if err == nil {
				resp.Body.Close()
			}
			return err
		}
		if err := post(); err != nil {
			t.Fatal(err)
		}
		changed.Store(true)
		eventually(t, proto+": no error", func() bool {
			client.CloseIdleConnections() // may be too early for the last one
			err := post()
			return err != nil && strings.Contains(err.Error(), "unexpected switch")
		})
		eventually(t, proto+": a connection is still open", func() bool { return srv.closed.Load() == srv.opened.Load() })
	}
}

// When the time with fewer requests is over, the client must send more at once, even
// if no request ends.
func TestDoHMoreRequestsLater(t *testing.T) {
	release := make(chan struct{})
	srv := newDoHServer(t, "HTTP/2", func(w http.ResponseWriter, r *http.Request) {
		if body, _ := io.ReadAll(r.Body); string(body) == "slow" {
			<-release
		}
		answer(w)
	})
	defer close(release)
	tunnel := dohTunnel(t, srv.URL, nil)
	conn := connect(t, tunnel)
	defer tunnel.Close()
	exchange(t, conn, 1)
	conn.limit.lock.Lock()
	conn.limit.failures.until = time.Now().Add(time.Second)
	conn.limit.lock.Unlock()
	for range requestsPerConn + 1 {
		conn.WriteTo([]byte("slow"), turbotunnel.DummyAddr{})
	}
	eventually(t, "the last request is not sent", func() bool { return srv.requests.Load() == requestsPerConn+2 })
	if most := srv.mostOnOne.Load(); most != requestsPerConn {
		t.Errorf("%d requests on a connection", most)
	}
}

// Some resolvers refuse requests above a limit. Then the client must go on with
// fewer requests at a time, also after a reconnect, so that it is not refused
// again and again. After some time it tries more again.
func TestDoHFewerRequestsAfterRefusal(t *testing.T) {
	var srv *dohServer
	var limit, refused, paused atomic.Int32
	srv = newDoHServer(t, "HTTP/2", func(w http.ResponseWriter, r *http.Request) {
		if body, _ := io.ReadAll(r.Body); string(body) == "paused" {
			paused.Add(1)
		}
		if srv.underWay.Load() > limit.Load() {
			refused.Add(1)
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		slowAnswer(w, r)
	})
	tunnel := dohTunnel(t, srv.URL, nil)
	defer func() { tunnel.Close() }()
	var conn *HTTPPacketConn
	reconnect := func() {
		t.Helper()
		tunnel.transport.close()
		conn = connect(t, tunnel)
		exchange(t, conn, 1)
	}
	send100 := func(message string) {
		t.Helper()
		for i := 0; i < 100; i++ {
			conn.WriteTo([]byte(message), turbotunnel.DummyAddr{})
		}
		eventually(t, "some messages stay in the queue", func() bool {
			return len(conn.OutgoingQueue(turbotunnel.DummyAddr{})) == 0 && srv.underWay.Load() == 0
		})
	}
	// check sends 100 messages at once and checks how many requests are under
	// way at the same time.
	check := func(when string, expected int32) {
		t.Helper()
		if expected == 32 {
			openAll(t, conn)
		}
		srv.most.Store(0)
		srv.expected.Store(expected)
		defer srv.expected.Store(0)
		before := srv.requests.Load()
		send100("query")
		eventually(t, when+": some messages were not sent", func() bool {
			return srv.requests.Load() == before+100 && srv.underWay.Load() == 0
		})
		if most := srv.most.Load(); most != expected || refused.Load() != 0 {
			t.Errorf("%s: %d requests at the same time, expected %d; %d refused", when, most, expected, refused.Load())
		}
	}
	pause := func() time.Duration {
		conn.limit.lock.Lock()
		defer conn.limit.lock.Unlock()
		return time.Until(conn.limit.notBefore)
	}

	limit.Store(100)
	reconnect()
	check("at first", 32)

	limit.Store(10)
	send100("query")
	eventually(t, "no pause", func() bool { return pause() > 0 })
	send100("paused")
	if n := paused.Load(); n != 0 && pause() > 0 {
		t.Errorf("%d requests during the pause", n)
	}
	eventually(t, "the pause does not end", func() bool { return pause() <= 0 })
	refused.Store(0)
	conn.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
	eventually(t, "no good answer after the pause", func() bool {
		conn.limit.lock.Lock()
		defer conn.limit.lock.Unlock()
		return !conn.limit.refusing
	})
	check("after a refusal", 8)
	reconnect()
	check("after a reconnect", 8)

	// setRest changes how long only few senders work from now on.
	setRest := func(rest time.Duration) {
		limit := tunnel.dohLimit(srv.URL)
		limit.lock.Lock()
		defer limit.lock.Unlock()
		limit.refusals.until = time.Now().Add(rest)
	}
	limit.Store(100)
	reconnect()
	check("after another reconnect", 8)
	setRest(0)
	reconnect()
	check("later", 32)

	setRest(time.Minute)
	tunnel.Resolver.ResolverAddr = srv.URL + "/other"
	reconnect()
	check("with another resolver", 32)
}

// When the resolver says how long to wait, the client must do so after a reconnect, too.
func TestDoHPauseAfterReconnect(t *testing.T) {
	var refuse atomic.Bool
	refuse.Store(true)
	srv := newDoHServer(t, "http", func(w http.ResponseWriter, _ *http.Request) {
		if refuse.Load() {
			w.Header().Set("Retry-After", "3600")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		answer(w)
	})
	tunnel := dohTunnel(t, srv.URL, nil)
	defer tunnel.Close()
	// A program may connect again as soon as the log says that there is a pause.
	hooks := log.StandardLogger().ReplaceHooks(log.LevelHooks{})
	defer func() { log.StandardLogger().ReplaceHooks(hooks) }()
	again := make(chan error, 1)
	log.AddHook(hookFunc(func(message string) {
		if strings.HasSuffix(message, "ceasing sending for 15s (the resolver asked for 1h0m0s)") {
			refuse.Store(false)
			again <- tunnel.InitiateResolverConnection()
		}
	}))
	connect(t, tunnel).WriteTo([]byte("query"), turbotunnel.DummyAddr{})
	mustEndWith(t, again, nil)
	conn := tunnel.resolverConn.(*HTTPPacketConn)
	for range 100 {
		conn.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
	}
	eventually(t, "some messages stay in the queue", func() bool { return len(conn.OutgoingQueue(turbotunnel.DummyAddr{})) == 0 })
	if n := srv.requests.Load(); n != 1 {
		t.Errorf("%d requests during the pause", n-1)
	}
	conn.limit.lock.Lock()
	conn.limit.notBefore, conn.limit.tried = time.Now(), time.Time{}
	conn.limit.lock.Unlock()
	exchange(t, conn, 1)
}

// A reconnect or a new start must not shorten the next pause. Another resolver has nothing
// to do with it.
func TestDoHPauseAfterNewStart(t *testing.T) {
	srv := newDoHServer(t, "http", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	tunnel := dohTunnel(t, srv.URL, nil)
	defer tunnel.Close()
	for i, test := range []struct {
		path     string
		expected time.Duration
	}{
		{"", firstMaxPause},
		{"", 2 * firstMaxPause},
		{"/other", firstMaxPause},
	} {
		tunnel.Close()
		tunnel.Resolver.ResolverAddr = srv.URL + test.path
		conn := connect(t, tunnel)
		conn.limit.lock.Lock()
		conn.limit.notBefore = time.Now() // the last pause has ended
		conn.limit.lock.Unlock()
		start := time.Now()
		if _, err := conn.send(conn.conns[0], []byte("query")); err != nil {
			t.Fatal(err)
		}
		if end := conn.limit.notBefore; end.Before(start.Add(test.expected)) || end.After(time.Now().Add(test.expected)) {
			t.Errorf("start %d: pause of %v, expected %v", i, end.Sub(start), test.expected)
		}
	}
}

// refusingResolver is a DoH resolver on the clock of a synctest bubble. It answers a
// request if passes returns true, and refuses it otherwise.
type refusingResolver struct {
	passes     func(now time.Time) bool
	retryAfter string

	lock     sync.Mutex
	start    time.Time
	refused  []time.Duration // when, without those that came within a second
	requests int             // that were refused
	answered time.Duration   // when a request got the first good answer
}

func (r *refusingResolver) RoundTrip(req *http.Request) (*http.Response, error) {
	time.Sleep(50 * time.Millisecond)
	r.lock.Lock()
	defer r.lock.Unlock()
	now := time.Now()
	since := now.Sub(r.start).Truncate(time.Second)
	w := httptest.NewRecorder()
	if r.passes(now) {
		if r.answered == 0 {
			r.answered = since
		}
		answer(w)
		return w.Result(), nil
	}
	r.requests++
	if n := len(r.refused); n == 0 || since > r.refused[n-1]+time.Second {
		r.refused = append(r.refused, since)
	}
	if r.retryAfter != "" {
		w.Header().Set("Retry-After", r.retryAfter)
	}
	w.WriteHeader(http.StatusTooManyRequests)
	return w.Result(), nil
}

// send sends messages through conn for some time.
func (r *refusingResolver) send(conn *HTTPPacketConn, d time.Duration) {
	for start := time.Now(); time.Since(start) < d; time.Sleep(10 * time.Millisecond) {
		conn.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
	}
}

// A resolver may begin a block again with each request that it refuses. The client must
// wait longer and longer until it gets out of it, but not long when the resolver only
// asks for that.
func TestDoHPausesDuringBlock(t *testing.T) {
	const s = time.Second
	for _, test := range []struct {
		name       string
		block      time.Duration
		renewed    bool
		retryAfter string
		refused    []time.Duration // when requests are refused
		answered   time.Duration   // when they work again
	}{
		{"wrong Retry-After", s, false, "3600", []time.Duration{0}, 15 * s},
		{"short, renewed", 14 * s, true, "14", []time.Duration{0}, 14 * s},
		{"60 s, renewed", 60 * s, true, "60", []time.Duration{0, 15 * s, 45 * s}, 105 * s},
		{"120 s, renewed", 2 * time.Minute, true, "3600", []time.Duration{0, 15 * s, 45 * s, 105 * s}, 225 * s},
		{"100 s, not renewed", 100 * s, false, "3600", []time.Duration{0, 15 * s, 45 * s}, 105 * s},
		{"10 minutes, not renewed", 10 * time.Minute, false, "3600",
			[]time.Duration{0, 15 * s, 45 * s, 105 * s, 225 * s, 345 * s, 465 * s, 585 * s}, 705 * s},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := &refusingResolver{retryAfter: test.retryAfter, start: time.Now()}
				until := r.start.Add(test.block)
				r.passes = func(now time.Time) bool {
					if !now.Before(until) {
						return true
					}
					if test.renewed {
						until = now.Add(test.block)
					}
					return false
				}
				conn := newHTTPPacketConn([]http.RoundTripper{r}, new(dohLimit), numDoHConns, requestsPerConn, 100, turbotunnel.QueueOverflowDrop)
				r.send(conn, test.answered+10*s)
				conn.Close()
				conn.running.Wait()
				// Each pause begins when the refusal arrives, so they last a little longer.
				if !slices.EqualFunc(r.refused, test.refused, about) || !about(r.answered, test.answered) {
					t.Errorf("requests refused after %v, answered after %v, expected %v and %v", r.refused, r.answered, test.refused, test.answered)
				}
				// Before the first pause, several are under way, and after the others one goes first.
				if most := requestsPerConn + len(test.refused) - 1; r.requests > most {
					t.Errorf("%d requests refused, expected at most %d", r.requests, most)
				}
			})
		})
	}
}

// A few good answers between two refusals do not mean that the resolver has stopped to
// refuse requests. After enoughAnswers, a wrong Retry-After must not cost much again.
func TestDoHGoodAnswersAfterPause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &refusingResolver{start: time.Now()}
		conn := newHTTPPacketConn([]http.RoundTripper{r}, new(dohLimit), 1, 1, 1, turbotunnel.QueueOverflowDrop)
		defer conn.Close()
		send := func() {
			if _, err := conn.send(conn.conns[0], []byte("query")); err != nil {
				t.Error(err)
			}
		}
		refused := func(retryAfter string) time.Duration {
			t.Helper()
			r.passes, r.retryAfter = func(time.Time) bool { return false }, retryAfter
			send()
			left, _ := conn.limit.pause()
			return left
		}
		answered := func(n int) {
			r.passes = func(time.Time) bool { return true }
			for range n {
				send()
			}
		}
		for i, step := range []struct {
			answers  int // since the last pause
			expected time.Duration
		}{
			{0, firstMaxPause},
			{0, 2 * firstMaxPause},
			{enoughAnswers - 1, 4 * firstMaxPause},
			{1, lastMaxPause},
			{enoughAnswers, firstMaxPause},
			{enoughAnswers + 1, firstMaxPause},
			{enoughAnswers - 1, 2 * firstMaxPause},
		} {
			answered(step.answers)
			if pause := refused("3600"); pause != step.expected {
				t.Errorf("step %d: pause of %v after %d good answers, expected %v", i, pause, step.answers, step.expected)
			}
			answered(enoughAnswers) // sent before the pause has ended, so they do not count
			time.Sleep(step.expected)
		}
		answered(enoughAnswers - 1)
		time.Sleep(refused("")) // so the good answers are not in a row
		answered(enoughAnswers - 1)
		if pause := refused("3600"); pause != 4*firstMaxPause {
			t.Errorf("pause of %v after a refusal without Retry-After, expected %v", pause, 4*firstMaxPause)
		}
	})
}

// about returns whether a pause that should end at the time expected has ended at the time got.
func about(got, expected time.Duration) bool {
	return got >= expected && got <= expected+2*time.Second
}

// After a pause, the resolver may still refuse everything, so it must not get many
// requests at once.
func TestDoHFirstRequestAfterPause(t *testing.T) {
	var refuse atomic.Bool
	refuse.Store(true)
	srv := newDoHServer(t, "http", func(w http.ResponseWriter, r *http.Request) {
		if refuse.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		slowAnswer(w, r)
	})
	tunnel := dohTunnel(t, srv.URL, nil)
	defer tunnel.Close()
	conn := connect(t, tunnel)
	paused := func() bool { left, _ := conn.limit.pause(); return left > 0 }
	endPause := func() {
		eventually(t, "no pause", paused)
		noneUnderWay(t, conn)
		conn.limit.lock.Lock()
		defer conn.limit.lock.Unlock()
		conn.limit.notBefore, conn.limit.tried, conn.limit.retryAfter = time.Now(), time.Time{}, maxRetryAfter
	}
	conn.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
	for range 3 {
		endPause()
		start, before := time.Now(), srv.requests.Load()
		for range 20 {
			conn.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
		}
		eventually(t, "some messages stay in the queue", func() bool { return len(conn.OutgoingQueue(turbotunnel.DummyAddr{})) == 0 })
		// On a slow machine, the first one may have no answer for a while.
		if n, most := srv.requests.Load()-before, 1+int32(time.Since(start)/firstAnswer); n < 1 || n > most {
			t.Errorf("%d requests after a pause, expected at most %d", n, most)
		}
	}
	endPause()
	refuse.Store(false)
	exchange(t, conn, 1)
	srv.expected.Store(requestsPerConn)
	exchange(t, conn, 100)

	limit := dohLimit{refusing: true}
	start := time.Now()
	for _, test := range []struct {
		after time.Duration
		may   bool
		until time.Duration // the next one
	}{
		{0, true, firstAnswer},
		{firstAnswer * 6 / 10, false, firstAnswer * 4 / 10},
		{firstAnswer - 1, false, 1},
		{firstAnswer, true, firstAnswer},
		{firstAnswer + 1, false, firstAnswer - 1},
	} {
		now := start.Add(test.after)
		if may, until := limit.mayTry(now), limit.untilTry(now); may != test.may || until != test.until {
			t.Errorf("another request after %v: %v, the next one in %v", test.after, may, until)
		}
	}
}

// The others wait only until firstAnswer has passed since the first request, whatever
// wakes sendLoop in the meantime.
func TestDoHWaitAfterPause(t *testing.T) {
	srv := newDoHServer(t, "http", func(w http.ResponseWriter, _ *http.Request) { answer(w) })
	tunnel := dohTunnel(t, srv.URL, nil)
	defer tunnel.Close()
	conn := connect(t, tunnel)
	start := time.Now()
	const rounds = 10
	for range rounds {
		conn.limit.lock.Lock()
		conn.limit.refusing, conn.limit.tried = true, time.Now().Add(20*time.Millisecond-firstAnswer)
		conn.limit.lock.Unlock()
		exchange(t, conn, 1)
	}
	if d := time.Since(start); d > rounds*firstAnswer*8/10 {
		t.Errorf("%v for %d requests that had to wait 20 ms", d, rounds)
	}
}

// Only a request that has a connection counts as the first one after a pause.
func TestDoHNextAfterPause(t *testing.T) {
	c := newHTTPPacketConn([]http.RoundTripper{nil}, &dohLimit{refusing: true}, 1, 8, 1, turbotunnel.QueueOverflowDrop)
	defer c.Close()
	first := c.conns[0]
	first.underWay = 8
	if conn, _ := c.next(); conn != nil {
		t.Error("the connection has no room")
	}
	first.underWay = 7
	if conn, _ := c.next(); conn != first || first.underWay != 8 {
		t.Errorf("the first request has to wait, %d are under way", first.underWay)
	}
	first.underWay = 0
	c.limit.tried = time.Now().Add(time.Hour) // not so long ago, also on a slow machine
	if conn, _ := c.next(); conn != nil || first.underWay != 0 {
		t.Errorf("another request does not wait, %d are under way", first.underWay)
	}
}

func TestDoHLimit(t *testing.T) {
	var limit dohLimit
	start := time.Now()
	const (
		httpError = 0
		refused   = -10 // that many REFUSED answers
	)
	for _, test := range []struct {
		after  time.Duration
		failed int // how many requests fail then, or httpError or refused
		good   int // how many get a good answer after that
		until  time.Duration
	}{
		{0, 9, 0, 0},
		{0, 1, 0, 2 * time.Second},
		{time.Second, 9, 0, 2 * time.Second},
		{time.Second, 1, 0, 3 * time.Second}, // no new attempt
		{4 * time.Second, 10, 0, 8 * time.Second},
		{9 * time.Second, 10, 0, 17 * time.Second},
		{30 * time.Second, 9, 90, 17 * time.Second},
		{30 * time.Second, 9, 0, 17 * time.Second},
		{30 * time.Second, 1, 0, 32 * time.Second}, // more than 8 seconds without failures
		{40 * time.Second, httpError, 0, 10*time.Minute + 40*time.Second},
		{5 * time.Minute, 9, 0, 10*time.Minute + 40*time.Second},
		{6 * time.Minute, 1, 0, 16 * time.Minute}, // the resolver may block us
		{17 * time.Minute, 10, 0, 17*time.Minute + 2*time.Second},
		{20 * time.Minute, httpError, 0, 40 * time.Minute},
		{69 * time.Minute, httpError, 0, 79 * time.Minute}, // more than 20 minutes without a refusal
		{90 * time.Minute, refused, 0, 100 * time.Minute},
	} {
		now := start.Add(test.after)
		if test.failed == httpError {
			limit.refused(now)
		}
		for i := 0; i < test.failed; i++ {
			limit.answered(now, failure)
		}
		for i := 0; i > test.failed; i-- {
			limit.answered(now, refusal)
		}
		for i := 0; i < test.good; i++ {
			limit.answered(now, goodAnswer)
		}
		if until := max(0, limit.refusals.until.Sub(start), limit.failures.until.Sub(start)); until != test.until {
			t.Errorf("few requests until %v after %d failures at %v, expected %v", until, test.failed, test.after, test.until)
		}
	}
	if rest := limit.rest(); rest < 90*time.Minute || rest > 100*time.Minute {
		t.Errorf("few requests for %v", rest)
	}

	limit = dohLimit{}
	for i := 0; i < 10000; i++ {
		result := goodAnswer
		if i%12 == 0 {
			result = refusal
		}
		limit.answered(start, result)
	}
	if !limit.refusals.until.IsZero() {
		t.Error("few requests although only one of twelve failed")
	}
	for i := 0; i < 10; i++ {
		limit.answered(start, failure)
	}
	if limit.failures.until.IsZero() {
		t.Error("many requests although all fail now")
	}

	// Answers that say nothing do not make up for refusals.
	limit = dohLimit{}
	for range manyFailures / 10 {
		limit.answered(start, refusal)
		for range manyFailures {
			limit.answered(start, noResult)
		}
	}
	if limit.refusals.until.IsZero() {
		t.Error("many requests although the resolver refuses all")
	}

	// Refusals that come again and again have an effect for an hour at most.
	limit = dohLimit{}
	for now, minutes := start, []int{10, 20, 40, 60, 60}; len(minutes) > 0; now, minutes = limit.refusals.until, minutes[1:] {
		limit.refused(now)
		if rest := limit.refusals.until.Sub(now); rest != time.Duration(minutes[0])*time.Minute {
			t.Errorf("few requests for %v, expected %d minutes", rest, minutes[0])
		}
	}
}

// Reset makes a tunnel forget that a DoH resolver has refused requests, but not a pause. What
// happens on an old connection after that does not count.
func TestForgetDoHLimits(t *testing.T) {
	original := new(Tunnel)
	tunnel := &Tunnel{original: original}
	limit, now := tunnel.dohLimit("url"), time.Now()
	limit.notBefore, limit.asked, limit.retryAfter = now.Add(time.Minute), true, 4*time.Second
	limit.maxPause, limit.cut, limit.answers = 2*time.Minute, true, 3
	limit.refusing, limit.tried = true, now
	refuse := func() {
		limit.refused(now)
		for range manyFailures/10 - 1 {
			limit.answered(now, failure)
		}
		limit.failures.start(now, afterFailure)
	}
	refuse()

	tunnel.forgetLimits()
	next := tunnel.dohLimit("url")
	if next == limit || next != original.dohLimit("url") {
		t.Fatal("not a new limit for all copies of the tunnel")
	}
	refuse() // over the old connection
	if rest := next.rest(); rest > 0 || next.failed != 0 || next.refusals.duration+next.failures.duration != 0 {
		t.Errorf("few requests for %v: %+v", rest, next)
	}
	// All other fields are about the pause.
	limit.refusals, limit.failures, limit.failed = backOff{}, backOff{}, 0
	if !reflect.DeepEqual(next, limit) {
		t.Errorf("got %+v, expected %+v", next, limit)
	}
}

// Every unexpected answer means that the resolver refuses requests, except when it
// had to wait for an answer to our query in vain, or when the answer is probably forged.
// Resolvers that refuse many requests in another way get fewer requests for a short time only.
func TestDoHRefusals(t *testing.T) {
	const closed = 0       // close the connection without an answer
	const noMessage = 0xff // the body is too short
	const short, long = afterFailure, afterRefusal
	for _, test := range []struct {
		status     int
		rcode      byte
		slow       bool
		retryAfter string
		rest       time.Duration
	}{
		{http.StatusOK, dns.RcodeNoError, false, "", 0},
		{http.StatusOK, dns.RcodeNameError, false, "", 0},
		{http.StatusOK, dns.RcodeNameError, true, "", 0},
		{http.StatusOK, dns.RcodeNotImplemented, false, "", afterRefusal},
		{http.StatusOK, dns.RcodeRefused, false, "", long},
		{http.StatusOK, dns.RcodeRefused, true, "", long},
		{http.StatusOK, dns.RcodeServerFailure, false, "", short},
		{http.StatusOK, dns.RcodeServerFailure, true, "", 0},
		{http.StatusOK, noMessage, false, "", 0},
		{closed, 0, false, "", short},
		{closed, 0, true, "", 0},
		{http.StatusForbidden, 0, false, "", long},
		{http.StatusTooManyRequests, 0, false, "", long},
		{http.StatusInternalServerError, 0, false, "", long},
		{http.StatusBadGateway, 0, false, "", long},
		{http.StatusServiceUnavailable, 0, false, "", long},
		{http.StatusGatewayTimeout, 0, false, "", long},
		{http.StatusTooManyRequests, 0, true, "", long},
		{http.StatusBadGateway, 0, true, "", 0},
		{http.StatusBadGateway, 0, true, "10", long},
		{http.StatusServiceUnavailable, 0, true, "", long},
		{http.StatusGatewayTimeout, 0, true, "", 0},
	} {
		t.Run(fmt.Sprintf("%d, RCODE %d, slow %v, Retry-After %q", test.status, test.rcode, test.slow, test.retryAfter), func(t *testing.T) {
			t.Parallel()
			srv := newDoHServer(t, "http", func(w http.ResponseWriter, _ *http.Request) {
				if test.slow {
					time.Sleep(quickAnswer + 100*time.Millisecond)
				}
				switch test.status {
				case closed:
					panic(http.ErrAbortHandler)
				case http.StatusOK:
					w.Header().Set("Content-Type", "application/dns-message")
					body := []byte{0, 0, 0x81, 0x80 | test.rcode, 0, 0, 0, 0, 0, 0, 0, 0}
					if test.rcode == noMessage {
						body = body[:3]
					}
					w.Write(body)
					return
				}
				if test.retryAfter != "" {
					w.Header().Set("Retry-After", test.retryAfter)
				}
				w.WriteHeader(test.status)
			})
			// Not http.DefaultTransport, because the end of any test
			// server closes its connections.
			conn, err := NewHTTPPacketConn(&http.Transport{}, srv.URL, 1, 100, turbotunnel.QueueOverflowDrop)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			requests := 1
			if test.status == http.StatusOK || test.status == closed {
				requests = manyFailures / 10
			}
			var senders sync.WaitGroup
			for i := 0; i < requests; i++ {
				senders.Add(1)
				go func() {
					defer senders.Done()
					if _, err := conn.send(conn.conns[0], []byte("query")); (err != nil) != (test.status == closed) {
						t.Error(err)
					}
				}()
			}
			senders.Wait()
			if rest := conn.limit.rest(); rest > test.rest || rest < test.rest-time.Second && test.rest > 0 {
				t.Errorf("fewer requests for %v after this answer, expected %v", rest, test.rest)
			}
			if pause := !conn.limit.notBefore.IsZero(); pause != (test.rest == long && test.status != http.StatusOK) {
				t.Errorf("pause after this answer: %v", pause)
			}
		})
	}
}

// Forged answers between them do not hide that the resolver refuses requests.
func TestDoHRefusalsBesideForged(t *testing.T) {
	t.Parallel()
	const share = 20 // of the answers is refused, less than what good ones make up for
	var n atomic.Int32
	srv := newDoHServer(t, "http", func(w http.ResponseWriter, _ *http.Request) {
		rcode := byte(dns.RcodeNameError)
		if n.Add(1)%share == 0 {
			rcode = dns.RcodeRefused
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write([]byte{0, 0, 0x81, 0x80 | rcode, 0, 0, 0, 0, 0, 0, 0, 0})
	})
	conn, err := NewHTTPPacketConn(&http.Transport{}, srv.URL, 1, 100, turbotunnel.QueueOverflowDrop)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for range share * manyFailures / 10 {
		if rest := conn.limit.rest(); rest > 0 {
			t.Fatalf("fewer requests for %v after %d", rest, n.Load())
		}
		if _, err := conn.send(conn.conns[0], []byte("query")); err != nil {
			t.Fatal(err)
		}
	}
	if conn.limit.rest() <= 0 {
		t.Error("the refusals do not count")
	}
}

// All senders that a program asks for work at any time.
func TestNewHTTPPacketConnSenders(t *testing.T) {
	srv := newDoHServer(t, "http", slowAnswer)
	conn, err := NewHTTPPacketConn(http.DefaultTransport, srv.URL, 20, 100, turbotunnel.QueueOverflowDrop)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.limit.refused(time.Now())
	srv.expected.Store(20)
	exchange(t, conn, 100)
}

// errorLog counts the errors of requests that are logged.
type errorLog struct{ lines atomic.Int32 }

func (l *errorLog) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("cannot send to the resolver:")) {
		l.lines.Add(1)
	}
	return len(p), nil
}

func TestDoHLogsFewErrors(t *testing.T) {
	srv := newDoHServer(t, "http", func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler) // closes the connection
	})
	var errors errorLog
	log.SetOutput(&errors)
	defer log.SetOutput(os.Stderr)
	conn := connect(t, dohTunnel(t, srv.URL, nil))
	for i := 0; i < 100; i++ {
		conn.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
	}
	eventually(t, "some messages were not sent", func() bool { return srv.requests.Load() >= 100 })
	conn.Close()
	requestsEnd(t, conn)
	if n := errors.lines.Load(); n != 1 {
		t.Errorf("%d errors logged, expected 1", n)
	}
}

func TestDoHPauseAfterError(t *testing.T) {
	const (
		none    = iota // no pause before this request
		running        // the request was sent before a pause that is running
		ended          // the request was sent before a pause that has ended
	)
	var conn *HTTPPacketConn
	var status, pause int
	var header http.Header
	srv := newDoHServer(t, "http", func(w http.ResponseWriter, r *http.Request) {
		if pause == ended {
			time.Sleep(20 * time.Millisecond) // The clock of Windows is coarse.
			conn.limit.lock.Lock()
			conn.limit.notBefore = time.Now()
			conn.limit.lock.Unlock()
		}
		for k, v := range header {
			w.Header()[k] = v
		}
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		answer(w)
	})
	// Nothing is in the queue, so only this test sends.
	var err error
	conn, err = NewHTTPPacketConn(http.DefaultTransport, srv.URL, 1, 100, turbotunnel.QueueOverflowDrop)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	const same = -1 // no new pause
	for i, step := range []struct {
		status     int
		retryAfter string
		pause      int
		expected   time.Duration
	}{
		{200, "", none, same},
		{429, "", none, 1 * time.Second},
		{429, "", running, same},
		{503, "", running, same},
		{429, "", none, 2 * time.Second},
		{200, "", running, same},
		{502, "", none, 4 * time.Second},
		{504, "", ended, same},
		{200, "", ended, same},
		{429, "", none, 8 * time.Second},
		{429, "", none, 10 * time.Second},
		{429, "", none, 10 * time.Second},
		{200, "", none, same},
		{429, "0", none, same},
		{429, "", none, 1 * time.Second},
		{429, "15", running, 15 * time.Second},
		{429, "5", running, same},
		{429, "15", none, 15 * time.Second},
		{429, "", none, 2 * time.Second},
		{429, "nonsense", none, 4 * time.Second},
		{429, "14", none, 14 * time.Second},
		// None of these pauses was shorter than the resolver has asked for.
		{503, "3600", none, 15 * time.Second},
		{503, "3600", running, 15 * time.Second},
		{503, "3600", ended, 15 * time.Second},
		{503, "4294967295", none, 30 * time.Second}, // still refused after the pause
		{503, "3600", running, 30 * time.Second},
		{503, "99999999999999999999", none, 8 * time.Second}, // like nonsense
		{503, "20", none, 20 * time.Second},
		{503, "Fri, 31 Dec 9999 23:59:59 GMT", none, 1 * time.Minute},
		{503, "Fri, 31 Dec 1999 23:59:59 GMT", none, same},
		{503, "3600", none, 2 * time.Minute},
		{503, "3600", none, 2 * time.Minute},
		{503, "119", none, 119 * time.Second},
		{503, "40", none, 40 * time.Second},
		{503, "40", running, 40 * time.Second}, // not measured against a shorter limit
	} {
		status, header, pause = step.status, http.Header{}, step.pause
		if step.retryAfter != "" {
			header.Set("Retry-After", step.retryAfter)
		}
		if step.pause != running {
			conn.limit.notBefore = time.Time{}
		}
		before, refusing, start := conn.limit.notBefore, conn.limit.refusing, time.Now()
		if _, err := conn.send(conn.conns[0], []byte("query")); err != nil {
			t.Fatal(err)
		}
		end := time.Now()
		if step.expected == same {
			if conn.limit.notBefore != before && conn.limit.notBefore.After(end) {
				t.Errorf("step %d: new pause of %v", i, conn.limit.notBefore.Sub(start))
			}
			if step.status != http.StatusOK && conn.limit.refusing != refusing {
				t.Errorf("step %d: the next request goes alone, as after a pause", i)
			}
		} else if conn.limit.notBefore.Before(start.Add(step.expected)) || conn.limit.notBefore.After(end.Add(step.expected)) {
			t.Errorf("step %d: pause of %v, expected %v", i, conn.limit.notBefore.Sub(start), step.expected)
		} else if asked := step.expected > maxRetryAfter; conn.limit.asked != asked {
			t.Errorf("step %d: the resolver has asked for this pause: %v, expected %v", i, conn.limit.asked, asked)
		}
	}
}

func TestDoHContentType(t *testing.T) {
	var contentType string
	srv := newDoHServer(t, "http", func(w http.ResponseWriter, r *http.Request) {
		w.Header()["Content-Type"] = []string{contentType}
		io.WriteString(w, "answer")
	})
	conn, err := NewHTTPPacketConn(http.DefaultTransport, srv.URL, 1, 100, turbotunnel.QueueOverflowDrop)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for value, ok := range map[string]bool{
		"application/dns-message":                true,
		"application/dns-message; charset=utf-8": true,
		"application/dns-message;charset":        true,
		"Application/DNS-Message":                true,
		"application/dns-message2":               false,
		"application/dns-json":                   false,
		"text/html; charset=utf-8":               false,
		"":                                       false,
	} {
		contentType = value
		if _, err := conn.send(conn.conns[0], []byte("query")); (err == nil) != ok {
			t.Errorf("%+q: got error %v", value, err)
		}
	}
}

// Requests without a TLS fingerprint go through the proxy of http.DefaultTransport,
// which is logged once, without the password. Those with one do not.
func TestDoHProxy(t *testing.T) {
	var requests atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer proxy.Close()
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxyURL.User = url.UserPassword("user", "secret")
	defer func(saved http.RoundTripper) { http.DefaultTransport = saved }(http.DefaultTransport)
	http.DefaultTransport = &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	var output bytes.Buffer
	defer log.SetOutput(log.StandardLogger().Out)
	log.SetOutput(&output)
	logProxy = sync.Once{}
	post := func(rt http.RoundTripper, url string) {
		t.Helper()
		resp, err := rt.RoundTrip(httptest.NewRequest("POST", url, nil))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}

	for range 3 {
		post(newDoHTransport(nil), "http://resolver.example/dns-query")
	}
	if n := requests.Load(); n != 3 {
		t.Errorf("%d of 3 requests went through the proxy", n)
	}
	if got := output.String(); strings.Count(got, "proxy "+proxy.URL) != 1 || strings.Contains(got, "user") {
		t.Errorf("log: %s", got)
	}

	for _, proto := range []string{"HTTP/1.1", "HTTP/2"} {
		srv := newDoHServer(t, proto, slowAnswer)
		rt := NewUTLSRoundTripper(&utls.Config{InsecureSkipVerify: true}, &utls.HelloFirefox_120)
		for range 3 {
			post(rt, srv.URL)
			rt.CloseIdleConnections()
		}
		if n := srv.requests.Load(); n != 3 || requests.Load() != 3 {
			t.Errorf("%s: %d of 3 requests went to the resolver directly", proto, n)
		}
	}
}
