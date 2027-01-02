package client

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// The queries go out evenly: under a steady demand, at most a fifth of those of a second in
// each 100 ms, and never more than rps in a second, also not after a pause.
func TestRateLimiterFlow(t *testing.T) {
	for _, rps := range []int{1, 5, 50, 200, 700} {
		synctest.Test(t, func(t *testing.T) {
			rl := NewRateLimiter(float64(rps))
			var times []time.Time
			for range 2 {
				time.Sleep(time.Minute)
				start, atOnce := time.Now(), 0
				for range 5 * rps {
					rl.Wait()
					times = append(times, time.Now())
					if time.Since(start) == 0 {
						atOnce++
					}
				}
				if expected := max(rps/10, min(rps, 2)); atOnce != expected {
					t.Errorf("%d queries per second: %d at once after a pause, expected %d", rps, atOnce, expected)
				}
				if d := time.Since(start); d > 5*time.Second {
					t.Errorf("%d queries per second: %d took %v", rps, 5*rps, d)
				}
			}
			most := func(i int, d time.Duration) (n int) {
				for ; i+n < len(times) && times[i+n].Sub(times[i]) < d; n++ {
				}
				return n
			}
			for i := range times {
				if n := most(i, time.Second); n > rps {
					t.Fatalf("%d queries per second: %d in a second", rps, n)
				}
				if n := most(i, 100*time.Millisecond); n > max(rps/5, 2) {
					t.Fatalf("%d queries per second: %d in 100 ms", rps, n)
				}
			}
		})
	}
}

// One session after another has the same limit.
func TestOneRateLimiterForAllSessions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tunnel := &Tunnel{TunnelServer: TunnelServer{ClientIDSize: 4, RPS: 5}}
		var limiters []*RateLimiter
		for _, of := range []*Tunnel{tunnel, tunnel, {original: tunnel, TunnelServer: tunnel.TunnelServer}} {
			resolver := newRecordingResolver()
			tr := &transport{resolverConn: resolver, remoteAddr: turbotunnel.DummyAddr{}, isAnswer: new(answerFilter)}
			of.openDNS(tr, dns.Name{[]byte("t"), []byte("example")}, nil)
			limiters = append(limiters, tr.dnsPacketConn.rateLimiter.Load())
			tr.dnsPacketConn.Close()
			close(resolver.answers)
		}
		if limiters[0] == nil || limiters[1] != limiters[0] || limiters[2] != limiters[0] {
			t.Errorf("the sessions have the limiters %p", limiters)
		}
	})
}

// What to send is chosen when the limiter lets a query pass, so that data does not wait
// behind a poll.
func TestDataNotBehindPollWithRPS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resolver, tr := openRecorded(TunnelServer{ClientIDSize: 4, RPS: 1})
		defer close(resolver.answers)
		defer tr.dnsPacketConn.Close()
		tr.dnsPacketConn.WriteTo([]byte("first"), tr.remoteAddr)
		synctest.Wait()
		time.Sleep(10 * time.Millisecond) // the next query may pass in a second
		tr.dnsPacketConn.pollChan <- struct{}{}
		synctest.Wait()
		tr.dnsPacketConn.WriteTo(bytes.Repeat([]byte{'x'}, 50), tr.remoteAddr)
		time.Sleep(1500 * time.Millisecond)
		resolver.mu.Lock()
		defer resolver.mu.Unlock()
		if len(resolver.queries) != 2 {
			t.Fatalf("%d queries", len(resolver.queries))
		}
		if next := resolver.queries[1].Question[0].Name; len(next[0]) < 50 {
			t.Errorf("a poll first: %v", next)
		}
	})
}

// At most one message waits in a transport that cannot send, also with a rate limit, so that
// they do not all go out at once when it can again. The DoH transport gets the limiter.
func TestRateLimitedTransportHoldsBack(t *testing.T) {
	const messages = 20
	var open atomic.Bool // whether the resolver answers
	var queries atomic.Int32

	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	go func() {
		for {
			p := make([]byte, 4096)
			n, addr, err := udp.ReadFrom(p)
			if err != nil {
				return
			}
			queries.Add(1)
			if open.Load() {
				udp.WriteTo(txtAnswer(p[:n]), addr)
			}
		}
	}()
	release := make(chan struct{})
	releaseAll := sync.OnceFunc(func() { close(release) })
	doh := newDoHServer(t, "http", func(w http.ResponseWriter, r *http.Request) {
		queries.Add(1)
		<-release
		answer(w)
	})
	t.Cleanup(releaseAll) // before the server ends, also if the test fails

	for name, test := range map[string]func() (transport net.PacketConn, addr net.Addr, queue <-chan []byte, answer func()){
		"UDP": func() (net.PacketConn, net.Addr, <-chan []byte, func()) {
			c, _, err := NewUDPPacketConn(udp.LocalAddr(), nil, 1, 2*time.Second, true, 100, turbotunnel.QueueOverflowDrop)
			if err != nil {
				t.Fatal(err)
			}
			return c, udp.LocalAddr(), c.OutgoingQueue(udp.LocalAddr()), func() { open.Store(true) }
		},
		"DoH": func() (net.PacketConn, net.Addr, <-chan []byte, func()) {
			c, err := NewHTTPPacketConn(http.DefaultTransport, doh.URL, 1, 100, turbotunnel.QueueOverflowDrop)
			if err != nil {
				t.Fatal(err)
			}
			return c, turbotunnel.DummyAddr{}, c.OutgoingQueue(turbotunnel.DummyAddr{}), releaseAll
		},
	} {
		t.Run(name, func(t *testing.T) {
			queries.Store(0)
			transport, addr, queue, answer := test()
			defer transport.Close()
			domain, err := dns.ParseName("t.example.com")
			if err != nil {
				t.Fatal(err)
			}
			conn := NewDNSPacketConn(transport, addr, domain, NewRateLimiter(1000), 101, 0, (&TunnelServer{ClientIDSize: 4}).wireConfig(domain), &ForgedStats{}, dns.RRTypeTXT, 100, turbotunnel.QueueOverflowDrop)
			defer conn.Close()
			// The DoH transport gets the limiter, for its copies, also a later one.
			if doh, ok := transport.(*HTTPPacketConn); ok {
				next, err := NewHTTPPacketConn(http.DefaultTransport, doh.urlString, 1, 100, turbotunnel.QueueOverflowDrop)
				if err != nil {
					t.Fatal(err)
				}
				defer next.Close()
				limiter, other := conn.rateLimiter.Load(), new(DNSPacketConn)
				other.rateLimiter.Store(limiter)
				other.shareLimiter(next)
				if doh.limiter.Load() != limiter || next.limiter.Load() != limiter {
					t.Error("the transport does not have the rate limiter")
				}
			}
			for range messages {
				conn.WriteTo([]byte(strings.Repeat("x", 20)), addr)
			}
			eventually(t, "no message waits", func() bool { return queries.Load() > 0 && len(queue) >= 1 })
			// Without holding back, the others would follow within 20 ms.
			var most []int
			for range 20 {
				time.Sleep(5 * time.Millisecond)
				most = append(most, len(queue))
			}
			if n := slices.Max(most); n > 1 {
				t.Errorf("%d messages wait in the transport", n)
			}
			answer()
			eventually(t, "some messages were never sent", func() bool { return queries.Load() >= messages })
		})
	}
}

// When a resolver is left, nothing more goes out: not what waits in a transport, and not what a worker has taken already, but cannot send
// yet. Only DoH requests that are under way go on. That is so for the field Resolver, see leave, and for one that is not in the list any more.
func TestNothingAfterLeave(t *testing.T) {
	for _, resolverType := range []ResolverType{ResolverTypeUDP, ResolverTypeTCP, ResolverTypeDOH, "Open"} {
		t.Run(string(resolverType)+" alone", func(t *testing.T) { testNothingAfterLeave(t, resolverType, false) })
		t.Run(string(resolverType)+" in a list", func(t *testing.T) { testNothingAfterLeave(t, resolverType, true) })
	}
}

func testNothingAfterLeave(t *testing.T, resolverType ResolverType, inList bool) {
	var queries, held atomic.Int32
	release := make(chan struct{})
	hold := func() { held.Add(1); <-release }
	expected, allowed := int32(1), int32(0) // how many are held back, and how many may leave
	r := Resolver{ResolverType: resolverType}
	switch resolverType {
	case ResolverTypeUDP: // each worker opens a socket
		udp, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { udp.Close() })
		go func() {
			for p := make([]byte, 4096); ; queries.Add(1) {
				if _, _, err := udp.ReadFrom(p); err != nil {
					return
				}
			}
		}()
		r.ResolverAddr, r.UDPWorkers, expected = udp.LocalAddr().String(), 20, 20
		r.DialerControl = func(string, string, syscall.RawConn) error { hold(); return nil }
	case ResolverTypeTCP: // the others wait behind the first one, which is in a Write already
		allowed = 1
		r.ResolverAddr = dotServer(t, func(_ int, conn *net.TCPConn) {
			for ; ; queries.Add(1) {
				if _, err := readMessage(conn); err != nil {
					return
				}
			}
		})
		r.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := new(net.Dialer).DialContext(ctx, network, addr)
			return heldConn{conn, hold, t.Context()}, err
		}
	case ResolverTypeDOH: // the requests wait for a connection
		r.ResolverAddr = newDoHServer(t, "http", func(w http.ResponseWriter, _ *http.Request) { queries.Add(1); answer(w) }).URL
		r.Fingerprints = noFingerprint
		r.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			hold()
			return new(net.Dialer).DialContext(context.WithoutCancel(ctx), network, addr)
		}
	default: // as with TCP
		allowed = 1
		r = Resolver{Open: func(context.Context) (net.PacketConn, error) {
			return heldPacketConn{turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, ""), hold, &queries, t.Context()}, nil
		}}
	}

	o := connectOptions{window: 256, forgedStats: new(ForgedStats), isAnswer: new(answerFilter)}
	var transport net.PacketConn
	var addr net.Addr = turbotunnel.DummyAddr{}
	var err error
	memory := new(resolverMemory)
	if inList {
		memory.set([]Resolver{r})
		transport, err = openMany(t.Context(), withDomains(memory, lineDomains), lineDomains[0], o, false)
	} else {
		transport, addr, err = r.connect(t.Context(), o)
	}
	if err != nil {
		t.Fatal(err)
	}
	conn := NewDNSPacketConn(transport, addr, testDomain(t), nil, 0, 0, turbotunnel.WireConfig{ClientIDSize: 4}, new(ForgedStats), dns.RRTypeTXT, 100, turbotunnel.QueueOverflowDrop)
	defer conn.Close()
	for range 50 {
		conn.WriteTo([]byte("waits"), addr)
	}
	eventually(t, "too few queries are held back", func() bool { return held.Load() >= expected })
	time.Sleep(50 * time.Millisecond) // more of them come into the transport
	many, _ := transport.(*manyConn)
	if many != nil {
		transport = many.ways[0].conn.PacketConn
	}
	doh, _ := transport.(*HTTPPacketConn)
	if doh != nil {
		doh.connsLock.Lock()
		for _, conn := range doh.conns {
			allowed += int32(conn.underWay)
		}
		doh.connsLock.Unlock()
		if allowed == 0 || allowed >= 50 {
			t.Fatalf("%d of 50 requests are under way", allowed)
		}
	}
	if many != nil {
		memory.set([]Resolver{{ResolverType: ResolverTypeTCP, ResolverAddr: "127.0.0.1:9"}})
		many.update()
	} else {
		conn.leave()
	}
	if transport, ok := transport.(interface{ Closed() <-chan struct{} }); ok {
		select {
		case <-transport.Closed():
		default:
			t.Error("what waits in the transport can still leave")
		}
	}
	close(release)
	for range 10 {
		conn.WriteTo([]byte("later"), addr)
	}
	time.Sleep(300 * time.Millisecond)
	if n := queries.Load(); n > allowed {
		t.Errorf("%d queries after that, expected at most %d", n, allowed)
	}
	if len(conn.transportErr) > 0 {
		t.Errorf("the tunnel takes it for a failure: %v", <-conn.transportErr)
	}
}

// Requests that the client itself ends are no failures of the DoH resolver, whose limit the tunnel remembers.
func TestEndedRequestsAreNoFailures(t *testing.T) {
	var underWay atomic.Int32
	r := Resolver{ResolverType: ResolverTypeDOH, ResolverAddr: "https://192.0.2.1/dns-query", RoundTripper: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		underWay.Add(1)
		<-r.Context().Done()
		return nil, r.Context().Err()
	})}
	conn, _, err := r.connect(t.Context(), connectOptions{window: 256, forgedStats: new(ForgedStats), isAnswer: new(answerFilter)})
	if err != nil {
		t.Fatal(err)
	}
	transport := conn.(*HTTPPacketConn)
	transport.WriteTo(query("ended"), turbotunnel.DummyAddr{})
	eventually(t, "no request begins", func() bool { return underWay.Load() > 0 })
	transport.retire()
	transport.Close()
	transport.running.Wait()
	transport.limit.lock.Lock()
	defer transport.limit.lock.Unlock()
	if n := transport.limit.failed; n > 0 {
		t.Errorf("they count as %d", n)
	}
}

// After Close, a DoH request that is under way still arrives: it can have what the program has sent just before.
func TestLastRequestAfterClose(t *testing.T) {
	for _, inList := range []bool{false, true} {
		t.Run(fmt.Sprintf("in a list %v", inList), func(t *testing.T) {
			var underWay, arrived atomic.Int32
			srv := newDoHServer(t, "http", func(w http.ResponseWriter, _ *http.Request) { arrived.Add(1); answer(w) })
			r := Resolver{ResolverType: ResolverTypeDOH, ResolverAddr: srv.URL, RoundTripper: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				underWay.Add(1)
				select {
				case <-time.After(100 * time.Millisecond): // the way to the resolver
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
				return http.DefaultTransport.RoundTrip(r)
			})}
			o := connectOptions{window: 256, forgedStats: new(ForgedStats), isAnswer: new(answerFilter)}
			var transport net.PacketConn
			var err error
			if inList {
				memory := new(resolverMemory)
				memory.set([]Resolver{r})
				transport, err = openMany(t.Context(), withDomains(memory, lineDomains), lineDomains[0], o, false)
			} else {
				transport, _, err = r.connect(t.Context(), o)
			}
			if err != nil {
				t.Fatal(err)
			}
			transport.WriteTo(query("last"), turbotunnel.DummyAddr{})
			eventually(t, "no request begins", func() bool { return underWay.Load() > 0 })
			transport.Close()
			eventually(t, "the request does not arrive", func() bool { return arrived.Load() > 0 })
		})
	}
}

// heldPacketConn is like heldConn, and counts what is sent.
type heldPacketConn struct {
	net.PacketConn
	hold func()
	sent *atomic.Int32
	ctx  context.Context
}

func (c heldPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.hold()
	c.sent.Add(1)
	return len(p), nil
}

func (c heldPacketConn) Close() error {
	<-c.ctx.Done()
	return c.PacketConn.Close()
}

// heldConn calls hold before each Write, and takes until ctx ends to close.
type heldConn struct {
	net.Conn
	hold func()
	ctx  context.Context
}

func (c heldConn) Close() error {
	<-c.ctx.Done()
	return c.Conn.Close()
}

func (c heldConn) Write(p []byte) (int, error) {
	c.hold()
	return c.Conn.Write(p)
}

// The copy of a query that looks for a new connection to a DoH resolver counts as well.
func TestRPSCountsDoHCopies(t *testing.T) {
	for _, limit := range []func(*HTTPPacketConn) *atomic.Pointer[RateLimiter]{
		func(c *HTTPPacketConn) *atomic.Pointer[RateLimiter] { return &c.limiter },
		func(c *HTTPPacketConn) *atomic.Pointer[RateLimiter] { return &c.ownLimit },
	} {
		testRPSCountsDoHCopies(t, limit)
	}
}

func testRPSCountsDoHCopies(t *testing.T, limit func(*HTTPPacketConn) *atomic.Pointer[RateLimiter]) {
	var requests atomic.Int32
	release := make(chan struct{})
	srv := newDoHServer(t, "http", func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		<-release
		answer(w)
	})
	t.Cleanup(func() { close(release) })
	conn := connect(t, dohTunnel(t, srv.URL, nil))
	defer conn.Close()
	limiter := NewRateLimiter(1)
	limiter.Wait() // the next query may pass in a second
	limit(conn).Store(limiter)
	conn.connsLock.Lock()
	conn.patience = time.Millisecond
	conn.connsLock.Unlock()
	start := time.Now()
	conn.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
	eventually(t, "no request", func() bool { return requests.Load() == 1 })
	time.Sleep(10 * time.Millisecond) // more than patience
	conn.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
	eventually(t, "no copy", func() bool { return requests.Load() == 3 })
	if d := time.Since(start); d < 900*time.Millisecond {
		t.Errorf("the copy after %v, although the limit is 1 per second", d)
	}
}

// Without a free connection, the message goes out as a copy first, and then as itself. Both
// count.
func TestRPSCountsDoHCopyWithoutFreeConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var requests atomic.Int32
		release := make(chan struct{})
		rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			requests.Add(1)
			io.Copy(io.Discard, r.Body)
			<-release
			return &http.Response{StatusCode: http.StatusOK, ProtoMajor: 2, Header: http.Header{"Content-Type": {"application/dns-message"}}, Body: io.NopCloser(strings.NewReader("answer"))}, nil
		})
		// One connection for one request at a time.
		c := newHTTPPacketConn([]http.RoundTripper{rt}, &dohLimit{urlString: "https://192.0.2.1/"}, 1, 1, 100, turbotunnel.QueueOverflowDrop)
		c.newTransport = func() http.RoundTripper { return rt }
		limiter := NewRateLimiter(100)
		c.limiter.Store(limiter)
		for range 2 {
			limiter.Wait() // as the DNSPacketConn does for each message
			c.WriteTo([]byte("message"), turbotunnel.DummyAddr{})
		}
		time.Sleep(20 * time.Second)
		close(release)
		time.Sleep(5 * time.Second)
		counted := 0
		limiter.mu.Lock()
		for _, at := range limiter.sent {
			if !at.IsZero() {
				counted++
			}
		}
		limiter.mu.Unlock()
		if n := int(requests.Load()); n < 3 || n != counted {
			t.Errorf("%d requests, the limiter has counted %d", n, counted)
		}
		c.Close()
		time.Sleep(time.Minute)
	})
}

func TestRateLimiterOfTunnel(t *testing.T) {
	var rate queryRate
	if rate.limiter(0) != nil {
		t.Error("a limiter without a limit")
	}
	five := rate.limiter(5)
	if five == nil || rate.limiter(5) != five {
		t.Error("not the same limiter again")
	}
	if ten := rate.limiter(10); ten == five || len(ten.sent) != 10 {
		t.Error("a new limit has no new limiter")
	}
	if n := len(NewRateLimiter(1e12).sent); n != maxRPS {
		t.Errorf("a limiter for %d queries, expected %d", n, maxRPS)
	}
}

// A later transport gets the rate limiter as well.
func TestRateLimiterAfterReplace(t *testing.T) {
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	var transports [2]*HTTPPacketConn
	for i := range transports {
		transports[i], err = NewHTTPPacketConn(http.DefaultTransport, "http://127.0.0.1:9", 1, 10, turbotunnel.QueueOverflowDrop)
		if err != nil {
			t.Fatal(err)
		}
		defer transports[i].Close()
	}
	limiter := NewRateLimiter(1)
	conn := NewDNSPacketConn(transports[0], turbotunnel.DummyAddr{}, domain, limiter, 101, 0, (&TunnelServer{ClientIDSize: 4}).wireConfig(domain), &ForgedStats{}, dns.RRTypeTXT, 10, turbotunnel.QueueOverflowDrop)
	defer conn.Close()
	conn.replace(transports[1], turbotunnel.DummyAddr{}, new(knownSession))
	for i, transport := range transports {
		if transport.limiter.Load() != limiter {
			t.Errorf("transport %d does not have the rate limiter", i)
		}
	}
}

// A copy that has reserved its place goes before those that wait, and counts for the limit.
func TestReserve(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limiter := NewRateLimiter(10)
		for range 100 { // until it is even
			limiter.Wait()
		}
		waits := []time.Duration{limiter.reserve(), limiter.reserve()}
		begin := time.Now()
		limiter.Wait()
		waits = append(waits, time.Since(begin))
		for i, expected := range []time.Duration{100, 200, 300} {
			if d := waits[i] - expected*time.Millisecond; d < -time.Millisecond || d > time.Millisecond {
				t.Errorf("place %d: after %v", i, waits[i])
			}
		}
		time.Sleep(time.Minute)
		if d := limiter.reserve(); d != 0 {
			t.Errorf("after a pause: %v", d)
		}
		if d := (*RateLimiter)(nil).reserve(); d != 0 {
			t.Errorf("without a limit: %v", d)
		}
	})
}

// Only what may pass at this moment has nothing left to wait for: after a few at once, that is one after another.
func TestRateLimiterLeftNow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rl, n := NewRateLimiter(100), 0
		for ; rl.leftNow(time.Now()) == 0; n++ {
			rl.reserve()
		}
		if left := rl.leftNow(time.Now()); n != 10 || left != 10*time.Millisecond {
			t.Errorf("%d queries may pass at once, and the next one after %v, expected 10 and 10ms", n, left)
		}
	})
}
