package client

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
			of.openDNS(tr, dns.Name{[]byte("t"), []byte("example")})
			limiters = append(limiters, tr.dnsPacketConn.rateLimiter)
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

// With a rate limit, at most one message waits in a transport that cannot send, so that
// they do not all go out at once when it can again.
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
				(&DNSPacketConn{rateLimiter: conn.rateLimiter}).shareLimiter(next)
				if doh.limiter.Load() != conn.rateLimiter || next.limiter.Load() != conn.rateLimiter {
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

// The copy of a query that looks for a new connection to a DoH resolver counts as well.
func TestRPSCountsDoHCopies(t *testing.T) {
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
	conn.limiter.Store(limiter)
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

// Without a rate limit, the transport takes what there is, as before.
func TestNoHoldingBackWithoutRPS(t *testing.T) {
	udp := udpResolver(t, func([]byte) []byte { return nil })
	c, _, err := NewUDPPacketConn(udp.LocalAddr(), nil, 1, time.Minute, true, 100, turbotunnel.QueueOverflowDrop)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	conn := NewDNSPacketConn(c, udp.LocalAddr(), domain, nil, 101, 0, (&TunnelServer{ClientIDSize: 4}).wireConfig(domain), &ForgedStats{}, dns.RRTypeTXT, 100, turbotunnel.QueueOverflowDrop)
	defer conn.Close()
	for range 20 {
		conn.WriteTo([]byte(strings.Repeat("x", 20)), udp.LocalAddr())
	}
	eventually(t, "the messages wait before the transport", func() bool { return len(c.OutgoingQueue(udp.LocalAddr())) > 10 })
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

func TestWaitUntilTaken(t *testing.T) {
	var queue chan []byte
	var taken, closed, replaced, done chan struct{}
	take := func() {
		<-queue
		noteTaken(taken)
	}
	for _, test := range []struct {
		name     string
		messages int // in the queue
		event    func()
		expected bool // whether it returns after event
	}{
		{"the last one is taken", 1, take, true},
		{"another one waits", 2, take, false},
		{"both are taken", 2, func() { take(); take() }, true},
		{"the session ends", 1, func() { close(closed) }, true},
		{"another transport", 1, func() { close(replaced) }, true},
		{"the transport is closed", 1, func() { close(done) }, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				queue, taken = make(chan []byte, 2), make(chan struct{}, 1)
				closed, replaced, done = make(chan struct{}), make(chan struct{}), make(chan struct{})
				for range test.messages {
					queue <- nil
				}
				var returned atomic.Bool
				go func() {
					waitUntilTaken(queue, taken, closed, replaced, done)
					returned.Store(true)
				}()
				synctest.Wait()
				if returned.Load() {
					t.Fatal("does not wait")
				}
				test.event()
				synctest.Wait()
				if returned.Load() != test.expected {
					t.Errorf("returned: %v, expected %v", returned.Load(), test.expected)
				}
				for len(queue) > 0 { // so that the goroutine ends
					take()
				}
			})
		})
	}
}
