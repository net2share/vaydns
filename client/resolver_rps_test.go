package client

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// mostInASecond returns the largest number of queries that a resolver has got within a second.
func (r *lineResolver) mostInASecond() (most int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	first := 0
	for i, at := range r.asked {
		for at.Sub(r.asked[first]) >= time.Second {
			first++
		}
		most = max(most, i-first+1)
	}
	return most
}

// The near one gets as much as it may, and the other one the rest.
func TestResolverRPS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near, other := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 90 * time.Millisecond}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		limited := near.udp(addrA)
		limited.RPS = 100
		l.openWith(t, limited, other.udp(addrB))
		defer func() { l.Close() }()
		l.run(5*time.Second, 0)
		begin := time.Now()
		l.run(20*time.Second, 0)
		if n := near.count(begin); n < 1900 || near.mostInASecond() > 100 {
			t.Errorf("the near one got %d queries in 20 s, at most %d in a second, expected 100", n, near.mostInASecond())
		}
		if n := other.count(begin); n < 10000 {
			t.Errorf("the other one got only %d", n)
		}

		// Also while it is the only one that works, and with queries that do not wait for their turn.
		other.set(lost)
		l.run(10*time.Second, 0)
		for range 500 {
			l.send(true, true)
		}
		time.Sleep(10 * time.Second)
		if n := near.mostInASecond(); n > 100 {
			t.Errorf("the only one that works got %d queries in a second", n)
		}
		if s := l.statusOf(addrA); s.SlowRoundTrip > 100*time.Millisecond { // the time that a query waits here is not the resolver's
			t.Errorf("answers seem to take up to %v", s.SlowRoundTrip)
		}

		// A new number counts at once, and the resolver goes on as it is.
		other.set(nil)
		since, conn := l.statusOf(addrA).Since, l.ways[0].conn
		set := func(rps float64) {
			limited.RPS = rps
			conns, _ := l.memory.set([]Resolver{limited, other.udp(addrB)})
			for _, c := range conns {
				c.update()
			}
		}
		set(300)
		l.run(2*time.Second, 0)
		begin = time.Now()
		l.run(10*time.Second, 0)
		if n := near.count(begin); n < 2800 || n > 3100 {
			t.Errorf("with 300, it got %d queries in 10 s", n)
		}
		if s := l.statusOf(addrA); !s.Since.Equal(since) || s.Resolver.RPS != 300 || l.ways[0].conn != conn {
			t.Errorf("a new limit has opened it again: %+v", s)
		}
		set(0)
		begin = time.Now()
		l.run(5*time.Second, 0)
		if n := near.count(begin); n < 5000 {
			t.Errorf("without a limit, it got only %d queries in 5 s", n)
		}

		// After Reset, the last second still counts for the resolver.
		set(100)
		l.run(3*time.Second, 0)
		near.mu.Lock()
		near.asked = nil
		near.mu.Unlock()
		l.run(1500*time.Millisecond, 0)
		l.memory.forget()
		old := l.manyConn
		l.openWith(t, l.memory.list...)
		old.retire()
		l.run(3*time.Second, 0)
		old.Close()
		if n := near.mostInASecond(); n > 100 {
			t.Errorf("around Reset, it got %d queries in a second", n)
		}
	})
}

// Looks and repeats count as well.
func TestResolverRPSCopies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		good, far := &lineResolver{rtt: 50 * time.Millisecond, what: func(n int, _ bool) string {
			if n%3 == 0 {
				return "lost"
			}
			return ""
		}}, &lineResolver{rtt: 80 * time.Millisecond}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		a, b := good.udp(addrA), far.udp(addrB)
		a.RPS, b.RPS = 50, 20
		l.openWith(t, a, b)
		defer func() { l.Close() }()
		l.run(30*time.Second, 0)
		if n, m := good.mostInASecond(), far.mostInASecond(); n > 50 || m > 20 {
			t.Errorf("%d and %d queries in a second, expected 50 and 20", n, m)
		}
		if n := len(good.asked) + len(far.asked); n < 1800 {
			t.Errorf("only %d queries in 30 s", n)
		}
	})
}

// With less than a query in two seconds, the tries of one that is not in use do not pile up.
func TestResolverRPSVeryLow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		good, far := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 600 * time.Millisecond}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		slow := far.udp(addrB)
		slow.RPS = 0.05
		l.openWith(t, good.udp(addrA), slow)
		defer l.Close()
		l.run(10*time.Minute, 20*time.Millisecond)
		l.manyConn.mu.Lock()
		defer l.manyConn.mu.Unlock()
		if n := len(l.ways[1].waiting); n > 2 {
			t.Errorf("%d queries wait for the limit", n)
		}
	})
}

// The copies of a DoH transport count as well, also with a new number.
func TestResolverRPSDoH(t *testing.T) {
	srv := newDoHServer(t, "http", func(w http.ResponseWriter, _ *http.Request) { answer(w) })
	r := Resolver{ResolverType: ResolverTypeDOH, ResolverAddr: srv.URL, Fingerprints: noFingerprint, RPS: 10}
	l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
	l.memory.set([]Resolver{r})
	conn, err := openMany(t.Context(), withDomains(l.memory, lineDomains), lineDomains[0], connectOptions{window: 256, forgedStats: &ForgedStats{log: l.log}, isAnswer: new(answerFilter)}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, rps := range []float64{10, 30, 0} {
		r.RPS = rps
		l.memory.set([]Resolver{r})
		conn.update()
		conn.mu.Lock()
		w := conn.ways[0]
		transport, limiter := w.conn, w.limiter
		conn.mu.Unlock()
		if transport == nil {
			t.Fatal("a new number has opened the resolver again")
		}
		if own := transport.PacketConn.(*HTTPPacketConn).ownLimit.Load(); own != limiter || (own == nil) != (rps == 0) || own != nil && len(own.sent) != int(rps) {
			t.Errorf("with %v, the transport has the limit %v, and the resolver %v", rps, own, limiter)
		}
	}
}

func TestResolverRPSSettings(t *testing.T) {
	r := (&lineResolver{}).udp(addrA)
	r.RPS = 2
	for _, r.ResolverType = range []ResolverType{ResolverTypeUDP, ResolverTypeTCP, ResolverTypeDOT, ResolverTypeDOH} {
		if w := r.warnings(); len(w) != 1 || !strings.Contains(w[0], "very low") {
			t.Errorf("%s: the warnings are %q", r.ResolverType, w)
		}
	}
	r.ResolverType = ResolverTypeUDP
	open := (&lineResolver{}).resolver()
	open.RPS = 100
	for expected, limits := range map[string][]float64{"0": {0, math.NaN()}, "50": {50, 50}, "50,0,20": {50, -1, 20}} {
		tunnel := new(Tunnel)
		for _, rps := range limits {
			tunnel.Resolvers = append(tunnel.Resolvers, Resolver{ResolverType: ResolverTypeUDP, RPS: rps})
		}
		tunnel.logSettings(func(_ string, args ...any) {
			if line := fmt.Sprint(args...); !strings.Contains(line, " Resolver.RPS="+expected+" ") {
				t.Errorf("with the limits %v, the log says %s", limits, line)
			}
		})
	}
	if err := open.checkConnection(); err != nil {
		t.Error(err)
	}
	for _, test := range [][3]float64{{0, 0, 0}, {5, 0, 5}, {0, 7, 7}, {5, 7, 5}, {9, 7, 7}, {-1, 7, 7}, {5, -1, 5}, {math.NaN(), 7, 7}, {5, math.NaN(), 5}, {math.Inf(1), 7, 7}, {5, math.Inf(1), 5}} {
		if got := lowerLimit(test[0], test[1]); got != test[2] {
			t.Errorf("%v and %v: %v, expected %v", test[0], test[1], got, test[2])
		}
	}

	// It also counts for the field Resolver.
	tunnel := &Tunnel{Resolver: r, TunnelServer: TunnelServer{RPS: 50, Addr: dns.Name{[]byte("t"), []byte("example")}}}
	tunnel.Resolver.RPS = 30
	tr := transport{resolverConn: newEchoingConn(), forgedStats: new(ForgedStats), isAnswer: new(answerFilter)}
	tunnel.openDNS(&tr, tunnel.TunnelServer.Addr, nil)
	defer tr.dnsPacketConn.Close()
	if n := len(tr.dnsPacketConn.rateLimiter.Load().sent); n != 30 {
		t.Errorf("the limit is %d, expected 30", n)
	}
}

// What waits for the limit goes as soon as it may, also if no answer wakes the sender.
func TestResolverRPSAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		far := &lineResolver{rtt: 900 * time.Millisecond}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		limited := far.udp(addrA)
		limited.RPS = 50
		l.openWith(t, limited)
		defer l.Close()
		l.run(5*time.Second, 0)
		far.set(lost)
		begin := time.Now()
		l.run(900*time.Millisecond, 0)
		if n := far.count(begin); n < 43 {
			t.Errorf("%d queries in 0.9 s, expected 45", n)
		}
	})
}

// One with a small limit takes nothing away from the others.
func TestResolverRPSRest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		count := func(limit float64) int {
			near, other := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 90 * time.Millisecond}
			l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
			list := []Resolver{other.udp(addrB)}
			if limit > 0 {
				limited := near.udp(addrA)
				limited.RPS = limit
				list = append(list, limited)
			}
			l.openWith(t, list...)
			defer l.Close()
			l.run(5*time.Second, 0)
			begin := time.Now()
			l.run(20*time.Second, 0)
			return other.count(begin)
		}
		if alone, beside := count(0), count(20); beside < alone*95/100 {
			t.Errorf("beside one with a limit of 20 per second, the other one gets %d queries, alone %d", beside, alone)
		}
	})
}

// A limit is only remembered while it counts, however many resolvers come and go.
func TestResolverRPSMemory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := new(resolverMemory)
		one := func(i int) (Resolver, *judgement, *resolverRecord) {
			r := Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: fmt.Sprintf("192.0.2.%d:53", i), RPS: 100}
			m.set([]Resolver{r})
			record := m.record(r)
			record.limit(r.RPS)
			return r, m.judgement(r, "t.example"), record
		}
		for i := range 100 {
			one(i)
		}
		if n, k := len(m.judgements), len(m.records); n != 1 || k != 1 {
			t.Errorf("%d judgements and %d records stay, although no query has passed", n, k)
		}
		for i := range 100 {
			_, j, record := one(i)
			record.limiter.reserve()
			j.limited, j.maxRate = backOff{time.Now().Add(-time.Hour), time.Minute}, 70 // over
			time.Sleep(100 * time.Millisecond)
		}
		if n, k := len(m.judgements), len(m.records); n != 1 || k < 10 || k > 11 {
			t.Errorf("%d judgements and %d records stay, expected one, and those of the last second", n, k)
		}
		last, oldJudgement, old := one(100)
		old.limiter.reserve()
		old.failed = true
		oldJudgement.limited, oldJudgement.maxRate = backOff{time.Now().Add(-time.Hour), time.Minute}, 70
		m.set([]Resolver{{ResolverType: ResolverTypeUDP, ResolverAddr: addrA}})
		if j := m.judgement(last, "t.example"); j == oldJudgement || j.maxRate != 0 {
			t.Errorf("a slow-down that is over stays: %+v", j)
		}
		if record := m.record(last); record == old || record.limiter != old.limiter || record.rps != 100 || record.failed {
			t.Errorf("only the limit has to stay: %+v", record)
		}
	})
}

// The limit is for the resolver, whatever the domain is. So it goes on when the tunnel connects again with another one.
func TestResolverRPSOtherDomain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &lineResolver{rtt: 20 * time.Millisecond}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		limited := a.udp(addrA)
		limited.RPS = 50
		l.openWith(t, limited)
		l.run(3*time.Second, 0)
		limiter, judgement := l.ways[0].limiter, l.ways[0].judgement
		l.openAgain(t, "t.example.net")
		defer l.Close()
		if w := l.ways[0]; w.limiter != limiter || w.judgement == judgement {
			t.Error("the limit has to go on, but not what is known about the resolver with the last domain")
		}
		l.run(3*time.Second, 0)
		if n := a.mostInASecond(); n > 50 {
			t.Errorf("it got %d queries in a second", n)
		}
	})
}

// A transport over TCP or DoT repeats queries by itself, but not with a limit: these would not count.
func TestResolverRPSOverTCP(t *testing.T) {
	var mu sync.Mutex
	var asked []time.Time
	addr := dotServer(t, func(_ int, conn *net.TCPConn) {
		var writing sync.Mutex
		for n := 0; ; n++ {
			p, err := readMessage(conn)
			if err != nil {
				return
			}
			mu.Lock()
			asked = append(asked, time.Now())
			mu.Unlock()
			what := ""
			if n%2 == 1 {
				what = "refused"
			}
			time.AfterFunc(50*time.Millisecond, func() {
				writing.Lock()
				defer writing.Unlock()
				writeMessage(conn, lineAnswer(p, what))
			})
		}
	})
	domain := dns.Name{[]byte("t"), []byte("example")}
	for _, kind := range []string{"in a list", "alone", "with Open"} {
		r := Resolver{ResolverType: ResolverTypeTCP, ResolverAddr: addr, RPS: 50}
		tunnel := &Tunnel{TunnelServer: TunnelServer{ClientIDSize: 4, Addr: domain}}
		switch kind {
		case "in a list":
			tunnel.memory.set([]Resolver{r})
		case "alone":
			tunnel.Resolver = r
		case "with Open":
			ours := r
			ours.RPS = 0 // that of ours would have no effect
			tunnel.memory.set([]Resolver{{Open: func(ctx context.Context) (net.PacketConn, error) { return ours.PacketConn(ctx) }, RPS: 50}})
		}
		withDomains(&tunnel.memory, []dns.Name{domain})
		tr := transport{forgedStats: new(ForgedStats), isAnswer: new(answerFilter), from: domain}
		if err := tunnel.openResolver(t.Context(), &tr); err != nil {
			t.Fatal(err)
		}
		tunnel.openDNS(&tr, domain, nil)
		mu.Lock()
		asked = nil
		mu.Unlock()
		for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			tr.dnsPacketConn.WriteTo(fmt.Appendf(nil, "%060d", time.Now().UnixNano()), turbotunnel.DummyAddr{})
		}
		mu.Lock()
		if n := len(asked); n < 100 || n > 200 { // 260 if the repeats do not count
			t.Errorf("%s: %d queries in 3 s, expected 150", kind, n)
		}
		mu.Unlock()
		if kind == "in a list" { // a new number counts for the connection that is open
			many := tr.resolverConn.(*manyConn)
			for _, rps := range []float64{0, 50} {
				r.RPS = rps
				tunnel.memory.set([]Resolver{r})
				many.update()
				if repeats := many.ways[0].conn.PacketConn.(*TLSPacketConn).limit.repeats(); repeats != (rps == 0) {
					t.Errorf("with a new limit of %v, the connection repeats queries: %v", rps, repeats)
				}
			}
		}
		tr.dnsPacketConn.Close()
		tr.resolverConn.Close()
	}

	// The limit for all counts for each connection, too, also after a new list.
	r := Resolver{ResolverType: ResolverTypeTCP, ResolverAddr: addr}
	tunnel := &Tunnel{TunnelServer: TunnelServer{ClientIDSize: 4, Addr: domain, RPS: 50}}
	tunnel.memory.set([]Resolver{r})
	withDomains(&tunnel.memory, []dns.Name{domain})
	tr := transport{forgedStats: new(ForgedStats), isAnswer: new(answerFilter), from: domain}
	if err := tunnel.openResolver(t.Context(), &tr); err != nil {
		t.Fatal(err)
	}
	defer tr.resolverConn.Close()
	tunnel.openDNS(&tr, domain, nil)
	defer tr.dnsPacketConn.Close()
	many := tr.resolverConn.(*manyConn)
	many.update()
	if many.ways[0].conn.PacketConn.(*TLSPacketConn).limit.repeats() {
		t.Error("with a limit for all, the connection repeats queries")
	}
}

// The limit of the field Resolver goes with it.
func TestResolverRPSOfField(t *testing.T) {
	tunnel := &Tunnel{Resolver: Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: addrA, RPS: 20}, TunnelServer: TunnelServer{RPS: 50}}
	settings := &Tunnel{Resolver: tunnel.Resolver, TunnelServer: tunnel.TunnelServer, original: tunnel} // as of a link
	if n := len(settings.rateLimiter().sent); n != 20 {
		t.Errorf("the limit is %d, expected 20", n)
	}
	tunnel.memory.set([]Resolver{{ResolverType: ResolverTypeUDP, ResolverAddr: addrB}})
	if n := len(settings.rateLimiter().sent); n != 50 {
		t.Errorf("with a list, the limit is %d, expected that for all", n)
	}
}

// If the connection cannot take a query that has waited for the limit, it is lost, and nobody waits for that.
func TestResolverRPSFullQueue(t *testing.T) {
	c := &wayConn{queries: make(chan *dnsQuery, 1)}
	done := make(chan struct{})
	go func() { c.add(nil); c.add(nil); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("a query waits for room")
	}
}

func newEchoingConn() echoingResolver {
	return echoingResolver{make(chan []byte, 1024), make(chan struct{})}
}
