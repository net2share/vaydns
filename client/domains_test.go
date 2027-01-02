package client

import (
	"bytes"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/net2share/vaydns/dns"
)

// sleepIdle returns only when all that happens at that moment is over, so that the test can look at the state.
func sleepIdle(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

// The tests with a real server are in vaydns-server/client_domains_test.go. Here, time is simulated as in many_test.go.

func namesOf(t *testing.T, texts ...string) (list []dns.Name) {
	t.Helper()
	for _, text := range texts {
		name, err := dns.ParseName(text)
		if err != nil {
			t.Fatal(err)
		}
		list = append(list, name)
	}
	return list
}

// domainCount counts the queries of a resolver for each domain, and says what becomes of them. The domains have two labels.
type domainCount struct {
	mu    sync.Mutex
	asked map[string][]time.Time
	good  int                                       // how many were answered
	what  map[string]func(times []time.Time) string // for a domain, with the times of its queries; the last one is this one
}

func (d *domainCount) about(p []byte) string {
	m, err := dns.MessageFromWireFormat(slices.Clone(p))
	if err != nil {
		panic(err)
	}
	name := m.Question[0].Name
	domain := name[len(name)-2:].String()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.asked == nil {
		d.asked = make(map[string][]time.Time)
	}
	d.asked[domain] = append(d.asked[domain], time.Now())
	result := ""
	if what := d.what[domain]; what != nil {
		result = what(d.asked[domain])
	}
	if result == "" {
		d.good++
	}
	return result
}

func (d *domainCount) count(domain string, since time.Time) (n int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, t := range d.asked[domain] {
		if !t.Before(since) {
			n++
		}
	}
	return n
}

func (d *domainCount) set(domain string, what func([]time.Time) string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.what == nil {
		d.what = make(map[string]func([]time.Time) string)
	}
	d.what[domain] = what
}

func allLost([]time.Time) string { return "lost" }

// above returns what happens to the queries above this number per second, of which a tenth can come at once.
func above(rate float64, what string) func([]time.Time) string {
	var b bucket
	return func(times []time.Time) string {
		if b.fill(times[len(times)-1], rate, rate/10) < 1 {
			return what
		}
		b.tokens--
		return ""
	}
}

// newDomainLine returns a tunnel with these domains, and the counts of each resolver.
func newDomainLine(t *testing.T, domains []string, resolvers ...*lineResolver) (*lineTunnel, []*domainCount) {
	t.Helper()
	l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int), domains: namesOf(t, domains...)}
	var counts []*domainCount
	for _, r := range resolvers {
		d := new(domainCount)
		r.about = d.about
		counts = append(counts, d)
	}
	return l, counts
}

// state returns the state of a pair, with the number of the resolver.
func (l *lineTunnel) state(resolver, domain int) ResolverStatus {
	return l.memory.status(nil)[resolver*len(l.domains)+domain]
}

// All domains of a resolver share the work, and together they have the same room as one.
func TestDomainsShare(t *testing.T) {
	most := make(map[int]int)
	for n := 1; n <= 3; n++ {
		synctest.Test(t, func(t *testing.T) {
			r := &lineResolver{rtt: 100 * time.Millisecond}
			names := []string{"a.example", "b.example", "c.example"}[:n]
			l, counts := newDomainLine(t, names, r)
			l.open(t, r)
			defer l.Close()
			l.run(2*time.Second, time.Millisecond)
			since := time.Now()
			l.run(5*time.Second, time.Millisecond)
			all := r.count(since)
			for _, name := range names {
				if got := counts[0].count(name, since); got < all/n*9/10 || got > all/n*11/10+1 {
					t.Errorf("%d domains: %d of %d queries for %s", n, got, all, name)
				}
			}
			sleepIdle(2 * time.Second)
			// More than there is room for, without a pause.
			for range 2000 {
				l.manyConn.mu.Lock()
				_, hasRoom := l.choose(longSize, usualPacket, time.Now())
				l.manyConn.mu.Unlock()
				if !hasRoom {
					break
				}
				l.ask(true)
			}
			most[n] = r.most
			if missing := l.missing(); missing > most[n] {
				t.Errorf("%d domains: %d queries have no answer", n, missing)
			}
		})
	}
	if most[1] < 100 || most[2] != most[1] || most[3] != most[1] {
		t.Errorf("queries under way with 1 to 3 domains: %v", most)
	}
}

// A resolver with several domains that work does not get more of the queries than one with a single one.
func TestDomainsShareOfResolvers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		both, one := &lineResolver{rtt: 100 * time.Millisecond}, &lineResolver{rtt: 100 * time.Millisecond}
		l, counts := newDomainLine(t, []string{"a.example", "b.example"}, both, one)
		counts[1].set("b.example", allLost)
		l.open(t, both, one)
		defer l.Close()
		l.run(10*time.Second, 2*time.Millisecond)
		since := time.Now()
		l.run(10*time.Second, 2*time.Millisecond)
		if x, y := both.count(since), one.count(since); x > y*5/4 || y > x*5/4 {
			t.Errorf("the resolver with two domains got %d queries, the one with one %d", x, y)
		}
		if n := counts[1].count("b.example", since); n > 10 {
			t.Errorf("%d queries for the blocked domain", n)
		}
	})
}

// A resolver that blocks a domain is still used for the others, and that domain through the other resolvers. When the block ends, the
// pair is used again.
func TestDomainBlocked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x, y := &lineResolver{rtt: 100 * time.Millisecond}, &lineResolver{rtt: 100 * time.Millisecond}
		l, counts := newDomainLine(t, []string{"a.example", "b.example"}, x, y)
		l.open(t, x, y)
		defer l.Close()
		l.run(5*time.Second, 5*time.Millisecond)
		counts[0].set("b.example", allLost)
		l.run(10*time.Second, 5*time.Millisecond)
		since := time.Now()
		l.run(20*time.Second, 5*time.Millisecond)
		if n := counts[0].count("b.example", since); n > 40 {
			t.Errorf("%d queries for the blocked domain through the resolver that blocks it", n)
		}
		for i, c := range []struct {
			count  *domainCount
			domain string
		}{{counts[0], "a.example"}, {counts[1], "a.example"}, {counts[1], "b.example"}} {
			if n := c.count.count(c.domain, since); n < 500 {
				t.Errorf("pair %d got only %d queries", i, n)
			}
		}
		want := []ResolverState{ResolverInUse, ResolverResting, ResolverInUse, ResolverInUse}
		for i, s := range l.memory.status(nil) {
			if s.State != want[i] || s.Domain.String() != l.domains[i%2].String() {
				t.Errorf("entry %d is about %s and says %v", i, s.Domain, s.State)
			}
		}
		if l.log.count("for b.example does not answer, but others do") != 1 {
			t.Errorf("the log says %q", l.log.text)
		}
		sleepIdle(3 * time.Second)
		if n := l.missing(); n > 0 {
			t.Errorf("%d queries have no answer", n)
		}
		counts[0].set("b.example", nil)
		l.run(40*time.Second, 5*time.Millisecond)
		since = time.Now()
		l.run(5*time.Second, 5*time.Millisecond)
		if n := counts[0].count("b.example", since); n < 150 || l.state(0, 1).State != ResolverInUse {
			t.Errorf("after the block, the pair got only %d queries, and its state is %v", n, l.state(0, 1).State)
		}
	})
}

// A resolver that gives each domain so many answers per second brings twice as many with two domains, and three times as many with three.
func TestDomainsLimited(t *testing.T) {
	for _, what := range []string{"lost", "refused"} {
		var answered [4]int
		for n := 1; n <= 3; n++ {
			synctest.Test(t, func(t *testing.T) {
				r := &lineResolver{rtt: 100 * time.Millisecond}
				names := []string{"a.example", "b.example", "c.example"}[:n]
				l, counts := newDomainLine(t, names, r)
				for _, name := range names {
					counts[0].set(name, above(100, what))
				}
				l.open(t, r)
				defer l.Close()
				l.run(5*time.Second, 2*time.Millisecond)
				before, start := counts[0].good, time.Now()
				l.run(20*time.Second, 2*time.Millisecond)
				answered[n] = (counts[0].good - before) / 20
				for i, name := range names {
					w := l.ways[i]
					t.Logf("%s %d %s: asked %d, share %.2f refused %.2f unseen %.2f rtt %v resting %v waiting %d", what, n, name, counts[0].count(name, start)/20, w.share, w.refused, w.unseen, w.rtt, w.resting, len(w.waiting))
				}
			})
		}
		if answered[1] < 70 || answered[2] < answered[1]*18/10 || answered[3] < answered[1]*26/10 {
			t.Errorf("%s: answers per second with 1 to 3 domains: %v", what, answered[1:])
		}
	}
}

// When one of two resolvers begins to lose queries, the client leaves it as soon with several domains as with one.
func TestDomainsResolverGetsWorse(t *testing.T) {
	var asked [4]int
	for n := 1; n <= 3; n++ {
		for range 10 {
			synctest.Test(t, func(t *testing.T) {
				x, y := &lineResolver{rtt: 100 * time.Millisecond}, &lineResolver{rtt: 100 * time.Millisecond}
				names := []string{"a.example", "b.example", "c.example"}[:n]
				l, counts := newDomainLine(t, names, x, y)
				l.open(t, x, y)
				defer l.Close()
				l.run(5*time.Second, 4*time.Millisecond)
				for _, name := range names {
					counts[0].set(name, func([]time.Time) string {
						if rand.Float64() < 0.5 {
							return "lost"
						}
						return ""
					})
				}
				start := time.Now()
				l.run(3*time.Second, 4*time.Millisecond)
				asked[n] += x.count(start)
			})
		}
	}
	if asked[2] > 3*asked[1] || asked[3] > 3*asked[1] { // it is up to about 1.5 times, and 6 to 8 times if only the slow share counts
		t.Errorf("queries to the resolver that loses half of them, with 1 to 3 domains: %v", asked[1:])
	}
}

// A resolver that was silent is used again as soon with several domains as with one: the silence says nothing about its losses.
func TestDomainsResolverReturns(t *testing.T) {
	var asked [4]int
	for n := 1; n <= 3; n++ {
		synctest.Test(t, func(t *testing.T) {
			x, y := &lineResolver{rtt: 100 * time.Millisecond}, &lineResolver{rtt: 100 * time.Millisecond}
			names := []string{"a.example", "b.example", "c.example"}[:n]
			l, counts := newDomainLine(t, names, x, y)
			l.open(t, x, y)
			defer l.Close()
			l.run(5*time.Second, 4*time.Millisecond)
			for _, name := range names {
				counts[0].set(name, allLost)
			}
			l.run(5*time.Second, 4*time.Millisecond)
			for _, name := range names {
				counts[0].set(name, nil)
			}
			good := counts[0].good
			for start := time.Now(); counts[0].good == good && time.Since(start) < time.Minute; {
				l.run(10*time.Millisecond, 4*time.Millisecond)
			}
			start := time.Now()
			l.run(time.Second, 4*time.Millisecond)
			asked[n] = x.count(start)
		})
	}
	t.Logf("queries in the first second: %v", asked[1:])
	if asked[1] < 50 || asked[2] < asked[1]*2/3 || asked[3] < asked[1]*2/3 {
		t.Errorf("queries in the first second to a resolver that answers again, with 1 to 3 domains: %v", asked[1:])
	}
}

// Only for the same question does the server give the same answer again. So a query that is overdue goes to another resolver with
// the same domain, never with another one.
func TestCopyKeepsDomain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x, y := &lineResolver{rtt: 100 * time.Millisecond}, &lineResolver{rtt: 110 * time.Millisecond}
		l, counts := newDomainLine(t, []string{"a.example", "b.example"}, x, y)
		l.open(t, x, y)
		defer l.Close()
		l.run(5*time.Second, 10*time.Millisecond)
		sleepIdle(2 * time.Second)
		x.mu.Lock()
		x.names = nil
		x.mu.Unlock()
		y.mu.Lock()
		y.names = nil
		y.mu.Unlock()
		once := func(times []time.Time) string { // every fifth query gets lost
			if len(times)%5 == 0 {
				return "lost"
			}
			return ""
		}
		counts[0].set("a.example", once)
		counts[0].set("b.example", once)
		l.run(5*time.Second, 10*time.Millisecond)
		sleepIdle(2 * time.Second)
		if n := l.missing(); n > 0 {
			t.Errorf("%d queries have no answer", n)
		}
		data := func(question string) string { return question[:strings.Index(question, "\x07example")-2] }
		domains := make(map[string]map[string]bool) // by the data
		for _, r := range []*lineResolver{x, y} {
			for question := range r.names {
				if domains[data(question)] == nil {
					domains[data(question)] = make(map[string]bool)
				}
				domains[data(question)][question] = true
			}
		}
		twice := 0
		for _, questions := range domains {
			if len(questions) > 1 {
				twice++
			}
		}
		if twice > 5 { // looks are with any domain, but rare
			t.Errorf("%d of %d queries went out with two domains", twice, len(domains))
		}
	})
}

// A resolver alone does not get a query with data again, because KCP repeats the data. Its other domains are not another resolver.
func TestNoCopiesForOwnDomains(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lineResolver{rtt: 100 * time.Millisecond}
		l, counts := newDomainLine(t, []string{"a.example", "b.example"}, r)
		some := func([]time.Time) string {
			if rand.Float64() < 0.4 {
				return "lost"
			}
			return ""
		}
		counts[0].set("a.example", some)
		counts[0].set("b.example", some)
		l.openWith(t, r.udp(addrA)) // only over UDP does a resolver ever get a query again
		defer l.Close()
		l.run(20*time.Second, 10*time.Millisecond)
		sleepIdle(3 * time.Second)
		twice := 0
		for _, n := range r.names {
			if n > 1 {
				twice++
			}
		}
		if twice > 0 || len(r.names) < 500 {
			t.Errorf("%d of %d queries went out again", twice, len(r.names))
		}
	})
}

// A resolver that is silent after too many queries, and answers again later, gets at most 600 per second for each domain: some providers count
// them for each registered domain.
func TestDomainsLimitAfterSilence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lineResolver{rtt: 50 * time.Millisecond}
		names := []string{"a.example", "b.example"}
		l, counts := newDomainLine(t, names, r)
		l.open(t, r)
		defer l.Close()
		// 5000 per second. The rate is an average of about 30 seconds, and then close to 2000.
		for start := time.Now(); time.Since(start) < 15*time.Second; sleepIdle(time.Millisecond) {
			for range 5 {
				l.ask(true)
			}
		}
		for _, name := range names {
			counts[0].set(name, allLost)
		}
		l.run(12*time.Minute, 100*time.Millisecond)
		for _, name := range names {
			counts[0].set(name, nil)
		}
		l.run(time.Minute, 100*time.Millisecond)
		for _, w := range l.ways {
			if w.maxRate < 500 || w.maxRate > mostRate {
				t.Errorf("%s: at most %.0f per second", w.domain.key, w.maxRate)
			}
		}
	})
}

// Two queries for different domains can have the same ID on one connection. An answer belongs to the one with its question.
func TestSameIDTwoDomains(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lineResolver{rtt: 100 * time.Millisecond}
		l, counts := newDomainLine(t, []string{"a.example", "b.example"}, r)
		l.open(t, r)
		defer l.Close()
		l.run(3*time.Second, 10*time.Millisecond)
		sleepIdle(2 * time.Second)
		counts[0].set("a.example", allLost)
		start := time.Now()
		for counts[0].count("a.example", start) == 0 || counts[0].count("b.example", start) == 0 {
			l.number-- // the same ID and the same data each time
			l.ask(true)
		}
		l.manyConn.mu.Lock()
		waiting := make(map[string]int)
		for _, w := range l.ways {
			waiting[w.domain.key] = len(w.waiting)
		}
		l.manyConn.mu.Unlock()
		if waiting["a.example"] == 0 || waiting["b.example"] == 0 {
			t.Fatalf("queries under way: %v", waiting)
		}
		sleepIdle(150 * time.Millisecond)
		for _, w := range l.ways {
			answered := w.answered.After(start)
			if lost := w.domain.key == "a.example"; answered == lost {
				t.Errorf("%s: an answer counts for it: %v", w.domain.key, answered)
			}
		}
	})
}

// With many resolvers and many domains, the first query does not go to all pairs at once, but all of them get one soon.
func TestLooksOfManyPairs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var resolvers []*lineResolver
		for range 10 {
			resolvers = append(resolvers, &lineResolver{rtt: 100 * time.Millisecond})
		}
		names := []string{"a.example", "b.example", "c.example", "d.example", "e.example"}
		l, counts := newDomainLine(t, names, resolvers...)
		l.open(t, resolvers...)
		defer l.Close()
		start := time.Now()
		asked := func() (n, pairs int) {
			for i, r := range resolvers {
				n += r.count(start)
				for _, name := range names {
					pairs += min(counts[i].count(name, start), 1)
				}
			}
			return n, pairs
		}
		l.ask(true)
		if n, _ := asked(); n > 11 {
			t.Errorf("the first query went out %d times", n)
		}
		for _, name := range names {
			n := 0
			for _, c := range counts {
				n += c.count(name, start)
			}
			if n == 0 {
				t.Errorf("the first query did not go out for %s", name)
			}
		}
		for range 5 {
			l.ask(true)
		}
		if _, pairs := asked(); pairs != 50 {
			t.Errorf("after six queries, only %d of 50 pairs have got one", pairs)
		}
	})
	// Only one pair works, and it is not one of the first.
	synctest.Test(t, func(t *testing.T) {
		var resolvers []*lineResolver
		for range 10 {
			resolvers = append(resolvers, &lineResolver{rtt: 100 * time.Millisecond})
		}
		names := []string{"a.example", "b.example", "c.example", "d.example", "e.example"}
		l, counts := newDomainLine(t, names, resolvers...)
		for i, c := range counts {
			for _, name := range names {
				if i != 7 || name != "a.example" {
					c.set(name, allLost)
				}
			}
		}
		l.open(t, resolvers...)
		defer l.Close()
		start := time.Now()
		for time.Since(start) < 10*time.Second && l.state(7, 0).State != ResolverInUse {
			l.ask(true)
			sleepIdle(200 * time.Millisecond)
		}
		if took := time.Since(start); took > 1500*time.Millisecond {
			t.Errorf("the only pair that works was found after %v", took)
		}
	})
}

// A query with little data is long only with a long domain. So a resolver that drops long names gets it with the short one.
func TestLongOnlyWithOneDomain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lineResolver{rtt: 100 * time.Millisecond, what: func(_ int, long bool) string {
			if long {
				return "lost"
			}
			return ""
		}}
		long := strings.Repeat("l", 60) + ".example"
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int), domains: namesOf(t, "s.example", long)}
		l.open(t, r)
		defer l.Close()
		for range 100 {
			l.ask(false)
			sleepIdle(100 * time.Millisecond)
		}
		for _, w := range l.ways {
			if short := w.domain.key == "s.example"; short != (w.rtt > 0) || w.takesLong {
				t.Errorf("%.10s: rtt %v, takes long ones: %v", w.domain.key, w.rtt, w.takesLong)
			}
		}
	})
}

// After SetDomains, a domain that is not in the list any more gets nothing, a new one is used, and what is known about the others stays. One that
// is longer than the queries of the session has to wait for the next one.
func TestChangeDomains(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x, y := &lineResolver{rtt: 100 * time.Millisecond}, &lineResolver{rtt: 100 * time.Millisecond}
		l, counts := newDomainLine(t, []string{"a.example", "b.example"}, x, y)
		l.openWith(t, x.udp(addrA), y.udp(addrB))
		defer l.Close()
		counts[1].set("b.example", allLost)
		l.run(40*time.Second, 5*time.Millisecond)
		before := l.memory.status(nil)
		if before[3].State != ResolverUnusable {
			t.Fatalf("the blocked pair is %v", before[3].State)
		}
		l.ask(true) // one that is under way during the change
		sleepIdle(time.Millisecond)
		stays := [2]*way{l.entries[0].ways[1], l.entries[1].ways[1]}
		underWay := len(stays[0].waiting) + len(l.entries[0].ways[0].waiting)
		l.domains = namesOf(t, "c.example", "b.example", "longer.example")
		for _, c := range l.memory.changeDomains(l.domains) {
			c.update()
		}
		// Else the answers to its queries would not count, and it would be unknown again which server it leads to.
		if stays != [2]*way{l.entries[0].ways[1], l.entries[1].ways[1]} || underWay == 0 {
			t.Errorf("a pair that stays is another one now (%d queries under way)", underWay)
		}
		l.memory.mu.Lock()
		for key := range l.memory.judgements {
			if key.domain == domainKey(namesOf(t, "a.example")[0]) {
				t.Error("the client still remembers how good a resolver was for a domain that is not in the list any more")
			}
		}
		l.memory.mu.Unlock()
		since := time.Now()
		l.domains = namesOf(t, "b.example") // the queries still come with a domain of this length
		l.run(5*time.Second, 5*time.Millisecond)
		if n := x.count(since) + y.count(since); n < 800 {
			t.Errorf("only %d queries", n)
		}
		for i, c := range counts {
			if n := c.count("a.example", since) + c.count("longer.example", since); n > 0 {
				t.Errorf("resolver %d: %d queries for other domains", i, n)
			}
			if n := c.count("c.example", since); n < 200 {
				t.Errorf("resolver %d: %d queries for the new domain", i, n)
			}
		}
		if n := counts[1].count("b.example", since); n > 10 {
			t.Errorf("%d queries for the blocked pair", n)
		}
		status := l.memory.status(nil)
		want := []struct {
			domain string
			state  ResolverState
		}{{"c.example", ResolverInUse}, {"b.example", ResolverInUse}, {"longer.example", ResolverConnecting}, {"c.example", ResolverInUse}, {"b.example", ResolverUnusable}, {"longer.example", ResolverConnecting}}
		for i, s := range status {
			if s.Domain.String() != want[i].domain || s.State != want[i].state {
				t.Errorf("entry %d: %s is %v, expected %+v", i, s.Domain, s.State, want[i])
			}
		}
		if !status[1].Since.Equal(before[1].Since) {
			t.Error("the state of a pair that stays begins anew")
		}
		sleepIdle(3 * time.Second)
		if n := l.missing(); n > 0 {
			t.Errorf("%d queries have no answer", n)
		}
	})
}

// With 3 domains and 8 resolvers, each of the 24 pairs has its own entry and its own reports, and there are few of them: also if a domain fails at
// all resolvers, then a resolver for all domains, and then a single pair.
func TestStatusOfManyPairs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		names := []string{"a.example", "b.example", "c.example"}
		var resolvers []*lineResolver
		var list []Resolver
		for i := range 8 {
			r := &lineResolver{rtt: 100 * time.Millisecond}
			resolvers, list = append(resolvers, r), append(list, r.udp(fmt.Sprintf("192.0.2.%d:53", i+1)))
		}
		l, counts := newDomainLine(t, names, resolvers...)
		reported := new(reports)
		l.memory.reportTo(new(stateQueue), &stateSource{onResolverState: reported.add, log: l.log}, l.domains)
		l.openWith(t, list...)
		defer l.Close()
		// check compares both, and returns how many reports there were since the last call.
		check := func(what string, want func(resolver, domain int) ResolverState) int {
			t.Helper()
			synctest.Wait()
			status := l.memory.status(nil)
			if len(status) != 24 {
				t.Fatalf("%d entries", len(status))
			}
			reported.mu.Lock()
			defer reported.mu.Unlock()
			for i, s := range status {
				r, d := i/3, i%3
				if s.Resolver.ResolverAddr != list[r].ResolverAddr || s.Domain.String() != names[d] {
					t.Fatalf("entry %d is about %s and %s", i, s.Resolver.ResolverAddr, s.Domain)
				}
				if s.State != want(r, d) {
					t.Errorf("%s: resolver %d for %s is %v", what, r, names[d], s.State)
				}
			}
			for _, s := range reported.list {
				i := slices.IndexFunc(status, func(other ResolverStatus) bool {
					return other.Resolver.ResolverAddr == s.Resolver.ResolverAddr && other.Domain.String() == s.Domain.String()
				})
				if i < 0 {
					t.Errorf("%s: a report about %s and %s", what, s.Resolver.ResolverAddr, s.Domain)
				}
			}
			n := len(reported.list)
			reported.list = nil
			return n
		}
		inUse := func(int, int) ResolverState { return ResolverInUse }
		l.run(10*time.Second, 5*time.Millisecond)
		if n := check("at the start", inUse); n > 48 {
			t.Errorf("%d reports at the start", n)
		}
		for _, test := range []struct {
			what  string
			fails func(resolver, domain int) bool
			n     int // of these pairs
		}{
			{"a domain", func(_, d int) bool { return d == 1 }, 8},
			{"a resolver", func(r, _ int) bool { return r == 2 }, 3},
			{"one pair", func(r, d int) bool { return r == 5 && d == 0 }, 1},
			{"a domain and a resolver", func(r, d int) bool { return r == 7 || d == 2 }, 10},
		} {
			set := func(on bool) {
				for r, c := range counts {
					for d, name := range names {
						c.set(name, func([]time.Time) string {
							if on && test.fails(r, d) {
								return "lost"
							}
							return ""
						})
					}
				}
			}
			set(true)
			// For a pair that has failed in the last ten minutes, a change is reported only after a minute.
			l.run(slowChangeTime+20*time.Second, 50*time.Millisecond)
			n := check(test.what+" fails", func(r, d int) ResolverState {
				if test.fails(r, d) {
					return ResolverResting
				}
				return ResolverInUse
			})
			if n < test.n || n > 2*test.n {
				t.Errorf("%s fails: %d reports for %d pairs", test.what, n, test.n)
			}
			set(false)
			l.run(slowChangeTime+90*time.Second, 50*time.Millisecond)
			if n := check(test.what+" works again", inUse); n < test.n || n > 2*test.n {
				t.Errorf("%s works again: %d reports for %d pairs", test.what, n, test.n)
			}
		}
	})
}

// Two calls of SetDomains at the same moment: both have changed the list before the first one updates the connection. A domain that was out of the list
// only then has the right state afterwards.
func TestTwoChangesOfDomains(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lineResolver{rtt: 100 * time.Millisecond}
		l, _ := newDomainLine(t, []string{"a.example", "b.example"}, r)
		l.openWith(t, r.udp(addrA))
		defer l.Close()
		l.run(3*time.Second, 5*time.Millisecond)
		first := l.memory.changeDomains(namesOf(t, "b.example"))
		second := l.memory.changeDomains(namesOf(t, "a.example", "b.example"))
		for _, c := range append(first, second...) {
			c.update()
		}
		l.run(10*time.Second, 5*time.Millisecond)
		for _, s := range l.memory.status(nil) {
			if s.State != ResolverInUse {
				t.Errorf("%s is %v", s.Domain, s.State)
			}
		}
	})
}

// An upload uses up the limit of the resolver through the first domain. The second one gets a first query all the same, so that the upload goes on when
// the first one is blocked. The limit still holds.
func TestDomainBlockedWithLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lineResolver{rtt: 100 * time.Millisecond}
		l, counts := newDomainLine(t, []string{"a.example", "b.example"}, r)
		resolver := r.udp(addrA)
		resolver.RPS = 20
		l.openWith(t, resolver)
		defer l.Close()
		start := time.Now()
		l.run(5*time.Second, time.Millisecond)
		if n := counts[0].count("b.example", start); n == 0 {
			t.Error("no query for the second domain")
		}
		counts[0].set("a.example", allLost)
		sleepIdle(time.Millisecond)
		blocked := time.Now()
		l.run(10*time.Second, time.Millisecond)
		half := time.Now()
		l.run(10*time.Second, time.Millisecond)
		if n := counts[0].count("b.example", half); n < 100 {
			t.Errorf("only %d queries for the other domain in 10 s", n)
		}
		if n := r.count(blocked); n > 20*21 {
			t.Errorf("%d queries in 20 s, with a limit of 20 per second", n)
		}
	})
}

// An error changes nothing. Without a session, the next one begins with the new list.
func TestSetDomainsErrors(t *testing.T) {
	tunnel := &Tunnel{Resolver: Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: addrA}, TunnelServer: TunnelServer{Addr: namesOf(t, "t.example.com")[0], PubKey: strings.Repeat("01", 32)}}
	for _, list := range [][]dns.Name{nil, {nil}, namesOf(t, "example.com", "t.example.com"), namesOf(t, strings.Repeat("l", 60)+"."+strings.Repeat("l", 30))} {
		if err := tunnel.SetDomains(list); err == nil || tunnel.TunnelServer.Addr == nil || tunnel.TunnelServer.Domains != nil {
			t.Errorf("%q: %v, %+v", list, err, tunnel.TunnelServer)
		}
	}
	list := namesOf(t, "a.example", "b.example", "A.example")
	if err := tunnel.SetDomains(list); err != nil || tunnel.TunnelServer.Addr != nil || len(tunnel.TunnelServer.Domains) != 3 {
		t.Errorf("%v, %+v", err, tunnel.TunnelServer)
	}
	list[0] = nil // the tunnel has a copy
	if err := tunnel.Check(); err != nil {
		t.Error(err)
	}
}

// Answers can be about a domain that is not in the list any more, but not about any that ever was.
func TestAcceptedDomains(t *testing.T) {
	m := new(resolverMemory)
	for i := range 100 {
		m.changeDomains(namesOf(t, fmt.Sprintf("d%d.example", i), "b.example"))
	}
	accepted := *m.accepted.Load()
	if len(accepted) != 2+maxOldDomains || accepted[0].String() != "d99.example" || accepted[1].String() != "b.example" || accepted[2].String() != "d98.example" {
		t.Errorf("%d domains: %s", len(accepted), accepted)
	}
}

// Resolver.RPS is for a resolver with all its domains together.
func TestDomainsShareRPS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lineResolver{rtt: 100 * time.Millisecond}
		l, _ := newDomainLine(t, []string{"a.example", "b.example", "c.example"}, r)
		resolver := r.resolver()
		resolver.RPS = 50
		l.openWith(t, resolver)
		defer l.Close()
		start := time.Now()
		l.run(10*time.Second, time.Millisecond)
		if n := r.count(start); n < 450 || n > 510 {
			t.Errorf("%d queries in 10 s with 50 per second", n)
		}
	})
}

// A server before v0.4.0 has only one domain, and refuses all queries for the others. These must not cost anything.
func TestDomainsOldServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		x, y := &lineResolver{rtt: 100 * time.Millisecond}, &lineResolver{rtt: 100 * time.Millisecond}
		l, counts := newDomainLine(t, []string{"a.example", "b.example"}, x, y)
		for _, c := range counts {
			c.set("a.example", func([]time.Time) string { return "forged" }) // that is NXDOMAIN
		}
		l.open(t, x, y)
		defer l.Close()
		l.run(3*time.Second, 5*time.Millisecond)
		since := time.Now()
		l.run(60*time.Second, 5*time.Millisecond)
		all, others := x.count(since)+y.count(since), counts[0].count("a.example", since)+counts[1].count("a.example", since)
		if others > all/50 {
			t.Errorf("%d of %d queries for the domain that the server does not have", others, all)
		}
		if s := l.state(0, 0); s.State != ResolverUnusable {
			t.Errorf("its state is %v (%v)", s.State, s.Err)
		}
		sleepIdle(3 * time.Second)
		if n := l.missing(); n > 0 {
			t.Errorf("%d queries have no answer", n)
		}
	})
}

// withSuffix makes the same message as if it was built for the other domain.
func TestWithSuffix(t *testing.T) {
	build := func(data dns.Name, domain dns.Name) []byte {
		m := dns.Message{ID: 0x1234, Flags: 0x0100, Question: []dns.Question{{Name: append(slices.Clone(data), domain...), Type: dns.RRTypeTXT, Class: dns.ClassIN}},
			Additional: []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 4096}}}
		p, err := m.WireFormat()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	names := namesOf(t, "t.example.com", "a.b", "x.y.z.example.org", "example")
	for _, data := range []dns.Name{{[]byte("abc")}, {bytes.Repeat([]byte("x"), 63), []byte("example")}, {}} {
		for _, from := range names {
			for _, to := range names {
				if got, want := withSuffix(build(data, from), newSuffix(from), newSuffix(to)), build(data, to); !bytes.Equal(got, want) {
					t.Errorf("%s for %s instead of %s: %x, expected %x", data, to, from, got, want)
				}
			}
		}
	}
}

func TestCheckDomains(t *testing.T) {
	long := strings.Repeat("l", 40) + ".example"
	for _, test := range []struct {
		addr     string
		domains  []string
		err      string
		warnings []string
	}{
		{"t.example.com", nil, "", nil},
		{"", nil, "the domain is missing", nil},
		{"", []string{"t.example.com", "u.example.org"}, "", nil},
		{"", []string{"t.example.com"}, "", nil},
		{"t.example.com", []string{"u.example.com"}, "Addr has no effect with Domains", nil},
		{"", []string{"example.com", "t.Example.com"}, "invalid Domains[1]: t.Example.com is below example.com (Domains[0])", nil},
		{"", []string{"t.example.com", "T.example.com"}, "", []string{"a domain is in the list twice"}},
		{"", []string{"t.example.com", " u.example.com"}, "invalid Domains[1]", nil},
		{"", []string{"t.example.com", long}, "", []string{"room for only"}},
		{"", []string{"t.example.com", strings.Repeat("l", 60) + "." + strings.Repeat("l", 30)}, "the domain " + strings.Repeat("l", 60), nil},
	} {
		tunnel := &Tunnel{Resolver: Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: "127.0.0.1:53"}, TunnelServer: TunnelServer{PubKey: strings.Repeat("01", 32)}}
		if test.addr != "" {
			tunnel.TunnelServer.Addr = namesOf(t, test.addr)[0]
		}
		for _, domain := range test.domains {
			tunnel.TunnelServer.Domains = append(tunnel.TunnelServer.Domains, dns.Name(bytes.Split([]byte(domain), []byte("."))))
		}
		err := tunnel.Check()
		if (err == nil) != (test.err == "") || err != nil && !strings.Contains(err.Error(), test.err) {
			t.Errorf("%q, %q: %v", test.addr, test.domains, err)
		}
		if err != nil {
			continue
		}
		warnings := tunnel.warnings(true)
		if len(warnings) != len(test.warnings) || len(warnings) > 0 && !strings.Contains(warnings[0], test.warnings[0]) {
			t.Errorf("%q, %q: %q", test.addr, test.domains, warnings)
		}
	}
	// The old steps know only one domain.
	tunnel := &Tunnel{Resolver: Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: "127.0.0.1:53"}, TunnelServer: TunnelServer{Domains: namesOf(t, "a.example", "b.example")}}
	if err := tunnel.InitiateResolverConnection(); err == nil || !strings.Contains(err.Error(), "Domains is only for Connect") {
		t.Errorf("the old steps: %v", err)
	}
}

// The tunnel has a copy of the list, which the program can change after the call that connects has begun.
func TestDomainsCopied(t *testing.T) {
	tunnel := &Tunnel{TunnelServer: TunnelServer{Domains: namesOf(t, "a.example", "b.example")}}
	settings := tunnel.copySettings()
	tunnel.TunnelServer.Domains[1] = namesOf(t, "c.example")[0]
	if got := settings.TunnelServer.Domains[1].String(); got != "b.example" {
		t.Errorf("the domain is %s", got)
	}
}

// The room for data is that below the longest domain.
func TestDomainsMTU(t *testing.T) {
	long, short := "a-longer-domain.example.com", "t.example.com"
	mtu := func(ts TunnelServer) int {
		return newLink((&Tunnel{TunnelServer: ts}).copySettings()).mtu
	}
	want := mtu(TunnelServer{Addr: namesOf(t, long)[0]})
	for _, list := range [][]string{{long, short}, {short, long}, {long}} {
		if got := mtu(TunnelServer{Domains: namesOf(t, list...)}); got != want || got == 0 {
			t.Errorf("%q: MTU %d, expected %d", list, got, want)
		}
	}
	if got := mtu(TunnelServer{Domains: namesOf(t, short)}); got <= want {
		t.Errorf("only the short one: MTU %d", got)
	}
}

func ExampleTunnelServer_domains() {
	a, _ := dns.ParseName("t.example.com")
	b, _ := dns.ParseName("t.example.org")
	tunnel := &Tunnel{
		Resolver:     Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: "192.0.2.1:53"},
		TunnelServer: TunnelServer{Domains: []dns.Name{a, b}, PubKey: strings.Repeat("01", 32)},
	}
	fmt.Println(tunnel.Check())
	// Output: <nil>
}

// domainsOverDoH is a DoH resolver. It says after which time there is an answer to a query for a domain, and whether it is good.
type domainsOverDoH func(domain string) (wait time.Duration, isGood bool)

func (r domainsOverDoH) RoundTrip(req *http.Request) (*http.Response, error) {
	p, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	m, err := dns.MessageFromWireFormat(slices.Clone(p))
	if err != nil {
		return nil, err
	}
	name, what := m.Question[0].Name, ""
	wait, isGood := r(name[len(name)-2:].String())
	if !isGood {
		what = "failed"
	}
	select {
	case <-time.After(wait):
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
	w := httptest.NewRecorder()
	w.Header().Set("Content-Type", "application/dns-message")
	w.Write(lineAnswer(p, what))
	resp := w.Result()
	resp.ProtoMajor, resp.ProtoMinor = 2, 0
	return resp, nil
}

// run is like lineTunnel.run with this resolver, until done returns true, but not longer than d. It returns the longest time without a good answer.
func (r domainsOverDoH) run(t *testing.T, l *lineTunnel, d time.Duration, good *atomic.Int64, done func() bool) (longest time.Duration) {
	last, n := time.Now(), good.Load()
	for start := time.Now(); time.Since(start) < d && !done(); {
		l.run(20*time.Millisecond, 5*time.Millisecond)
		l.waitForRoom(t.Context().Done(), nil)
		l.askWith(false, false)
		if now := good.Load(); now != n {
			last, n = time.Now(), now
		}
		longest = max(longest, time.Since(last))
	}
	return longest
}

// A DoH resolver can hold the queries for a domain without answers for long. The other domains must not wait for their places.
func TestBlockedDomainsOverDoH(t *testing.T) {
	const hold = 40 * time.Second
	never := func() bool { return false }
	for n := 2; n <= 8; n *= 2 {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var isBlocked atomic.Bool
				var good atomic.Int64
				l, _ := newDomainLine(t, []string{"a.example", "b.example", "c.example", "d.example", "e.example", "f.example", "g.example", "h.example"}[:n])
				r := domainsOverDoH(func(domain string) (time.Duration, bool) {
					if domain != "a.example" && isBlocked.Load() {
						return hold, false
					}
					time.AfterFunc(100*time.Millisecond, func() { good.Add(1) })
					return 100 * time.Millisecond, true
				})
				l.openWith(t, Resolver{ResolverType: ResolverTypeDOH, ResolverAddr: "https://192.0.2.1/dns-query", RoundTripper: r})
				defer time.Sleep(time.Minute) // until DoH has closed its connections
				defer l.Close()
				r.run(t, l, 5*time.Second, &good, never)
				isBlocked.Store(true)
				if longest := r.run(t, l, hold, &good, never); longest > 500*time.Millisecond {
					t.Errorf("no answer through the good domain for %v", longest)
				}
			})
		})
	}
}

// When the only domain that works is blocked, and another one comes back that has never worked, the queries that find it out must not wait for the
// places of the first one either.
func TestDomainComesBackOverDoH(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const hold = 40 * time.Second
		start := time.Now()
		var good, second atomic.Int64
		l, _ := newDomainLine(t, []string{"a.example", "b.example"})
		r := domainsOverDoH(func(domain string) (time.Duration, bool) {
			at := time.Since(start)
			if domain == "a.example" && at > 5*time.Second || domain == "b.example" && at < 15*time.Second {
				return hold, false
			}
			if domain == "b.example" {
				second.Add(1)
			}
			good.Add(1)
			return 100 * time.Millisecond, true
		})
		l.openWith(t, Resolver{ResolverType: ResolverTypeDOH, ResolverAddr: "https://192.0.2.1/dns-query", RoundTripper: r})
		defer time.Sleep(time.Minute)
		defer l.Close()
		r.run(t, l, time.Minute, &good, func() bool { return second.Load() > 100 })
		if d := time.Since(start) - 15*time.Second; d > 12*time.Second {
			t.Errorf("the second domain is in use only after %v", d)
		}
	})
}

// If only one domain stays in the list, its queries must not wait for the places that the others still have.
func TestLastDomainOverDoH(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const hold = 40 * time.Second
		var isBlocked atomic.Bool
		var good atomic.Int64
		never := func() bool { return false }
		l, _ := newDomainLine(t, []string{"a.example", "b.example", "c.example", "d.example", "e.example", "f.example", "g.example", "h.example"})
		r := domainsOverDoH(func(domain string) (time.Duration, bool) {
			if domain != "a.example" && isBlocked.Load() {
				return hold, false
			}
			time.AfterFunc(100*time.Millisecond, func() { good.Add(1) })
			return 100 * time.Millisecond, true
		})
		l.openWith(t, Resolver{ResolverType: ResolverTypeDOH, ResolverAddr: "https://192.0.2.1/dns-query", RoundTripper: r})
		defer time.Sleep(time.Minute) // until DoH has closed its connections
		defer l.Close()
		r.run(t, l, 5*time.Second, &good, never)
		isBlocked.Store(true)
		r.run(t, l, time.Second, &good, never)
		for _, c := range l.memory.changeDomains(namesOf(t, "a.example")) {
			c.update()
		}
		if longest := r.run(t, l, hold/2, &good, never); longest > 500*time.Millisecond {
			t.Errorf("no answer through the last domain for %v", longest)
		}
	})
}
