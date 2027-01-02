package client

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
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

// The tests with a real server are in vaydns-server/many_test.go. Here, time is simulated, and a
// resolver is a function that says what becomes of a query.

// lineResolver is a resolver with a time for its answers.
type lineResolver struct {
	name string
	rtt  time.Duration
	// what returns what happens to the query with this number: "" for an answer, "late" for one after the
	// resolver has repeated the query to the server, "gave up" for an error after that, "lost", "refused", "forged", "failed" for an error after
	// the time for asking the server, or "limited" for the same error at once
	what func(n int, long bool) string
	// about is the same for a query of its own, if it is not nil.
	about func(p []byte) string
	// drops is from which size on its answers get lost, or 0. The server gives a large answer to every tenth
	// query. fails is the same for answers that the resolver cannot use, so that it sends an error.
	drops, fails int
	// longer is by how many bytes its answers are longer than those of others with the same data.
	longer int
	// data returns what the server has for a query at this moment, if it is not nil.
	data func() []byte

	mu             sync.Mutex
	asked          []time.Time
	names          map[string]int
	underWay, most int
}

func (r *lineResolver) set(what func(int, bool) string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.what = what
}

// count returns how many queries it has got since a time.
func (r *lineResolver) count(since time.Time) (n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range r.asked {
		if !t.Before(since) {
			n++
		}
	}
	return n
}

type lineConn struct {
	*lineResolver
	*turbotunnel.QueuePacketConn
}

func (r *lineResolver) resolver() Resolver {
	return Resolver{Open: func(context.Context) (net.PacketConn, error) {
		return lineConn{r, turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 4096, "")}, nil
	}}
}

// udp is like resolver, but over UDP. So it stays the same when the list of resolvers changes.
func (r *lineResolver) udp(addr string) Resolver {
	return Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: addr, DialContext: func(context.Context, string, string) (net.Conn, error) {
		return dialedLine{lineConn{r, turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, "")}}, nil
	}}
}

// tcp is like udp, but over TCP, with connections that stay open.
func (r *lineResolver) tcp(addr string) Resolver {
	return Resolver{ResolverType: ResolverTypeTCP, ResolverAddr: addr, DialContext: func(context.Context, string, string) (net.Conn, error) {
		ours, theirs := net.Pipe()
		line := lineConn{r, turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, "")}
		go func() {
			defer line.Close()
			for {
				p, err := readMessage(theirs)
				if err != nil {
					return
				}
				line.WriteTo(p, turbotunnel.DummyAddr{})
			}
		}()
		go func() {
			defer theirs.Close()
			p := make([]byte, 4096)
			for {
				n, _, err := line.ReadFrom(p)
				if err != nil || writeMessage(theirs, p[:n]) != nil {
					return
				}
			}
		}()
		return ours, nil
	}}
}

type dialedLine struct{ lineConn }

func (c dialedLine) RemoteAddr() net.Addr        { return turbotunnel.DummyAddr{} }
func (c dialedLine) Write(p []byte) (int, error) { return c.WriteTo(p, turbotunnel.DummyAddr{}) }
func (c dialedLine) Read(p []byte) (int, error) {
	n, _, err := c.ReadFrom(p)
	return n, err
}

func (c lineConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	r := c.lineResolver
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asked = append(r.asked, time.Now())
	if r.names == nil {
		r.names = make(map[string]int)
	}
	r.names[string(p[12:])]++
	what := ""
	if r.what != nil {
		what = r.what(len(r.asked), len(p) > shortMessage)
	} else if r.about != nil {
		what = r.about(p)
	}
	if what == "lost" {
		return len(p), nil
	}
	answer := lineAnswer(p, what)
	if r.data != nil {
		answer = lineAnswer(p, what, r.data())
	}
	if r.longer > 0 {
		answer[11]++ // additional records
		answer = append(append(answer, 0, 0, 16, 0, 1, 0, 0, 0, 0, byte(r.longer>>8), byte(r.longer)), make([]byte, r.longer)...)
	}
	if r.drops > 0 && len(answer) >= r.drops {
		return len(p), nil
	}
	if r.fails > 0 && len(answer) >= r.fails {
		answer = lineAnswer(p, "failed")
	}
	r.underWay++
	r.most = max(r.most, r.underWay)
	rtt := r.rtt
	if what == "late" || what == "gave up" {
		rtt += 800 * time.Millisecond // as BIND
	} else if what == "limited" {
		rtt /= 4
	}
	time.AfterFunc(rtt, func() {
		r.mu.Lock()
		r.underWay--
		r.mu.Unlock()
		c.QueueIncoming(answer, addr)
	})
	return len(p), nil
}

// lineAnswer returns the answer to a query: one with a TXT record, or an error.
func lineAnswer(query []byte, what string, payload ...[]byte) []byte {
	m, err := dns.MessageFromWireFormat(slices.Clone(query))
	if err != nil {
		panic(err)
	}
	m.Flags |= 0x8000
	switch what {
	case "refused":
		m.Flags |= dns.RcodeRefused
	case "failed", "limited", "gave up":
		m.Flags |= dns.RcodeServerFailure
	case "forged":
		m.Flags |= dns.RcodeNameError
	default:
		data := []byte("answer")
		if m.ID%10 == 0 {
			data = make([]byte, 900)
		}
		if len(payload) > 0 {
			data = payload[0]
		}
		m.Answer = []dns.RR{{Name: m.Question[0].Name, Type: dns.RRTypeTXT, Class: dns.ClassIN, Data: dns.EncodeRDataTXT(data)}}
	}
	p, err := m.WireFormat()
	if err != nil {
		panic(err)
	}
	return p
}

// lineDomains has the domain of the queries of a lineTunnel without others.
var lineDomains = []dns.Name{{[]byte("t"), []byte("example"), []byte("com")}}

func withDomains(m *resolverMemory, domains []dns.Name) *resolverMemory {
	m.changeDomains(domains)
	return m
}

// lineTunnel is a manyConn with some resolvers, and a tunnel above it that sends queries.
type lineTunnel struct {
	*manyConn
	memory  *resolverMemory
	domains []dns.Name   // nil means lineDomains
	stats   *ForgedStats // nil means new ones
	log     *lines
	number  int
	answers map[string]int // by the question
	mu      sync.Mutex
}

type lines struct {
	mu   sync.Mutex
	text []string
}

func (l *lines) add(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.text = append(l.text, fmt.Sprintf(format, args...))
}
func (l *lines) Debugf(string, ...any)             {}
func (l *lines) Infof(format string, args ...any)  { l.add(format, args...) }
func (l *lines) Warnf(format string, args ...any)  { l.add(format, args...) }
func (l *lines) Errorf(format string, args ...any) { l.add(format, args...) }
func (l *lines) count(part string) (n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range l.text {
		if strings.Contains(line, part) {
			n++
		}
	}
	return n
}

func newLine(t *testing.T, resolvers ...*lineResolver) *lineTunnel {
	t.Helper()
	l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
	l.open(t, resolvers...)
	return l
}

func (l *lineTunnel) open(t *testing.T, resolvers ...*lineResolver) {
	t.Helper()
	var list []Resolver
	for _, r := range resolvers {
		list = append(list, r.resolver())
	}
	l.openWith(t, list...)
}

func (l *lineTunnel) openWith(t *testing.T, resolvers ...Resolver) {
	t.Helper()
	l.memory.set(resolvers)
	if l.domains == nil {
		l.domains = lineDomains
	}
	stats := l.stats
	if stats == nil {
		stats = &ForgedStats{log: l.log}
	}
	conn, err := openMany(t.Context(), withDomains(l.memory, l.domains), longestOf(l.domains),
		connectOptions{window: 256, forgedStats: stats, isAnswer: new(answerFilter)}, false)
	if err != nil {
		t.Fatal(err)
	}
	l.manyConn = conn
	synctest.Wait()
	go func() {
		var buf [4096]byte
		for {
			n, _, err := conn.ReadFrom(buf[:])
			if err != nil {
				return
			}
			l.mu.Lock()
			l.answers[string(buf[12:n])]++
			l.mu.Unlock()
		}
	}()
}

// missing returns how many queries have no answer.
func (l *lineTunnel) missing() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.number - len(l.answers)
}

// ask sends a query of its own, with a long name or a short one.
func (l *lineTunnel) ask(long bool) { l.askWith(long, true) }

// askWith is like ask. hasData is whether the server has to answer at once.
func (l *lineTunnel) askWith(long, hasData bool) {
	l.send(long, hasData)
	synctest.Wait() // until the resolver has got it
}

// send is the same without waiting.
func (l *lineTunnel) send(long, hasData bool) { l.sendFor(long, hasData, false) }

// sendFor is like send. isQuestion is whether it is a question of a silence.
func (l *lineTunnel) sendFor(long, hasData, isQuestion bool) {
	l.number++
	label := fmt.Sprintf("q%d", l.number)
	name := append(dns.Name{[]byte(label)}, longestOf(l.domains)...)
	if long {
		name = append(dns.Name{[]byte(strings.Repeat("x", 60))}, name...)
	}
	m := dns.Message{ID: uint16(l.number), Flags: 0x0100, Question: []dns.Question{{Name: name, Type: dns.RRTypeTXT, Class: dns.ClassIN}}}
	p, err := m.WireFormat()
	if err != nil {
		panic(err)
	}
	if binary.BigEndian.Uint16(p) != uint16(l.number) {
		panic("the ID is not at the beginning")
	}
	l.write(p, nil, packetInfo{hasData: hasData, isQuestion: isQuestion})
}

// run sends queries for some time, with this pause, as far as there is room.
func (l *lineTunnel) run(d, pause time.Duration) {
	never := make(chan struct{})
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(pause) {
		closed, stop := context.WithDeadline(context.Background(), end)
		l.waitForRoom(closed.Done(), never)
		stop()
		if time.Now().Before(end) {
			l.ask(true)
		}
	}
	synctest.Wait() // so that the test can look at the state
}

func lost(int, bool) string    { return "lost" }
func refused(int, bool) string { return "refused" }

// The first query goes to all resolvers, because nobody knows which one works. After the first
// answers, equal ones share the work, and each of them has less to do than alone.
func TestManyResolversShare(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 50 * time.Millisecond}
		slow, dead := &lineResolver{rtt: time.Second}, &lineResolver{what: lost}
		l := newLine(t, a, b, slow, dead)
		defer l.Close()
		begin := time.Now()
		l.ask(true)
		for _, r := range []*lineResolver{a, b, slow, dead} {
			if n := r.count(begin); n != 1 {
				t.Errorf("a resolver has got %d copies of the first query, expected 1", n)
			}
		}
		time.Sleep(3 * time.Second)
		begin = time.Now()
		l.run(2*time.Second, 0)
		na, nb, nSlow, nDead := a.count(begin), b.count(begin), slow.count(begin), dead.count(begin)
		if na+nb < 4000 || na < nb*3/4 || nb < na*3/4 {
			t.Errorf("two equal resolvers got %d and %d queries in 2 s", na, nb)
		}
		if nSlow > 100 || nDead > 10 {
			t.Errorf("the slow one got %d queries, and the dead one %d", nSlow, nDead)
		}
		if most := 2 * 256 * 3 / 4; a.most > most || b.most > most {
			t.Errorf("%d and %d queries were under way, expected at most %d", a.most, b.most, most)
		}
	})
}

// Also while there are new queries and answers all the time, a missing answer is noticed soon, and
// another resolver gets the query.
func TestManyResolversOverdue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 50 * time.Millisecond}
		l := newLine(t, a, b)
		defer l.Close()
		const pause = 500 * time.Microsecond
		l.run(2*time.Second, pause)
		a.set(func(n int, _ bool) string {
			if n%10 == 0 {
				return "lost"
			}
			return ""
		})
		begin := time.Now()
		l.run(3*time.Second, pause)
		lost := a.count(begin) / 10
		// Those of the last 50 ms have no answer yet, and the lost ones of about 250 ms.
		if missing := l.missing(); lost < 100 || missing > 100+lost/6 {
			t.Errorf("%d queries got lost, and %d have no answer", lost, missing)
		}
		time.Sleep(200 * time.Millisecond) // the time for the first one, some more, and for the second one
		if missing := l.missing(); missing > 0 {
			t.Errorf("%d of %d queries have no answer", missing, l.number)
		}
	})
}

// With little to do, the fastest resolver gets nearly all queries, and there are hardly more of them
// than with one resolver.
func TestManyResolversIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fast, other := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 80 * time.Millisecond}
		l := newLine(t, fast, other)
		defer l.Close()
		l.run(5*time.Minute, time.Second)
		if n := other.count(time.Time{}); n > 12 {
			t.Errorf("the slower resolver got %d of 300 queries", n)
		}
		if n := fast.count(time.Time{}) + other.count(time.Time{}); n > 312 {
			t.Errorf("%d queries were sent for 300", n)
		}
	})
}

// A resolver that stops answering loses all queries at once, but nobody has to wait: another one
// gets them again. It is asked now and then with copies, with growing pauses, and is used again when it
// answers.
func TestManyResolversSilent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &lineResolver{rtt: 40 * time.Millisecond}, &lineResolver{rtt: 60 * time.Millisecond}
		l := newLine(t, a, b)
		defer l.Close()
		const pause = 500 * time.Millisecond
		l.run(20*time.Second, pause)
		a.set(lost)
		l.run(10*time.Second, pause)
		time.Sleep(300 * time.Millisecond)
		if missing := l.missing(); missing > 0 {
			t.Errorf("%d of %d queries have no answer", missing, l.number)
		}
		begin := time.Now()
		l.run(30*time.Minute, pause)
		if n := a.count(begin); n < 2 || n > 40 { // of 3600
			t.Errorf("the silent resolver got %d queries in 30 minutes", n)
		}
		if l.log.count("does not answer") != 1 {
			t.Errorf("log: %q", l.log.text)
		}
		a.set(nil)
		l.run(30*time.Minute, pause)
		if l.log.count("answers again") != 1 {
			t.Errorf("it is not used again; log: %q", l.log.text)
		}
		begin = time.Now()
		l.run(time.Minute, pause)
		if n := a.count(begin); n < 100 {
			t.Errorf("after that, it got %d queries in a minute", n)
		}
	})
}

// Losses often come in bursts. A resolver that works again and again must not rest for longer and longer.
func TestManyResolversBursts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var resolvers []*lineResolver
		for i := range 3 { // each one is silent for 40 % of the time, for 1 s on average
			random, bad, until := rand.New(rand.NewPCG(uint64(i), 1)), true, time.Now().Add(5*time.Second)
			resolvers = append(resolvers, &lineResolver{rtt: 50 * time.Millisecond, what: func(int, bool) string {
				if until.After(time.Now().Add(4*time.Second)) && bad { // at first, all work
					return ""
				}
				for !time.Now().Before(until) {
					bad = !bad
					until = until.Add(time.Duration(random.ExpFloat64() * float64(map[bool]time.Duration{true: time.Second, false: 1500 * time.Millisecond}[bad])))
				}
				if bad {
					return "lost"
				}
				return ""
			}})
		}
		l := newLine(t, resolvers...)
		defer l.Close()
		longest := make([]time.Duration, len(resolvers))
		for range 6000 {
			l.run(100*time.Millisecond, 20*time.Millisecond)
			l.manyConn.mu.Lock()
			for i, w := range l.ways {
				longest[i] = max(longest[i], w.rest)
			}
			l.manyConn.mu.Unlock()
		}
		for i, d := range longest {
			if d > 3*time.Second {
				t.Errorf("resolver %d had a rest of %v", i, d)
			}
		}
	})
}

// Errors are no answers: one that only gives errors is asked less and less.
func TestManyResolversOnlyErrors(t *testing.T) {
	for _, what := range []string{"refused", "limited", "gave up", "forged"} {
		synctest.Test(t, func(t *testing.T) {
			a, b := &lineResolver{rtt: 40 * time.Millisecond}, &lineResolver{rtt: 60 * time.Millisecond}
			l := newLine(t, a, b)
			defer l.Close()
			const pause = 100 * time.Millisecond
			l.run(20*time.Second, pause)
			a.set(func(int, bool) string { return what })
			l.run(10*time.Minute, pause)
			begin := time.Now()
			l.run(10*time.Minute, pause)
			if n := a.count(begin); n > 15 {
				t.Errorf("%s: it got %d queries in the second 10 minutes", what, n)
			}
		})
	}
}

// An idle tunnel asks rarely, but that is no outage: a dead resolver gets fewer and fewer of its queries, too. The same for one
// that takes only short names, which answers nothing else that would help.
func TestManyResolversDeadWhenIdle(t *testing.T) {
	for _, test := range []struct {
		onlyShort bool
		loss      float64 // of the one that works
		pause     time.Duration
		most      int
	}{{false, 0, 5 * time.Second, 20}, {false, 0, 40 * time.Second, 20}, {false, 0.05, 5 * time.Second, 45}, {false, 0.2, 5 * time.Second, 60}, {true, 0, 5 * time.Second, 7}} {
		synctest.Test(t, func(t *testing.T) {
			random := rand.New(rand.NewPCG(1, 1))
			a, b := &lineResolver{rtt: 40 * time.Millisecond}, &lineResolver{rtt: 60 * time.Millisecond, what: func(int, bool) string {
				if random.Float64() < test.loss {
					return "lost"
				}
				return ""
			}}
			if test.onlyShort {
				a.set(func(_ int, long bool) string {
					if long {
						return "lost"
					}
					return ""
				})
			}
			l := newLine(t, a, b)
			defer l.Close()
			for range 200 {
				l.ask(true)
				time.Sleep(50 * time.Millisecond)
				l.ask(false)
				time.Sleep(50 * time.Millisecond)
			}
			if !test.onlyShort {
				a.set(lost)
			}
			l.run(10*time.Minute, min(test.pause, 5*time.Second))
			begin := time.Now()
			l.run(time.Hour, test.pause)
			if n := a.count(begin); n > test.most {
				t.Errorf("%+v: it got %d of %d queries in an hour", test, n, time.Hour/test.pause)
			}
		})
	}
}

// While the server is away, a DNS router in front of it can refuse all queries. After that, nobody has a limit because of it.
func TestManyResolversRefusedOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var resolvers []*lineResolver
		for range 3 {
			resolvers = append(resolvers, &lineResolver{rtt: 50 * time.Millisecond})
		}
		dead := &lineResolver{rtt: 50 * time.Millisecond} // since long before, so it refuses nothing
		l := newLine(t, append(slices.Clone(resolvers), dead)...)
		defer l.Close()
		l.run(5*time.Second, 10*time.Millisecond)
		dead.set(lost)
		l.run(10*time.Second, 10*time.Millisecond)
		set := func(what func(int, bool) string) {
			for _, r := range resolvers {
				r.set(what)
			}
		}
		set(refused)
		l.run(10*time.Second, 10*time.Millisecond)
		set(nil)
		l.run(200*time.Millisecond, 50*time.Millisecond)
		l.manyConn.mu.Lock()
		defer l.manyConn.mu.Unlock()
		for i, w := range l.ways[:3] {
			if w.refused >= fewRefused {
				t.Errorf("resolver %d still seems to refuse %.0f %% of the queries", i, 100*w.refused)
			}
		}
	})
}

// A tunnel with little to do often hears nothing for a second. That is no outage, and a resolver that refuses many queries has not
// become better.
func TestManyResolversRefusingWhenIdle(t *testing.T) {
	for _, pause := range []time.Duration{500 * time.Millisecond, 5 * time.Second} {
		synctest.Test(t, func(t *testing.T) {
			losses, refusals := rand.New(rand.NewPCG(1, 1)), rand.New(rand.NewPCG(2, 1)) // they run at the same time
			near, other := &lineResolver{rtt: 40 * time.Millisecond}, &lineResolver{rtt: 1500 * time.Millisecond, what: func(int, bool) string {
				if losses.Float64() < 0.1 {
					return "lost"
				}
				return ""
			}}
			l := newLine(t, near, other)
			defer l.Close()
			l.run(20*time.Second, 50*time.Millisecond)
			near.set(func(int, bool) string {
				if refusals.Float64() < 0.7 {
					return "refused"
				}
				return ""
			})
			l.run(2*time.Minute, pause)
			begin := time.Now()
			l.run(20*time.Minute, pause)
			if n, all := other.count(begin), int(20*time.Minute/pause); n < all/4 {
				t.Errorf("with a query every %v, the one that does not refuse got only %d of %d", pause, n, all)
			}
		})
	}
}

// With few queries per second and losses, a dead resolver must not take a part of them that anybody would notice, also in the
// silences that happen by accident.
func TestManyResolversDeadWithFewQueries(t *testing.T) {
	for _, burst := range []time.Duration{0, 35 * time.Second} { // now and then, the good one is silent for so long
		synctest.Test(t, func(t *testing.T) {
			random, start := rand.New(rand.NewPCG(1, 1)), time.Now()
			a, b := &lineResolver{rtt: 40 * time.Millisecond}, &lineResolver{rtt: 60 * time.Millisecond, what: func(int, bool) string {
				if random.Float64() < 0.19 || time.Since(start)%(10*time.Minute) > 10*time.Minute-burst { // 10 % in each direction
					return "lost"
				}
				return ""
			}}
			l := newLine(t, a, b)
			defer l.Close()
			limiter := NewRateLimiter(10)
			l.useFor(limiter)
			run := func(d time.Duration) {
				for end := time.Now().Add(d); time.Now().Before(end); {
					limiter.Wait()
					l.ask(true)
				}
			}
			run(20 * time.Second)
			a.set(lost)
			run(10 * time.Minute)
			begin := time.Now()
			run(time.Hour)
			if dead, all := a.count(begin), a.count(begin)+b.count(begin); dead > all/100 {
				t.Errorf("with silences of %v: the dead one got %d of %d queries", burst, dead, all)
			}
		})
	}
}

// When the server was away, all of them are in use again soon after its return, also if one more query gets lost then.
func TestManyResolversServerReturns(t *testing.T) {
	for _, outage := range []time.Duration{10 * time.Second, time.Minute, 30 * time.Minute} {
		for _, what := range []string{"lost", "refused", "gave up", "lost, and a new connection"} {
			synctest.Test(t, func(t *testing.T) {
				what, isNew := strings.CutSuffix(what, ", and a new connection")
				var resolvers []*lineResolver
				var list []Resolver
				for i := range 3 {
					resolvers = append(resolvers, &lineResolver{rtt: time.Duration(50+10*i) * time.Millisecond})
					list = append(list, resolvers[i].udp([]string{"192.0.2.1:53", "192.0.2.2:53", "192.0.2.3:53"}[i]))
				}
				l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
				l.openWith(t, list...)
				defer func() { l.Close() }()
				const pause = 10 * time.Millisecond
				l.run(10*time.Second, pause)
				for i, r := range resolvers {
					r.set(func(int, bool) string { return what })
					if what != "refused" { // that comes from all at the same time
						l.run(time.Duration(i)*200*time.Millisecond, pause)
					}
				}
				l.run(outage, pause)
				if isNew { // as after a failed attempt to connect
					l.Close()
					l.openWith(t, list...)
					l.run(time.Second, pause)
				}
				returned := time.Now()
				for i, r := range resolvers {
					r.set(func(int, bool) string {
						if i > 0 && time.Since(returned) < 1500*time.Millisecond {
							return "lost"
						}
						return ""
					})
				}
				l.run(3500*time.Millisecond, pause)
				l.manyConn.mu.Lock()
				defer l.manyConn.mu.Unlock()
				for i, w := range l.ways {
					if now := time.Now(); !w.works(now) || w.cost(1, now) > alike*l.ways[0].cost(1, now) {
						t.Errorf("%s for %v, new connection %v: resolver %d is not in use 2 s after it works again: resting %v for %v, cost %v", what, outage, isNew, i, w.resting, w.rest, time.Duration(w.cost(1, now)))
					}
				}
			})
		}
	}
}

// A short failure of a resolver leaves no trace, also if it had much to do before: a minute later, the
// tunnel is as fast as before.
func TestManyResolversShortFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &lineResolver{rtt: 40 * time.Millisecond}, &lineResolver{rtt: 40 * time.Millisecond}
		l := newLine(t, a, b)
		defer l.Close()
		const pause = time.Millisecond // so each gets about 500 per second, less than it could, but more than fastRate
		fastest := func() (na, nb int) {
			begin := time.Now()
			l.run(time.Second, 0)
			return a.count(begin), b.count(begin)
		}
		l.run(20*time.Second, pause)
		a0, b0 := fastest()
		for _, r := range []*lineResolver{a, b} {
			l.run(10*time.Second, pause)
			r.set(lost)
			l.run(5*time.Second, pause)
			r.set(nil)
			l.run(time.Minute, 50*time.Millisecond)
			if na, nb := fastest(); na < a0*9/10 || nb < b0*9/10 {
				t.Errorf("a minute after a short failure, the resolvers get %d and %d queries per second, and %d and %d before", na, nb, a0, b0)
			}
		}
	})
}

// fastLimit is what a resolver does that allows only so many queries per second for a domain, and then
// gives no answers for 15 minutes, as Google does.
type fastLimit struct {
	mu                sync.Mutex // for several resolvers with the same limit
	most              float64    // per second
	rate              float64    // over about 45 s, as far as is known
	last, silentUntil time.Time

	silences, inSilence int
}

func (l *fastLimit) what(int, bool) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.rate = l.rate*math.Exp(-now.Sub(l.last).Seconds()/45) + 1.0/45
	l.last = now
	switch {
	case now.Before(l.silentUntil):
		l.inSilence++
		return "lost"
	case l.rate > l.most:
		l.rate, l.silentUntil = 0, now.Add(15*time.Minute)
		l.silences++
		return "lost"
	}
	return ""
}

// After a long silence, the client stays below the rate at which a resolver went silent, for some
// minutes. While it is silent, the resolver gets only a few queries, and the other one all of them.
func TestManyResolversTooFast(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limit := &fastLimit{most: 350}
		limited := &lineResolver{rtt: 20 * time.Millisecond, what: limit.what}
		other := &lineResolver{rtt: 60 * time.Millisecond}
		l := newLine(t, limited, other)
		defer l.Close()
		const fast, slow = 2 * time.Millisecond, 100 * time.Millisecond // slow is to save time
		for begin := time.Now(); limit.silences == 0 && time.Since(begin) < 3*time.Minute; {
			l.run(time.Second, fast)
		}
		l.run(3*time.Second, fast)
		if limit.inSilence > 1000 {
			t.Errorf("it got %d queries in the first seconds of its silence", limit.inSilence)
		}
		before := limit.inSilence
		l.run(20*time.Minute, slow)
		if n := limit.inSilence - before; n > 55 {
			t.Errorf("it got %d queries while it was silent", n)
		}
		if l.log.count("using at most") != 1 {
			t.Fatalf("log: %q", l.log.text)
		}
		begin := time.Now()
		l.run(20*time.Second, fast)
		if n := limited.count(begin) / 20; n < 150 || n > 320 {
			t.Errorf("after that, it gets %d queries per second", n)
		}
		l.run(limitTime, slow)
		begin = time.Now()
		l.run(5*time.Second, fast)
		if n := limited.count(begin) / 5; n < 400 {
			t.Errorf("when the limit is over, it gets %d queries per second", n)
		}
		time.Sleep(time.Second)
		if missing := l.missing(); missing > 5 {
			t.Errorf("%d of %d queries have no answer", missing, l.number)
		}
	})
}

// When nobody answers for some time, that is the network. No resolver has to rest because of it, and
// all are used as soon as they answer.
func TestManyResolversOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 60 * time.Millisecond}
		l := newLine(t, a, b)
		defer l.Close()
		for range 5 {
			l.run(20*time.Second, 5*time.Millisecond)
			a.set(lost)
			b.set(lost)
			l.run(10*time.Second, 200*time.Millisecond)
			a.set(nil)
			b.set(nil)
			begin := time.Now()
			l.run(5*time.Second, 5*time.Millisecond)
			if na, nb := a.count(begin), b.count(begin); na < 100 || nb < 100 {
				t.Errorf("after an outage, the resolvers got %d and %d queries in 5 s", na, nb)
			}
		}
		if n := l.log.count("does not answer"); n > 0 {
			t.Errorf("a resolver had to rest: %q", l.log.text)
		}
	})
}

// In a silence of all resolvers, there are only a few questions, and any resolver can be the one that comes back. If each question went to only
// one of them, the others would wait for lookAfter queries. So each goes to several, and with a long list, each has its turn.
func TestManyResolversQuestions(t *testing.T) {
	const pause = mostHeldPause
	for _, n := range []int{1, 2, 4, 9} {
		for back := range n {
			synctest.Test(t, func(t *testing.T) {
				var all []*lineResolver
				for i := range n {
					all = append(all, &lineResolver{rtt: time.Duration(50+i) * time.Millisecond})
				}
				l := newLine(t, all...)
				defer l.Close()
				l.run(20*time.Second, 5*time.Millisecond)
				for _, r := range all {
					r.set(lost)
				}
				l.run(20*time.Second, 15*time.Millisecond)
				ask := func() {
					l.sendFor(true, true, true)
					time.Sleep(pause)
				}
				begin, sum := time.Now(), 0
				for range 60 + back {
					ask()
				}
				for i, r := range all {
					got := r.count(begin)
					if sum += got; got > 60+back {
						t.Errorf("of %d resolvers, number %d got %d queries for %d questions", n, i, got, 60+back)
					}
				}
				if most := (60 + back) * min(n, 1+questionCopies); sum > most+2*n { // and a few repeats
					t.Errorf("%d resolvers got %d queries for %d questions", n, sum, 60+back)
				}
				answers := func() int {
					l.mu.Lock()
					defer l.mu.Unlock()
					return len(l.answers)
				}
				before := answers()
				all[back].set(nil)
				asked := 0
				for ; answers() == before && asked < 100; asked++ {
					ask()
				}
				if most := (n + questionCopies) / (1 + questionCopies); asked > most {
					t.Errorf("of %d resolvers, number %d has answered only after %d questions", n, back, asked)
				}
			})
		}
	}
}

// A resolver without a connection does not take the place of one that can get the question.
func TestManyResolversQuestionsClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		open := []*lineResolver{{rtt: 50 * time.Millisecond}, {rtt: 51 * time.Millisecond}}
		list := []Resolver{open[0].resolver(), open[1].resolver()}
		for range questionCopies {
			list = append(list, Resolver{Open: func(context.Context) (net.PacketConn, error) { return nil, errors.New("no connection") }})
		}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		l.openWith(t, list...)
		defer l.Close()
		l.run(20*time.Second, 5*time.Millisecond)
		for _, r := range open {
			r.set(lost)
		}
		l.run(20*time.Second, 15*time.Millisecond)
		begin := time.Now()
		const questions = 10
		for range questions {
			l.sendFor(true, true, true)
			time.Sleep(mostHeldPause)
		}
		for i, r := range open {
			if n := r.count(begin); n < questions {
				t.Errorf("resolver %d got %d of %d questions", i, n, questions)
			}
		}
	})
}

// If the only one that works fails, a resting one is asked soon, whatever its pause is.
func TestManyResolversLastOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &lineResolver{rtt: 50 * time.Millisecond, what: lost}, &lineResolver{rtt: 60 * time.Millisecond}
		l := newLine(t, a, b)
		defer l.Close()
		l.run(20*time.Minute, 200*time.Millisecond)
		a.set(nil)
		b.set(lost)
		begin := time.Now()
		for l.log.count("works (50ms)") == 0 && time.Since(begin) < time.Minute {
			l.run(100*time.Millisecond, 100*time.Millisecond)
		}
		if took := time.Since(begin); took > 12*time.Second {
			t.Errorf("the resting resolver was used after %v; log: %q", took, l.log.text)
		}
	})
}

// One that refuses or loses a part of the queries gets less, but it does not have to rest, and is
// used when there is no better one.
func TestManyResolversBad(t *testing.T) {
	part := func(what string, of10 int) func(int, bool) string {
		return func(n int, _ bool) string {
			if n*7%10 < of10 {
				return what
			}
			return ""
		}
	}
	synctest.Test(t, func(t *testing.T) {
		good := &lineResolver{rtt: 50 * time.Millisecond}
		loses, refuses := &lineResolver{rtt: 50 * time.Millisecond, what: part("lost", 3)}, &lineResolver{rtt: 50 * time.Millisecond, what: part("refused", 5)}
		l := newLine(t, good, loses, refuses)
		defer l.Close()
		l.run(time.Minute, 20*time.Millisecond)
		begin := time.Now()
		l.run(time.Minute, 20*time.Millisecond)
		if n, n1, n2 := good.count(begin), loses.count(begin), refuses.count(begin); n1 > n/10 || n2 > n/10 {
			t.Errorf("the good one got %d queries, and the bad ones %d and %d", n, n1, n2)
		}
		good.set(lost)
		l.run(10*time.Second, 20*time.Millisecond)
		begin = time.Now()
		l.run(time.Minute, 20*time.Millisecond)
		if n1, n2 := loses.count(begin), refuses.count(begin); n1 < 1000 || n2 < 20 {
			t.Errorf("without the good one, the bad ones got %d and %d queries", n1, n2)
		}
	})
}

// One good resolver among many that do not answer or refuse everything is found with the first query.
func TestManyResolversOneGood(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		good := &lineResolver{rtt: 50 * time.Millisecond}
		resolvers := []*lineResolver{good}
		for range 10 {
			resolvers = append(resolvers, &lineResolver{what: lost}, &lineResolver{rtt: 10 * time.Millisecond, what: refused})
		}
		l := newLine(t, resolvers...)
		defer l.Close()
		l.ask(true)
		time.Sleep(good.rtt + time.Millisecond)
		if l.missing() > 0 {
			t.Error("the first query has no answer after one round trip")
		}
		l.run(time.Minute, 100*time.Millisecond)
		begin := time.Now()
		l.run(time.Minute, 100*time.Millisecond)
		bad := -good.count(begin)
		for _, r := range resolvers {
			bad += r.count(begin)
		}
		if bad > 60 {
			t.Errorf("the 20 bad ones get %d queries in a minute, and the good one %d", bad, good.count(begin))
		}
	})
}

// One that refuses everything after it has worked rests like one that does not answer, and no query
// is lost.
func TestManyResolversRefusing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &lineResolver{rtt: 40 * time.Millisecond}, &lineResolver{rtt: 60 * time.Millisecond}
		l := newLine(t, a, b)
		defer l.Close()
		const pause = 10 * time.Millisecond
		l.run(10*time.Second, pause)
		a.set(refused)
		l.run(10*time.Second, pause)
		time.Sleep(200 * time.Millisecond)
		if missing := l.missing(); missing > 0 {
			t.Errorf("%d of %d queries have no answer", missing, l.number)
		}
		begin := time.Now()
		l.run(time.Minute, pause)
		if n := a.count(begin); n > 20 { // of 6000
			t.Errorf("it still gets %d queries in a minute", n)
		}
	})
}

// One that drops long names is found out although it answers the short queries, and is not used. It
// must not slow down the start either.
func TestManyResolversShortNames(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		short := &lineResolver{rtt: 20 * time.Millisecond, what: func(_ int, long bool) string {
			if long {
				return "lost"
			}
			return ""
		}}
		good := &lineResolver{rtt: 300 * time.Millisecond}
		l := newLine(t, short, good)
		defer l.Close()
		for range 5 { // the short queries are answered first
			l.ask(false)
			l.ask(true)
			time.Sleep(50 * time.Millisecond)
		}
		if n := good.count(time.Time{}); n < 5 {
			t.Errorf("at the start, the good resolver got only %d queries, but there were 5 long ones", n)
		}
		for range 100 {
			l.ask(false)
			l.ask(true)
			time.Sleep(50 * time.Millisecond)
		}
		if l.log.count("only short queries") != 1 {
			t.Errorf("log: %q", l.log.text)
		}
		begin := time.Now()
		for range 100 {
			l.ask(false)
			l.ask(true)
			time.Sleep(50 * time.Millisecond)
		}
		if n := short.count(begin); n > 0 {
			t.Errorf("the resolver for short names still gets queries: %d", n)
		}
	})
}

// A resolver that is near, but loses many queries, is better than a far one: that gets hardly any
// queries, also if many are sent at once, so that the lost ones are noticed at the same time.
func TestManyResolversFar(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near := &lineResolver{rtt: 60 * time.Millisecond, what: func(n int, _ bool) string {
			if n*7%10 < 3 {
				return "lost"
			}
			return ""
		}}
		far := &lineResolver{rtt: 900 * time.Millisecond}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		l.openWith(t, near.udp("192.0.2.1:53"), far.udp("192.0.2.2:53"))
		l.run(5*time.Second, 20*time.Millisecond)
		begin, never := time.Now(), make(chan struct{})
		for time.Since(begin) < 20*time.Second {
			for range 60 {
				l.waitForRoom(never, never)
				l.ask(true)
			}
			time.Sleep(200 * time.Millisecond)
		}
		if n, nFar := near.count(begin), far.count(begin); nFar > n/20 {
			t.Errorf("the near one got %d queries, and the far one %d", n, nFar)
		}
		time.Sleep(2 * time.Second)
		if missing := l.missing(); missing > l.number/5 {
			t.Errorf("%d of %d queries have no answer", missing, l.number)
		}
		l.Close()
		time.Sleep(10 * time.Second) // until the sockets for late answers are closed
	})
}

// A good resolver is used again within about a minute after it is back, although another one works, if
// that is much worse.
func TestManyResolversGoodReturns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		good := &lineResolver{rtt: 60 * time.Millisecond}
		bad := &lineResolver{rtt: 250 * time.Millisecond, what: func(n int, _ bool) string {
			if n%2 == 0 {
				return "lost"
			}
			return ""
		}}
		l := newLine(t, good, bad)
		defer l.Close()
		const pause = 200 * time.Millisecond
		l.run(20*time.Second, pause)
		good.set(lost)
		begin := time.Now()
		l.run(30*time.Minute, pause)
		if n := good.count(begin); n > 80 {
			t.Errorf("while it was silent for half an hour, it got %d queries", n)
		}
		good.set(nil)
		l.run(65*time.Second, pause)
		begin = time.Now()
		l.run(20*time.Second, pause)
		if n := good.count(begin); n < 90 {
			t.Errorf("about a minute after it was back, the good one got %d of 100 queries", n)
		}
	})
}

// A resolver that is silent for some seconds again and again does not fill the log.
func TestManyResolversLog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		a := &lineResolver{rtt: 40 * time.Millisecond, what: func(int, bool) string {
			if time.Since(start)%(30*time.Second) > 25*time.Second {
				return "lost"
			}
			return ""
		}}
		l := newLine(t, a, &lineResolver{rtt: 60 * time.Millisecond})
		defer l.Close()
		l.run(time.Hour, 20*time.Millisecond)
		if n := l.log.count(""); n < 4 || n > 16 {
			t.Errorf("%d lines in an hour; log: %q", n, l.log.text)
		}
	})
}

// The connection after Reset has the same limit for copies as the one before.
func TestLimitCopiesAfterReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLine(t, &lineResolver{rtt: 50 * time.Millisecond})
		defer l.Close()
		limiter := NewRateLimiter(20)
		c := &DNSPacketConn{current: new(dnsTransport), replaced: make(chan struct{}), forgedStats: new(ForgedStats),
			QueuePacketConn: turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, "")}
		c.rateLimiter.Store(limiter)
		c.replace(l.manyConn, turbotunnel.DummyAddr{}, nil)
		if l.limiter != limiter {
			t.Error("the copies have no limit")
		}
	})
}

// refusingAbove refuses all queries above a rate, but allows some at once.
func refusingAbove(perSecond, atOnce float64) func(int, bool) string {
	var b bucket
	return func(int, bool) string {
		if b.fill(time.Now(), perSecond, atOnce) < 1 {
			return "refused"
		}
		b.tokens--
		return ""
	}
}

// A near resolver that refuses queries above a limit is still the best one for small requests, although
// some of their queries are refused. They must not go to a far one. But a transfer needs that as well.
func TestManyResolversRefusingAbove(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near, far := &lineResolver{rtt: 20 * time.Millisecond, what: refusingAbove(100, 20)}, &lineResolver{rtt: 300 * time.Millisecond}
		l := newLine(t, near, far)
		defer l.Close()
		request := func() {
			for range 40 {
				l.ask(true)
				time.Sleep(2 * time.Millisecond)
			}
			time.Sleep(420 * time.Millisecond)
		}
		for range 10 {
			request()
		}
		begin := time.Now()
		for range 40 {
			request()
		}
		if n, nFar := near.count(begin), far.count(begin); n < 1500 || nFar > n/20 {
			t.Errorf("for small requests, the near one got %d queries, and the far one %d", n, nFar)
		}
		l.run(5*time.Second, time.Millisecond)
		begin = time.Now()
		l.run(10*time.Second, time.Millisecond)
		if n, nFar := near.count(begin), far.count(begin); nFar < n || nFar < 1500 {
			t.Errorf("during a transfer, the near one got %d queries, and the far one %d", n, nFar)
		}
	})
}

// One of two resolvers that are equally near refuses a part of the queries. The other one gets most of them,
// also when there is little to do.
func TestManyResolversRefusingSome(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		some := func(n int, _ bool) string {
			if n%3 == 0 {
				return "refused"
			}
			return ""
		}
		a, b := &lineResolver{rtt: 50 * time.Millisecond, what: some}, &lineResolver{rtt: 50 * time.Millisecond}
		l := newLine(t, a, b)
		defer l.Close()
		begin := time.Now()
		for i := range 600 {
			if i == 100 {
				begin = time.Now()
			}
			l.ask(true)
			time.Sleep(10 * time.Millisecond)
			if i%10 == 0 {
				time.Sleep(2 * transferPause)
			}
		}
		if n, nGood := a.count(begin), b.count(begin); nGood < 5*n {
			t.Errorf("the one that refuses some got %d queries, and the good one %d", n, nGood)
		}
	})
}

// When a transfer begins after many small requests, over resolvers that refuse queries above a limit, each of
// them gets as many as it takes, and not nothing for some time.
func TestManyResolversTransferBegins(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &lineResolver{rtt: 50 * time.Millisecond, what: refusingAbove(100, 20)}, &lineResolver{rtt: 60 * time.Millisecond, what: refusingAbove(100, 20)}
		l := newLine(t, a, b)
		defer l.Close()
		l.run(5*time.Second, time.Millisecond) // the first transfer
		for range 60 {
			for range 100 {
				l.ask(true)
				time.Sleep(time.Millisecond)
			}
			time.Sleep(3 * transferPause)
		}
		l.run(transferTime, time.Millisecond)
		begin := time.Now()
		l.run(5*time.Second, time.Millisecond)
		if na, nb := a.count(begin), b.count(begin); na < 450 || nb < 450 || na+nb > 1500 {
			t.Errorf("in 5 seconds, the resolvers got %d and %d queries", na, nb)
		}
	})
}

// The pace of a resolver that refuses queries above a limit does not fall so low that it would need long to
// rise again, and there is none while no other one works.
func TestManyResolversPace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &lineResolver{rtt: 50 * time.Millisecond, what: refusingAbove(100, 20)}, &lineResolver{rtt: 60 * time.Millisecond, what: refusingAbove(100, 20)}
		l := newLine(t, a, b)
		defer l.Close()
		a.set(refusingAbove(1, 1))
		b.set(refusingAbove(1, 1))
		l.run(10*time.Second, time.Millisecond)
		a.set(nil)
		b.set(nil)
		begin := time.Now()
		l.run(4*time.Second, time.Millisecond)
		if n := a.count(begin) + b.count(begin); n < 120 {
			t.Errorf("in the first 4 seconds after the end of the limits, they got %d queries", n)
		}
		l.run(6*time.Second, time.Millisecond)
		begin = time.Now()
		l.run(time.Second, time.Millisecond)
		if n := a.count(begin) + b.count(begin); n < 900 {
			t.Errorf("after 10 seconds, they got %d in a second", n)
		}
		a.set(refusingAbove(100, 20))
		b.set(lost)
		l.run(20*time.Second, time.Millisecond)
		begin = time.Now()
		l.run(5*time.Second, time.Millisecond)
		if n := a.count(begin); n < 1500 {
			t.Errorf("without another one that works, there is a pace: %d queries in 5 seconds", n)
		}
	})
}

// A resolver that refuses most of the queries gets only as many as it takes for small requests as well.
func TestManyResolversRefusingMost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near, far := &lineResolver{rtt: 60 * time.Millisecond, what: refusingAbove(20, 5)}, &lineResolver{rtt: 300 * time.Millisecond}
		l := newLine(t, near, far)
		defer l.Close()
		small := func(n int) {
			for range n {
				for range 60 {
					l.ask(true)
					time.Sleep(5 * time.Millisecond)
				}
				time.Sleep(3 * transferPause)
			}
		}
		small(20)
		begin := time.Now()
		small(20)
		seconds := time.Since(begin).Seconds()
		if n := float64(near.count(begin)) / seconds; n > 45 || n < 10 {
			t.Errorf("the resolver that answers 20 queries per second got %.0f", n)
		}
	})
}

// A download over a strict resolver can become so slow that it has pauses. As all answers are full, it is a
// transfer all the same, and the other one is used, although it is farther away.
func TestManyResolversSlowDownload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		strict, other := &lineResolver{rtt: 20 * time.Millisecond, what: refusingAbove(10, 2)}, &lineResolver{rtt: 200 * time.Millisecond}
		l := newLine(t, strict, other)
		defer l.Close()
		l.run(2*time.Second, 150*time.Millisecond)
		number := l.number
		for range 60 { // three at once, and only queries with large answers, see lineAnswer
			for range 3 {
				number += 10
				l.number = number/10*10 - 1
				l.ask(true)
			}
			time.Sleep(150 * time.Millisecond)
		}
		if n, nOther := strict.count(time.Time{}), other.count(time.Time{}); nOther < 60 {
			t.Errorf("the strict one got %d queries, and the other one %d", n, nOther)
		}
	})
}

// A good resolver that is away for a second, with many queries under way, is as good as before when it is
// back. All these lost queries say nothing about its usual losses.
func TestManyResolversGoodAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		good, other := &lineResolver{rtt: 100 * time.Millisecond}, &lineResolver{rtt: 190 * time.Millisecond}
		l := newLine(t, good, other)
		defer l.Close()
		l.run(5*time.Second, time.Millisecond)
		begin := time.Now()
		l.run(3*time.Second, time.Millisecond)
		before := good.count(begin)
		good.set(lost)
		l.run(time.Second, time.Millisecond)
		good.set(nil)
		l.run(500*time.Millisecond, time.Millisecond)
		begin = time.Now()
		l.run(500*time.Millisecond, time.Millisecond)
		if n := 6 * good.count(begin); n < before*9/10 {
			t.Errorf("half a second after it was back, the good one got queries for %d in 3 seconds, and %d before", n, before)
		}
	})
}

// A far resolver gets as many queries as it would get alone if the near one refuses most of them: more than it
// has workers, because they do not wait for late answers.
func TestManyResolversRoomOfFar(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		count := func(resolvers ...*lineResolver) int {
			l := newLine(t, resolvers...)
			defer l.Close()
			l.run(20*time.Second, 2*time.Millisecond)
			begin := time.Now()
			l.run(10*time.Second, 2*time.Millisecond)
			return resolvers[0].count(begin)
		}
		far := func() *lineResolver { return &lineResolver{rtt: 900 * time.Millisecond} }
		alone := count(far())
		if alone < 1500 {
			t.Errorf("alone, it got %d queries in 10 seconds", alone)
		}
		if n := count(far(), &lineResolver{rtt: 60 * time.Millisecond, what: refusingAbove(20, 5)}); n < alone*9/10 {
			t.Errorf("beside one that refuses most, it got %d queries in 10 seconds, and %d alone", n, alone)
		}
	})
}

// The workers of a UDPPacketConn are busy for some time after a lost query. No queries must wait for them in
// the meantime, because they would count as lost as well.
func TestManyResolversBusyWorkers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lineResolver{rtt: 50 * time.Millisecond, what: func(n int, _ bool) string {
			if n%2 == 0 {
				return "lost"
			}
			return ""
		}}
		resolver := r.udp("192.0.2.1:53")
		resolver.UDPWorkers = 5
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		l.openWith(t, resolver)
		conn, most, never := l.ways[0].conn.PacketConn.(*UDPPacketConn), 0, make(chan struct{})
		for range 200 {
			l.waitForRoom(never, never)
			l.ask(true)
			most = max(most, conn.busy())
		}
		if most < 5 || most > 8 { // one that is repeated does not wait for room
			t.Errorf("up to %d queries had one of the 5 workers or waited for one", most)
		}
		time.Sleep(time.Minute) // the workers pause after several lost queries
		if n := conn.busy(); n != 0 {
			t.Errorf("%d workers are busy after the end", n)
		}
		l.Close()
		time.Sleep(10 * time.Second)
	})
}

// Over UDP, the client waits for the real answer after a forged one. But it repeats the query at once.
func TestManyResolversForged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lineResolver{rtt: 50 * time.Millisecond}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		l.openWith(t, r.udp("192.0.2.1:53"))
		l.run(5*time.Second, 20*time.Millisecond)
		time.Sleep(time.Second)
		for range 10 {
			forged := false
			r.set(func(int, bool) string {
				if forged {
					return ""
				}
				forged = true
				return "forged"
			})
			l.ask(true)
			time.Sleep(2*r.rtt + time.Millisecond)
			if missing := l.missing(); missing > 0 {
				t.Fatal("the query has no answer after two round trips")
			}
		}
		l.Close()
		time.Sleep(10 * time.Second) // until the sockets for late answers are closed
	})
}

// The server has not got a query that the resolver has refused. Without data in it, it is not repeated.
func TestManyResolversRefusedPoll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		half := func(n int, _ bool) string {
			if n%2 == 0 {
				return "refused"
			}
			return ""
		}
		a, b := &lineResolver{rtt: 50 * time.Millisecond, what: half}, &lineResolver{rtt: 50 * time.Millisecond, what: half}
		l := newLine(t, a, b)
		defer l.Close()
		l.run(2*time.Second, 10*time.Millisecond)
		for _, hasData := range []bool{false, true} {
			begin := time.Now()
			for i := range 500 {
				l.askWith(true, hasData)
				time.Sleep(10 * time.Millisecond)
				if i%100 == 0 { // so that it is no transfer
					time.Sleep(2 * transferPause)
				}
			}
			if n := a.count(begin) + b.count(begin); hasData != (n > 600) {
				t.Errorf("with data %v: %d queries for 500", hasData, n)
			}
		}
	})
}

// A resolver that takes only small answers sends an error for a large one, after the time for asking the
// server. Then another one gets the query, also one without data, and soon gets most of them. That is
// different with errors that come at once: they come from a limit.
func TestManyResolversErrorForLarge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near, other := &lineResolver{rtt: 60 * time.Millisecond, fails: 500}, &lineResolver{rtt: 70 * time.Millisecond}
		l := newLine(t, near, other)
		defer l.Close()
		for range 10 {
			for range 20 {
				l.askWith(true, false)
				time.Sleep(100 * time.Millisecond)
			}
			time.Sleep(200 * time.Millisecond)
			if missing := l.missing(); missing > 0 {
				t.Fatalf("%d of %d queries have no answer", missing, l.number)
			}
		}
		begin := time.Now()
		for range 200 {
			l.askWith(true, false)
			time.Sleep(100 * time.Millisecond)
		}
		if a, b := near.count(begin), other.count(begin); a > b/4 {
			t.Errorf("the one that takes only small answers got %d queries, the other one %d", a, b)
		}
	})
}

// A resolver that asks the server for one query in five in vain is no better than one that loses them. One that
// gives the same error at once has a limit, which costs little, so it stays the best one.
func TestManyResolversErrors(t *testing.T) {
	for _, what := range []string{"failed", "limited"} {
		synctest.Test(t, func(t *testing.T) {
			near, other := &lineResolver{rtt: 30 * time.Millisecond}, &lineResolver{rtt: 70 * time.Millisecond}
			l := newLine(t, near, other)
			defer l.Close()
			near.set(func(n int, _ bool) string {
				if n%5 == 0 {
					return what
				}
				return ""
			})
			for range 100 {
				l.askWith(true, false)
				time.Sleep(100 * time.Millisecond)
			}
			begin := time.Now()
			for range 200 {
				l.askWith(true, false)
				time.Sleep(100 * time.Millisecond)
			}
			if a, b := near.count(begin), other.count(begin); (a > b) != (what == "limited") {
				t.Errorf("%s: the near one got %d queries, the other one %d", what, a, b)
			}
		})
	}
}

// A near resolver that loses all large answers is used only while no other one works, or when they pass
// again. The log says so once.
func TestManyResolversSmallAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near, other := &lineResolver{rtt: 30 * time.Millisecond, drops: 500}, &lineResolver{rtt: 40 * time.Millisecond, what: func(n int, _ bool) string {
			if n%10 == 0 { // losses that have nothing to do with the size
				return "lost"
			}
			return ""
		}}
		l := newLine(t, near, other)
		defer l.Close()
		const pause = 20 * time.Millisecond
		share := func() float64 {
			begin := time.Now()
			l.run(10*time.Second, pause)
			n := near.count(begin)
			return float64(n) / float64(n+other.count(begin))
		}
		l.run(5*time.Second, pause)
		if s := share(); s > 0.05 {
			t.Errorf("the near one, which loses large answers, gets %.0f %% of the queries", 100*s)
		}
		if n := l.log.count("loses all answers with more than"); n != 1 {
			t.Errorf("%d lines in the log: %q", n, l.log.text)
		}
		other.set(lost)
		l.run(5*time.Second, pause)
		if s := share(); s < 0.9 {
			t.Errorf("when the other one is silent, the near one gets %.0f %%", 100*s)
		}
		other.set(nil)
		near.mu.Lock()
		near.drops = 0
		near.mu.Unlock()
		l.run(time.Minute, pause)
		if s := share(); s < 0.8 {
			t.Errorf("when large answers pass again, the near one gets %.0f %%", 100*s)
		}
	})
}

// An overloaded resolver has answered some queries without data, and is late with the next answers, which are large. That does not
// mean that it loses all large ones, so the log does not say so.
func TestManyResolversLateLargeAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		data := func() []byte {
			if time.Since(start) < time.Second {
				return make([]byte, 1)
			}
			return make([]byte, 900)
		}
		late, other := &lineResolver{rtt: 60 * time.Millisecond, data: data, what: func(int, bool) string {
			if d := time.Since(start); time.Second <= d && d < 3*time.Second {
				return "lost"
			}
			return ""
		}}, &lineResolver{rtt: 60 * time.Millisecond, data: data}
		l := newLine(t, late, other)
		defer l.Close()
		l.run(30*time.Second, 10*time.Millisecond)
		if n := l.log.count("loses all answers"); n > 0 {
			t.Errorf("%q", l.log.text)
		}
	})
}

// Some resolvers send longer messages with the same data, for example with all names written out. When such a
// one brings the answers that a near one has lost, that says nothing about their size.
func TestManyResolversLongerAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near, other := &lineResolver{rtt: 60 * time.Millisecond, what: func(n int, _ bool) string {
			if n%10 == 0 {
				return "lost"
			}
			return ""
		}}, &lineResolver{rtt: 100 * time.Millisecond, longer: 400}
		l := newLine(t, near, other)
		defer l.Close()
		l.run(10*time.Second, 10*time.Millisecond)
		begin := time.Now()
		l.run(20*time.Second, 10*time.Millisecond)
		if n := l.log.count("loses all answers"); n > 0 {
			t.Errorf("%q", l.log.text)
		}
		if a, b := near.count(begin), other.count(begin); a < b {
			t.Errorf("the near one got %d queries, the other one %d", a, b)
		}
	})
}

// When a resolver is at its limit, its queries go to the others, also to a much slower one. When all are
// at theirs, the queries wait.
func TestManyResolversLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near, far := &lineResolver{rtt: 20 * time.Millisecond}, &lineResolver{rtt: 200 * time.Millisecond}
		l := newLine(t, near, far)
		defer l.Close()
		l.run(5*time.Second, 50*time.Millisecond)
		limit := func(w *way, perSecond float64) {
			l.manyConn.mu.Lock()
			defer l.manyConn.mu.Unlock()
			w.limited.until, w.maxRate, w.allowance = time.Now().Add(time.Hour), perSecond, bucket{filled: time.Now()}
		}
		perSecond := func() (n, nFar int) {
			begin := time.Now()
			l.run(20*time.Second, 5*time.Millisecond)
			return near.count(begin) / 20, far.count(begin) / 20
		}
		if n, nFar := perSecond(); n < 150 || nFar > 5 {
			t.Errorf("without a limit: %d and %d queries per second", n, nFar)
		}
		limit(l.ways[0], 40)
		if n, nFar := perSecond(); n < 30 || n > 41 || n+nFar < 150 {
			t.Errorf("with a limit of 40 for the near one: %d and %d queries per second", n, nFar)
		}
		limit(l.ways[1], 30)
		if n, nFar := perSecond(); n < 30 || n > 41 || nFar < 20 || nFar > 31 {
			t.Errorf("with a limit of 40 and 30: %d and %d queries per second", n, nFar)
		}
		time.Sleep(time.Second)
		if missing := l.missing(); missing > 0 {
			t.Errorf("%d of %d queries have no answer", missing, l.number)
		}
	})
}

// Several addresses of one provider can have a limit in common. When all go silent after too many
// queries, they get fewer together after that, but not after an outage of the usual length.
func TestManyResolversOneProvider(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limit := &fastLimit{most: 900}
		a, b := &lineResolver{rtt: 200 * time.Millisecond, what: limit.what}, &lineResolver{rtt: 200 * time.Millisecond, what: limit.what}
		l := newLine(t, a, b)
		defer l.Close()
		const pause = 200 * time.Millisecond // to save time
		perSecond := func() int {
			begin := time.Now()
			l.run(3*time.Second, 0)
			return (a.count(begin) + b.count(begin)) / 3
		}
		l.run(10*time.Second, time.Millisecond)
		before := perSecond()
		a.set(lost)
		b.set(lost)
		l.run(9*time.Minute, pause)
		a.set(limit.what)
		b.set(limit.what)
		l.run(10*time.Second, pause)
		if n := perSecond(); n < before*9/10 || l.log.count("using at most") > 0 {
			t.Errorf("after an outage of 9 minutes, there are %d queries per second, and %d before it; log: %q", n, before, l.log.text)
		}
		for begin := time.Now(); limit.silences == 0 && time.Since(begin) < 3*time.Minute; {
			l.run(time.Second, 0)
		}
		l.run(16*time.Minute, pause)
		if limit.silences != 1 || l.log.count("using at most") != 2 {
			t.Fatalf("%d silences, log: %q", limit.silences, l.log.text)
		}
		if n := perSecond(); n < 200 || n > 1.1*mostRate {
			t.Errorf("after that, there are %d queries per second", n)
		}
	})
}

// A connection of the program can die without an error. It is opened again, although another resolver
// works.
func TestManyResolversDeadConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var opened atomic.Int32
		alive, dead := &lineResolver{rtt: 20 * time.Millisecond}, &lineResolver{rtt: 20 * time.Millisecond}
		r := Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
			if opened.Add(1) == 1 {
				return dead.resolver().Open(ctx)
			}
			return alive.resolver().Open(ctx)
		}}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		l.openWith(t, r, (&lineResolver{rtt: 60 * time.Millisecond}).resolver())
		defer l.Close()
		l.run(10*time.Second, 100*time.Millisecond)
		dead.set(lost)
		l.run(10*time.Second, 100*time.Millisecond)
		begin := time.Now()
		l.run(10*time.Second, 100*time.Millisecond)
		if n := alive.count(begin); n < 80 {
			t.Errorf("Open was called %d times, and the new connection got %d queries in 10 s; log: %q", opened.Load(), n, l.log.text)
		}
		if n := l.log.count("cannot be used"); n > 0 {
			t.Errorf("there are warnings about a connection that the client has closed itself: %q", l.log.text)
		}
	})
}

// The context for Open lives as long as the connection: it does not end before Close, and it does not stay
// after it. When Close of all resolvers returns, the connections are closed.
func TestManyResolversContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		type opened struct {
			*endingConn
			ctx context.Context
		}
		var conns []opened
		r := Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
			conn, err := (&lineResolver{rtt: 20 * time.Millisecond}).resolver().Open(ctx)
			c := &endingConn{PacketConn: conn, ctx: ctx, end: make(chan struct{})}
			conns = append(conns, opened{c, ctx})
			return c, err
		}}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		l.openWith(t, r, (&lineResolver{rtt: 60 * time.Millisecond}).resolver())
		for range 3 {
			l.run(5*time.Second, 100*time.Millisecond)
			last := conns[len(conns)-1]
			if last.ctx.Err() != nil {
				t.Fatal("the context of a connection in use has ended")
			}
			close(last.end) // ReadFrom fails
			time.Sleep(5 * time.Second)
		}
		l.Close()
		if last := conns[len(conns)-1]; last.closes.Load() != 1 {
			t.Error("Close returned before the last connection was closed")
		}
		l.openWith(t, r)
		l.memory.set([]Resolver{(&lineResolver{rtt: 60 * time.Millisecond}).resolver()})
		l.update() // the first one is not in the list any more
		synctest.Wait()
		if len(conns) != 5 {
			t.Errorf("%d connections were opened, expected 5", len(conns))
		}
		defer l.Close()
		for i, c := range conns {
			if c.closes.Load() != 1 || c.tooEarly.Load() || c.ctx.Err() == nil {
				t.Errorf("connection %d: closed %d times, the context ended before that: %t, has ended: %t", i, c.closes.Load(), c.tooEarly.Load(), c.ctx.Err() != nil)
			}
		}
	})
}

// endingConn is a connection of the program that fails when end is closed.
type endingConn struct {
	net.PacketConn
	ctx      context.Context
	end      chan struct{}
	closes   atomic.Int32
	tooEarly atomic.Bool // whether ctx had ended before Close
}

func (c *endingConn) ReadFrom(p []byte) (int, net.Addr, error) {
	type message struct {
		n    int
		addr net.Addr
		err  error
	}
	read := make(chan message, 1)
	go func() {
		n, addr, err := c.PacketConn.ReadFrom(p)
		read <- message{n, addr, err}
	}()
	select {
	case m := <-read:
		return m.n, m.addr, m.err
	case <-c.end:
		return 0, nil, errors.New("the end")
	}
}

func (c *endingConn) Close() error {
	c.closes.Add(1)
	if c.ctx.Err() != nil {
		c.tooEarly.Store(true)
	}
	return c.PacketConn.Close()
}

// A resolver of the program whose WriteTo does not return, or fails, stops neither the others nor a
// change of the list, and the reason of an error is in the log.
func TestManyResolversWriteTo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hangs, fails, passes := make(chan struct{}), make(chan struct{}), make(chan struct{})
		conn := func(write func() error) Resolver {
			return Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
				c, err := (&lineResolver{rtt: 20 * time.Millisecond}).resolver().Open(ctx)
				return writingConn{c, write}, err
			}}
		}
		isClosed := func(c chan struct{}) bool {
			select {
			case <-c:
				return true
			default:
				return false
			}
		}
		done := make(chan struct{})
		defer close(done)
		good := &lineResolver{rtt: 60 * time.Millisecond}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		l.openWith(t, good.udp("192.0.2.1:53"),
			conn(func() error {
				if isClosed(hangs) {
					<-done
				}
				return nil
			}),
			conn(func() error {
				if isClosed(fails) {
					return errors.New("the reason of the program")
				}
				return nil
			}),
			conn(func() error {
				if isClosed(passes) {
					return fmt.Errorf("sending: %w", syscall.ENETUNREACH)
				}
				return nil
			}))
		l.run(5*time.Second, 10*time.Millisecond)
		for _, c := range []chan struct{}{hangs, fails, passes} {
			close(c)
			l.run(3*time.Second, 10*time.Millisecond)
			time.Sleep(2 * time.Second)
			if missing := l.missing(); missing > 0 {
				t.Errorf("%d of %d queries have no answer", missing, l.number)
			}
		}
		for _, text := range []string{"cannot be used: the reason of the program", "send: sending: network is unreachable"} {
			if l.log.count(text) == 0 {
				t.Errorf("%q is not in the log: %q", text, l.log.text)
			}
		}
		begin := time.Now()
		conns, _ := l.memory.set([]Resolver{good.udp("192.0.2.1:53")})
		for _, c := range conns {
			c.update()
		}
		l.Close()
		if d := time.Since(begin); d > 0 {
			t.Errorf("a change of the list and Close took %v", d)
		}
		time.Sleep(10 * time.Second) // until the sockets for late answers are closed
	})
}

// A Close of the program that does not return does not keep its resolver from being opened again.
func TestManyResolversCloseHangs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		done, end := make(chan struct{}), make(chan struct{})
		opened := 0
		r := Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
			opened++
			conn, err := (&lineResolver{rtt: 20 * time.Millisecond}).resolver().Open(ctx)
			if opened == 1 {
				conn = hangingConn{&endingConn{PacketConn: conn, ctx: ctx, end: end}, done}
			}
			return conn, err
		}}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		l.openWith(t, r)
		l.run(time.Second, 100*time.Millisecond)
		close(end) // ReadFrom fails
		time.Sleep(time.Second)
		l.ask(true)
		time.Sleep(time.Second)
		if missing := l.missing(); missing > 0 || opened != 2 {
			t.Errorf("Open was called %d times, and %d queries have no answer", opened, missing)
		}
		close(done)
		l.Close()
	})
}

type hangingConn struct {
	*endingConn
	done chan struct{}
}

func (c hangingConn) Close() error {
	<-c.done
	return c.endingConn.Close()
}

type writingConn struct {
	net.PacketConn
	write func() error
}

func (c writingConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if err := c.write(); err != nil {
		return 0, err
	}
	return c.PacketConn.WriteTo(p, addr)
}

// A resolver over TCP that refuses all connections after it has worked under load gets only a few
// attempts, with a few lines in the log.
func TestManyResolversTCPRefuses(t *testing.T) {
	for _, pause := range []time.Duration{200 * time.Millisecond, 0} {
		synctest.Test(t, func(t *testing.T) {
			var dials atomic.Int64
			var refuses atomic.Bool
			var conns []net.Conn
			resolver := Resolver{ResolverType: ResolverTypeTCP, ResolverAddr: "192.0.2.1:53", DialContext: func(context.Context, string, string) (net.Conn, error) {
				dials.Add(1)
				if refuses.Load() {
					return nil, syscall.ECONNREFUSED
				}
				conn, other := net.Pipe()
				conns = append(conns, other)
				go answerStream(other, 60*time.Millisecond)
				return conn, nil
			}}
			good := &lineResolver{rtt: 50 * time.Millisecond}
			l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
			l.openWith(t, resolver, good.resolver())
			l.run(3*time.Second, pause)
			refuses.Store(true)
			for _, conn := range conns {
				conn.Close()
			}
			l.run(5*time.Second, pause)
			l.run(5*time.Minute, 200*time.Millisecond) // until it is sure that this is no accident
			begin, lines := dials.Load(), len(l.log.text)
			l.run(20*time.Minute, 200*time.Millisecond)
			if n := dials.Load() - begin; n > 20 {
				t.Errorf("with a query each %v: %d connections in 20 minutes", pause, n)
			}
			if n := len(l.log.text) - lines; n > 20 {
				t.Errorf("%d lines in the log, the last one: %s", n, l.log.text[len(l.log.text)-1])
			}
			l.Close()
			time.Sleep(time.Minute)
		})
	}
}

// While a resolver over TCP cannot be reached, no queries pile up for it, which would all go out at once
// later.
func TestManyResolversNoBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var refuses atomic.Bool
		var got atomic.Int64
		var last net.Conn
		resolver := Resolver{ResolverType: ResolverTypeTCP, ResolverAddr: "192.0.2.1:53", DialContext: func(context.Context, string, string) (net.Conn, error) {
			if refuses.Load() {
				return nil, syscall.ECONNREFUSED
			}
			conn, other := net.Pipe()
			last = other
			go answerStream(countingReads{other, &got}, 60*time.Millisecond)
			return conn, nil
		}}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		l.openWith(t, resolver)
		l.run(3*time.Second, 5*time.Millisecond)
		refuses.Store(true)
		last.Close()
		l.run(20*time.Second, 5*time.Millisecond)
		refuses.Store(false)
		before := got.Load()
		for end := time.Now().Add(10 * time.Second); got.Load() == before && time.Now().Before(end); {
			l.run(time.Millisecond, time.Millisecond)
		}
		l.run(20*time.Millisecond, 5*time.Millisecond)
		if n := got.Load() - before; n < 1 || n > 80 { // up to 64 of those that were under way are repeated
			t.Errorf("%d queries went out in the first 20 ms after an outage of 20 seconds", n)
		}
		l.Close()
		time.Sleep(time.Minute)
	})
}

// When a connection over TCP is open again, the next query can follow at once, and does not wait for the first
// answer.
func TestManyResolversRoomOnTCP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var last net.Conn
		resolver := Resolver{ResolverType: ResolverTypeTCP, ResolverAddr: "192.0.2.1:53", DialContext: func(context.Context, string, string) (net.Conn, error) {
			time.Sleep(100 * time.Millisecond)
			conn, other := net.Pipe()
			last = other
			go answerStream(other, 800*time.Millisecond)
			return conn, nil
		}}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		l.openWith(t, resolver)
		l.run(5*time.Second, 100*time.Millisecond)
		time.Sleep(time.Second)
		begin := time.Now()
		for range 300 {
			l.waitForRoom(t.Context().Done(), nil)
			l.send(true, true)
		}
		if d := time.Since(begin); d > 100*time.Millisecond {
			t.Errorf("300 queries in a row went out in %v", d)
		}
		time.Sleep(2 * time.Second)
		last.Close()
		begin = time.Now()
		l.ask(true)
		l.waitForRoom(t.Context().Done(), nil)
		if d := time.Since(begin); d > 500*time.Millisecond {
			t.Errorf("there was room after %v", d)
		}
		l.Close()
		time.Sleep(time.Minute)
	})
}

// Queries are filled only for the resolver that loses many answers, see filling, and only while that helps. One
// that refuses queries does not need longer ones.
func TestManyResolversFilling(t *testing.T) {
	for kind, expected := range map[string]bool{"lost": true, "refused": false} {
		synctest.Test(t, func(t *testing.T) {
			bad := &lineResolver{rtt: 50 * time.Millisecond, what: func(n int, _ bool) string {
				if n%4 == 0 {
					return kind
				}
				return ""
			}}
			l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
			l.openWith(t, bad.udp("192.0.2.1:53"), (&lineResolver{rtt: 150 * time.Millisecond}).udp("192.0.2.2:53"))
			filled := func() [2]bool {
				l.manyConn.mu.Lock()
				defer l.manyConn.mu.Unlock()
				return [2]bool{l.ways[0].filling.on, l.ways[1].filling.on}
			}
			for range 200 {
				if l.run(50*time.Millisecond, time.Millisecond); filled()[0] {
					break
				}
			}
			if f := filled(); f != [2]bool{expected, false} {
				t.Fatalf("%s: filled %v", kind, f)
			}
			bad.set(nil)
			l.run(time.Second, time.Millisecond)
			time.Sleep(time.Second) // now, the next query goes to the near one
			if c := (&DNSPacketConn{rrType: dns.RRTypeTXT, clientID: turbotunnel.NewClientID(4)}); c.fills(&dnsTransport{PacketConn: l.manyConn}) != expected {
				t.Errorf("%s: whether the next query is filled: %v", kind, !expected)
			}
			bad.set(lost)
			l.run(5*time.Second, time.Millisecond)
			if l.fills() {
				t.Errorf("%s: fills a query for the other one", kind)
			}
			l.Close()
			time.Sleep(10 * time.Second) // until the sockets for late answers are closed
		})
	}
}

// A resolver that loses some answers that are a few bytes larger than all before has no limit for the size.
func TestResolverSizes(t *testing.T) {
	for size, expected := range map[int]bool{1000: false, 1079: false, 1100: false, 1101: true, 4000: true} {
		c := &manyConn{o: connectOptions{forgedStats: &ForgedStats{log: new(lines)}}}
		w := &way{judgement: newJudgement(), entry: &entry{name: "udp 192.0.2.1:53"}}
		w.rtt, w.largest = 50*time.Millisecond, 1000
		for range manyTooLarge {
			c.compareSize(&ask{dnsQuery: &dnsQuery{size: size}, w: w})
		}
		if isLimited := w.tooLarge >= manyTooLarge; isLimited != expected {
			t.Errorf("after losses of %d bytes, when it has brought 1000: %v", size, isLimited)
		}
	}
}

// When the connection to the best resolver over TCP ends while only a query or two are under way, and it
// cannot be reached any more, the queries must not wait for it: another one gets them, also if it is several
// times slower.
func TestManyResolversTCPDies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var last net.Conn
		var isDead atomic.Bool
		tcp := Resolver{ResolverType: ResolverTypeTCP, ResolverAddr: "192.0.2.1:53", DialContext: func(context.Context, string, string) (net.Conn, error) {
			if isDead.Load() {
				return nil, syscall.ECONNREFUSED
			}
			conn, other := net.Pipe()
			last = other
			go answerStream(other, 2*time.Millisecond)
			return conn, nil
		}}
		udp := &lineResolver{rtt: 20 * time.Millisecond}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		l.openWith(t, tcp, udp.udp("192.0.2.2:53"))
		l.run(5*time.Second, 10*time.Millisecond)
		isDead.Store(true)
		last.Close()
		l.run(time.Second, 10*time.Millisecond)
		begin := time.Now()
		l.run(5*time.Second, 10*time.Millisecond)
		if n := udp.count(begin); n < 400 {
			t.Errorf("from the second second on, the other one got %d queries in 5 seconds", n)
		}
		l.Close()
		time.Sleep(time.Minute)
	})
}

// countingReads counts the queries on a connection for DNS over TCP: each takes two reads.
type countingReads struct {
	net.Conn
	n *atomic.Int64
}

func (c countingReads) Read(p []byte) (int, error) {
	if len(p) > 2 {
		c.n.Add(1)
	}
	return c.Conn.Read(p)
}

// answerStream answers the queries on a connection for DNS over TCP.
func answerStream(conn net.Conn, rtt time.Duration) {
	defer conn.Close()
	var mu sync.Mutex
	for {
		var length [2]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return
		}
		query := make([]byte, binary.BigEndian.Uint16(length[:]))
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		answer := lineAnswer(query, "")
		time.AfterFunc(rtt, func() {
			mu.Lock()
			defer mu.Unlock()
			conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...))
		})
	}
}

// The answer to a query from before the computer has slept says nothing about the resolver.
func TestManyResolversSleep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &lineResolver{rtt: 50 * time.Millisecond}
		l := newLine(t, a)
		defer l.Close()
		l.run(5*time.Second, 100*time.Millisecond)
		a.mu.Lock()
		a.rtt = time.Hour
		a.mu.Unlock()
		l.ask(true)
		l.mu.Lock() // so that the timer does not notice it
		l.manyConn.mu.Lock()
		l.timer.Stop()
		l.manyConn.mu.Unlock()
		l.mu.Unlock()
		time.Sleep(time.Hour + time.Second)
		if rtt := l.ways[0].rtt; rtt > time.Second {
			t.Errorf("the round trip is taken for %v", rtt)
		}
	})
}

// After Reset, the old connections only wait for late answers. They get no copies, and a change of the
// list opens nothing for them.
func TestManyResolversRetired(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 50 * time.Millisecond}
		l := newLine(t, a, b)
		defer l.Close()
		l.run(5*time.Second, 10*time.Millisecond)
		a.set(lost)
		b.set(lost)
		for range 20 {
			l.ask(true)
		}
		var retired atomic.Int32
		for _, w := range l.ways {
			w.conn.PacketConn = retiringConn{w.conn.PacketConn, &retired}
		}
		l.retire()
		if retired.Load() != 2 {
			t.Errorf("%d of 2 connections know about it", retired.Load())
		}
		begin := time.Now().Add(1)
		time.Sleep(10 * time.Second)
		c := &lineResolver{rtt: 50 * time.Millisecond}
		l.memory.set([]Resolver{c.resolver()})
		l.update()
		time.Sleep(10 * time.Second)
		if n := a.count(begin) + b.count(begin) + c.count(begin); n > 0 {
			t.Errorf("%d queries were sent", n)
		}
		if n := len(l.ways); n > 0 {
			t.Errorf("%d resolvers are open", n)
		}
	})
}

type retiringConn struct {
	net.PacketConn
	retired *atomic.Int32
}

func (c retiringConn) retire() { c.retired.Add(1) }

// One that is taken out of the list and put in again, or that gets other settings, begins anew, and so
// does everything after Reset. Only the limit after too many queries stays.
func TestResolverMemory(t *testing.T) {
	m := new(resolverMemory)
	a := Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: "192.0.2.1:53"}
	b := Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: "192.0.2.2:53", DialContext: new(net.Dialer).DialContext}
	begin := func() (ja, jb *judgement) {
		m.set([]Resolver{a, b})
		ja, jb = m.judgement(a, "t.example.com"), m.judgement(b, "t.example.com")
		ja.resting, jb.resting = true, true
		jb.limited, jb.maxRate = backOff{time.Now(), time.Minute}, 100
		return ja, jb
	}
	isNew := func(j *judgement, limit float64) bool { return !j.resting && j.maxRate == limit }

	ja, jb := begin()
	b2 := b
	b2.DialContext = func(context.Context, string, string) (net.Conn, error) { return nil, nil } // cannot be compared
	m.set([]Resolver{b2, a})
	if m.judgement(a, "t.example.com") != ja || m.judgement(b, "t.example.com") != jb {
		t.Error("the same resolvers in another order begin anew")
	}
	m.set([]Resolver{a})
	m.set([]Resolver{a, b})
	if m.judgement(a, "t.example.com") != ja || !isNew(m.judgement(b, "t.example.com"), 100) {
		t.Error("only the one that was not in the list must begin anew, except for its limit")
	}
	begin()
	a2 := a
	a2.UDPSharedSocket = true
	b2 = b
	b2.DialContext = nil
	m.set([]Resolver{a2, b2})
	if !isNew(m.judgement(a, "t.example.com"), 0) || !isNew(m.judgement(b, "t.example.com"), 100) {
		t.Error("resolvers with other settings do not begin anew")
	}
	begin()
	tunnel := new(Tunnel)
	tunnel.memory.judgements = m.judgements
	tunnel.forgetLimits() // for Reset
	if !isNew(m.judgement(a, "t.example.com"), 0) || !isNew(m.judgement(b, "t.example.com"), 100) {
		t.Error("after Reset, the resolvers do not begin anew, or the limit is gone")
	}
	for i := range 100 {
		m.set([]Resolver{{ResolverType: ResolverTypeUDP, ResolverAddr: fmt.Sprintf("192.0.2.%d:53", i)}})
		m.judgement(m.list[0], "t.example.com")
	}
	if n := len(m.judgements); n > 2 {
		t.Errorf("there are %d judgements for one resolver and the limit of another one", n)
	}

	m = &resolverMemory{outage: time.Now(), backSince: time.Now()}
	if m.forget(); !m.outage.IsZero() || !m.backSince.IsZero() {
		t.Error("an outage of the last network is still there after Reset")
	}
}

// Long queries that get lost together, in one bad moment of a resolver, do not mean that it takes only short ones,
// and neither do those that it could not get an answer for.
func TestManyResolversShortNamesBurst(t *testing.T) {
	for _, what := range []string{"lost", "failed"} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				a := &lineResolver{rtt: 60 * time.Millisecond}
				b := &lineResolver{rtt: 60 * time.Millisecond, what: func(int, bool) string {
					if d := time.Since(start); 100*time.Millisecond <= d && d < 200*time.Millisecond {
						return what
					}
					return ""
				}}
				l := newLine(t, a, b)
				defer l.Close()
				l.ask(false)
				for range 100 {
					time.Sleep(20 * time.Millisecond)
					l.ask(false)
					if d := time.Since(start); d < 100*time.Millisecond { // it has not got a long one yet
						continue
					}
					for range 4 {
						l.ask(true)
					}
				}
				begin := time.Now()
				l.run(10*time.Second, 5*time.Millisecond)
				if n := b.count(begin); n < 500 {
					t.Errorf("it gets only %d of 2000 queries", n)
				}
				if l.log.count("only short queries") > 0 {
					t.Errorf("log: %q", l.log.text)
				}
			})
		})
	}
}

// The log says that a resolver takes only short names, also if it is too slow to get enough queries for a proof, and does not repeat it
// again and again. Then the user can find out what is wrong with the network.
func TestManyResolversShortNamesLog(t *testing.T) {
	for _, test := range []struct{ good, short, pause time.Duration }{
		{104 * time.Millisecond, 80 * time.Millisecond, 6 * time.Millisecond},
		{126 * time.Millisecond, 131 * time.Millisecond, 16 * time.Millisecond},
		{97 * time.Millisecond, 93 * time.Millisecond, 15 * time.Millisecond},
		{41 * time.Millisecond, 70 * time.Millisecond, 28 * time.Millisecond},
		{54 * time.Millisecond, 125 * time.Millisecond, 8 * time.Millisecond},
	} {
		synctest.Test(t, func(t *testing.T) {
			short := &lineResolver{rtt: test.short, what: func(_ int, long bool) string {
				if long {
					return "lost"
				}
				return ""
			}}
			l := newLine(t, &lineResolver{rtt: test.good}, short)
			defer l.Close()
			for i := 0; i < int(time.Minute/test.pause); i++ {
				l.ask(i*7%10 >= 6)
				time.Sleep(test.pause)
			}
			proven, soFar := l.log.count("answers only short queries"), l.log.count("has answered only short queries so far")
			if proven+soFar == 0 || proven > 1 || soFar > 1 || l.log.count("does not answer") > 0 {
				t.Errorf("%v: log: %q", test, l.log.text)
			}
		})
	}
}

// Resolvers that have never answered get only a few copies of queries, also when no long one is sent for some time.
func TestManyResolversShortCopies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resolvers := []*lineResolver{{rtt: 50 * time.Millisecond}}
		for range 8 {
			resolvers = append(resolvers, &lineResolver{what: lost})
		}
		l := newLine(t, resolvers...)
		defer l.Close()
		l.ask(true)
		time.Sleep(60 * time.Millisecond) // now the good one is known
		begin := time.Now()
		for time.Since(begin) < 10*time.Second {
			l.ask(false)
			time.Sleep(5 * time.Millisecond)
		}
		copies := 0
		for _, r := range resolvers[1:] {
			copies += r.count(begin)
		}
		if copies > 80 {
			t.Errorf("8 that do not answer got %d copies of 2000 queries", copies)
		}
	})
}

// While nobody answers, lost long queries do not mean that a resolver takes only short ones.
func TestManyResolversShortNamesOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &lineResolver{rtt: 50 * time.Millisecond}
		l := newLine(t, a)
		defer l.Close()
		l.ask(false)
		time.Sleep(time.Second)
		a.set(lost)
		for range 100 {
			l.ask(true)
			time.Sleep(200 * time.Millisecond)
		}
		a.set(nil)
		l.ask(false)
		time.Sleep(time.Second)
		if l.log.count("only short queries") > 0 {
			t.Errorf("log: %q", l.log.text)
		}
	})
}

// The same resolver twice in the list is used once, with a warning. That is not so for two with Open.
func TestResolverTwice(t *testing.T) {
	open := (&lineResolver{}).resolver()
	udp := Resolver{ResolverType: ResolverTypeUDP, ResolverAddr: "192.0.2.1:53"}
	doh := Resolver{ResolverType: ResolverTypeDOH, ResolverAddr: "https://192.0.2.1/secret"}
	tunnel := &Tunnel{Resolvers: []Resolver{open, open, udp, doh, udp, doh}}
	expected := []string{"the resolver udp 192.0.2.1:53 is in the list twice; using it once", "the resolver doh 192.0.2.1 is in the list twice; using it once"}
	if got := tunnel.warnings(false); !slices.Equal(got, expected) {
		t.Errorf("%q", got)
	}
}

// With a rate limit, a repeated query must not wait in the transport either: it counts when it is given to
// it, and would go out later beside others.
func TestManyResolversRateLimitRoom(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lineResolver{rtt: 50 * time.Millisecond}
		resolver := r.udp("192.0.2.1:53")
		resolver.UDPWorkers = 5
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		l.openWith(t, resolver)
		l.useFor(NewRateLimiter(1000))
		conn, most, never := l.ways[0].conn.PacketConn.(*UDPPacketConn), 0, make(chan struct{})
		l.run(3*time.Second, 5*time.Millisecond)
		r.set(lost)
		for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			closed, stop := context.WithDeadline(context.Background(), end)
			l.waitForRoom(closed.Done(), never)
			stop()
			if time.Now().Before(end) {
				l.ask(true)
			}
			most = max(most, conn.busy())
		}
		if most > 5 {
			t.Errorf("%d queries had one of the 5 workers or waited for one", most)
		}
		l.Close()
		time.Sleep(10 * time.Second)
	})
}

// When the answers of the best resolver have taken long for some time, it is soon the best again after that,
// although it gets only single queries until then.
func TestManyResolversFastAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		best, other := &lineResolver{rtt: 60 * time.Millisecond}, &lineResolver{rtt: 110 * time.Millisecond}
		l := newLine(t, best, other)
		defer l.Close()
		takes := func(rtt time.Duration) {
			best.set(func(int, bool) string {
				best.rtt = rtt
				return ""
			})
		}
		l.run(5*time.Second, 5*time.Millisecond)
		takes(600 * time.Millisecond)
		l.run(5*time.Second, 5*time.Millisecond)
		takes(60 * time.Millisecond)
		l.run(8*time.Second, 5*time.Millisecond)
		begin := time.Now()
		l.run(3*time.Second, 5*time.Millisecond)
		if n, nOther := best.count(begin), other.count(begin); n < nOther {
			t.Errorf("8 seconds later, the best one got %d queries, and the other one %d", n, nOther)
		}
	})
}

// A near resolver that loses many queries is worse than one that takes somewhat longer.
func TestManyResolversLossCosts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near, good := &lineResolver{rtt: 50 * time.Millisecond, what: func(n int, _ bool) string {
			if n%2 == 0 {
				return "lost"
			}
			return ""
		}}, &lineResolver{rtt: 120 * time.Millisecond}
		l := newLine(t, near, good)
		defer l.Close()
		l.run(5*time.Second, 20*time.Millisecond)
		begin := time.Now()
		l.run(10*time.Second, 20*time.Millisecond)
		if n, nGood := near.count(begin), good.count(begin); n > nGood/10 {
			t.Errorf("the near one, which loses half of the queries, got %d, and the good one %d", n, nGood)
		}
	})
}

// A resolver is not asked again if queries hardly ever get lost on the way to it. When it answers late, the
// loss was between it and the server, and BIND adds a repeated query to the one that waits. One that often
// loses queries is asked again, and one whose answers somebody forges.
func TestManyResolversAgainSame(t *testing.T) {
	for _, test := range []struct {
		loses int // one of so many queries
		what  string
		again bool
	}{{100, "lost", false}, {8, "late", false}, {5, "gave up", false}, {5, "lost", true}, {100, "forged", true}} {
		synctest.Test(t, func(t *testing.T) {
			r, far := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 900 * time.Millisecond}
			l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
			l.openWith(t, r.udp("192.0.2.1:53"), far.udp("192.0.2.2:53"))
			lost := 0
			r.set(func(n int, _ bool) string {
				if n%test.loses == 0 {
					lost++
					return test.what
				}
				return ""
			})
			l.run(30*time.Second, 20*time.Millisecond)
			time.Sleep(2 * time.Second)
			if copies := r.count(time.Time{}) - l.number; test.again && copies < lost/2 || !test.again && copies > 0 {
				t.Errorf("1 of %d queries is %s: %d copies for %d of them", test.loses, test.what, copies, lost)
			}
			l.Close()
			time.Sleep(10 * time.Second)
		})
	}
}

// While only one resolver works, it gets no query twice if it is overloaded: late, or with a line of waiting queries, and many
// are lost. It would only get slower, and KCP repeats the data. One that is quick gets lost queries without data again, and all
// with a forged answer.
func TestManyResolversAgainAlone(t *testing.T) {
	const quick, slow, line = 50 * time.Millisecond, 1200 * time.Millisecond, 160 * time.Millisecond // the last one after a time of 50 ms
	of3 := func(answers ...string) func(int, bool) string {
		return func(n int, _ bool) string { return answers[n%3] }
	}
	oneLost, oneForged, both := of3("lost", "", ""), of3("forged", "", ""), of3("lost", "forged", "")
	for _, test := range []struct {
		name    string
		rtt     time.Duration
		what    func(int, bool) string
		hasData bool
		again   bool
	}{
		{"slow, lost", slow, oneLost, false, false}, {"slow, lost and forged", slow, both, false, false}, {"slow, forged", slow, oneForged, false, true},
		{"with a line, lost", line, oneLost, false, false}, {"with a line, lost and forged", line, both, false, false},
		{"quick, lost", quick, oneLost, false, true}, {"quick, lost and forged", quick, both, false, true}, {"quick, forged", quick, oneForged, false, true},
		{"quick, lost, data", quick, oneLost, true, false}, {"quick, forged, data", quick, oneForged, true, true},
		{"quick, late, data", quick, of3("late", "", ""), true, false}, {"quick, fails, data", quick, of3("failed", "", ""), true, false},
	} {
		synctest.Test(t, func(t *testing.T) {
			r, dead := &lineResolver{rtt: min(test.rtt, slow), what: test.what}, &lineResolver{what: lost}
			if test.rtt == line {
				r.rtt = quick
			}
			l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
			l.openWith(t, r.udp("192.0.2.1:53"), dead.udp("192.0.2.2:53"))
			run := func(d time.Duration) {
				never := make(chan struct{})
				for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
					l.waitForRoom(never, never)
					l.askWith(true, test.hasData)
				}
			}
			run(20 * time.Second) // it is known now what it loses
			if test.rtt == line {
				r.mu.Lock()
				r.rtt = line
				r.mu.Unlock()
				run(5 * time.Second)
			}
			begin, before := time.Now(), l.number
			run(30 * time.Second)
			time.Sleep(4 * time.Second)
			asked := l.number - before
			copies := r.count(begin) - asked
			if test.again && copies < asked/8 || !test.again && copies > asked/50 {
				t.Errorf("%s: %d copies of %d queries", test.name, copies, asked)
			}
			l.Close()
			time.Sleep(10 * time.Second)
		})
	}
}

// A lost query goes to another resolver, if there is one about as good: what it has lost may be no accident.
func TestManyResolversAgainElsewhere(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		best, other := &lineResolver{rtt: 50 * time.Millisecond, what: func(n int, _ bool) string {
			if n%10 == 0 {
				return "lost"
			}
			return ""
		}}, &lineResolver{rtt: 140 * time.Millisecond}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		l.openWith(t, best.udp("192.0.2.1:53"), other.udp("192.0.2.2:53"))
		l.run(time.Minute, 200*time.Millisecond)
		time.Sleep(time.Second)
		best.mu.Lock()
		twice := 0
		for _, n := range best.names {
			if n > 1 {
				twice++
			}
		}
		if n := len(best.names); n < 200 || twice > 0 {
			t.Errorf("the best one got %d queries, and %d of them twice", n, twice)
		}
		best.mu.Unlock()
		l.Close()
		time.Sleep(10 * time.Second)
	})
}

// The server may hold a query without data for a second. But it answers when it gets later ones, so a lost one is
// noticed soon while there are others.
func TestManyResolversLostPoll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lineResolver{rtt: 50 * time.Millisecond, what: func(n int, _ bool) string {
			if n%5 == 0 {
				return "lost"
			}
			return ""
		}}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		far := &lineResolver{rtt: 900 * time.Millisecond} // so that r is not the last one that works, see asksAgain
		l.openWith(t, r.udp("192.0.2.1:53"), far.udp("192.0.2.2:53"))
		l.run(10*time.Second, 20*time.Millisecond) // it is known now that it often loses queries
		r.set(nil)
		l.run(time.Second, 20*time.Millisecond)
		time.Sleep(time.Second)
		before := l.missing()
		r.set(lost)
		l.askWith(true, false)
		r.set(nil)
		for range 25 {
			time.Sleep(20 * time.Millisecond)
			l.askWith(true, false)
		}
		time.Sleep(60 * time.Millisecond)
		if missing := l.missing() - before; missing > 0 {
			t.Errorf("after half a second with other queries, %d have no answer", missing)
		}
		l.Close()
		time.Sleep(10 * time.Second)
	})
}

// When nobody answers, queries are not repeated without end.
func TestManyResolversCopiesInOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 50 * time.Millisecond}
		l := newLine(t, a, b)
		l.run(5*time.Second, 20*time.Millisecond)
		time.Sleep(time.Second)
		a.set(lost)
		b.set(lost)
		begin, first := time.Now(), l.number
		l.run(20*time.Second, 20*time.Millisecond)
		if n, own := a.count(begin)+b.count(begin), l.number-first; n > own+maxSpare+20 { // and the looks
			t.Errorf("%d queries for %d questions", n, own)
		}
		l.Close()
		time.Sleep(10 * time.Second)
	})
}

// One that works again is in use after a part of the time in which it was silent, also if the first tries get lost.
func TestManyResolversTryAgain(t *testing.T) {
	for _, silence := range []time.Duration{3 * time.Second, 20 * time.Second, 2 * time.Minute, 20 * time.Minute, 3 * time.Hour} {
		for fails := range 3 {
			synctest.Test(t, func(t *testing.T) {
				near, far := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 90 * time.Millisecond}
				l := newLine(t, near, far)
				defer l.Close()
				l.run(10*time.Second, 20*time.Millisecond)
				near.set(lost)
				l.run(silence, max(20*time.Millisecond, silence/20000))
				begin := time.Now()
				near.set(func(int, bool) string {
					if countSince(near.asked, begin) <= fails {
						return "lost"
					}
					return ""
				})
				isResting := func() bool {
					l.manyConn.mu.Lock()
					defer l.manyConn.mu.Unlock()
					return l.ways[0].resting
				}
				for isResting() {
					l.run(100*time.Millisecond, 20*time.Millisecond)
				}
				most := time.Duration(fails+1) * min(max(silence/6, 1500*time.Millisecond), maxRest+time.Minute)
				if d := time.Since(begin); d > most {
					t.Errorf("after a silence of %v and %d lost tries, it was in use after %v, expected at most %v", silence, fails, d, most)
				}
			})
		}
	}
}

// countSince returns how many of the times are later.
func countSince(times []time.Time, begin time.Time) (n int) {
	for _, at := range times {
		if at.After(begin) {
			n++
		}
	}
	return n
}

// With a rate limit, no copy goes to a resolver without a free worker: it would count now, and be sent later,
// together with others.
func TestManyResolversCopyNeedsWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 50 * time.Millisecond}
		first, second := a.udp("192.0.2.1:53"), b.udp("192.0.2.2:53")
		first.UDPWorkers, second.UDPWorkers = 5, 5
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		l.openWith(t, first, second)
		l.useFor(NewRateLimiter(20))
		l.run(2*time.Second, 50*time.Millisecond)
		time.Sleep(time.Second)
		choose := func() (w *way) {
			l.manyConn.mu.Lock()
			defer l.manyConn.mu.Unlock()
			return l.chooseAgain(&dnsQuery{p: make([]byte, longSize), domain: l.from, long: 1}, time.Now())
		}
		if choose() == nil {
			t.Error("no resolver for a copy, although all workers are free")
		}
		for range 20 {
			l.send(true, true)
		}
		synctest.Wait()
		if w := choose(); w != nil {
			t.Errorf("a copy goes to %s, which has no free worker", w.name)
		}
		l.Close()
		time.Sleep(10 * time.Second)
	})
}

// Copies count for the rate limit of the tunnel, and have their turn also while there is always more to send.
func TestManyResolversRateLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 50 * time.Millisecond}
		half := func(n int, _ bool) string {
			if n%2 == 0 {
				return "lost"
			}
			return ""
		}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		l.openWith(t, a.udp("192.0.2.1:53"), b.udp("192.0.2.2:53"))
		limiter := NewRateLimiter(20)
		l.useFor(limiter)
		a.set(half)
		b.set(half)
		begin, first := time.Now(), l.number
		for time.Since(begin) < time.Minute {
			limiter.Wait()
			l.ask(true)
		}
		n, own := a.count(begin)+b.count(begin), l.number-first
		if n > 20*61+1 {
			t.Errorf("with a limit of 20 queries per second, there were %d in a minute", n)
		}
		if copies := n - own; copies < n/6 { // half of the queries get lost
			t.Errorf("only %d copies beside %d new queries", copies, own)
		}
		if missing := l.missing(); missing > l.number*2/5 { // half without copies
			t.Errorf("%d of %d queries have no answer", missing, l.number)
		}
		l.Close()
		time.Sleep(10 * time.Second)
	})
}

// While nobody has answered yet, all resolvers get the queries, but together not more than the limit allows.
func TestManyResolversRateLimitAtStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var all []*lineResolver
		for range 5 {
			all = append(all, &lineResolver{rtt: 50 * time.Millisecond, what: lost})
		}
		begin := time.Now()
		l := newLine(t, all...)
		defer l.Close()
		limiter := NewRateLimiter(5)
		l.useFor(limiter)
		for time.Since(begin) < 20*time.Second {
			limiter.Wait()
			l.ask(true)
		}
		total := 0
		for i, r := range all {
			n := r.count(begin)
			if total += n; n == 0 {
				t.Errorf("resolver %d got no query", i)
			}
		}
		if total > 5*21+1 {
			t.Errorf("with a limit of 5 queries per second, there were %d in 20 seconds", total)
		}
		// The same when all have a rest: the first one gets the query itself, the others copies.
		time.Sleep(time.Minute)
		l.manyConn.mu.Lock()
		for _, w := range l.ways {
			w.resting, w.rest, w.waiting = true, time.Second, nil
		}
		l.manyConn.mu.Unlock()
		for range 2 { // at once after a pause
			limiter.reserve()
		}
		begin = time.Now()
		l.ask(true)
		total = 0
		for _, r := range all {
			total += r.count(begin)
		}
		if total != 1 {
			t.Errorf("when all rest, %d of them got the query at once", total)
		}
	})
}

// With a rate limit and always more to send, a resolver that is new, or good again, is found all the same.
func TestManyResolversLookWithRateLimit(t *testing.T) {
	for _, rps := range []float64{5, 100} {
		synctest.Test(t, func(t *testing.T) {
			far, near := &lineResolver{rtt: 300 * time.Millisecond}, &lineResolver{rtt: 50 * time.Millisecond, what: lost}
			l := newLine(t, far, near)
			defer l.Close()
			limiter := NewRateLimiter(rps)
			l.useFor(limiter)
			run := func(d time.Duration) {
				for begin := time.Now(); time.Since(begin) < d; {
					limiter.Wait()
					l.ask(true)
				}
			}
			run(2 * time.Minute)
			begin := time.Now()
			near.set(nil)
			run(6 * time.Minute) // a rest can last 4 minutes by now
			if n := near.count(begin); n == 0 {
				t.Fatalf("RPS %v: no query to it", rps)
			}
			begin = time.Now()
			run(30 * time.Second)
			if n, other := near.count(begin), far.count(begin); n < 5*other {
				t.Errorf("RPS %v: the near one, which works again, got %d queries, and the far one %d", rps, n, other)
			}
		})
	}
}

// The list can change at any time. One that stays in it goes on as it is, and what is under way with
// one that goes is asked again at once.
func TestManyResolversUpdate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 50 * time.Millisecond}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		l.openWith(t, a.udp("192.0.2.1:53"), b.udp("192.0.2.2:53"))
		change := func(list ...Resolver) {
			conns, _ := l.memory.set(list)
			for _, c := range conns {
				c.update()
			}
			synctest.Wait()
		}
		l.run(5*time.Second, 5*time.Millisecond)
		time.Sleep(time.Second)
		if missing := l.missing(); missing > 0 {
			t.Fatalf("at the beginning, %d queries have no answer", missing)
		}

		a.set(lost)
		begin := time.Now()
		for range 40 {
			l.ask(true)
		}
		synctest.Wait()
		if a.count(begin) == 0 {
			t.Fatal("no query is under way with the resolver that goes")
		}
		change(b.udp("192.0.2.2:53"))
		time.Sleep(b.rtt + 10*time.Millisecond) // the client would take the answers for overdue only later
		if missing := l.missing(); missing > 0 {
			t.Errorf("%d queries that were under way have no answer", missing)
		}
		begin = time.Now()
		l.run(5*time.Second, 5*time.Millisecond)
		if n := a.count(begin); n > 0 {
			t.Errorf("a resolver that is not in the list gets %d queries", n)
		}

		a.set(nil)
		change(b.udp("192.0.2.2:53"), a.udp("192.0.2.1:53"), a.udp("192.0.2.1:53"))
		if n := len(l.ways); n != 2 {
			t.Errorf("there are %d resolvers, but two of three are the same", n)
		}
		l.run(5*time.Second, 5*time.Millisecond)
		begin = time.Now()
		l.run(5*time.Second, 5*time.Millisecond)
		if n := a.count(begin); n < 100 {
			t.Errorf("the resolver that is in the list again gets only %d queries", n)
		}
		l.Close()
		time.Sleep(10 * time.Second) // until the sockets for late answers are closed
	})
}

// It is an error only if no resolver can be opened, and the reasons are in it.
func TestManyResolversOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fails := func(text string) Resolver {
			return Resolver{Open: func(context.Context) (net.PacketConn, error) { return nil, errors.New(text) }}
		}
		hangs := Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}}
		good := &lineResolver{rtt: 50 * time.Millisecond}
		open := func(resolvers ...Resolver) error {
			memory := new(resolverMemory)
			memory.set(resolvers)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			conn, err := openMany(ctx, withDomains(memory, lineDomains), lineDomains[0], connectOptions{window: 256, forgedStats: &ForgedStats{log: new(lines)}, isAnswer: new(answerFilter)}, false)
			if err == nil {
				conn.Close()
			}
			if len(memory.conns) != 0 {
				t.Error("a closed connection is still in the list")
			}
			return err
		}
		begin := time.Now()
		if err := open(fails("one"), hangs, good.resolver()); err != nil || time.Since(begin) > 0 {
			t.Errorf("one of three works: %v after %v", err, time.Since(begin))
		}
		if err := open(fails("one"), fails("two")); err == nil || !strings.Contains(err.Error(), "one") || !strings.Contains(err.Error(), "two") {
			t.Errorf("none works: %v", err)
		}
		if err := open(hangs, fails("one")); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("one hangs: %v", err)
		}
	})
}

// A resolver whose connections break as soon as they are open is tried less and less often, with one
// warning, while the other one is used. Once it answers, it is used like any other.
func TestManyResolversBreaking(t *testing.T) {
	// ended returns a connection whose other side has closed it already.
	ended := func() (net.Conn, error) {
		conn, other := net.Pipe()
		other.Close()
		return conn, nil
	}
	for _, kind := range []string{"Open", "TCP", "DoT", "DoH"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var opened atomic.Int64
				var isGood atomic.Bool
				bad := &lineResolver{rtt: 20 * time.Millisecond}
				r := Resolver{DialContext: func(context.Context, string, string) (net.Conn, error) {
					opened.Add(1)
					return ended()
				}}
				switch kind {
				case "Open":
					r = Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
						opened.Add(1)
						conn, err := bad.resolver().Open(ctx)
						if !isGood.Load() {
							conn.Close() // so ReadFrom returns an error
						}
						return conn, err
					}}
				case "TCP":
					r.ResolverType, r.ResolverAddr = ResolverTypeTCP, "192.0.2.1:53"
				case "DoT":
					r.ResolverType, r.ResolverAddr = ResolverTypeDOT, "192.0.2.1:853"
				case "DoH":
					r.ResolverType, r.ResolverAddr = ResolverTypeDOH, "https://192.0.2.1/dns-query"
				}
				good := &lineResolver{rtt: 50 * time.Millisecond}
				l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
				l.openWith(t, r, good.resolver())
				defer time.Sleep(time.Minute) // until DoH has closed its connections
				defer l.Close()
				l.run(10*time.Minute, 100*time.Millisecond)
				if n := opened.Load(); n > 100 {
					t.Errorf("%d connections were opened in 10 minutes", n)
				}
				if n := len(l.log.text); n > 15 {
					t.Errorf("%d lines in the log, the last one: %s", n, l.log.text[n-1])
				}
				time.Sleep(time.Second)
				if missing := l.missing(); missing > 0 {
					t.Errorf("%d of %d queries have no answer", missing, l.number)
				}
				if kind != "Open" {
					return
				}
				if n := l.log.count("cannot be used"); n != 1 {
					t.Errorf("%d warnings: %q", n, l.log.text)
				}
				isGood.Store(true)
				l.run(3*time.Minute, 100*time.Millisecond)
				begin := time.Now()
				l.run(time.Minute, 100*time.Millisecond)
				if n := bad.count(begin); n < 100 {
					t.Errorf("after it has recovered, it gets only %d queries in a minute", n)
				}
			})
		})
	}
}

// The connections of a resolver fail for a long time, and only now and then, a query gets into one. Its first rest must not be as
// long as all that time: there was no try.
func TestManyResolversRarelyOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		begin := time.Now()
		one, good := &lineResolver{rtt: 20 * time.Millisecond}, &lineResolver{rtt: 50 * time.Millisecond}
		var next time.Duration
		var lost atomic.Int64
		r := Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
			conn, err := one.resolver().Open(ctx)
			switch now := time.Since(begin); {
			case now > 9*time.Minute:
				return conn, err
			case now < next:
				return nil, errors.New("no connection")
			}
			next += 2 * time.Minute
			lost.Add(1)
			return unusableConn{conn}, nil
		}}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		l.openWith(t, r, good.resolver())
		defer l.Close()
		l.run(9*time.Minute, 100*time.Millisecond)
		if n := lost.Load(); n < 4 {
			t.Fatalf("only %d connections took a query", n)
		}
		l.run(2*time.Minute, 100*time.Millisecond) // there is a new connection within a minute
		since := time.Now()
		l.run(time.Minute, 100*time.Millisecond)
		if n := one.count(since); n < 100 {
			l.mu.Lock()
			defer l.mu.Unlock()
			t.Errorf("it gets only %d queries in a minute, 2 minutes after it works; its rest is %v", n, l.ways[0].rest)
		}
	})
}

// unusableConn is a connection that breaks with the first query.
type unusableConn struct{ net.PacketConn }

func (c unusableConn) WriteTo([]byte, net.Addr) (int, error) { return 0, errors.New("broken") }

// What the layer for several resolvers costs for each query and its answer. The resolvers answer at
// once.
func BenchmarkManyResolvers(b *testing.B) {
	for _, test := range [][2]int{{2, 1}, {5, 1}, {2, 2}, {5, 5}, {10, 5}} {
		n := test[0]
		b.Run(fmt.Sprintf("%d resolvers, %d domains", n, test[1]), func(b *testing.B) {
			domains := slices.Clone(lineDomains)
			for i := 1; i < test[1]; i++ {
				domains = append(domains, dns.Name{fmt.Append(nil, i), []byte("example"), []byte("com")})
			}
			memory := new(resolverMemory)
			var list []Resolver
			for range n {
				list = append(list, Resolver{Open: func(context.Context) (net.PacketConn, error) {
					return echoingResolver{make(chan []byte, 1024), make(chan struct{})}, nil
				}})
			}
			memory.set(list)
			conn, err := openMany(b.Context(), withDomains(memory, domains), longestOf(domains), connectOptions{window: 256, forgedStats: &ForgedStats{log: new(lines)}, isAnswer: new(answerFilter)}, false)
			if err != nil {
				b.Fatal(err)
			}
			defer conn.Close()
			m := dns.Message{Question: []dns.Question{{Name: append(dns.Name{[]byte(strings.Repeat("x", 60))}, domains[0]...), Type: dns.RRTypeTXT, Class: dns.ClassIN}}}
			query, err := m.WireFormat()
			if err != nil {
				b.Fatal(err)
			}
			query[7] = 1 // has an answer, as far as the layer looks
			buf := make([]byte, 4096)
			b.ReportAllocs()
			for i := range b.N {
				binary.BigEndian.PutUint16(query, uint16(i))
				conn.writeQuery(query, true)
				conn.ReadFrom(buf)
			}
		})
	}
}

// echoingResolver gives every message back.
type echoingResolver struct {
	messages chan []byte
	closed   chan struct{}
}

func (c echoingResolver) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case c.messages <- slices.Clone(p):
		return len(p), nil
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c echoingResolver) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case message := <-c.messages:
		return copy(p, message), turbotunnel.DummyAddr{}, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c echoingResolver) Close() error                     { close(c.closed); return nil }
func (c echoingResolver) LocalAddr() net.Addr              { return turbotunnel.DummyAddr{} }
func (c echoingResolver) SetDeadline(time.Time) error      { return nil }
func (c echoingResolver) SetReadDeadline(time.Time) error  { return nil }
func (c echoingResolver) SetWriteDeadline(time.Time) error { return nil }

// While a TCP resolver rests, its connection drops everything. When a late answer ends the rest, the resolver gets queries again soon, also if
// the other one fails in that moment.
func TestManyResolversLateAnswerOverTCP(t *testing.T) {
	run := func(t *testing.T, otherFails bool) {
		synctest.Test(t, func(t *testing.T) {
			slow, other := &lineResolver{rtt: 30 * time.Millisecond}, &lineResolver{rtt: 50 * time.Millisecond}
			l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
			l.openWith(t, slow.tcp("192.0.2.1:53"), other.udp("192.0.2.2:53"))
			defer l.Close()
			answersAfter := func(d time.Duration) {
				slow.mu.Lock()
				defer slow.mu.Unlock()
				slow.rtt = d
			}
			l.run(5*time.Second, 5*time.Millisecond)
			answersAfter(1600 * time.Millisecond)
			l.run(1500*time.Millisecond, 5*time.Millisecond)
			answersAfter(30 * time.Millisecond)
			l.run(300*time.Millisecond, 5*time.Millisecond)
			if l.log.count("192.0.2.1:53 does not answer") != 1 || l.log.count("192.0.2.1:53 answers again") != 1 {
				t.Fatalf("there was no rest that a late answer has ended; log: %q", l.log.text)
			}
			if otherFails {
				other.set(lost)
			}
			begin := time.Now()
			for slow.count(begin) == 0 && time.Since(begin) < time.Minute {
				l.run(20*time.Millisecond, 5*time.Millisecond)
			}
			if d := time.Since(begin); d > 3*time.Second {
				t.Errorf("the next query reaches the resolver only after %v", d)
			}
		})
	}
	t.Run("the other one works", func(t *testing.T) { run(t, false) })
	t.Run("the other one fails", func(t *testing.T) { run(t, true) })
}
