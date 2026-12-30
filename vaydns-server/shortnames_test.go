package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jellydator/ttlcache/v3"
	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// testResolver asks a server for names like real resolvers do.
type testResolver struct {
	names  *shortNames
	now    *time.Time
	rtt    time.Duration
	strict bool
	sure   bool // whether it asks for the whole name only with the type of the client, as BIND does
	qtype  uint16
	addr   func() net.Addr

	denied map[string]time.Time // its cache
	number int                  // of names

	nodata, tries int // answers for short names, and queries of the client, for the last name
}

func newTestResolver(rtt time.Duration, strict bool) *testResolver {
	now := time.Unix(1e9, 0)
	return &testResolver{names: newShortNames(), now: &now, rtt: rtt, strict: strict, qtype: dns.RRTypeNS, denied: make(map[string]time.Time),
		addr: func() net.Addr { return &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53} }}
}

// resolve asks for a new name with that many labels, and returns whether the server
// gets the whole name while the client repeats its query.
func (r *testResolver) resolve(labels int) bool {
	r.number++
	var name dns.Name
	for i := range labels {
		name = append(name, fmt.Appendf(nil, "Label%d-%d", i, r.number))
	}
	r.nodata, r.tries = 0, 0
	for range 4 {
		r.tries++
		if r.query(name) {
			r.names.isWhole(nil, name, r.addr(), *r.now)
			*r.now = r.now.Add(r.rtt)
			if r.number%3 == 0 { // Unbound does that
				r.query(name)
				*r.now = r.now.Add(500 * time.Millisecond)
				r.query(name)
			}
			return true
		}
		*r.now = r.now.Add(500 * time.Millisecond) // then the client repeats it
	}
	return false
}

// query goes from short names to longer ones until it may ask for the whole one.
func (r *testResolver) query(name dns.Name) bool {
	for i := len(name) - 1; i >= 0; i-- {
		if i == 0 && r.sure {
			break
		}
		short := name[i:]
		if until, ok := r.denied[short.String()]; ok && r.now.Before(until) {
			continue // Unbound skips what it knows
		}
		exists := r.names.exists(nil, short, r.qtype, r.addr(), *r.now)
		*r.now = r.now.Add(r.rtt)
		if exists {
			r.nodata++
			continue
		}
		r.denied[short.String()] = r.now.Add(5 * time.Second)
		return !r.strict
	}
	return true
}

// With names of at most two labels, no resolver needs a second query of the client, neither a
// normal nor a strict one, from the first name on.
func TestShortNamesTwoLabels(t *testing.T) {
	for _, strict := range []bool{false, true} {
		for _, rtt := range []time.Duration{time.Millisecond, 200 * time.Millisecond, time.Second} {
			r := newTestResolver(rtt, strict)
			r.sure = true
			for i := range 2000 {
				if i%10 == 9 { // the answer gets lost, and the client gives up
					r.names.exists(nil, dns.Name{fmt.Appendf(nil, "lost%d", i)}, r.qtype, r.addr(), *r.now)
				}
				if !r.resolve(1+i%2) || r.tries != 1 || len(r.names.denied.names) > 0 {
					t.Fatalf("strict %v, %v, name %d: %d queries of the client, %d short names do not exist", strict, rtt, i, r.tries, len(r.names.denied.names))
				}
			}
		}
	}
}

// A normal resolver is fastest when no short name exists. That is so as soon as it has asked for
// a name of more than two labels, here with the whole name of two and type NS.
func TestShortNamesNormalResolver(t *testing.T) {
	for _, rtt := range []time.Duration{time.Millisecond, 200 * time.Millisecond, time.Second} {
		for labels := 1; labels <= 4; labels++ {
			r := newTestResolver(rtt, false)
			for i := range 1000 {
				if i%10 == 9 { // the answer gets lost, and the client gives up
					r.names.exists(nil, dns.Name{fmt.Appendf(nil, "lost%d", i)}, r.qtype, r.addr(), *r.now)
				}
				if !r.resolve(labels) || r.tries != 1 || r.nodata != 0 && labels > 1 && i > 0 {
					t.Fatalf("%v, name %d with %d labels: %d queries of the client, %d short names exist", rtt, i, labels, r.tries, r.nodata)
				}
			}
		}
	}
}

// A strict resolver gets to the whole name when short names exist.
func TestShortNamesStrictResolver(t *testing.T) {
	for _, rtt := range []time.Duration{time.Millisecond, 50 * time.Millisecond, 300 * time.Millisecond} {
		for labels := 2; labels <= 4; labels++ {
			r := newTestResolver(rtt, true)
			start := *r.now
			const n = 5000
			slow, later := 0, 0
			for i := range n {
				// A client has several queries under way.
				r.names.exists(nil, dns.Name{fmt.Appendf(nil, "poll%d", i)}, r.qtype, r.addr(), *r.now)
				if ok := r.resolve(labels); !ok || r.tries > 1 {
					slow++
					if r.now.Sub(start) > 12*time.Second {
						later++
					}
				}
			}
			// The checks have pauses of 10 s, 20 s, 40 s and so on.
			took, most := r.now.Sub(start), 1
			for d := firstCheck; d < took; d += min(2*d, maxCheck) {
				most++
			}
			t.Logf("%v, %d labels: %d of %d slow in %v, %d of them later", rtt, labels, slow, n, took, later)
			if slow > 6+3*most || later > 3*most {
				t.Errorf("%v, %d labels: %d of %d slow in %v, %d of them later", rtt, labels, slow, n, took, later)
			}
		}
	}
}

// Behind a DNS router, all resolvers have the same address.
func TestShortNamesMixed(t *testing.T) {
	for _, sameType := range []bool{false, true} {
		for _, share := range []int{1, 3, 10} {
			normal, strict := newTestResolver(50*time.Millisecond, false), newTestResolver(50*time.Millisecond, true)
			strict.names, strict.now, strict.denied = normal.names, normal.now, map[string]time.Time{}
			strict.number = 1 << 20 // other names
			if !sameType {          // Unbound
				normal.qtype = dns.RRTypeA
			}
			slower, failed, total := 0, 0, 0
			const n = 2000
			for i := range n {
				if !normal.resolve(3) || normal.tries != 1 {
					t.Fatalf("name %d: %d queries of the client", i, normal.tries)
				}
				if normal.nodata > 0 {
					slower++
				}
				if i%share == 0 {
					total++
					if !strict.resolve(3) || strict.tries > 1 {
						failed++
					}
				}
			}
			t.Logf("same type: %v, 1 of %d strict: %d of %d normal ones slower, %d of %d strict ones too", sameType, share+1, slower, n, failed, total)
			if slower > 1 || !sameType && failed > 20 { // the first one shows that there are long names
				t.Errorf("same type: %v, 1 of %d strict: %d of %d normal ones slower, %d of %d strict ones too", sameType, share+1, slower, n, failed, total)
			}
		}
	}
}

func TestShortNames(t *testing.T) {
	a, b := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1)}, &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1)}
	now := time.Unix(1e9, 0)
	var s *shortNames
	exists := func(name string, addr net.Addr, expected bool) {
		t.Helper()
		var prefix dns.Name
		if name != "" {
			for _, label := range strings.Split(name, ".") {
				prefix = append(prefix, []byte(label))
			}
		}
		if got := s.exists(nil, prefix, dns.RRTypeNS, addr, now); got != expected {
			t.Errorf("%q exists for %v: %v, expected %v", name, addr, got, expected)
		}
	}
	whole := func(name string) {
		var prefix dns.Name
		for _, label := range strings.Split(name, ".") {
			prefix = append(prefix, []byte(label))
		}
		s.isWhole(nil, prefix, a, now)
	}
	// noWhole lets the resolver ask for the same name again, but not for the whole
	// one.
	noWhole := func(name string, addr net.Addr) {
		t.Helper()
		now = now.Add(outageTime)
		exists(name, addr, false)
		now = now.Add(followTime)
	}
	n := 0
	giveUp := func(names int, addr net.Addr) {
		t.Helper()
		for range names {
			n++
			exists(fmt.Sprint("n", n), addr, false)
		}
		noWhole(fmt.Sprint("n", n), addr)
	}
	begin := func() { // both resolvers have asked for longer names
		s = newShortNames()
		for _, addr := range []net.Addr{a, b} {
			s.minimisers.Set(networkOf(addr), &minimiser{givenUp: 1, long: now.Add(1000 * time.Hour)}, ttlcache.DefaultTTL)
		}
	}

	// The domain itself always exists.
	begin()
	exists("", a, true)

	// Without names of more than two labels, short names exist, also when a client repeats its
	// query, and nothing is learned from them.
	s = newShortNames()
	for i := range 10 {
		for range 2 {
			exists(fmt.Sprint("x", i), a, true)
			now = now.Add(outageTime)
		}
		if i%2 == 0 {
			whole(fmt.Sprint("w.x", i))
		}
		now = now.Add(followTime)
	}
	// The first short name of two labels shows that there are longer ones, but only for this
	// network. Then it takes two names given up, as for a new resolver.
	exists("x", b, true)
	exists("w.x", a, false)
	exists("w.x", b, false)
	exists("p", a, false)
	exists("o", a, false)
	now = now.Add(outageTime)
	exists("o", a, false)
	now = now.Add(followTime - outageTime)
	if m := s.minimisers.Get(networkOf(a)).Value(); m.givenUp != 1 || m.strict {
		t.Errorf("%d names given up at the beginning, strict %v", m.givenUp, m.strict)
	}
	now = now.Add(time.Millisecond)
	exists("y", a, true)
	// That counts for longTime. What was learned stays longer.
	now = now.Add(longTime - followTime - time.Millisecond)
	exists("c", a, false) // the check
	exists("c", b, false)
	now = now.Add(time.Millisecond)
	exists("d", a, true)
	exists("d", b, true)
	now = now.Add(2 * followTime)
	whole("t.u.v") // a whole name of three labels also shows that there are such names
	exists("e", b, true)
	exists("e", a, false) // the next check
	whole("k.l.e")        // it is a normal one now
	now = now.Add(longTime)
	exists("f", a, false)
	now = now.Add(time.Millisecond)
	exists("g", a, true)

	// Two names given up, and only for this network.
	begin()
	giveUp(1, a)
	exists("x", a, false)
	noWhole("x", a)
	giveUp(1, b)
	exists("y", a, true)
	exists("z.y", a, true)
	exists("y", b, false)

	// A repeated query counts once.
	begin()
	for range 10 {
		exists("x", a, false)
	}
	noWhole("x", a)
	exists("y", a, false)

	// Another address asks for the whole name, in another case. All names of the
	// first one are old news then.
	begin()
	giveUp(1, a)
	exists("p", a, false)
	exists("x", a, false)
	now = now.Add(time.Millisecond)
	whole("w.v.X")
	now = now.Add(2 * followTime)
	giveUp(1, a)
	giveUp(1, a)
	exists("y", a, false)
	noWhole("y", a)
	exists("z", a, true)

	// So does a name of two labels for one that was given up.
	begin()
	for i := range 100 {
		giveUp(1, a)
		exists(fmt.Sprint("x", i), a, false)
		whole(fmt.Sprint("w.x", i))
	}

	// Short names after the whole one are not given up.
	begin()
	for i := range 100 {
		whole(fmt.Sprintf("w%d.x%d", i, i))
		now = now.Add(followTime)
		exists(fmt.Sprint("x", i), a, false)
		exists(fmt.Sprintf("w%d.x%d", i, i), a, false)
	}

	// Such names are remembered for 5 seconds after the last one, and are not used
	// for a check.
	begin()
	giveUp(2, a)
	exists("y", a, true)
	now = now.Add(firstCheck)
	whole("v.x")
	now = now.Add(wholeTime - time.Second)
	whole("w.x")
	now = now.Add(2 * time.Second)
	exists("x", a, true)
	exists("z", a, false)

	// A check fails also if only the last label is missing then.
	begin()
	giveUp(2, a)
	exists("x", a, true)
	now = now.Add(firstCheck)
	exists("w.x", a, false)
	now = now.Add(time.Millisecond)
	whole("v.w.x")
	exists("y", a, true)

	// Label by label is no proof of a normal resolver.
	begin()
	exists("x", a, false)
	exists("w.x", a, false)
	whole("v.w.x")
	exists("p.o", a, false)
	whole("q.p.o") // o was longer ago
	giveUp(2, a)
	exists("y", a, true)

	// One check at a time. It fails, so the next one is after 20 seconds.
	now = now.Add(firstCheck)
	exists("c", a, false)
	exists("c", a, false)
	exists("d", a, true)
	noWhole("c", a)
	now = now.Add(followTime)
	exists("e", a, true)
	now = now.Add(2*firstCheck - time.Millisecond)
	exists("f", a, true)
	now = now.Add(time.Millisecond)
	exists("g", a, false)
	now = now.Add(time.Millisecond)
	exists("h.g", a, true) // the check has failed
	now = now.Add(4*firstCheck - time.Millisecond)
	exists("i", a, true)
	now = now.Add(time.Millisecond)
	exists("j", a, false)
	whole("k.x.j") // it is a normal one
	exists("l", a, false)
	exists("m", a, false)

	// Names of two labels prove that only if there is nothing else.
	begin()
	giveUp(2, a)
	exists("x", a, true)
	for round, checks := range []int{4, 5} {
		now = now.Add(maxCheck)
		for i := range checks {
			exists(fmt.Sprint("o", round, i), a, false) // the check
			exists(fmt.Sprint("p", round, i), a, true)
			whole(fmt.Sprint("x.o", round, i))
		}
		if round == 0 {
			exists("s", a, false)
			noWhole("s", a) // another proof
			exists("t", a, true)
		}
	}
	exists("q", a, false)
	exists("r", a, false)
	whole("x.q")
	whole("x.r")
	// But then the next name given up is enough, whatever such names came before it.
	for i := range 5 {
		exists(fmt.Sprint("u", i), a, false)
		whole(fmt.Sprint("x.u", i))
	}
	exists("s", a, false)
	noWhole("s", a)
	exists("t", a, true)

	// The pause has a limit.
	begin()
	giveUp(2, a)
	exists("x", a, true)
	for range 20 {
		now = now.Add(maxCheck)
		exists("x", a, false)
		noWhole("x", a)
		exists("x", a, true)
	}

	// It is short again when the resolver was normal for some time.
	begin()
	giveUp(2, a)
	for range 3 {
		exists("x", a, true)
		now = now.Add(firstCheck - time.Millisecond)
		exists("x", a, true)
		now = now.Add(time.Millisecond)
		exists("c", a, false)
		whole("a.b.c")
		now = now.Add(2 * time.Minute)
		giveUp(9, a) // all at the same time, as in a short outage
		exists("d", a, false)
		noWhole("d", a)
		exists("e", a, false)
		noWhole("e", a)
	}

	// When the network fails, nothing comes from the resolver any more.
	begin()
	for i := range 10 {
		exists(fmt.Sprint("x", i), a, false)
		now = now.Add(outageTime - time.Millisecond)
		exists(fmt.Sprint("y", i), a, false)
		now = now.Add(10 * time.Second)
	}

	// It has not failed if whole names arrive.
	begin()
	for i := range 2 {
		exists(fmt.Sprint("x", i), a, false)
		now = now.Add(outageTime)
		whole(fmt.Sprint("w", i))
		now = now.Add(followTime)
	}
	exists("y", a, true)

	// Unbound asks with type A.
	begin()
	for i := range 10 {
		for range 2 {
			if s.exists(nil, dns.Name{fmt.Append(nil, i)}, dns.RRTypeA, a, now) {
				t.Errorf("name %d exists for type A", i)
			}
			now = now.Add(outageTime)
		}
		now = now.Add(followTime)
	}

	// A flood does not need much memory.
	begin()
	for i := range 3 * maxNames {
		ip := binary.BigEndian.AppendUint32(nil, uint32(i)<<8)
		s.exists(nil, dns.Name{fmt.Append(nil, i), []byte("x")}, dns.RRTypeNS, &net.UDPAddr{IP: ip}, now)
		s.isWhole(nil, dns.Name{fmt.Append(nil, i, "w")}, &net.UDPAddr{IP: ip}, now)
	}
	for _, table := range []*nameTable{&s.denied, &s.whole} {
		if len(table.names) != maxNames || len(table.queue) != maxNames || s.minimisers.Len() != maxMinimisers {
			t.Errorf("%d and %d names, %d resolvers", len(table.names), len(table.queue), s.minimisers.Len())
		}
	}
	now = now.Add(2 * wholeTime)
	exists("w.x", a, false)
	if len(s.denied.queue) != 1 || len(s.whole.queue) != 0 || len(s.denied.names) != 1 || len(s.whole.names) != 0 {
		t.Errorf("%d and %d names are left", len(s.denied.queue), len(s.whole.queue))
	}
}

// Short names that exist have no data, and are not counted as queries of clients.
func TestShortNamesResponses(t *testing.T) {
	server, client := udpPair(t)
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
	defer ttConn.Close()
	ch := make(chan *record, 8)
	var stats ServerStats
	names := newShortNames()
	names.minimisers.Set(networkOf(client.LocalAddr()), &minimiser{strict: true, next: time.Now().Add(time.Hour)}, time.Hour)
	go func() {
		defer close(ch)
		recvLoop(oneDomain(testDomain), server, ttConn, newRecentAnswers(), newClientPaths(nil), names, ch, nil, &stats, turbotunnel.WireConfig{ClientIDSize: 2})
	}()
	go sendLoops(server, newClientPaths(nil), ttConn, newSessionTable(time.Minute), ch)
	ttConn.WriteTo([]byte("data"), turbotunnel.ClientID("\x00\x00"))
	for i, test := range []struct {
		name           string
		qtype          uint16
		rcode, answers int
	}{
		{"aaaaaaaa.t.test", dns.RRTypeNS, dns.RcodeNoError, 0},
		{"t.test", dns.RRTypeNS, dns.RcodeNoError, 0},
		{"aa.t.test", recordType, dns.RcodeNameError, 0},  // no ClientID
		{"a-a.t.test", recordType, dns.RcodeNameError, 0}, // not base32
		{"aaaaaaaa.t.test", dns.RRTypeA, dns.RcodeNameError, 0},
		{"t.test", dns.RRTypeA, dns.RcodeNameError, 0},
		{"aaaaaaaa.test", dns.RRTypeNS, dns.RcodeNameError, 0},
		{"aaaaaaaa.t.test", recordType, dns.RcodeNoError, 1},
	} {
		name, err := dns.ParseName(test.name)
		if err != nil {
			t.Fatal(err)
		}
		query, err := (&dns.Message{ID: uint16(i), Question: []dns.Question{{Name: name, Type: test.qtype, Class: dns.ClassIN}}}).WireFormat()
		if err != nil {
			t.Fatal(err)
		}
		client.Write(query)
		buf := make([]byte, 4096)
		client.SetReadDeadline(time.Now().Add(20 * time.Second))
		n, err := client.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := dns.MessageFromWireFormat(buf[:n])
		if err != nil || resp.ID != uint16(i) || int(resp.Rcode()) != test.rcode || len(resp.Answer) != test.answers {
			t.Errorf("%s, type %d: %v, %v", test.name, test.qtype, resp, err)
		}
	}
	if total, success := atomic.LoadUint64(&stats.total), atomic.LoadUint64(&stats.success); total != 8 || success != 1 {
		t.Errorf("%d queries, %d of clients", total, success)
	}
	names.mu.Lock()
	defer names.mu.Unlock()
	if len(names.whole.names) != 1 {
		t.Errorf("%d names of clients are known", len(names.whole.names))
	}
}
