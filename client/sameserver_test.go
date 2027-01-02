package client

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// The tests with real servers are in vaydns-server/client_domains_test.go.

// serverLine is a tunnel whose queries have packets of a session, and a server behind each pair of a resolver and a domain.
type serverLine struct {
	*lineTunnel
	counts []*domainCount
	conv   uint32
	una    uint32 // 0 during the handshake
	moved  int    // how often the handshake was given up

	mu   sync.Mutex
	sign map[string]func(a serverAsk) serverNews // for a domain
}

// serverAsk is a query that a server has got.
type serverAsk struct {
	hasPacket bool
	label     string // of this query only
}

func newServerLine(t *testing.T, domains []string, resolvers ...*lineResolver) *serverLine {
	t.Helper()
	l, counts := newDomainLine(t, domains, resolvers...)
	s := &serverLine{lineTunnel: l, counts: counts, conv: 1, sign: make(map[string]func(serverAsk) serverNews)}
	l.stats = &ForgedStats{log: l.log, path: new(pathStats)}
	news := func(resp *dns.Message) serverNews {
		name := resp.Question[0].Name
		s.mu.Lock()
		defer s.mu.Unlock()
		f := s.sign[name[len(name)-2:].String()]
		if f == nil {
			return serverNews{}
		}
		return f(serverAsk{!strings.HasPrefix(string(name[0]), "poll"), string(name[1])})
	}
	l.stats.path.news.Store(&news)
	l.open(t, resolvers...)
	l.onAnother(func() { s.moved++ }, time.Now().Add(time.Hour))
	return s
}

func (s *serverLine) set(domain string, f func(serverAsk) serverNews) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sign[domain] = f
}

// ours is the server of the session, which has so many segments of it.
func ours(una uint32) func(serverAsk) serverNews {
	return func(a serverAsk) serverNews { return serverNews{sign: hasSession, una: una} }
}

// theirs is another one.
func theirs(a serverAsk) serverNews {
	if a.hasPacket {
		return serverNews{sign: lostSession, una: 0}
	}
	return serverNews{}
}

// tooOld is one before v0.3.0, which takes every packet for the beginning of a session.
func tooOld(a serverAsk) serverNews {
	if a.hasPacket {
		return serverNews{sign: beginsSession, una: 0}
	}
	return serverNews{}
}

// dumb is one that never says anything about sessions.
func dumb(serverAsk) serverNews { return serverNews{} }

// packet sends a query with a packet of the session, or a poll.
func (s *serverLine) packet(isPoll bool) {
	if isPoll {
		s.packetOf(0, 0)
	} else {
		s.packetOf(2, 3)
	}
}

// packetOf sends a packet with these segments, or a poll if there are none.
func (s *serverLine) packetOf(first, next uint32) {
	isPoll := first == next
	s.number++
	label := fmt.Sprintf("%d-%d-%d", first, next, s.number)
	name := func(kind string) []byte {
		m := dns.Message{ID: uint16(s.number), Flags: 0x0100, Question: []dns.Question{{Name: append(dns.Name{[]byte(kind + strings.Repeat("x", 40)), []byte(label)}, longestOf(s.domains)...), Type: dns.RRTypeTXT, Class: dns.ClassIN}}}
		p, err := m.WireFormat()
		if err != nil {
			panic(err)
		}
		return p
	}
	if isPoll {
		s.write(name("poll"), nil, packetInfo{})
	} else {
		packet := packetInfo{hasData: true, conv: s.conv, una: s.una}
		for sn := first; sn < next; sn++ {
			packet.numbers = append(packet.numbers, sn)
		}
		s.write(name("data"), name("poll"), packet)
	}
	synctest.Wait()
}

func (s *serverLine) packets(d time.Duration) {
	for end := time.Now().Add(d); time.Now().Before(end); sleepIdle(10 * time.Millisecond) {
		s.packet(false)
	}
}

func (s *serverLine) way(resolver, domain int) *way { return s.entries[resolver].ways[domain] }

// The handshake goes through the first domain that works, and the others get only polls. It is given up for the next one after homeTime, or at
// once if there is an error through the first one.
func TestSameServerHandshake(t *testing.T) {
	for _, test := range []struct {
		what        string
		first       func([]time.Time) string
		moves       int
		least, most time.Duration
	}{
		{"fine", nil, 0, 0, 0},
		{"silent", allLost, 1, homeTime, homeTime + 20*time.Millisecond},
		{"refused", func([]time.Time) string { return "refused" }, 1, 100 * time.Millisecond, 130 * time.Millisecond},
		{"forged", func([]time.Time) string { return "forged" }, 1, 100 * time.Millisecond, 130 * time.Millisecond},
	} {
		t.Run(test.what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := &lineResolver{rtt: 100 * time.Millisecond}
				s := newServerLine(t, []string{"a.example", "b.example"}, r)
				defer s.Close()
				s.set("a.example", ours(1))
				s.set("b.example", dumb)
				s.counts[0].set("a.example", test.first)
				start := time.Now()
				for s.moved == 0 && time.Since(start) < 2*time.Second {
					s.packet(false)
					sleepIdle(10 * time.Millisecond)
				}
				if took := time.Since(start); s.moved != test.moves || test.moves > 0 && (took < test.least || took > test.most) {
					t.Errorf("given up %d times, after %v", s.moved, took)
				}
				s.manyConn.mu.Lock()
				for _, a := range s.way(0, 1).asks {
					if a.packet.conv != 0 && s.way(0, 1).server != ourServer {
						t.Error("the second domain has got a packet of the handshake")
					}
				}
				s.manyConn.mu.Unlock()
				// The next one has another number, and begins with the second domain.
				if test.moves > 0 {
					s.conv++
					s.packet(false)
					if s.home.key != "b.example" {
						t.Errorf("the next handshake goes through %s", s.home.key)
					}
				}
			})
		})
	}
}

// Each time, it takes twice as long until a handshake is given up because of silence, so that one through a slow domain can also succeed.
func TestSameServerHandshakeAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServerLine(t, []string{"a.example", "b.example"}, &lineResolver{rtt: 100 * time.Millisecond})
		defer s.Close()
		s.counts[0].set("a.example", allLost)
		s.packet(false)
		sleepIdle(150 * time.Millisecond)
		s.manyConn.mu.Lock()
		defer s.manyConn.mu.Unlock()
		for moves, want := range map[int]time.Duration{0: homeTime, 1: 2 * homeTime, 3: 8 * homeTime, 50: 64 * homeTime} {
			s.moves = moves
			if next, due := s.handshakeDue(); next == nil || next.key != "b.example" || due.Sub(s.opened) != want {
				t.Errorf("after %d moves: %v after %v, expected %v", moves, next, due.Sub(s.opened), want)
			}
		}
	})
}

// A server that has the whole handshake, but never answers it, has another key. One that does not confirm it either, but answers, is none of
// ours. After that, sessions do not begin with this domain.
func TestSameServerOtherKey(t *testing.T) {
	for what, sign := range map[string]func(serverAsk) serverNews{"another key": ours(3), "another protocol": dumb} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newServerLine(t, []string{"a.example", "b.example"}, &lineResolver{rtt: 100 * time.Millisecond})
				defer s.Close()
				s.set("a.example", sign)
				start := time.Now()
				for s.moved == 0 && time.Since(start) < 10*time.Second {
					s.packet(false)
					sleepIdle(10 * time.Millisecond)
				}
				if took := time.Since(start); took < otherKeyTime || took > otherKeyTime+200*time.Millisecond {
					t.Errorf("given up after %v", took)
				}
				sleepIdle(200 * time.Millisecond) // the last answers
				s.set("a.example", theirs)
				for range 3 {
					s.conv++
					s.una = 0
					s.packet(false)
					if s.home.key != "b.example" {
						t.Errorf("a later handshake goes through %s", s.home.key)
					}
					s.set("b.example", ours(3))
					s.una = 1
					s.packets(time.Second)
				}
				// The right server looks the same if the network loses a lot, so the log does not blame the key.
				if s.log.count("no handshake through the domain a.example yet, although answers come; trying b.example") != 1 || s.log.count("key") > 0 {
					t.Errorf("the log says %q", s.log.text)
				}
			})
		})
	}
}

// Another pair is used as soon as an answer through it has a packet of the session, and not before. One of another server is not used, and
// its answers do not get to the session. That is so for one resolver alone as well.
func TestSameServerPairs(t *testing.T) {
	for _, test := range []struct {
		what   string
		sign   func(serverAsk) serverNews
		state  ResolverState
		server whichServer
		most   int // queries in 20 s, or 0 if it is in use
	}{
		{"ours", ours(5), ResolverInUse, ourServer, 0},
		{"another server", theirs, ResolverUnusable, otherServer, 6},
		{"before v0.3.0", tooOld, ResolverUnusable, otherServer, 6},
	} {
		t.Run(test.what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newServerLine(t, []string{"a.example", "b.example"}, &lineResolver{rtt: 100 * time.Millisecond})
				defer s.Close()
				s.set("a.example", ours(5))
				s.set("b.example", test.sign)
				s.packets(300 * time.Millisecond)
				s.una = 1
				start := time.Now()
				s.packets(20 * time.Second)
				n, w, status := s.counts[0].count("b.example", start), s.way(0, 1), s.memory.status(nil)[1]
				if test.most == 0 && n < 800 || test.most > 0 && n > test.most {
					t.Errorf("%d queries", n)
				}
				if w.server != test.server || status.State != test.state {
					t.Errorf("server %v, state %v (%v)", w.server, status.State, status.Err)
				}
				if isOther := test.server == otherServer; isOther != errors.Is(status.Err, ErrNoServer) || isOther != (s.log.count("the domain b.example leads to another server than the others") == 1) {
					t.Errorf("%v, log %q", status.Err, s.log.text)
				}
				s.mu.Lock()
				defer s.mu.Unlock()
				if test.what == "another server" || test.what == "before v0.3.0" {
					s.lineTunnel.mu.Lock()
					defer s.lineTunnel.mu.Unlock()
					passed := 0
					for question := range s.answers {
						if strings.Contains(question, "data") && strings.Contains(question, "\x01b\x07example") {
							passed++
						}
					}
					if passed > 1 { // the first one could also be from a server that was started again
						t.Errorf("%d answers of the other server have got to the session", passed)
					}
				}
			})
		})
	}
}

// segmentServer is the server of the session. It notes which segments it gets, through the domains that lead to it.
type segmentServer struct {
	*serverLine
	right map[string]bool            // the domains
	signs map[string]bool            // those whose answers have packets of the session
	other func(serverAsk) serverNews // the answers through the domains without these, or nil for answers without anything
	slow  string                     // a domain whose queries get their answers only after the resolver has repeated them
	late  map[string]bool            // the labels of these queries
	mu    sync.Mutex
	has   map[uint32]bool
	una   uint32
	acks  []uint32             // of those that it has got since its last answer
	never uint32               // one that gets lost each time
	sent  map[uint32]time.Time // by the client
	next  uint32
}

// newSegmentServer is for a tunnel after the handshake.
func newSegmentServer(t *testing.T, r *lineResolver, right, signs []string) *segmentServer {
	t.Helper()
	s := &segmentServer{serverLine: newServerLine(t, []string{"a.example", "b.example"}, r), has: make(map[uint32]bool), sent: make(map[uint32]time.Time), late: make(map[string]bool), never: math.MaxUint32}
	s.lead(right, signs)
	s.conv, s.serverLine.una = 7, 1
	about := r.about
	r.about = func(p []byte) string {
		m, err := dns.MessageFromWireFormat(slices.Clone(p))
		if err != nil {
			panic(err)
		}
		name := m.Question[0].Name
		var first, next, number uint32
		fmt.Sscanf(string(name[1]), "%d-%d-%d", &first, &next, &number)
		what := about(p)
		s.mu.Lock()
		defer s.mu.Unlock()
		if what == "" && name[len(name)-2:].String() == s.slow {
			s.late[string(name[1])] = true
			return "late"
		}
		if s.right[name[len(name)-2:].String()] && what == "" && strings.HasPrefix(string(name[0]), "data") {
			for ; first < next; first++ {
				if first != s.never {
					s.has[first] = true
					s.acks = append(s.acks, first)
				}
			}
			for s.has[s.una] {
				s.una++
			}
		}
		return what
	}
	for _, domain := range []string{"a.example", "b.example"} {
		s.set(domain, func(a serverAsk) serverNews {
			s.mu.Lock()
			defer s.mu.Unlock()
			switch {
			case s.signs[domain], s.late[a.label]:
				acks := s.acks
				s.acks = nil
				return serverNews{hasSession, s.una, acks}
			case s.other != nil:
				return s.other(a)
			}
			return serverNews{}
		})
	}
	return s
}

func (s *segmentServer) lead(right, signs []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.right, s.signs = make(map[string]bool), make(map[string]bool)
	for _, d := range right {
		s.right[d] = true
	}
	for _, d := range signs {
		s.signs[d] = true
	}
}

// upload sends a segment each pause, or one that the server does not have after 300 ms again, and a poll after it if polls is set.
func (s *segmentServer) upload(d, pause time.Duration, polls bool) {
	for end := time.Now().Add(d); time.Now().Before(end); sleepIdle(pause) {
		sn := s.next
		s.mu.Lock()
		for old := s.una; old < s.next; old++ {
			if !s.has[old] && time.Since(s.sent[old]) > 300*time.Millisecond {
				sn = old
				break
			}
		}
		s.mu.Unlock()
		if sn == s.next {
			s.next++
		}
		s.sent[sn] = time.Now()
		s.packetOf(sn, sn+1)
		if polls {
			s.packet(true)
		}
	}
}

// Which pairs can get a query: during the handshake, polls go everywhere, but its packets only to the server behind home.
func TestSameServerMark(t *testing.T) {
	first, later, poll := packetInfo{hasData: true, conv: 1}, packetInfo{hasData: true, conv: 1, una: 1}, packetInfo{}
	for _, test := range []struct {
		what        string
		packet      packetInfo
		isHandshake bool
		homeAnswers bool
		b, c        whichServer
		want        [3]bool
	}{
		{"first packet", first, true, false, unknownServer, unknownServer, [3]bool{true, false, false}},
		{"first packet, after an answer through b", first, true, true, ourServer, unknownServer, [3]bool{true, true, false}},
		{"poll of the handshake, nothing from home yet", poll, true, false, unknownServer, otherServer, [3]bool{true, true, false}},
		// Only the server of home has the answer to the handshake. Others get single polls, see mayPoll.
		{"poll of the handshake, home works", poll, true, true, unknownServer, otherServer, [3]bool{true, false, false}},
		{"later poll", poll, false, true, unknownServer, probableServer, [3]bool{true, false, true}},
		{"later packet", later, false, true, ourServer, suspectServer, [3]bool{false, true, false}}, // home has no proof, but b has
	} {
		synctest.Test(t, func(t *testing.T) {
			s := newServerLine(t, []string{"a.example", "b.example", "c.example"}, &lineResolver{rtt: 100 * time.Millisecond})
			defer s.Close()
			c := s.manyConn
			c.mu.Lock()
			defer c.mu.Unlock()
			c.conv, c.home = 1, s.way(0, 0).domain
			if test.isHandshake {
				c.opened = time.Now()
			}
			if test.homeAnswers {
				s.way(0, 0).answered = time.Now().Add(time.Millisecond)
			}
			s.way(0, 1).server, s.way(0, 2).server = test.b, test.c
			c.mark(test.packet)
			if got := [3]bool{s.way(0, 0).may, s.way(0, 1).may, s.way(0, 2).may}; got != test.want {
				t.Errorf("%s: %v, want %v", test.what, got, test.want)
			}
		})
	}
}

// An answer with a packet of the session, through a.
func TestSameServerAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServerLine(t, []string{"a.example", "b.example"}, &lineResolver{rtt: 100 * time.Millisecond})
		defer s.Close()
		c, a, b := s.manyConn, s.way(0, 0), s.way(0, 1)
		c.mu.Lock()
		defer c.mu.Unlock()
		now := time.Now()
		c.conv, c.home = 1, b.domain
		answer := func(w *way, sent time.Time) {
			query := &ask{dnsQuery: &dnsQuery{packet: packetInfo{conv: 1, una: 1}}, w: w, sent: sent}
			query.asked = []*ask{query}
			c.isFromServer(query, serverNews{sign: hasSession, una: 1}, now)
		}
		// As long as nobody knows the server of a, it is no help for b that a answers.
		a.rtt, a.answered = 100*time.Millisecond, now
		for server, want := range map[whichServer]bool{unknownServer: false, suspectServer: false, otherServer: false, probableServer: true, ourServer: true} {
			if a.server = server; a.works(now) != want || c.othersWork(b, now) != want {
				t.Errorf("with the server %v, a works: %v", server, a.works(now))
			}
		}
		// The server was started again after the query through a, but before the one through b.
		b.server, b.lostSent = suspectServer, now
		answer(a, now.Add(-time.Millisecond))
		if b.server != suspectServer {
			t.Errorf("after an earlier query, the server of b is %v", b.server)
		}
		answer(a, now.Add(time.Millisecond))
		if b.server != otherServer {
			t.Errorf("after a later query, the server of b is %v", b.server)
		}
		// A server can say it only in the answer to the next query, so the first answer to a packet is not enough.
		a.server, a.packetAt = unknownServer, time.Time{}
		for _, step := range []struct {
			conv uint32
			sent time.Duration // after now
			want whichServer
		}{{0, -2, unknownServer}, {1, -2, unknownServer}, {1, -1, unknownServer}, {1, 1, probableServer}} {
			c.isFromServer(&ask{dnsQuery: &dnsQuery{packet: packetInfo{conv: step.conv, una: step.conv}}, w: a, sent: now.Add(step.sent)}, serverNews{}, now)
			if a.server != step.want {
				t.Errorf("after an answer without a word, %+v: server %v", step, a.server)
			}
		}
		// A domain that did not get further with a handshake is the right one if it has the session of another domain.
		c.memory.inVain = map[string]int{"a.example": 1, "b.example": 1}
		answer(a, now)
		answer(b, now.Add(time.Second))
		if c.memory.inVain["a.example"] > 0 || c.memory.inVain["b.example"] == 0 {
			t.Errorf("remembered: %v", c.memory.inVain)
		}
		// After its rest, a pair gets no poll, as the answer shows nothing, and the next rest would begin.
		a.server, b.server = otherServer, ourServer
		b.resting, b.rtt, b.answered = false, 100*time.Millisecond, now
		a.resting, a.rest, a.asked = true, otherServerRest, now.Add(-otherServerRest)
		if c.mayLook(a, 0, false, now) || !c.mayLook(a, 0, true, now) || c.mayLook(a, 0, true, now.Add(-time.Second)) {
			t.Error("the look after the rest is not with the first packet")
		}
	})
}

// SetDomains with only longer domains leaves none for the connection of now. The client is about to connect again, but a handshake can begin before. The
// one of now ends, and nobody gets its packets any more.
func TestSameServerNoDomainLeft(t *testing.T) {
	for _, isNew := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			r := &lineResolver{rtt: 100 * time.Millisecond}
			s := newServerLine(t, []string{"a.example", "b.example"}, r)
			defer s.Close()
			s.packet(false)
			sleepIdle(time.Millisecond)
			withDomains(s.memory, []dns.Name{{[]byte("longer"), []byte("example")}})
			s.update()
			if isNew {
				s.conv++
			}
			start := time.Now()
			for range 20 {
				s.packet(false)
				s.packet(true)
				sleepIdle(50 * time.Millisecond)
			}
			if n := r.count(start); n > 0 || isNew && s.home != nil || s.moved != 1 {
				t.Errorf("new %v: %d queries, home %v, given up %d times", isNew, n, s.home, s.moved)
			}
			withDomains(s.memory, []dns.Name{{[]byte("b"), []byte("example")}})
			s.update()
			sleepIdle(time.Millisecond) // until the connection is open again
			if !isNew {
				s.conv++
			}
			start = time.Now()
			s.packet(false)
			sleepIdle(200 * time.Millisecond)
			if n := r.count(start); n == 0 || s.home == nil || s.home.key != "b.example" {
				t.Errorf("new %v: with a shorter domain again, %d queries, home %v", isNew, n, s.home)
			}
		})
	}
}

// When a handshake through a, which is 100 ms away, is given up for one through b. All times are after its beginning.
func TestSameServerHandshakeDue(t *testing.T) {
	const ms, never = time.Millisecond, -1
	for _, test := range []struct {
		what         string
		a, b         time.Duration // when the first query was sent that was answered through it
		fails        bool          // whether there are errors through a
		further, due time.Duration
		tried        time.Duration // when a got its first query since the one that was answered through b
		inVain       [2]int        // how often a handshake through each has failed before
		rtt          time.Duration // through b
	}{
		{"b answers", never, 0, false, 0, homeTime, 0, [2]int{}, 100 * ms},
		{"b answers, but is much nearer", never, 0, false, 0, homeTime, 0, [2]int{}, 1 * ms},
		{"b answers, and is far away", never, 0, false, 0, 850 * ms, 0, [2]int{}, 400 * ms},
		{"errors through a", never, 0, true, 0, 100 * ms, 0, [2]int{}, 100 * ms},
		{"b answers after an outage", never, 10_000 * ms, false, 0, 10_300*ms + homeTime, 10_300 * ms, [2]int{}, 100 * ms},
		{"b answers after an outage, and a was not asked since then", never, 10_000 * ms, false, 0, never, never, [2]int{}, 100 * ms},
		{"errors through a in the outage", never, 10_000 * ms, true, 0, 10_300*ms + homeTime, 10_300 * ms, [2]int{}, 100 * ms},
		{"a does not get further", 0, 0, false, 0, otherKeyTime, 0, [2]int{}, 100 * ms},
		{"a has got further", 0, 0, false, 1000 * ms, 1000*ms + otherKeyTime, 0, [2]int{}, 100 * ms},
		{"a answers after an outage", 10_000 * ms, 10_000 * ms, false, 0, 10_000*ms + otherKeyTime, 10_000 * ms, [2]int{}, 100 * ms},
		{"only a answers", 0, never, false, 0, never, never, [2]int{}, 100 * ms},
		{"a does not get further, but b has failed more often", 0, 0, false, 0, 2 * otherKeyTime, 0, [2]int{1, 2}, 100 * ms},
		{"both have failed as often", 0, 0, false, 0, otherKeyTime, 0, [2]int{2, 2}, 100 * ms},
		{"b answers, but has failed before", never, 0, false, 0, 2 * otherKeyTime, 0, [2]int{0, 1}, 100 * ms},
	} {
		synctest.Test(t, func(t *testing.T) {
			s := newServerLine(t, []string{"a.example", "b.example"}, &lineResolver{rtt: 100 * ms})
			defer s.Close()
			c, a, b := s.manyConn, s.way(0, 0), s.way(0, 1)
			c.mu.Lock()
			defer c.mu.Unlock()
			now := time.Now()
			c.conv, c.home, c.opened, c.further = 1, a.domain, now, now.Add(test.further)
			c.memory.inVain = map[string]int{a.domain.key: test.inVain[0], b.domain.key: test.inVain[1]}
			for w, at := range map[*way]time.Duration{a: test.a, b: test.b} {
				if w.rtt = 100 * ms; at != never {
					w.heard, w.answered = now.Add(at), now.Add(at+w.rtt)
				}
			}
			b.rtt = test.rtt
			if test.tried != never {
				b.tried = now.Add(test.tried)
			}
			if test.fails {
				a.silent = 1
				a.condition.misses[missRefused] = 1
			}
			next, due := c.handshakeDue()
			if test.due == never && next != nil || test.due != never && (next != b.domain || due.Sub(now) != test.due) {
				t.Errorf("%s: %v, %v", test.what, next, due.Sub(now))
			}
		})
	}
}

// After a silence, the next query can be a poll through the second domain, and the first one gets a packet only some time later. Until then, it is
// unknown whether the first one works again.
func TestSameServerFirstPollAfterSilence(t *testing.T) {
	for _, isBack := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			s := newServerLine(t, []string{"a.example", "b.example"}, &lineResolver{rtt: 60 * time.Millisecond})
			defer s.Close()
			begin := time.Now()
			const silence = 20 * time.Second
			for i, name := range []string{"a.example", "b.example"} {
				s.counts[0].set(name, func([]time.Time) string {
					if time.Since(begin) < silence || i == 0 && !isBack {
						return "lost"
					}
					return ""
				})
			}
			for time.Since(begin) < silence-time.Second {
				s.packet(false)
				s.packet(true)
				sleepIdle(400 * time.Millisecond)
			}
			sleepIdle(time.Until(begin.Add(silence)))
			if s.moved > 0 {
				t.Fatalf("given up %d times in the silence", s.moved)
			}
			c, b := s.manyConn, s.way(0, 1)
			c.mu.Lock()
			if b.resting || len(b.waiting) > 0 { // so that the poll goes there
				b.resting, b.waiting = false, nil
			}
			m := dns.Message{ID: 7777, Flags: 0x0100, Question: []dns.Question{{Name: append(dns.Name{[]byte("poll" + strings.Repeat("x", 40)), []byte("0-0-0")}, s.domains[1]...), Type: dns.RRTypeTXT, Class: dns.ClassIN}}}
			p, err := m.WireFormat()
			if err != nil {
				t.Fatal(err)
			}
			c.ask(b, &dnsQuery{p: p, domain: b.domain}, time.Now())
			c.mu.Unlock()
			sleepIdle(300 * time.Millisecond)
			s.packet(false)
			sleepIdle(50 * time.Millisecond)
			if s.moved > 0 {
				t.Errorf("back %v: given up before the first domain could answer", isBack)
			}
			for range 20 {
				s.packet(false)
				sleepIdle(50 * time.Millisecond)
			}
			if (s.moved > 0) == isBack {
				t.Errorf("back %v: given up %d times", isBack, s.moved)
			}
		})
	}
}

// After an outage, all domains answer again at about the same time, or still have errors for a moment. That is no reason for a handshake through
// another domain, also if that one is a bit faster. But if only the other one answers again, it is.
func TestSameServerHandshakeInOutage(t *testing.T) {
	for _, test := range []struct {
		what       string
		first      string // what happens to queries for the first domain in the outage
		isBack     bool   // whether it works again after it
		most, move time.Duration
	}{{"silence", "lost", true, 0, 0}, {"errors", "refused", true, 0, 0}, {"only the second one is back", "lost", false, 2 * time.Second, 200 * time.Millisecond}} {
		t.Run(test.what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newServerLine(t, []string{"a.example", "b.example"}, &lineResolver{rtt: 100 * time.Millisecond})
				defer s.Close()
				begin := time.Now()
				isOut := func(later time.Duration) bool { return time.Since(begin) < 30*time.Second+later }
				s.counts[0].set("a.example", func([]time.Time) string {
					if isOut(100*time.Millisecond) || !test.isBack {
						return test.first
					}
					return ""
				})
				s.counts[0].set("b.example", func([]time.Time) string {
					if isOut(0) {
						return test.first
					}
					return ""
				})
				s.set("a.example", ours(3))
				var moved time.Duration
				for time.Since(begin) < 33*time.Second && moved == 0 {
					s.packet(false)
					sleepIdle(50 * time.Millisecond)
					if s.moved > 0 {
						moved = time.Since(begin) - 30*time.Second
					} else if s.way(0, 0).answered.After(begin) {
						s.una = 1
					}
				}
				if moved > test.most || moved < test.move || (moved == 0) != (test.most == 0) {
					t.Errorf("%d moves, the first one %v after the outage", s.moved, moved)
				}
			})
		})
	}
}

// If the first packets overtake each other, the right server confirms a later one before it has the beginning, as a server before v0.3.0 does for
// each packet. If that answer comes after the handshake, it is no sign of another server. One to a later query is.
func TestSameServerOvertaken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServerLine(t, []string{"a.example", "b.example"}, &lineResolver{rtt: 100 * time.Millisecond})
		defer s.Close()
		c, a, b := s.manyConn, s.way(0, 0), s.way(0, 1)
		c.mu.Lock()
		defer c.mu.Unlock()
		start := time.Now()
		c.conv, c.home = 1, a.domain
		again := func(w *way, first, sent, now time.Duration, news serverNews) bool { // for a query that has gone out twice
			q := &dnsQuery{packet: packetInfo{conv: 1, una: 1}}
			q.asked = []*ask{{dnsQuery: q, w: a, sent: start.Add(first)}, {dnsQuery: q, w: w, sent: start.Add(sent)}}
			return c.isFromServer(q.asked[1], news, start.Add(now))
		}
		answer := func(w *way, sent, now time.Duration, news serverNews) bool { return again(w, sent, sent, now, news) }
		begins := serverNews{sign: beginsSession}
		if answer(b, 0, 50*time.Millisecond, begins) || b.server != unknownServer {
			t.Errorf("before all others: server %v", b.server)
		}
		answer(b, 0, 90*time.Millisecond, serverNews{sign: hasSession, una: 1})
		if answer(b, 10*time.Millisecond, 120*time.Millisecond, begins) || b.server != ourServer {
			t.Errorf("late: server %v", b.server)
		}
		if again(b, 10*time.Millisecond, 125*time.Millisecond, 180*time.Millisecond, begins) || b.server != ourServer { // the server repeats its answer
			t.Errorf("late, to the second copy: server %v", b.server)
		}
		answer(a, 130*time.Millisecond, 230*time.Millisecond, serverNews{sign: hasSession, una: 2})
		if b.server != ourServer {
			t.Errorf("the session goes on through the other one: server %v", b.server)
		}
		if answer(b, 200*time.Millisecond, 300*time.Millisecond, begins) || b.server != suspectServer {
			t.Errorf("after a later query: server %v", b.server)
		}
		again(a, 150*time.Millisecond, 305*time.Millisecond, 400*time.Millisecond, serverNews{sign: hasSession, una: 3})
		if b.server != suspectServer {
			t.Errorf("an old answer, repeated, says that the session goes on: server %v", b.server)
		}
		answer(a, 310*time.Millisecond, 410*time.Millisecond, serverNews{sign: hasSession, una: 3})
		if b.server != otherServer {
			t.Errorf("the session goes on without it: server %v", b.server)
		}
	})
}

// As long as the server confirms more and more of the handshake, it goes on.
func TestSameServerGetsFurther(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServerLine(t, []string{"a.example", "b.example"}, &lineResolver{rtt: 100 * time.Millisecond})
		defer s.Close()
		start := time.Now()
		const last = 6 * time.Second
		s.set("a.example", func(serverAsk) serverNews {
			return serverNews{sign: hasSession, una: 1 + uint32(min(time.Since(start), last)/(2*time.Second))}
		})
		for s.moved == 0 && time.Since(start) < 20*time.Second {
			s.packet(false)
			sleepIdle(10 * time.Millisecond)
		}
		if took := time.Since(start); took < last+otherKeyTime || took > last+otherKeyTime+300*time.Millisecond {
			t.Errorf("given up after %v", took)
		}
	})
}

// The next handshake has another ClientID, and no packet of the last one goes out with it.
func TestSameServerNewID(t *testing.T) {
	old, next := kcpSegment(kcp.IKCP_CMD_PUSH, 0, 0, 0, "old"), kcpSegment(kcp.IKCP_CMD_PUSH, 0, 0, 0, "new")
	next[0]++
	for _, hasSearch := range []bool{false, true} {
		conn := &DNSPacketConn{clientID: turbotunnel.NewClientID(DefaultClientIDSize)}
		var ids [2]turbotunnel.ClientID
		if hasSearch {
			conn.search = newIDSearch(new(idMemory), new(lines))
			conn.search.start(binary.LittleEndian.Uint32(old))
			conn.search.next(old)
			ids = conn.search.ids
		}
		live := &liveness{}
		live.conv.Store(binary.LittleEndian.Uint32(old))
		conn.live.Store(live)
		id := conn.clientID
		if conn.isLeft(old) || conn.isLeft(nil) || conn.clientID != id {
			t.Error("before the end of the handshake, something is different")
		}
		conn.leaveHandshake()
		if !conn.isLeft(old) || conn.isLeft(next) || conn.isLeft(nil) || !conn.isLeft(old) {
			t.Error("the wrong packets are left behind")
		}
		if conn.clientID == id || conn.clientID.Len() != id.Len() {
			t.Errorf("the ClientID is %v after %v", conn.clientID, id)
		}
		if hasSearch {
			s := conn.search
			if s.ids[0] == ids[0] || s.ids[1] == ids[1] || s.ids[0].Len() != ids[0].Len() || s.ids[1].Len() != ids[1].Len() {
				t.Errorf("the ClientIDs are %v after %v", s.ids, ids)
			}
			if len(s.first) > 0 {
				t.Error("the search still has packets of the last handshake")
			}
		}
	}
}

// During the handshake, the right server waits for a query to send its answer. So the polls go there, also if the second domain, which leads to
// another server, is much nearer. But that one still gets a poll now and then, until it answers.
func TestSameServerPollsToHome(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServerLine(t, []string{"right.example", "wrong.example"}, &lineResolver{rtt: 100 * time.Millisecond})
		defer s.Close()
		s.counts[0].set("wrong.example", func(asked []time.Time) string {
			if len(asked) < 3 {
				return "lost"
			}
			return ""
		})
		s.set("right.example", ours(1))
		s.packet(false)
		sleepIdle(200 * time.Millisecond)
		s.manyConn.mu.Lock()
		s.way(0, 1).rtt, s.way(0, 1).variation = 40*time.Millisecond, 5*time.Millisecond
		s.manyConn.mu.Unlock()
		start := time.Now()
		for range 20 { // KCP has nothing to repeat: the server has confirmed the packet
			s.packet(true)
			sleepIdle(140 * time.Millisecond)
		}
		right, wrong := s.counts[0].count("right.example", start), s.counts[0].count("wrong.example", start)
		if right < 20 || wrong < 1 || wrong > 4 || !s.way(0, 1).answered.After(s.opened) {
			t.Errorf("%d of 20 polls for the first domain, %d for the second one", right, wrong)
		}
	})
}

// With heavy losses, the right server can look like one with another key. It gets another chance, while the other domain leads to one that really has
// another key. Here, nothing of the server arrives in the first 4 seconds.
func TestSameServerGoesAround(t *testing.T) {
	for _, names := range [][]string{{"right.example", "wrong.example"}, {"wrong.example", "right.example"}} {
		synctest.Test(t, func(t *testing.T) {
			s := newServerLine(t, names, &lineResolver{rtt: 100 * time.Millisecond})
			defer s.Close()
			start, works := time.Now(), 4*time.Second
			s.set("wrong.example", ours(1)) // it confirms the handshake, but never answers it
			s.onAnother(func() { s.moved++ }, time.Now().Add(time.Hour))
			for began := start; ; {
				if since := time.Since(start); since > works && s.home != nil && s.home.key == "right.example" {
					if since > 13*time.Second {
						t.Errorf("%v: the right domain gets its next turn after %v", names, since)
					}
					return
				} else if since > time.Minute {
					t.Fatalf("%v: the right domain never gets another turn", names)
				}
				moved := s.moved
				s.packet(false)
				sleepIdle(300 * time.Millisecond)
				if isNext := time.Since(began) > 15*time.Second; isNext || s.moved > moved { // the next attempt, or the next handshake of this one
					if isNext {
						began = time.Now()
					}
					s.conv++
					s.onAnother(func() { s.moved++ }, time.Now().Add(time.Hour))
				}
			}
		})
	}
}

// The session goes on through the second domain, and the first one, with which the handshake began, leads to a server that says nothing. It needs a
// proof as well then, and is left out.
func TestSameServerHomeWithoutProof(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		both := []string{"a.example", "b.example"}
		s := newSegmentServer(t, &lineResolver{rtt: 100 * time.Millisecond}, both[1:], both[1:])
		defer s.Close()
		s.packetOf(1, 2)
		sleepIdle(150 * time.Millisecond)
		c := s.serverLine.manyConn
		c.mu.Lock()
		c.home, s.way(0, 1).server = s.way(0, 0).domain, ourServer
		c.mu.Unlock()
		s.upload(20*time.Second, 10*time.Millisecond, false)
		start := time.Now()
		s.upload(5*time.Second, 10*time.Millisecond, false)
		if w, n := s.way(0, 0), s.counts[0].count("a.example", start); w.server != otherServer || n > 2*manyLooks || s.log.count("the domain a.example leads to another server than the others") != 1 {
			t.Errorf("server %v, %d queries, log %q", w.server, n, s.log.text)
		}
	})
}

// A domain that has led to another server is right again, and becomes the only one in the list. It does not wait for the end of its rest, which
// doubles each time. The same after Reset, and if it was taken out of the list and comes back.
func TestSameServerLeftOutBefore(t *testing.T) {
	for _, what := range []string{"the only one", "taken out and back", "after Reset"} {
		synctest.Test(t, func(t *testing.T) {
			r := &lineResolver{rtt: 100 * time.Millisecond}
			s := newServerLine(t, []string{"a.example", "b.example"}, r)
			s.Close()
			s.openWith(t, r.udp(addrA)) // one with Open would begin anew with each change
			old := s.manyConn
			defer func() { old.Close(); s.Close() }()
			s.set("a.example", ours(5))
			s.set("b.example", theirs)
			s.packets(300 * time.Millisecond)
			s.una = 1
			s.packets(35 * time.Second)
			if w := s.way(0, 1); w.server != otherServer || w.rest < 2*otherServerRest {
				t.Fatalf("server %v, rest %v", w.server, w.rest)
			}
			s.set("b.example", ours(5))
			change := func(names ...string) {
				for _, c := range s.memory.changeDomains(namesOf(t, names...)) {
					c.update()
				}
			}
			switch what {
			case "the only one":
				change("b.example")
			case "taken out and back":
				change("a.example")
				s.packets(100 * time.Millisecond)
				change("a.example", "b.example")
			case "after Reset":
				s.memory.inVain = map[string]int{"b.example": 1}
				s.memory.forget()
				if s.memory.inVain != nil {
					t.Error("after Reset, a server still counts as one with another key")
				}
				s.openWith(t, r.udp(addrA))
			}
			sleepIdle(time.Millisecond)
			start := time.Now()
			s.packets(3 * time.Second)
			w := s.way(0, len(s.entries[0].ways)-1)
			if n := s.counts[0].count("b.example", start); n < 50 || w.resting {
				t.Errorf("%s: %d queries in 3 s, server %v, resting %v for %v", what, n, w.server, w.resting, w.rest)
			}
		})
	}
}

// KCP can send an old segment again together with a new one. Those between them are not in this packet.
func TestSameServerNumbers(t *testing.T) {
	p := slices.Concat(kcpSegment(kcp.IKCP_CMD_ACK, 0, 9, 3, ""), kcpSegment(kcp.IKCP_CMD_PUSH, 0, 5, 3, "old"), kcpSegment(kcp.IKCP_CMD_PUSH, 0, 40, 3, "new"))
	conn := &DNSPacketConn{}
	live := &liveness{}
	live.conv.Store(binary.LittleEndian.Uint32(p))
	conn.live.Store(live)
	if info := conn.infoOf(p); info.numbers != nil || info.una != 3 || !info.hasData {
		t.Errorf("with one domain: %+v", info)
	}
	conn.domains = new(atomic.Pointer[[]dns.Name])
	if info := conn.infoOf(p); !slices.Equal(info.numbers, []uint32{5, 40}) {
		t.Errorf("with several domains: %+v", info)
	}
}

// What a confirmed segment says about the pair that it has gone through first.
func TestSameServerEvidence(t *testing.T) {
	const proof, nothing, against = "a proof", "nothing", "a try in vain"
	for _, test := range []struct {
		what string
		do   func(c *manyConn, w, other *way, sent func(w *way, sn uint32) *ask)
		want string
	}{
		{"one pair", func(c *manyConn, w, other *way, sent func(*way, uint32) *ask) { sent(w, 5); c.has(serverNews{una: 6}) }, proof},
		{"one pair, ack", func(c *manyConn, w, other *way, sent func(*way, uint32) *ask) {
			sent(w, 5)
			c.has(serverNews{acks: []uint32{5}})
		}, proof},
		{"twice through it", func(c *manyConn, w, other *way, sent func(*way, uint32) *ask) {
			c.isAnswered(sent(w, 5))
			sent(w, 5)
			c.has(serverNews{una: 6})
		}, proof},
		{"both", func(c *manyConn, w, other *way, sent func(*way, uint32) *ask) {
			a := sent(w, 5)
			sent(other, 5)
			c.isAnswered(a) // late, or a copy from the beginning
			c.has(serverNews{una: 6})
		}, nothing},
		{"answered, then the other", func(c *manyConn, w, other *way, sent func(*way, uint32) *ask) {
			c.isAnswered(sent(w, 5))
			sent(other, 5)
			c.has(serverNews{una: 6})
		}, against},
		{"known already", func(c *manyConn, w, other *way, sent func(*way, uint32) *ask) {
			sent(w, 5)
			c.has(serverNews{acks: []uint32{5}})
			w.tries = 3
			c.has(serverNews{una: 6})
		}, against},
		{"another number", func(c *manyConn, w, other *way, sent func(*way, uint32) *ask) {
			sent(w, 5+256)
			c.has(serverNews{una: 6})
		}, nothing},
	} {
		synctest.Test(t, func(t *testing.T) {
			s := newServerLine(t, []string{"a.example", "b.example"}, &lineResolver{rtt: 100 * time.Millisecond})
			defer s.Close()
			c, w, other := s.manyConn, s.way(0, 1), s.way(0, 0)
			c.mu.Lock()
			defer c.mu.Unlock()
			c.conv, w.server, w.tries, w.byOthers = 1, ourServer, 2, 0.5
			sent := func(w *way, sn uint32) *ask {
				packet := packetInfo{hasData: true, conv: 1, una: 1, numbers: []uint32{sn}}
				c.carries(w, packet)
				return &ask{dnsQuery: &dnsQuery{packet: packet}, w: w}
			}
			test.do(c, w, other, sent)
			got := nothing
			if w.tries == 0 && w.byOthers == 1 {
				got = proof
			} else if w.tries == 3 {
				got = against
			}
			if got != test.want {
				t.Errorf("%s: %s, want %s (%d tries)", test.what, got, test.want, w.tries)
			}
		})
	}
}

// A segment that the server does not have, although a pair has answered a query with it, goes through another one next time.
func TestSameServerRepeats(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServerLine(t, []string{"a.example", "b.example", "c.example"}, &lineResolver{rtt: 100 * time.Millisecond})
		defer s.Close()
		c := s.manyConn
		c.mu.Lock()
		defer c.mu.Unlock()
		c.conv = 1
		packet := packetInfo{hasData: true, conv: 1, una: 1, numbers: []uint32{5, 6}}
		may := func(want ...bool) {
			t.Helper()
			c.mark(packet)
			for i, want := range want {
				if got := s.way(0, i).may; got != want {
					t.Errorf("domain %d: %v", i, got)
				}
			}
		}
		for i := range 3 {
			s.way(0, i).server = ourServer
		}
		answer := func(domain int, sn uint32) {
			w, one := s.way(0, domain), packetInfo{hasData: true, conv: 1, una: 1, numbers: []uint32{sn}}
			c.carries(w, one)
			c.isAnswered(&ask{dnsQuery: &dnsQuery{packet: one}, w: w})
		}
		may(true, true, true)
		c.carries(s.way(0, 0), packet) // no answer yet
		may(true, true, true)
		answer(0, 6)
		may(false, true, true)
		answer(2, 5)
		may(false, true, false)
		s.way(0, 1).resting = true // no other one
		may(true, true, true)
		s.way(0, 1).resting = false
		answer(1, 5)
		may(true, true, true)
		c.has(serverNews{acks: []uint32{6}}) // only 5 is missing
		may(true, false, false)
	})
}

// A server that answers everything, but never with a packet of the session, and does not get it any further, is not the right one: also if the
// pair was right before, and also if one of the first segments that it gets does not reach the right server later either.
func TestSameServerSaysNothing(t *testing.T) {
	for _, test := range []struct{ wasRight, isStuck bool }{{false, false}, {true, false}, {true, true}} {
		synctest.Test(t, func(t *testing.T) {
			both := []string{"a.example", "b.example"}
			s := newSegmentServer(t, &lineResolver{rtt: 100 * time.Millisecond}, both[:1], both[:1])
			defer s.Close()
			if test.wasRight {
				s.lead(both, both)
				s.upload(10*time.Second, 10*time.Millisecond, false)
				if s.way(0, 1).server != ourServer {
					t.Fatalf("at first, the server is %v", s.way(0, 1).server)
				}
				s.lead(both[:1], both[:1])
			}
			if test.isStuck {
				s.mu.Lock()
				s.never = s.next + 2
				s.mu.Unlock()
			}
			start := time.Now()
			s.upload(20*time.Second, 10*time.Millisecond, false)
			n := s.counts[0].count("b.example", start)
			if w := s.way(0, 1); w.server != otherServer || n > 200+manyLooks || s.log.count("the domain b.example leads to another server than the others") != 1 {
				t.Errorf("%+v: server %v, %d queries, log %q", test, w.server, n, s.log.text)
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.una+20 < s.next && !test.isStuck {
				t.Errorf("%+v: the server has %d of %d segments", test, s.una, s.next)
			}
		})
	}
}

// The state says at once that a pair is out of use. And if some of the queries that look at it later get lost, that is not one that does not answer: it
// has its usual rests.
func TestSameServerLostLooks(t *testing.T) {
	for _, other := range []func(serverAsk) serverNews{nil, theirs} {
		synctest.Test(t, func(t *testing.T) {
			both := []string{"a.example", "b.example"}
			s := newSegmentServer(t, &lineResolver{rtt: 100 * time.Millisecond}, both, both)
			defer s.Close()
			s.upload(10*time.Second, 10*time.Millisecond, false)
			w := s.way(0, 1)
			if state := s.memory.status(nil)[1].State; w.server != ourServer || state != ResolverInUse {
				t.Fatalf("at first: server %v, state %v", w.server, state)
			}
			s.lead(both[:1], both[:1])
			s.other = other
			for start := time.Now(); w.server != otherServer; s.upload(10*time.Millisecond, 10*time.Millisecond, false) {
				if time.Since(start) > 20*time.Second {
					t.Fatalf("server %v", w.server)
				}
			}
			s.upload(2*statesPause, 10*time.Millisecond, false)
			if status := s.memory.status(nil)[1]; status.State != ResolverUnusable {
				t.Errorf("soon after: state %v (%v)", status.State, status.Err)
			}
			s.counts[0].set("b.example", func(times []time.Time) string {
				if len(times)%4 == 0 {
					return "lost"
				}
				return ""
			})
			start := time.Now()
			s.upload(2*time.Minute, 10*time.Millisecond, false)
			if n := s.counts[0].count("b.example", start); w.server != otherServer || n < 2 || n > 4*manyLooks || s.log.count("does not answer") > 0 || s.log.count("again") > 0 {
				t.Errorf("server %v, %d queries, log %q", w.server, n, s.log.text)
			}
		})
	}
}

// A pair can lead to the right server again. If the other one said that it does not have the session, two answers without that show it, so that it
// takes only one rest. But if that one said nothing, only a packet of the session shows it.
func TestSameServerBack(t *testing.T) {
	both := []string{"a.example", "b.example"}
	for _, test := range []struct {
		what  string
		other func(serverAsk) serverNews
		signs []string // with the right server again
		want  whichServer
		most  time.Duration
	}{
		{"said that it has no session", theirs, both[:1], ourServer, otherServerRest + time.Second},
		{"said nothing, a packet", nil, both, ourServer, otherServerRest + time.Second},
		{"said nothing, and still nothing", nil, both[:1], otherServer, time.Minute},
	} {
		t.Run(test.what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newSegmentServer(t, &lineResolver{rtt: 100 * time.Millisecond}, both[:1], both[:1])
				defer s.Close()
				s.other = test.other
				w := s.way(0, 1)
				for start := time.Now(); w.server != otherServer; s.upload(100*time.Millisecond, 10*time.Millisecond, false) {
					if time.Since(start) > 20*time.Second {
						t.Fatalf("server %v", w.server)
					}
				}
				s.mu.Lock()
				s.other = nil
				s.mu.Unlock()
				s.lead(both, test.signs)
				start := time.Now()
				for w.server != ourServer && time.Since(start) < test.most {
					s.upload(100*time.Millisecond, 10*time.Millisecond, false)
				}
				if w.server != test.want {
					t.Errorf("server %v after %v, log %q", w.server, time.Since(start), s.log.text)
				}
				if n := s.counts[0].count("b.example", start); n > 4*manyLooks && test.want == otherServer {
					t.Errorf("%d queries", n)
				}
				if n := s.log.count("leads to the server of the session again"); n != 1 && test.want == ourServer || n > 0 && test.want == otherServer {
					t.Errorf("%d messages that it is right again", n)
				}
			})
		})
	}
}

// A server can say only in the answer to the next query that it does not have the session. So one answer without that does not bring a pair back, also
// if the query before it got lost.
func TestSameServerSaysItLate(t *testing.T) {
	for _, loses := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			both := []string{"a.example", "b.example"}
			s := newSegmentServer(t, &lineResolver{rtt: 100 * time.Millisecond}, both[:1], both[:1])
			defer s.Close()
			n := 0
			s.other = func(serverAsk) serverNews {
				if n++; n%2 == 0 {
					return serverNews{sign: lostSession}
				}
				return serverNews{}
			}
			w := s.way(0, 1)
			s.upload(5*time.Second, 10*time.Millisecond, false)
			if w.server != otherServer {
				t.Fatalf("server %v", w.server)
			}
			before := s.counts[0].count("b.example", time.Time{})
			s.counts[0].set("b.example", func(times []time.Time) string {
				if loses && (len(times)-before)%2 == 1 {
					return "lost"
				}
				return ""
			})
			s.upload(time.Minute, 10*time.Millisecond, false)
			if w.server != otherServer || n < 4 || n > 20 || s.log.count("to another server") != 1 || s.log.count("again") > 0 {
				t.Errorf("loses %v: server %v, %d queries, log %q", loses, w.server, n, s.log.text)
			}
		})
	}
}

// A domain leads to a server that says that it does not have the session, and later to one that says nothing. Two answers without a word bring it back
// once, but then it needs a proof, as all others do: it is left out again, and stays so.
func TestSameServerSilentAfterOther(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSegmentServer(t, &lineResolver{rtt: 100 * time.Millisecond}, []string{"a.example"}, []string{"a.example"})
		defer s.Close()
		s.other = theirs
		s.upload(5*time.Second, 10*time.Millisecond, false)
		w := s.way(0, 1)
		if w.server != otherServer || !w.saidLost {
			t.Fatalf("server %v", w.server)
		}
		s.mu.Lock()
		s.other = nil
		s.mu.Unlock()
		s.upload(40*time.Second, 10*time.Millisecond, false)
		start := time.Now()
		s.upload(2*time.Minute, 10*time.Millisecond, false)
		if n := s.counts[0].count("b.example", start); w.server != otherServer || n > 5*manyLooks || s.log.count("leads to the server of the session again") > 1 {
			t.Errorf("server %v, %d queries in 2 minutes, log %q", w.server, n, s.log.text)
		}
	})
}

// The answers that the right server has sent before a domain moved can come after the first ones of the other server.
func TestSameServerLateAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		both := []string{"a.example", "b.example"}
		s := newSegmentServer(t, &lineResolver{rtt: 100 * time.Millisecond}, both, both)
		defer s.Close()
		s.upload(5*time.Second, 10*time.Millisecond, false)
		set := func(slow string) {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.slow, s.other = slow, theirs
		}
		set("b.example")
		s.upload(100*time.Millisecond, 10*time.Millisecond, false)
		set("")
		s.lead(both[:1], both[:1])
		start := time.Now()
		s.upload(9*time.Second, 10*time.Millisecond, false)
		n := s.counts[0].count("b.example", start.Add(400*time.Millisecond))
		if w := s.way(0, 1); w.server != otherServer || !w.resting || w.rest != otherServerRest || n > 0 || s.log.count("leads to") != 1 || s.log.count("does not answer") > 0 || len(s.late) == 0 {
			t.Errorf("server %v, rest %v (%v), %d queries, %d late answers, log %q", w.server, w.rest, w.resting, n, len(s.late), s.log.text)
		}
	})
}

// One kind of proof is enough, for hours: a pair can have only answers without a packet of the session, as long as what goes through it arrives.
// And if the client sends by turns, all packets can go through one pair, and only polls through the other one.
func TestSameServerProof(t *testing.T) {
	both := []string{"a.example", "b.example"}
	for _, test := range []struct {
		what  string
		pause time.Duration
		polls bool
		loss  float64
	}{{"busy", 10 * time.Millisecond, false, 0}, {"by turns", 2 * time.Second, true, 0}, {"with losses", 20 * time.Millisecond, false, 0.4}} {
		t.Run(test.what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := &lineResolver{rtt: 100 * time.Millisecond}
				s := newSegmentServer(t, r, both, both[:1])
				defer s.Close()
				if test.loss > 0 {
					for _, d := range both {
						s.counts[0].set(d, func([]time.Time) string {
							if rand.Float64() < test.loss {
								return "lost"
							}
							return ""
						})
					}
				}
				start := time.Now()
				s.upload(4000*test.pause, test.pause, test.polls)
				if n := s.counts[0].count("b.example", start); s.log.count("another server") > 0 || n < 1000 {
					t.Errorf("%d queries, server %v, log %q", n, s.way(0, 1).server, s.log.text)
				}
			})
		})
	}
}

// A server that was started again does not have the session, whatever the domain is. Then the answers get to the session, which ends. Only if it
// goes on after that through another pair, this one has another server.
func TestSameServerLost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServerLine(t, []string{"a.example", "b.example"}, &lineResolver{rtt: 100 * time.Millisecond})
		defer s.Close()
		s.set("a.example", ours(5))
		s.set("b.example", ours(5))
		s.packets(200 * time.Millisecond)
		s.una = 1
		s.packets(2 * time.Second)
		for _, name := range []string{"a.example", "b.example"} {
			s.set(name, theirs)
		}
		s.packets(2 * time.Second)
		if s.way(0, 0).server == otherServer || s.way(0, 1).server == otherServer || s.log.count("another server") > 0 {
			t.Errorf("%v, %v, log %q", s.way(0, 0).server, s.way(0, 1).server, s.log.text)
		}
		// The next session is at the new server, and both domains are used again.
		s.conv, s.una = 2, 0
		s.set("a.example", ours(5))
		s.set("b.example", ours(5))
		s.packets(200 * time.Millisecond)
		s.una = 1
		s.packets(2 * time.Second)
		if s.way(0, 0).server != ourServer || s.way(0, 1).server != ourServer {
			t.Errorf("the next session: %v, %v", s.way(0, 0).server, s.way(0, 1).server)
		}
		// Now only one of them moves, and comes back later.
		s.set("b.example", theirs)
		s.packets(time.Second)
		if s.way(0, 1).server != otherServer {
			t.Errorf("the one that has moved: %v", s.way(0, 1).server)
		}
		s.set("b.example", ours(5))
		s.packets(25 * time.Second)
		if s.way(0, 1).server != ourServer || s.log.count("leads to the server of the session again") != 1 {
			t.Errorf("after it has come back: %v, log %q", s.way(0, 1).server, s.log.text)
		}
		// A new session begins anew with it, also if it rests at that moment.
		s.set("b.example", theirs)
		s.packets(time.Second)
		s.set("b.example", ours(5))
		s.conv, s.una = 3, 0
		s.packets(200 * time.Millisecond)
		s.una = 1
		s.packets(500 * time.Millisecond)
		if s.way(0, 1).server != ourServer || s.way(0, 1).resting {
			t.Errorf("in the next session: %v, resting %v", s.way(0, 1).server, s.way(0, 1).resting)
		}
	})
}

// After Reset, the new connection knows what the last one has found out.
func TestSameServerAfterReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lineResolver{rtt: 100 * time.Millisecond}
		s := newServerLine(t, []string{"a.example", "b.example"}, r)
		s.Close()
		s.openWith(t, r.udp(addrA)) // one with Open is always a new one
		s.set("a.example", ours(5))
		s.set("b.example", ours(5))
		s.packets(200 * time.Millisecond)
		s.una = 1
		s.packets(2 * time.Second)
		old := s.manyConn
		defer old.Close()
		s.openWith(t, r.udp(addrA))
		defer s.Close()
		s.packet(false)
		if !slices.ContainsFunc(s.ways, func(w *way) bool { return w.domain.key == "b.example" && w.server == ourServer }) || s.home.key != "a.example" {
			t.Errorf("home is %v", s.home)
		}
	})
}

// Only the right domain is silent, and the client connects to the resolvers again and again. A domain with another server, which was left out before, still
// answers. It is asked again, but the session hears nothing of it, neither that it does not have the session nor an empty answer: with the right
// domain alone, it would wait as well. If the domain leads to the right server by now, a packet of the session shows it at once.
func TestSameServerVerdictGoesOn(t *testing.T) {
	for _, test := range []struct {
		what      string
		other     func(serverAsk) serverNews
		pollFirst bool // whether the first query of each connection is a poll
		isRight   bool // after the silence has begun
		how       string
	}{
		{"does not have the session", theirs, false, false, ""},
		{"says nothing", dumb, false, false, ""},
		{"does not have the session, a poll first", theirs, true, false, ""},
		{"says nothing, a poll first", dumb, true, false, ""},
		{"is right now", theirs, false, true, ""},
		{"does not have the session, Reset", theirs, false, false, "Reset"},
		{"says nothing, Reset", dumb, false, false, "Reset"},
		{"is right now, Reset", theirs, false, true, "Reset"},
		{"does not have the session, Open", theirs, false, false, "Open"},
		{"says nothing, Open", dumb, false, false, "Open"},
		{"is right now, Open", theirs, false, true, "Open"},
	} {
		t.Run(test.what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := &lineResolver{rtt: 30 * time.Millisecond}
				s := newServerLine(t, []string{"a.example", "b.example"}, r)
				s.Close()
				resolver := r.udp(addrA)
				if test.how == "Open" {
					resolver = r.resolver()
				}
				s.openWith(t, resolver)
				s.set("a.example", ours(5))
				s.set("b.example", theirs)
				s.packets(200 * time.Millisecond)
				s.una = 1
				s.packets(2 * time.Second)
				if w := s.way(0, 1); w.server != otherServer {
					t.Fatalf("before the silence: %v", w.server)
				}
				s.set("b.example", test.other)
				if test.isRight {
					s.set("b.example", ours(5))
				}
				s.counts[0].set("a.example", allLost)
				heard := func() (n int) {
					s.lineTunnel.mu.Lock()
					defer s.lineTunnel.mu.Unlock()
					for question := range s.answers {
						if strings.Contains(question, "\x01b\x07example") {
							n++
						}
					}
					return n
				}
				for i := range 4 {
					old := s.manyConn
					before, start := heard(), time.Now()
					if test.how == "Reset" {
						s.memory.forget()
					}
					s.openWith(t, resolver)
					old.retire()
					defer old.Close()
					s.packet(test.pollFirst)
					if test.pollFirst {
						sleepIdle(time.Second) // its answer comes before the first packet
					}
					for time.Since(start) < 10*time.Second {
						s.packets(500 * time.Millisecond)
						s.packet(true)
					}
					n, w, asked := heard()-before, s.way(0, 1), s.counts[0].count("b.example", start)
					if (n > 0) != test.isRight || (w.server == ourServer) != test.isRight || asked == 0 || !test.isRight && asked > 3*manyLooks { // while all others are silent, its rests are shorter
						t.Errorf("connection %d: the session has heard %d answers, server %v, %d queries", i, n, w.server, asked)
					}
				}
				s.Close()
				if n := s.log.count("leads to another server"); n != 1 {
					t.Errorf("%d warnings", n)
				}
			})
		})
	}
}

// The same with a pair that was not judged yet in this session: while another one has a proof, the session does not hear for some time that its server
// does not have the session. But if that one does not answer, or if the pair itself had a proof, the session has to hear it.
func TestSameServerWordWithoutProof(t *testing.T) {
	for _, test := range []struct {
		what          string
		bWasRight     bool
		back          time.Duration // when answers come through a again
		least, before time.Duration // when the session hears the first word, or zero for never
	}{
		{"the right one answers after 3 s", false, 3 * time.Second, 0, 0},
		{"the right one does not answer", false, time.Hour, wordTime, wordTime + time.Second},
		{"the server was started again, and a does not answer", true, time.Hour, 0, time.Second},
	} {
		t.Run(test.what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newServerLine(t, []string{"a.example", "b.example"}, &lineResolver{rtt: 30 * time.Millisecond})
				defer s.Close()
				s.set("a.example", ours(5))
				if test.bWasRight {
					s.set("b.example", ours(5))
				} else {
					s.counts[0].set("b.example", allLost)
				}
				s.packets(200 * time.Millisecond)
				s.una = 1
				s.packets(2 * time.Second)
				if w := s.way(0, 1); (w.server == ourServer) != test.bWasRight || w.server == otherServer {
					t.Fatalf("before the silence: %v", w.server)
				}
				var said time.Time // when the server of b has said it first
				s.set("b.example", func(a serverAsk) serverNews {
					if a.hasPacket && said.IsZero() {
						said = time.Now()
					}
					return theirs(a)
				})
				s.counts[0].set("b.example", nil)
				start := time.Now()
				s.counts[0].set("a.example", func([]time.Time) string {
					if time.Since(start) < test.back {
						return "lost"
					}
					return ""
				})
				passed := func() (n int) { // how many answers of b to packets of the session have got to it
					s.lineTunnel.mu.Lock()
					defer s.lineTunnel.mu.Unlock()
					for question := range s.answers {
						if strings.Contains(question, "data") && strings.Contains(question, "\x01b\x07example") {
							n++
						}
					}
					return n
				}
				sleepIdle(100 * time.Millisecond) // for those from before
				heard := time.Duration(-1)
				for before := passed(); time.Since(start) < 40*time.Second && heard < 0; {
					s.packets(50 * time.Millisecond)
					if passed() > before {
						heard = time.Since(said)
					}
				}
				switch server := s.way(0, 1).server; {
				case said.IsZero():
					t.Error("the domain was not asked")
				case test.before == 0 && (heard >= 0 || server != otherServer), test.before > 0 && (heard < test.least-50*time.Millisecond || heard > test.before): // the client counts from when it has asked
					t.Errorf("the session has heard it after %v, server %v", heard, server)
				}
			})
		})
	}
}

// In the last second of an attempt, no other handshake begins: it would be cut off before its first answer.
func TestSameServerNoLateMove(t *testing.T) {
	for _, test := range []struct {
		left  time.Duration
		moves int
	}{{time.Hour, 1}, {homeTime + 100*time.Millisecond, 1}, {homeTime - 100*time.Millisecond, 0}} {
		synctest.Test(t, func(t *testing.T) {
			s := newServerLine(t, []string{"a.example", "b.example"}, &lineResolver{rtt: 100 * time.Millisecond})
			defer s.Close()
			s.onAnother(func() { s.moved++ }, time.Now().Add(test.left))
			s.set("b.example", dumb)
			s.counts[0].set("a.example", allLost)
			for start := time.Now(); time.Since(start) < 2*time.Second && s.moved == 0; {
				s.packet(false)
				sleepIdle(10 * time.Millisecond)
			}
			if s.moved != test.moves {
				t.Errorf("with %v left: %d moves", test.left, s.moved)
			}
		})
	}
}

// SetDomains takes out the domain of a handshake. Its server can have the beginning of the session, so no other one gets a packet of it, and there is a
// new handshake at once. Without a handshake, the session goes on through the others.
func TestSameServerHomeTakenOut(t *testing.T) {
	for _, test := range []struct {
		what        string
		homeAnswers bool
		left        []string
		isSession   bool
	}{
		{"home answers", true, []string{"b.example", "c.example"}, false},
		{"home is silent", false, []string{"b.example", "c.example"}, false},
		{"one is left", true, []string{"c.example"}, false},
		{"in a session", true, []string{"b.example", "c.example"}, true},
	} {
		t.Run(test.what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := &lineResolver{rtt: 100 * time.Millisecond}
				s := newServerLine(t, []string{"a.example", "b.example", "c.example"}, r)
				s.Close()
				s.openWith(t, r.udp(addrA))
				defer s.Close()
				s.onAnother(func() { s.moved++ }, time.Now().Add(time.Hour))
				for _, name := range []string{"a.example", "b.example", "c.example"} {
					s.set(name, dumb)
				}
				if !test.homeAnswers {
					s.counts[0].set("a.example", allLost)
				}
				s.packet(false)
				sleepIdle(150 * time.Millisecond) // the others have answered
				if test.isSession {
					for _, name := range []string{"a.example", "b.example", "c.example"} {
						s.set(name, ours(5))
					}
					s.una = 1
					s.packets(time.Second)
				}
				for _, c := range s.memory.changeDomains(namesOf(t, test.left...)) {
					c.update()
				}
				if want := map[bool]int{false: 1, true: 0}[test.isSession]; s.moved != want {
					t.Errorf("given up %d times", s.moved)
				}
				if !test.isSession {
					if len(test.left) > 1 { // KCP can send the old one again before it is closed
						s.packet(false)
						sleepIdle(200 * time.Millisecond)
						for _, e := range s.entries {
							for _, w := range e.ways {
								for _, a := range slices.Concat(w.late, w.waiting) {
									if a.packet.conv != 0 {
										t.Errorf("%s has got a packet of the old handshake", w.domain.key)
									}
								}
							}
						}
					}
					s.conv++
				}
				start := time.Now()
				for _, name := range test.left {
					s.set(name, ours(5))
				}
				s.packets(200 * time.Millisecond)
				s.una = 1
				s.packets(time.Second)
				if !test.isSession && (s.home == nil || s.home.key != test.left[0]) { // in a session with proofs, nobody needs one
					t.Errorf("home is %v", s.home)
				}
				for _, name := range test.left {
					if n := s.counts[0].count(name, start); n < 20 {
						t.Errorf("%s has got %d queries", name, n)
					}
				}
			})
		})
	}
}

// SetDomains takes out the domain of a handshake that has just ended, before the next one of the same attempt begins: with little room for data, there
// is one for each size of the ClientID.
func TestSameServerHomeTakenOutBetween(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lineResolver{rtt: 100 * time.Millisecond}
		names := []string{"a.example", "b.example", "c.example"}
		s := newServerLine(t, names, r)
		s.Close()
		s.openWith(t, r.udp(addrA))
		defer s.Close()
		for _, name := range names {
			s.set(name, dumb)
		}
		s.packet(false)
		sleepIdle(150 * time.Millisecond)
		s.onAnother(nil, time.Now())
		for _, c := range s.memory.changeDomains(namesOf(t, names[1:]...)) {
			c.update()
		}
		s.onAnother(func() { s.moved++ }, time.Now().Add(time.Hour))
		s.packet(true)
		sleepIdle(time.Second)
		s.conv++
		s.packet(false)
		if s.home == nil || s.home.key != "b.example" || s.moved > 0 {
			t.Errorf("the next handshake goes through %v, given up %d times", s.home, s.moved)
		}
	})
}

// SetResolvers in a session: a resolver that stays keeps what is known about its domains. For a new one, or one that was taken out, everything is found
// out anew, and the domain with another server is left out there as well.
func TestSameServerSetResolvers(t *testing.T) {
	for _, test := range []struct {
		what  string
		steps [][]int // the lists, by the number of the resolver
		stays bool    // whether the first one is in all of them
	}{{"one more", [][]int{{0, 1}}, true}, {"another one", [][]int{{1}}, false}, {"taken out and back", [][]int{{1}, {1, 0}}, false}, {"the other order", [][]int{{0, 1}, {1, 0}}, true}} {
		t.Run(test.what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				both := []*lineResolver{{rtt: 100 * time.Millisecond}, {rtt: 100 * time.Millisecond}}
				s := newServerLine(t, []string{"a.example", "b.example"}, both...)
				s.Close()
				list := []Resolver{both[0].udp(addrA), both[1].udp(addrB)}
				s.openWith(t, list[0])
				defer s.Close()
				s.set("a.example", ours(5))
				s.set("b.example", theirs)
				s.packets(300 * time.Millisecond)
				s.una = 1
				s.packets(2 * time.Second)
				if a, b := s.way(0, 0).server, s.way(0, 1).server; a != ourServer || b != otherServer {
					t.Fatalf("at first: %v and %v", a, b)
				}
				for _, step := range test.steps {
					var next []Resolver
					for _, i := range step {
						next = append(next, list[i])
					}
					start := time.Now()
					conns, _ := s.memory.set(next)
					for _, c := range conns {
						c.update()
					}
					s.packets(3 * time.Second)
					if n := s.counts[0].count("b.example", start); test.stays && n > 0 {
						t.Errorf("list %v: %d queries for the domain that was left out at the resolver that stays", step, n)
					}
				}
				last := test.steps[len(test.steps)-1]
				if len(s.entries) != len(last) {
					t.Fatalf("%d resolvers", len(s.entries))
				}
				for _, e := range s.entries {
					if a, b := e.ways[0].server, e.ways[1].server; a != ourServer || b != otherServer {
						t.Errorf("%s: %v and %v", e.name, a, b)
					}
				}
			})
		})
	}
}

// The whole way of an old answer that comes again: a poll of the handshake overtakes the beginning of the session, its answer gets lost, and the client asks
// again through the other resolver when it is overdue. For a poll, that can take more than a second, as the server may hold it. The server repeats
// what it has said then. The domain is right, and stays in use.
func TestSameServerOldAnswerAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		both := []*lineResolver{{rtt: 50 * time.Millisecond}, {rtt: 60 * time.Millisecond}}
		s := newServerLine(t, []string{"a.example", "b.example"}, both...)
		defer s.Close()
		s.set("a.example", ours(5))
		old := make(map[string]bool) // the labels of the questions that b has got before it had the beginning
		ready := false
		s.set("b.example", func(a serverAsk) serverNews { // with s.mu
			if !ready {
				old[a.label] = true
			}
			if old[a.label] {
				return serverNews{sign: beginsSession}
			}
			return serverNews{sign: hasSession, una: 5}
		})
		c := s.manyConn
		s.packet(false)
		s.packet(true)
		c.mu.Lock()
		var asked *dnsQuery
		for _, w := range c.ways {
			for _, a := range w.waiting {
				if w.domain.key == "b.example" && a.packet.conv == 0 {
					asked = a.dnsQuery
				}
			}
		}
		if asked == nil {
			c.mu.Unlock()
			t.Fatal("the second domain has got no poll in the handshake")
		}
		begun := asked.asked[0].sent.Add(70 * time.Millisecond)
		c.mu.Unlock()
		time.Sleep(time.Until(begun))
		s.mu.Lock()
		ready = true
		s.mu.Unlock()
		s.una = 1
		s.packets(time.Second)
		c.mu.Lock()
		defer c.mu.Unlock()
		var b *way
		for _, w := range c.ways {
			if w.domain.key == "b.example" && w.server == ourServer {
				b = w
			}
		}
		if b == nil || c.begun.IsZero() {
			t.Fatalf("no proof for the second domain")
		}
		again := &ask{dnsQuery: asked, w: b, sent: time.Now()} // the copy, 1.2 s after the first one
		asked.asked = append(asked.asked, again)
		if c.isFromServer(again, serverNews{sign: beginsSession, acks: []uint32{3}}, time.Now().Add(60*time.Millisecond)) || b.server != ourServer {
			t.Errorf("after %v, the old answer counts: server %v", time.Since(asked.asked[0].sent), b.server)
		}
	})
}

// An attempt that ends because its time is over counts for the domain of the handshake, but only if another one works. Else the next attempt would
// begin with one that does not answer, and give it more time than there is.
func TestSameServerTimeOver(t *testing.T) {
	for _, test := range []struct {
		what         string
		aLost, bLost bool
		isOpened     bool
		want         int
	}{
		{"both answer", false, false, true, 1},
		{"only the other one answers", true, false, true, 1},
		{"only the one of the handshake answers", false, true, true, 0},
		{"none answers", true, true, true, 0},
		{"the server has answered the handshake", false, false, false, 0},
	} {
		t.Run(test.what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newServerLine(t, []string{"a.example", "b.example"}, &lineResolver{rtt: 100 * time.Millisecond})
				defer s.Close()
				s.set("a.example", ours(1)) // confirms the beginning, as a server with another key
				s.set("b.example", dumb)
				if test.aLost {
					s.counts[0].set("a.example", allLost)
				}
				if test.bLost {
					s.counts[0].set("b.example", allLost)
				}
				for range 20 { // too short for watchHandshake
					s.packet(false)
					s.packet(true)
					sleepIdle(10 * time.Millisecond)
				}
				if !test.isOpened {
					s.una = 1
					s.packet(false)
				}
				if s.moved > 0 || len(s.memory.inVain) > 0 {
					t.Fatalf("%d moves, %v", s.moved, s.memory.inVain)
				}
				s.timeOver()
				if n, other := s.memory.inVain["a.example"], s.memory.inVain["b.example"]; n != test.want || other > 0 {
					t.Errorf("counted: %v", s.memory.inVain)
				}
				// The next attempt has a new connection and another number.
				s.conv, s.una = s.conv+1, 0
				s.packet(false)
				if want := []string{"a.example", "b.example"}[test.want]; s.home.key != want {
					t.Errorf("the next one begins with %s", s.home.key)
				}
			})
		})
	}
}

// After Reset, a domain that was left out can lead to the right server. In an upload, only about one of ten of its answers has a packet of the session.
// The client asks it up to manyLooks times at once, not once after each rest.
func TestSameServerRightAfterReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		both := []string{"a.example", "b.example"}
		r := &lineResolver{rtt: 100 * time.Millisecond}
		s := newSegmentServer(t, r, both[:1], both[:1])
		s.Close()
		s.openWith(t, r.udp(addrA))
		s.other = theirs
		s.upload(5*time.Second, 10*time.Millisecond, false)
		if w := s.way(0, 1); w.server != otherServer {
			t.Fatalf("before: %v", w.server)
		}
		n := 0
		s.mu.Lock()
		s.other = func(serverAsk) serverNews { // with mu
			if n++; n%10 == 0 {
				return serverNews{sign: hasSession, una: s.una}
			}
			return serverNews{}
		}
		s.mu.Unlock()
		s.lead(both, both[:1])
		old := s.manyConn
		s.memory.forget()
		s.openWith(t, r.udp(addrA))
		defer s.Close()
		old.retire()
		defer old.Close()
		start := time.Now()
		for s.way(0, 1).server != ourServer && time.Since(start) < 20*time.Second {
			s.upload(10*time.Millisecond, 10*time.Millisecond, false)
		}
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("right again after %v and %d answers", took, n)
		}
		s.upload(2*time.Second, 10*time.Millisecond, false)
		if n := s.counts[0].count("b.example", time.Now().Add(-time.Second)); n < 20 {
			t.Errorf("%d queries in a second", n)
		}
	})
}

// A new session begins on a new connection to the resolvers, while the last one of the old session is still there, and its first query is a poll. Nothing
// of the old session counts for the new one.
func TestSameServerNewSessionAfterPoll(t *testing.T) {
	for _, pollFirst := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			r := &lineResolver{rtt: 100 * time.Millisecond}
			s := newServerLine(t, []string{"a.example", "b.example"}, r)
			s.Close()
			s.openWith(t, r.udp(addrA))
			s.set("a.example", ours(5))
			s.set("b.example", theirs)
			s.packets(200 * time.Millisecond)
			s.una = 1
			s.packets(2 * time.Second)
			if w := s.way(0, 1); w.server != otherServer {
				t.Fatalf("in the old session: %v", w.server)
			}
			// The new one is at the server of b, and a leads to another one now.
			old := s.manyConn
			s.openWith(t, r.udp(addrA))
			defer s.Close()
			old.retire()
			defer old.Close()
			s.set("a.example", theirs)
			s.set("b.example", ours(5))
			for range 3 {
				s.packet(pollFirst)
			}
			s.conv, s.una = s.conv+1, 0
			s.packet(false)
			for _, w := range s.ways {
				if w.server != unknownServer || w.resting {
					t.Errorf("at the beginning of the new session: %s %v, resting %v", w.domain.key, w.server, w.resting)
				}
			}
			s.home = s.ways[1].domain // as after a handshake through it
			s.packets(200 * time.Millisecond)
			s.una = 1
			s.packets(2 * time.Second)
			if a, b := s.way(0, 0).server, s.way(0, 1).server; a != otherServer || b != ourServer {
				t.Errorf("in the new session: %v and %v", a, b)
			}
			if n := s.log.count("leads to the server of the session again"); n > 0 {
				t.Errorf("%d messages that it is right again", n)
			}
		})
	}
}

// An answer can come twice, for example if the client has repeated a query through the same pair. The second one belongs to no query any more, but one
// of another server must not get to the session either.
func TestSameServerAnswerTwice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServerLine(t, []string{"a.example", "b.example"}, &lineResolver{rtt: 100 * time.Millisecond})
		defer s.Close()
		s.set("a.example", ours(5))
		s.set("b.example", theirs)
		s.packets(300 * time.Millisecond)
		s.una = 1
		s.packets(2 * time.Second)
		if a, b := s.way(0, 0).server, s.way(0, 1).server; a != ourServer || b != otherServer {
			t.Fatalf("at first: %v and %v", a, b)
		}
		for _, test := range []struct {
			domain     string
			noQuestion bool
			sign       serverSign
			isOpened   bool // whether this is during a handshake
			want       bool
		}{
			{"a.example", false, noSign, false, true},
			{"A.Example", false, noSign, false, true},
			{"b.example", false, noSign, false, false},
			{"B.Example", false, noSign, false, false},
			{"b.example", true, noSign, false, false},
			{"a.example", false, lostSession, false, false},
			{"b.example", false, lostSession, false, false},
			{"a.example", false, hasSession, false, true},
			{"b.example", false, hasSession, false, true}, // it can be right again
			{"a.example", false, beginsSession, false, false},
			{"a.example", false, beginsSession, true, true},
		} {
			labels := append(dns.Name{[]byte("twice"), []byte("x")}, namesOf(t, test.domain)[0]...)
			m := dns.Message{ID: 0x7777, Flags: 0x8400, Question: []dns.Question{{Name: labels, Type: dns.RRTypeTXT, Class: dns.ClassIN}}, Answer: []dns.RR{{Name: labels, Type: dns.RRTypeTXT, Class: dns.ClassIN, Data: []byte{0}}}}
			if test.noQuestion {
				m.Question = nil
			}
			p, err := m.WireFormat()
			if err != nil {
				t.Fatal(err)
			}
			news := func(*dns.Message) serverNews { return serverNews{sign: test.sign} }
			old := s.stats.path.news.Swap(&news)
			s.manyConn.mu.Lock()
			opened := s.opened
			if test.isOpened {
				s.opened = time.Now()
			}
			s.manyConn.mu.Unlock()
			if pass := s.received(s.entries[0], p, true); pass != test.want {
				t.Errorf("%+v: passed on: %v", test, pass)
			}
			s.manyConn.mu.Lock()
			s.opened = opened
			s.manyConn.mu.Unlock()
			s.stats.path.news.Store(old)
		}
		if a, b := s.way(0, 0).server, s.way(0, 1).server; a != ourServer || b != otherServer {
			t.Errorf("they count as evidence: %v and %v", a, b)
		}
	})
}

// Two domains lead to the same server with another key. It has the beginning of the session, so its answers through both of them show that. That does
// not make one of the two better for the next attempt.
func TestSameServerTwoWithOtherKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		names := []string{"a.example", "b.example", "c.example"}
		s := newServerLine(t, names, &lineResolver{rtt: 100 * time.Millisecond})
		defer s.Close()
		s.set("a.example", ours(1))
		s.set("b.example", ours(1))
		s.set("c.example", dumb)
		var homes []string
		for range names {
			for range 20 { // too short for watchHandshake
				s.packet(false)
				s.packet(true)
				sleepIdle(10 * time.Millisecond)
			}
			homes = append(homes, s.home.key)
			s.timeOver()
			s.conv, s.una = s.conv+1, 0
		}
		if !slices.Equal(homes, names) {
			t.Errorf("the attempts go through %v", homes)
		}
	})
}
