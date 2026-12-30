package main

import (
	"encoding/binary"
	"hash/maphash"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/jellydator/ttlcache/v3"
	"github.com/net2share/vaydns/dns"
)

const (
	// When a resolver has not asked for the whole name after this time, it has
	// given up.
	followTime = 1500 * time.Millisecond

	// How long to remember whole names. Unbound may ask for a short name again
	// after the whole one, and then not for the whole one.
	wholeTime = 5 * time.Second

	// A resolver is strict when it has given up so many names more than it has
	// asked for in whole. A new one starts with one, so that the first client need
	// not wait long.
	strictAfter = 3

	// How long a resolver counts as strict until the next check, at first and at
	// most. It may have looked like one because of lost packets. A check costs a
	// strict resolver a query or a few.
	firstCheck = 10 * time.Second
	maxCheck   = 10 * time.Minute

	// If a resolver asks for no short name for so long after one that did not
	// exist, it has not given up, but the network has failed.
	outageTime = 300 * time.Millisecond

	// For how long after a name of more than two labels a resolver may ask for others.
	longTime = 10 * time.Minute

	// After how many checks in a row with a name of at most two labels a resolver no
	// longer counts as strict.
	shortChecks = 5

	// How many names and resolvers to remember at most.
	maxNames      = 1 << 15
	maxMinimisers = 1 << 14
)

// shortNames decides whether short names exist: names in the tunnel domain that
// are not from a client. Resolvers that minimise names (RFC 9156) ask for the last
// labels of a client's name first, often with another type.
//
// Most resolvers ask for the whole name at once when a short one does not exist.
// This is the fastest way, so that is the usual answer. But BIND with
// "qname-minimization strict" then gives up, because nothing can exist below such a
// name (RFC 8020), or goes one label further each time the client repeats its query.
// For it, short names exist without data. Then it goes on label by label at once.
//
// Clients use names of at most two labels, unless their -max-qname-len is above 101, as
// with -dnstt-compat. Then every resolver asks for the whole name after the short one, and
// both answers are equally fast. So until a resolver asks for a longer name, short names
// exist, and nothing is learned from them.
//
// This is only for queries as strict BIND sends them, with type NS. Unbound and
// PowerDNS ask with type A, and get several times slower when short names exist.
// Strict Unbound is too slow for a tunnel in both cases.
//
// Large resolvers have many addresses, and may ask for the whole name from another
// one. So it does not matter who does. Resolvers count as the same if they are in the
// same network, as with DNS over TCP.
type shortNames struct {
	mu         sync.Mutex
	seed       maphash.Seed
	denied     nameTable // those that did not exist a moment ago
	whole      nameTable // names of clients, and the short ones for them
	minimisers *ttlcache.Cache[netip.Prefix, *minimiser]
}

// minimiser is a resolver that asks for short names, or several of them.
type minimiser struct {
	strict  bool
	since   time.Time     // when that was found out; older names say nothing new
	givenUp int           // how many names more than it asked for in whole
	pause   time.Duration // between the last two checks
	next    time.Time     // when to check whether it is still strict
	asked   time.Time     // when its last query arrived
	counted time.Time     // when givenUp last grew
	short   int           // how many checks in a row had a name of at most two labels
	long    time.Time     // when there was last a name of more than two labels
}

func newShortNames() *shortNames {
	return &shortNames{
		seed:   maphash.MakeSeed(),
		denied: nameTable{names: make(map[uint64]*nameEntry)},
		whole:  nameTable{names: make(map[uint64]*nameEntry)},
		minimisers: ttlcache.New(ttlcache.WithTTL[netip.Prefix, *minimiser](time.Hour),
			ttlcache.WithCapacity[netip.Prefix, *minimiser](maxMinimisers)),
	}
}

// exists returns whether to tell the resolver at addr, which has sent a query of
// type qtype, that a short name exists. prefix is the name without the tunnel domain.
func (s *shortNames) exists(domain *tunnelDomain, prefix dns.Name, qtype uint16, addr net.Addr, now time.Time) bool {
	if qtype != dns.RRTypeNS {
		return false
	}
	if len(prefix) == 0 {
		// The tunnel domain itself. Strict BIND asks for it, and others do if it is
		// below the name with the NS record.
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeOld(now)
	var m *minimiser
	network := networkOf(addr)
	if item := s.minimisers.Get(network); item != nil {
		m = item.Value()
	} else {
		m = &minimiser{givenUp: 1}
		s.minimisers.Set(network, m, ttlcache.DefaultTTL)
	}
	m.asked = now
	if len(prefix) > 1 { // the whole name has at least one label more
		m.long = now
	}
	if now.Sub(m.long) > longTime {
		return true
	}
	keys := s.keys(domain, prefix)
	if n := s.denied.names[keys[0]]; n != nil && !n.isOld() {
		return false // the same answer as before
	}
	if s.whole.names[keys[0]] != nil {
		return m.strict // too late to learn from it
	}
	if m.strict {
		for _, k := range keys[1:] {
			if n := s.denied.names[k]; n != nil && !n.isOld() {
				n.from.isStrict(now) // it goes on label by label
			}
		}
		if now.Before(m.next) {
			return true
		}
		m.next = now.Add(2 * followTime) // check with one name at a time
	}
	s.denied.add(&nameEntry{keys[0], now, m})
	return false
}

// isWhole records a query with the name of a client, which the resolver at addr has
// sent. prefix is the name without the tunnel domain.
func (s *shortNames) isWhole(domain *tunnelDomain, prefix dns.Name, addr net.Addr, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeOld(now)
	if item := s.minimisers.Get(networkOf(addr)); item != nil {
		item.Value().asked = now
		if len(prefix) > 2 {
			item.Value().long = now
		}
	}
	var last *nameEntry // the longest one, which the resolver has asked for last
	skipped, others := 0, false
	for i, k := range s.keys(domain, prefix) { // Unbound asks for the whole name with another type, too
		s.whole.add(&nameEntry{key: k, time: now})
		n := s.denied.names[k]
		if n == nil {
			continue
		}
		delete(s.denied.names, k)
		switch {
		case n.isOld():
		case last == nil:
			last, skipped = n, i-1
		default:
			others = true
		}
	}
	switch {
	case last == nil:
	case skipped > 0:
		// No strict resolver does that.
		*last.from = minimiser{since: now, asked: now, long: now}
	case !others && len(prefix) <= 2:
		// This says little: BIND 9.20 goes on after two labels, even if it is strict.
		// But if there are only such names, it is not slow.
		m := last.from
		m.short++
		switch {
		case !m.strict:
			if m.pause == 0 { // it has not been strict since the last proof
				m.givenUp = max(m.givenUp-1, 0)
			}
		case m.short < shortChecks:
			m.next = now // check with the next name
		default:
			m.strict, m.since, m.givenUp = false, now, strictAfter-1 // the next one given up is enough
			m.pause = firstCheck                                     // so that a mistake does not last long
		}
	}
}

// removeOld forgets old names, and learns from those that no whole name has followed.
func (s *shortNames) removeOld(now time.Time) {
	for s.whole.removeOld(now, wholeTime) != nil {
	}
	for {
		n := s.denied.removeOld(now, followTime)
		if n == nil {
			return
		}
		if n.isOld() || n.from.asked.Sub(n.time) < outageTime {
			continue
		}
		if !n.from.since.IsZero() && n.time.Before(n.from.counted) {
			continue // a normal resolver loses several names at once in a short outage
		}
		n.from.counted = now
		if n.from.givenUp++; n.from.strict || n.from.givenUp >= strictAfter {
			n.from.isStrict(now)
		}
	}
}

// isStrict records that a resolver is strict, for the first time or again.
func (m *minimiser) isStrict(now time.Time) {
	if !m.strict && now.Sub(m.since) > max(m.pause, time.Minute) {
		m.pause = 0 // it was normal for some time
	}
	m.pause = min(max(2*m.pause, firstCheck), maxCheck)
	m.strict, m.since, m.next, m.short = true, now, now.Add(m.pause), 0
}

// keys returns a hash for each short name of prefix, from the whole one to the last
// label. Some resolvers change the case.
func (s *shortNames) keys(domain *tunnelDomain, prefix dns.Name) []uint64 {
	keys := make([]uint64, len(prefix))
	k := maphash.Comparable(s.seed, domain)
	buf := make([]byte, 0, 8+63)
	for i := len(prefix) - 1; i >= 0; i-- {
		buf = append(binary.NativeEndian.AppendUint64(buf[:0], k), prefix[i]...)
		for j, c := range buf[8:] {
			if 'A' <= c && c <= 'Z' {
				buf[8+j] = c + 'a' - 'A'
			}
		}
		k = maphash.Bytes(s.seed, buf)
		keys[i] = k
	}
	return keys
}

// nameTable is a set of recent names.
type nameTable struct {
	names map[uint64]*nameEntry
	queue []*nameEntry // the oldest one first
}

type nameEntry struct {
	key  uint64
	time time.Time
	from *minimiser // who asked for a short name
}

// isOld returns whether a name is from the time before the last finding.
func (n *nameEntry) isOld() bool {
	return n.time.Before(n.from.since)
}

func (t *nameTable) add(n *nameEntry) {
	if len(t.queue) >= maxNames {
		t.removeOldest()
	}
	t.names[n.key] = n
	t.queue = append(t.queue, n)
}

// removeOld removes and returns a name that is older than age, or returns nil if
// there is none.
func (t *nameTable) removeOld(now time.Time, age time.Duration) *nameEntry {
	for len(t.queue) > 0 && now.Sub(t.queue[0].time) > age {
		if n := t.removeOldest(); n != nil {
			return n
		}
	}
	return nil
}

// removeOldest returns nil if that name had been removed or replaced already.
func (t *nameTable) removeOldest() *nameEntry {
	n := t.queue[0]
	t.queue[0] = nil
	t.queue = t.queue[1:]
	if t.names[n.key] != n {
		return nil
	}
	delete(t.names, n.key)
	return n
}
