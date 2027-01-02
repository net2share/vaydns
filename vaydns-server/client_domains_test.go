package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// The rules of a client with several domains are tested in client/domains_test.go, in simulated time. Here, it has a real server.

// newServerFor is like newServer, but for these domains.
func newServerFor(t *testing.T, serve func(net.Conn), names ...string) (addr, pubkey string) {
	t.Helper()
	d, err := newDomains(mustParseNames(t, names...))
	if err != nil {
		t.Fatal(err)
	}
	privkey, pubkey := newKey(t)
	return newServerWith(t, privkey, d, serve), pubkey
}

// newServerWith is the same with this key, and for a list that the test can change.
func newServerWith(t *testing.T, privkey []byte, d *domains, serve func(net.Conn)) (addr string) {
	t.Helper()
	return newServerOfSize(t, privkey, d, 0, serve)
}

// newServerOfSize is the same for a server that accepts only ClientIDs of this size, if it is not 0.
func newServerOfSize(t *testing.T, privkey []byte, d *domains, size int, serve func(net.Conn)) (addr string) {
	t.Helper()
	upstream, upstreamAddr := listenUpstream(t)
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				serve(conn)
			}()
		}
	}()
	dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	goRun(t, dnsConn, func() {
		run(privkey, d, upstreamAddr, dnsConn, nil, nil, defaultIdleTimeout, defaultKeepAlive, 100, 100, turbotunnel.QueueOverflowDrop, turbotunnel.WireConfig{ClientIDSize: size})
	})
	return dnsConn.LocalAddr().String()
}

// domainResolver is a resolver 20 ms away that counts the queries for each domain, and can block some of them.
type domainResolver struct {
	addr    string
	mu      sync.Mutex
	asked   map[string]int
	blocked map[string]bool
	loses   bool // whether all answers get lost
}

func newDomainResolver(t *testing.T, server string, names ...string) *domainResolver {
	t.Helper()
	r := &domainResolver{asked: make(map[string]int), blocked: make(map[string]bool)}
	domains := mustParseNames(t, names...)
	r.addr = newRelayBothWays(t, func() string { return server }, func(p []byte) []byte {
		m, err := dns.MessageFromWireFormat(bytes.Clone(p))
		if err != nil || len(m.Question) == 0 {
			return p
		}
		for i, domain := range domains {
			if _, ok := m.Question[0].Name.TrimSuffix(domain); !ok {
				continue
			}
			r.mu.Lock()
			r.asked[names[i]]++
			blocked := r.blocked[names[i]]
			r.mu.Unlock()
			if blocked {
				return nil
			}
		}
		time.Sleep(20 * time.Millisecond)
		return p
	}, func(p []byte) []byte {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.loses {
			return nil
		}
		return p
	})
	return r
}

func (r *domainResolver) lose(on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.loses = on
}

func (r *domainResolver) block(name string, on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.blocked[name] = on
}

// counts returns how many queries there were for each domain since the last call.
func (r *domainResolver) counts() map[string]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	asked := r.asked
	r.asked = make(map[string]int)
	return asked
}

func newDomainsClient(t *testing.T, pubkey string, resolver client.Resolver, names ...string) *client.Tunnel {
	t.Helper()
	tunnel := &client.Tunnel{Resolver: resolver, TunnelServer: client.TunnelServer{Domains: mustParseNames(t, names...), PubKey: pubkey}}
	t.Cleanup(func() { tunnel.Close() })
	return tunnel
}

// exchange sends size random bytes to an echo server, and compares what comes back.
func exchange(t *testing.T, conn net.Conn, size int) {
	t.Helper()
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(rand.Uint32())
	}
	conn.SetDeadline(time.Now().Add(60 * time.Second))
	go conn.Write(data)
	got := make([]byte, size)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Error("other data")
	}
}

func echoAll(conn net.Conn) { io.Copy(conn, conn) }

// One session goes through all domains at the same time, with every record type, also with domains of different lengths.
func TestSeveralDomains(t *testing.T) {
	serveAllTypes(t)
	names := []string{"t.example.com", "a-longer-name.example.org", "u.example"}
	server, pubkey := newServerFor(t, echoAll, names...)
	for _, recordType := range []string{"txt", "null", "cname", "a", "aaaa", "mx", "ns", "srv", "caa", "private", "https", "ptr"} {
		t.Run(recordType, func(t *testing.T) {
			resolver := newDomainResolver(t, server, names...)
			tunnel := newDomainsClient(t, pubkey, client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: resolver.addr}, names...)
			tunnel.TunnelServer.RecordType = recordType
			conn := dialWith(t, tunnel)
			exchange(t, conn, 1000)
			resolver.counts()
			exchange(t, conn, 20_000)
			counts, all := resolver.counts(), 0
			for _, n := range counts {
				all += n
			}
			for _, name := range names {
				if n := counts[name]; n < all/30 { // a tenth of its fair share: the client may prefer others, above all on a slow computer
					t.Errorf("only %d of %d queries are for %s", n, all, name)
				}
			}
			waitAllInUse(t, tunnel, conn, len(names))
			for i, s := range tunnel.ResolverStatus() {
				if s.Domain.String() != names[i] {
					t.Errorf("entry %d is about %s", i, s.Domain)
				}
			}
		})
	}
}

// waitAllInUse waits until ResolverStatus says that all of its n entries are in use. The first word about one comes after a few queries, and
// stays for at least five seconds. If the machine was busy just then, it can be that the others are much better.
func waitAllInUse(t *testing.T, tunnel *client.Tunnel, conn net.Conn, n int) {
	t.Helper()
	waitFor(t, "all domains in use", func() bool {
		exchange(t, conn, 1000)
		status := tunnel.ResolverStatus()
		if len(status) != n {
			t.Fatalf("%d entries in ResolverStatus", len(status))
		}
		return !slices.ContainsFunc(status, func(s client.ResolverStatus) bool { return s.State != client.ResolverInUse })
	})
}

// When a domain is blocked, open connections go on through the others, and it is used again after the block.
func TestDomainBlockedLater(t *testing.T) {
	t.Parallel() // it waits most of the time
	names := []string{"t.example.com", "t.example.org"}
	server, pubkey := newServerFor(t, echoAll, names...)
	resolver := newDomainResolver(t, server, names...)
	tunnel := newDomainsClient(t, pubkey, client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: resolver.addr}, names...)
	sessions := make(chan client.State, 100)
	tunnel.OnState = func(state client.State, _ error) { sessions <- state }
	conn := dialWith(t, tunnel)
	exchange(t, conn, 5000)
	states := func(want ...client.ResolverState) func() bool {
		return func() bool {
			exchange(t, conn, 100)
			for i, s := range tunnel.ResolverStatus() {
				if s.State != want[i] {
					return false
				}
			}
			return true
		}
	}
	for _, blocked := range []int{0, 1} {
		resolver.block(names[blocked], true)
		for range 5 {
			exchange(t, conn, 5000)
		}
		want := []client.ResolverState{client.ResolverInUse, client.ResolverInUse}
		want[blocked] = client.ResolverResting
		waitFor(t, "the rest of the blocked domain", states(want...))
		resolver.block(names[blocked], false)
		waitFor(t, "the domain in use after the block", states(client.ResolverInUse, client.ResolverInUse))
	}
	if len(sessions) != 1 {
		t.Errorf("%d changes of the state", len(sessions))
	}
}

// A server that has only one of the domains works through that one.
func TestDomainsServerHasOne(t *testing.T) {
	names := []string{"t.example.com", "t.example.org", "t.example.net"}
	server, pubkey := newServerFor(t, echoAll, names[1])
	resolver := newDomainResolver(t, server, names...)
	tunnel := newDomainsClient(t, pubkey, client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: resolver.addr}, names...)
	conn := dialWith(t, tunnel)
	exchange(t, conn, 5000)
	resolver.counts()
	for range 5 {
		exchange(t, conn, 5000)
	}
	if counts := resolver.counts(); counts[names[0]]+counts[names[2]] > counts[names[1]]/10 {
		t.Errorf("queries: %v", counts)
	}
}

// The first answer can come for any of the domains.
func TestDomainsOnlyLastWorks(t *testing.T) {
	names := []string{"t.example.com", "t.example.org", "t.example.net"}
	server, pubkey := newServerFor(t, echoAll, names...)
	resolver := newDomainResolver(t, server, names...)
	resolver.block(names[0], true)
	resolver.block(names[1], true)
	tunnel := newDomainsClient(t, pubkey, client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: resolver.addr}, names...)
	start := time.Now()
	exchange(t, dialWith(t, tunnel), 100)
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("took %v", took)
	}
}

// SetDomains during a session. Open connections go on, and a domain that is not in the list any more gets nothing from then on, also if it was the
// only one, in the field Addr.
func TestSetDomains(t *testing.T) {
	names := []string{"t.example.com", "t.example.org", "t.example.net"}
	server, pubkey := newServerFor(t, echoAll, names...)
	for _, first := range []string{"Addr", "Domains"} {
		t.Run(first, func(t *testing.T) {
			resolver := newDomainResolver(t, server, names...)
			tunnel := newDomainsClient(t, pubkey, client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: resolver.addr}, names[0])
			if first == "Addr" {
				tunnel.TunnelServer.Addr, tunnel.TunnelServer.Domains = tunnel.TunnelServer.Domains[0], nil
			}
			states := make(chan client.State, 100)
			tunnel.OnState = func(state client.State, _ error) { states <- state }
			conn := dialWith(t, tunnel)
			exchange(t, conn, 1000)
			for _, list := range [][]int{{0, 1}, {1}, {1, 2}, {0}, {2, 0, 1}} {
				var domains []string
				for _, i := range list {
					domains = append(domains, names[i])
				}
				if err := tunnel.SetDomains(mustParseNames(t, domains...)); err != nil {
					t.Fatal(err)
				}
				time.Sleep(200 * time.Millisecond) // what was on its way out already
				resolver.counts()
				for range 5 {
					exchange(t, conn, 5000)
				}
				counts, all := resolver.counts(), 0
				for _, n := range counts {
					all += n
				}
				for i, name := range names {
					if n, used := counts[name], slices.Contains(list, i); used && n < all/len(list)/10 || !used && n > 0 { // used, not with its fair share
						t.Errorf("%v: %d of %d queries for %s", list, n, all, name)
					}
				}
				var status []string
				for _, s := range tunnel.ResolverStatus() {
					status = append(status, s.Domain.String())
				}
				if !slices.Equal(status, domains) {
					t.Errorf("%v: ResolverStatus is about %v", list, status)
				}
				later := dialWith(t, tunnel)
				if addr := later.RemoteAddr().String(); !strings.Contains(addr, domains[0]) {
					t.Errorf("%v: a new connection is to %s", list, addr)
				}
				later.Close()
			}
			if len(states) != 1 {
				t.Errorf("%d changes of the state", len(states))
			}
		})
	}
}

// For a longer domain, the tunnel connects again by itself, also if nobody calls Dial, and OnState says why. After that, both domains are used.
func TestSetLongerDomain(t *testing.T) {
	names := []string{"t.example.com", "a-longer-name.example.org"}
	server, pubkey := newServerFor(t, echoAll, names...)
	for _, first := range []string{"Addr", "Domains"} {
		t.Run(first, func(t *testing.T) {
			resolver := newDomainResolver(t, server, names...)
			tunnel := newDomainsClient(t, pubkey, client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: resolver.addr}, names[0])
			if first == "Addr" {
				tunnel.TunnelServer.Addr, tunnel.TunnelServer.Domains = tunnel.TunnelServer.Domains[0], nil
			}
			type change struct {
				state client.State
				err   error
			}
			states := make(chan change, 100)
			next := func() (c change) {
				t.Helper()
				select {
				case c = <-states:
				case <-time.After(20 * time.Second):
					t.Fatal("the state does not change")
				}
				return c
			}
			tunnel.OnState = func(state client.State, err error) { states <- change{state, err} }
			old := dialWith(t, tunnel)
			exchange(t, old, 1000)
			next()
			time.Sleep(time.Second) // a session that has just begun does not end at once
			start := time.Now()
			if err := tunnel.SetDomains(mustParseNames(t, names...)); err != nil {
				t.Fatal(err)
			}
			if c := next(); c.state != client.StateDisconnected || !strings.Contains(c.err.Error(), "longer domain") {
				t.Errorf("first %+v", c)
			}
			if c := next(); c.state != client.StateConnected {
				t.Errorf("then %+v", c)
			}
			if took := time.Since(start); took > 2*time.Second {
				t.Errorf("took %v", took)
			}
			if _, err := old.Read(make([]byte, 1)); err == nil {
				t.Error("the old connection goes on")
			}
			conn := dialWith(t, tunnel)
			exchange(t, conn, 1000)
			resolver.counts()
			for range 5 {
				exchange(t, conn, 5000)
			}
			if counts := resolver.counts(); counts[names[0]] < 100 || counts[names[1]] < 100 {
				t.Errorf("queries: %v", counts)
			}
			// The session now has room for both, so a change among them does not end it.
			for _, list := range [][]string{names[:1], names[1:], names} {
				if err := tunnel.SetDomains(mustParseNames(t, list...)); err != nil {
					t.Fatal(err)
				}
				exchange(t, conn, 1000)
			}
			// One that is not in the list any more gets nothing, also over the new connection after Reset.
			if err := tunnel.SetDomains(mustParseNames(t, names[0])); err != nil {
				t.Fatal(err)
			}
			tunnel.Reset()
			exchange(t, conn, 1000)
			time.Sleep(time.Second)
			resolver.counts()
			exchange(t, conn, 10_000)
			if counts := resolver.counts(); counts[names[0]] < 100 || counts[names[1]] > 0 {
				t.Errorf("queries after Reset: %v", counts)
			}
			if len(states) > 0 {
				t.Errorf("later %+v", <-states)
			}
		})
	}
}

// Without a session, the tunnel connects with the new list at once: during the pause after a failure, and during an attempt.
func TestSetDomainsWithoutSession(t *testing.T) {
	names := []string{"t.example.com", "a-longer-name.example.org", "u.example"}
	server, pubkey := newServerFor(t, echoAll, names...)
	for _, next := range names[1:] {
		for _, when := range []string{"pause", "attempt"} {
			t.Run(when+", then "+next, func(t *testing.T) {
				t.Parallel()
				resolver := newDomainResolver(t, server, names...)
				resolver.block(names[0], true)
				tunnel := newDomainsClient(t, pubkey, client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: resolver.addr}, names[0])
				states := make(chan client.State, 100)
				tunnel.OnState = func(state client.State, _ error) { states <- state }
				if when == "pause" {
					tunnel.HandshakeTimeout = time.Second
				}
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				go tunnel.Serve(t.Context(), ln)
				if when == "pause" {
					for range 4 { // after that, it is 8 seconds
						<-states
					}
				} else {
					time.Sleep(500 * time.Millisecond)
				}
				start := time.Now()
				if err := tunnel.SetDomains(mustParseNames(t, next)); err != nil {
					t.Fatal(err)
				}
				for state := range states {
					if state == client.StateConnected {
						break
					}
				}
				if took := time.Since(start); took > 4*time.Second {
					t.Errorf("took %v", took)
				}
			})
		}
	}
}

// Changes of both lists, Reset and traffic at the same time.
func TestSetDomainsAtAnyMoment(t *testing.T) {
	names := []string{"t.example.com", "t.example.org", "t.example.net", "a-longer-name.example.org"}
	server, pubkey := newServerFor(t, echoAll, names...)
	resolver := newDomainResolver(t, server, names...)
	r := client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: resolver.addr}
	shared := r
	shared.UDPSharedSocket = true
	tunnel := newDomainsClient(t, pubkey, r, names[0])
	tunnel.OnState = func(client.State, error) { tunnel.ResolverStatus() }
	var wg sync.WaitGroup
	end := time.Now().Add(5 * time.Second)
	repeat := func(pause time.Duration, f func()) {
		wg.Go(func() {
			for time.Now().Before(end) {
				f()
				time.Sleep(rand.N(pause))
			}
		})
	}
	repeat(30*time.Millisecond, func() {
		list := mustParseNames(t, names...)
		rand.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
		if err := tunnel.SetDomains(list[:1+rand.IntN(len(list))]); err != nil {
			t.Error(err)
		}
	})
	repeat(100*time.Millisecond, func() {
		if err := tunnel.SetResolvers([][]client.Resolver{{r}, {shared}, {r, shared}}[rand.IntN(3)]); err != nil {
			t.Error(err)
		}
	})
	repeat(500*time.Millisecond, tunnel.Reset)
	repeat(10*time.Millisecond, func() { tunnel.ResolverStatus() })
	for range 3 {
		repeat(50*time.Millisecond, func() {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			if conn, err := tunnel.Dial(ctx); err == nil {
				conn.SetDeadline(time.Now().Add(time.Second))
				conn.Write(make([]byte, 500))
				conn.Read(make([]byte, 500))
				conn.Close()
			}
		})
	}
	wg.Wait()
	start := time.Now()
	exchange(t, dialWith(t, tunnel), 5000)
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("after all changes, the tunnel needed %v", took)
	}
}

// The server cuts its packets for the longest domain that it has. If it gets a longer one later, those that are cut already fit only into
// answers for a shorter one. They wait for such a query, and when the client does not use the short domain any more, they never arrive. That
// must not stop the tunnel for good.
func TestPacketsForShorterDomain(t *testing.T) {
	setRecordType(t, "cname")
	const short, long = "t.example.com", "a-domain-with-a-long-name.example.com"
	for _, test := range []struct {
		what string
		keep bool // whether the client goes on with the short domain
	}{{"both domains", true}, {"only the long domain", false}} {
		t.Run(test.what, func(t *testing.T) {
			t.Parallel()
			d, err := newDomains(mustParseNames(t, short))
			if err != nil {
				t.Fatal(err)
			}
			// A download without an end.
			privkey, pubkey := newKey(t)
			server := newServerWith(t, privkey, d, func(conn net.Conn) {
				for block := make([]byte, 1000); ; {
					if _, err := conn.Write(block); err != nil {
						return
					}
				}
			})
			resolver := newDomainResolver(t, server, short, long)
			tunnel := newDomainsClient(t, pubkey, client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: resolver.addr}, short, long)
			tunnel.TunnelServer.RecordType = "cname"
			conn := dialWith(t, tunnel)
			read := func(conn net.Conn, size int) error {
				conn.SetDeadline(time.Now().Add(50 * time.Second))
				conn.Write([]byte("x"))
				_, err := io.CopyN(io.Discard, conn, int64(size))
				return err
			}
			if err := read(conn, 20_000); err != nil {
				t.Fatal(err)
			}
			list, err := newDomainList(mustParseNames(t, short, long), d.current.Load())
			if err != nil {
				t.Fatal(err)
			}
			// Packets that are on their way get lost, so they have to come again after the change.
			resolver.lose(true)
			time.Sleep(300 * time.Millisecond)
			d.current.Store(list)
			if !test.keep {
				if err := tunnel.SetDomains(mustParseNames(t, long)); err != nil {
					t.Fatal(err)
				}
			}
			resolver.lose(false)
			start := time.Now()
			err = read(conn, 100_000)
			t.Logf("the open connection: %v after %v", err, time.Since(start))
			if test.keep && err != nil {
				t.Errorf("the open connection: %v", err)
			}
			if err := read(dialWith(t, tunnel), 20_000); err != nil {
				t.Errorf("a new connection: %v", err)
			}
			if took := time.Since(start); took > 40*time.Second { // normally 15, when the silence of the server ends the session
				t.Errorf("took %v", took)
			}
		})
	}
}

// logText is what has been logged.
type logText struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (l *logText) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

func (l *logText) count(part string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.text.String(), part)
}

// domainRouter is a resolver that leads each domain to a server of its own, which can change.
type domainRouter struct {
	addr    string
	mu      sync.Mutex
	servers map[string]string // by the domain; "" for silence
	asked   map[string]int
	sizes   map[int]int                // how many queries had a ClientID of this size
	slow    map[string]time.Duration   // how much longer the queries for a domain take to the server
	late    map[string]time.Duration   // the same for its answers
	convs   map[string]map[uint32]bool // the KCP conversations of each ClientID
	rcodes  map[string]uint16          // errors that come at once for a domain, without a question to the server
	hasData map[string]bool            // whether a packet of a session has come for a domain
	inTurn  bool                       // whether the queries for a domain wait until that is so for another one
}

func newDomainRouter(t *testing.T, names ...string) *domainRouter {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &domainRouter{addr: conn.LocalAddr().String(), servers: make(map[string]string), asked: make(map[string]int), sizes: make(map[int]int), slow: make(map[string]time.Duration), late: make(map[string]time.Duration), convs: make(map[string]map[uint32]bool), rcodes: make(map[string]uint16), hasData: make(map[string]bool)}
	domains := mustParseNames(t, names...)
	var wg sync.WaitGroup
	t.Cleanup(func() { conn.Close(); wg.Wait() })
	wg.Go(func() {
		for {
			query := make([]byte, 4096)
			n, from, err := conn.ReadFrom(query)
			if err != nil {
				return
			}
			m, err := dns.MessageFromWireFormat(bytes.Clone(query[:n]))
			if err != nil || len(m.Question) == 0 {
				continue
			}
			i := slices.IndexFunc(domains, func(d dns.Name) bool { _, ok := m.Question[0].Name.TrimSuffix(d); return ok })
			if i < 0 {
				continue
			}
			_, payload := responseFor(&m, domains[i])
			r.mu.Lock()
			for _, size := range []int{turbotunnel.DefaultClientIDSize, oldIDSize} {
				if fitsIDSize(payload, size) {
					r.sizes[size]++
					if packet := payload[size:]; hasPacketAt(payload, size) {
						if packet[0] == 0 { // a filler
							packet = packet[1:]
						}
						r.hasData[names[i]] = true
						id := string(payload[:size])
						if r.convs[id] == nil {
							r.convs[id] = make(map[uint32]bool)
						}
						r.convs[id][binary.LittleEndian.Uint32(packet[1:])] = true
					}
					break
				}
			}
			r.asked[names[i]]++
			server, slow, late := r.servers[names[i]], r.slow[names[i]], r.late[names[i]]
			rcode := r.rcodes[names[i]]
			r.mu.Unlock()
			if rcode != 0 {
				answer := bytes.Clone(query[:n])
				answer[2], answer[3] = answer[2]|0x80, answer[3]&0xf0|byte(rcode)
				conn.WriteTo(answer, from)
				continue
			}
			if server == "" {
				continue
			}
			wg.Go(func() {
				out, err := net.Dial("udp", server)
				if err != nil {
					return
				}
				defer out.Close()
				defer context.AfterFunc(t.Context(), func() { out.Close() })()
				for !r.isTurn(names[i]) && t.Context().Err() == nil {
					time.Sleep(time.Millisecond)
				}
				time.Sleep(20*time.Millisecond + slow)
				out.Write(query[:n])
				out.SetReadDeadline(time.Now().Add(5 * time.Second))
				answer := make([]byte, 4096)
				if n, err := out.Read(answer); err == nil && isAnswerTo(answer[:n], query[:n]) {
					time.Sleep(late)
					conn.WriteTo(answer[:n], from)
				}
			})
		}
	})
	return r
}

// isTurn returns whether a query for this domain can go to the server, see inTurn.
func (r *domainRouter) isTurn(name string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for other := range r.hasData {
		if other != name {
			return true
		}
	}
	return !r.inTurn
}

func (r *domainRouter) lead(server string, names ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, name := range names {
		r.servers[name] = server
	}
}

func (r *domainRouter) count(name string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.asked[name]
}

func (r *domainRouter) resolver() client.Resolver {
	return client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: r.addr}
}

// newTwin starts another server for all of these domains.
func newTwin(t *testing.T, privkey []byte, names ...string) (addr string) {
	t.Helper()
	d, err := newDomains(mustParseNames(t, names...))
	if err != nil {
		t.Fatal(err)
	}
	return newServerWith(t, privkey, d, echoAll)
}

// If a domain leads to another server, the tunnel works through the others, and says which domain it is. That server can have the same key, as
// behind a DNS router with two tunnels, and its domain can be the first one.
func TestDomainOfOtherServer(t *testing.T) {
	names := []string{"t.example.com", "t.example.org", "t.example.net"}
	privkey, pubkey := newKey(t)
	otherKey, _ := newKey(t)
	server := newTwin(t, privkey, names...)
	for what, other := range map[string]string{"another key": newTwin(t, otherKey, names...), "the same key": newTwin(t, privkey, names...)} {
		for _, test := range []struct {
			n, wrong int  // the number of domains, and which one is wrong
			isLater  bool // whether SetDomains adds it
		}{{2, 1, false}, {2, 0, false}, {3, 1, false}, {3, 0, false}, {2, 1, true}} {
			t.Run(fmt.Sprintf("%s, %+v", what, test), func(t *testing.T) {
				t.Parallel()
				r := newDomainRouter(t, names...)
				r.lead(server, names...)
				r.lead(other, names[test.wrong])
				var log logText
				tunnel := newDomainsClient(t, pubkey, r.resolver(), names[:test.n]...)
				if test.isLater {
					tunnel.TunnelServer.Domains = tunnel.TunnelServer.Domains[:1]
				}
				tunnel.Logger = slog.New(slog.NewTextHandler(&log, nil))
				states := make(chan client.State, 100)
				tunnel.OnState = func(state client.State, _ error) { states <- state }
				start := time.Now()
				conn := dialWith(t, tunnel)
				exchange(t, conn, 100)
				if took := time.Since(start); took > 6*time.Second {
					t.Errorf("connecting took %v", took)
				}
				if test.isLater {
					if err := tunnel.SetDomains(mustParseNames(t, names[:test.n]...)); err != nil {
						t.Fatal(err)
					}
				}
				for range 10 {
					exchange(t, conn, 10_000)
				}
				isWrong := func(i int) bool { return tunnel.ResolverStatus()[i].State == client.ResolverUnusable }
				begin := time.Now()
				waitFor(t, "the states", func() bool {
					exchange(t, conn, 1000)
					var inUse, unusable []int
					for i, s := range tunnel.ResolverStatus() {
						if s.State == client.ResolverInUse {
							inUse = append(inUse, i)
						} else if s.State == client.ResolverUnusable {
							unusable = append(unusable, i)
						}
						if time.Since(begin) > 15*time.Second {
							t.Errorf("%s: %v since %v, %v", s.Domain, s.State, time.Since(s.Since), s.Err)
						}
					}
					wrong := slices.Equal(unusable, []int{test.wrong})
					// With the same key, the server of the first domain counts, or that of the next one if the first one was slow to answer.
					isTwin := what == "the same key" && slices.Equal(inUse, []int{test.wrong})
					return len(inUse)+len(unusable) == test.n && (wrong || isTwin) || t.Failed()
				})
				for i, s := range tunnel.ResolverStatus() {
					if isWrong(i) && (!errors.Is(s.Err, client.ErrNoServer) || !strings.Contains(s.Err.Error(), "leads to another server")) {
						t.Errorf("%s: %v", names[i], s.Err)
					}
					if n := r.count(names[i]); isWrong(i) && n > 150 {
						t.Errorf("%d queries for %s", n, names[i])
					}
					if n := log.count("the domain " + names[i] + " leads to another server"); isWrong(i) != (n == 1) {
						t.Errorf("%d warnings about %s", n, names[i])
					}
				}
				if len(states) != 1 {
					t.Errorf("%d changes of the state", len(states))
				}
			})
		}
	}
}

// newPoliteServer starts a server that answers all queries, but without any data, such as one for dnstt.
func newPoliteServer(t *testing.T) (addr string) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() { conn.Close(); wg.Wait() })
	wg.Go(func() {
		for {
			query := make([]byte, 4096)
			n, from, err := conn.ReadFrom(query)
			if err != nil {
				return
			}
			m, err := dns.MessageFromWireFormat(query[:n])
			if err != nil || len(m.Question) == 0 {
				continue
			}
			q := m.Question[0]
			resp := dns.Message{ID: m.ID, Flags: 0x8400, Question: m.Question, Answer: []dns.RR{{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 60, Data: []byte{0}}}}
			if answer, err := resp.WireFormat(); err == nil {
				conn.WriteTo(answer, from)
			}
		}
	})
	return conn.LocalAddr().String()
}

// A domain can also move to another server in the middle of an upload. The connection goes on through the other one, and the domain is left out:
// if its new server says that it does not have the session, if it has nothing to say about it, or if it has errors. Later, the domain is used
// again. Each rest takes twice as long as the last one, so that is only for the second domain, and before the first rest has ended.
func TestDomainMovesInUpload(t *testing.T) {
	names := []string{"t.example.com", "t.example.org"}
	privkey, pubkey := newKey(t)
	otherKey, _ := newKey(t)
	server := newTwin(t, privkey, names...)
	for _, test := range []struct {
		what, other string
		isOther     bool // whether the client can know that it is another server
	}{
		{"the same key", newTwin(t, privkey, names...), true},
		{"another key", newTwin(t, otherKey, names...), true},
		{"no word", newPoliteServer(t), true},
		{"errors", newTwin(t, privkey, "t.example.net"), false},
	} {
		for moved := range names {
			t.Run(fmt.Sprintf("%s, domain %d", test.what, moved), func(t *testing.T) {
				t.Parallel()
				r := newDomainRouter(t, names...)
				r.lead(server, names...)
				var log logText
				tunnel := newDomainsClient(t, pubkey, r.resolver(), names...)
				tunnel.Logger = slog.New(slog.NewTextHandler(&log, nil))
				states := make(chan client.State, 100)
				tunnel.OnState = func(state client.State, _ error) { states <- state }
				conn := dialWith(t, tunnel)
				for range 5 {
					exchange(t, conn, 10_000)
				}
				waitAllInUse(t, tunnel, conn, len(names))
				// part returns which part of the queries is for the domain. ResolverStatus can say a minute later that it rests or is in use.
				part := func() float64 {
					x, y := r.count(names[moved]), r.count(names[1-moved])
					exchange(t, conn, 5000)
					x, y = r.count(names[moved])-x, r.count(names[1-moved])-y
					return float64(x) / float64(x+y)
				}
				time.AfterFunc(300*time.Millisecond, func() { r.lead(test.other, names[moved]) })
				exchange(t, conn, 200_000)
				waitFor(t, "the end of the use", func() bool {
					return part() < 0.1 && test.isOther == (tunnel.ResolverStatus()[moved].State == client.ResolverUnusable)
				})
				if moved == 0 {
					before := r.count(names[moved])
					for range 10 {
						exchange(t, conn, 20_000)
					}
					if n := r.count(names[moved]) - before; n > 50 { // on a slow machine, the looks after a rest can be among them
						t.Errorf("%d more queries for the domain", n)
					}
				}
				for i, name := range names {
					want := 0
					if i == moved && test.isOther {
						want = 1
					}
					// On a slow machine, the other server can say with another answer that it does not have the session. Then the domain counts as right for
					// a moment, and there is a second warning.
					if n := log.count("the domain " + name + " leads to another server"); n < want || n > 2*want {
						t.Errorf("%d warnings about %s", n, name)
					}
				}
				if len(states) != 1 {
					t.Errorf("%d changes of the state", len(states))
				}
				if moved == 0 {
					return
				}
				r.lead(server, names[moved])
				start := time.Now()
				waitFor(t, "the domain back in use", func() bool { return part() > 0.25 })
				t.Logf("back after %.1f s", time.Since(start).Seconds())
			})
		}
	}
}

// In a tunnel with little to do, a server without a word seems to be the best one, because it answers at once. But what gets lost there goes through
// the other domain next time, so that nobody has to wait for long.
func TestDomainMovesInQuietTunnel(t *testing.T) {
	names := []string{"t.example.com", "t.example.org"}
	server, pubkey := newServerFor(t, echoAll, names...)
	polite := newPoliteServer(t)
	for moved := range names {
		t.Run(names[moved], func(t *testing.T) {
			t.Parallel()
			r := newDomainRouter(t, names...)
			r.lead(server, names...)
			var log logText
			tunnel := newDomainsClient(t, pubkey, r.resolver(), names...)
			tunnel.Logger = slog.New(slog.NewTextHandler(&log, nil))
			conn := dialWith(t, tunnel)
			for range 3 {
				exchange(t, conn, 5000)
			}
			r.lead(polite, names[moved])
			start, slowest, n := time.Now(), time.Duration(0), 0
			for ; log.count("the domain "+names[moved]+" leads to another server") == 0; n++ {
				at := time.Now()
				exchange(t, conn, 50)
				slowest = max(slowest, time.Since(at))
				time.Sleep(50 * time.Millisecond)
				if time.Since(start) > time.Minute {
					t.Fatalf("still in use after %d exchanges", n)
				}
			}
			t.Logf("%d exchanges in %.1f s", n, time.Since(start).Seconds())
			if slowest > 6*time.Second { // else it can be 10 to 25, or the end of the session
				t.Errorf("an exchange took %v", slowest)
			}
			if n := log.count("leads to another server"); n != 1 {
				t.Errorf("%d warnings", n)
			}
		})
	}
}

// When the server was started again, it does not have the session. That is noticed as soon as with one domain, also if one of several domains
// does not answer at that moment or rests.
func TestServerStartedAgainWithDomains(t *testing.T) {
	names := []string{"t.example.com", "t.example.org", "t.example.net"}
	privkey, pubkey := newKey(t)
	first, second := newTwin(t, privkey, names...), newTwin(t, privkey, names...)
	for _, test := range []struct {
		what   string
		n      int
		silent time.Duration // for how long the second domain has not answered then, or 0
	}{{"one domain", 1, 0}, {"two", 2, 0}, {"three", 3, 0}, {"one of two silent", 2, time.Millisecond}, {"one of two rests", 2, 4 * time.Second}, {"one of three rests", 3, 4 * time.Second}} {
		t.Run(test.what, func(t *testing.T) {
			t.Parallel()
			r := newDomainRouter(t, names...)
			r.lead(first, names...)
			tunnel := newDomainsClient(t, pubkey, r.resolver(), names[:test.n]...)
			conn := dialWith(t, tunnel)
			for range 5 {
				exchange(t, conn, 10_000)
			}
			if test.silent > 0 {
				r.lead("", names[1])
				for start := time.Now(); time.Since(start) < test.silent; time.Sleep(20 * time.Millisecond) {
					exchange(t, conn, 1000)
				}
			}
			for i := range test.n {
				if i != 1 || test.silent == 0 {
					r.lead(second, names[i])
				}
			}
			start := time.Now()
			conn.SetDeadline(start.Add(20 * time.Second))
			conn.Write([]byte("message"))
			if n, err := conn.Read(make([]byte, 7)); err == nil {
				t.Errorf("%d bytes from a server that does not have the connection", n)
			}
			exchange(t, dialWith(t, tunnel), 1000)
			took := time.Since(start)
			t.Logf("%.1f s", took.Seconds())
			if took > 6*time.Second { // with one domain, it is 3 to 5
				t.Errorf("took %v", took)
			}
		})
	}
}

// A server moves to another machine, and its domains follow one after the other. In the meantime, the tunnel works through one of the two.
func TestServerMovesWithDomains(t *testing.T) {
	names := []string{"t.example.com", "t.example.org", "t.example.net"}
	privkey, pubkey := newKey(t)
	first, second := newTwin(t, privkey, names...), newTwin(t, privkey, names...)
	r := newDomainRouter(t, names...)
	r.lead(first, names...)
	tunnel := newDomainsClient(t, pubkey, r.resolver(), names...)
	works := func() {
		t.Helper()
		start := time.Now()
		for {
			conn := dialWith(t, tunnel)
			conn.SetDeadline(time.Now().Add(10 * time.Second))
			conn.Write(make([]byte, 1000))
			_, err := io.ReadFull(conn, make([]byte, 1000))
			conn.Close()
			if err == nil {
				break
			}
			if time.Since(start) > 30*time.Second {
				t.Fatal(err)
			}
		}
		if took := time.Since(start); took > 10*time.Second {
			t.Errorf("nothing works for %v", took)
		}
	}
	works()
	for _, name := range names {
		r.lead(second, name)
		for start := time.Now(); time.Since(start) < 3*time.Second; time.Sleep(50 * time.Millisecond) {
			works()
		}
	}
	waitFor(t, "all domains in use", func() bool {
		works()
		return !slices.ContainsFunc(tunnel.ResolverStatus(), func(s client.ResolverStatus) bool { return s.State != client.ResolverInUse })
	})
}

// SetDomains with domains that all lead to another server with the same key: the session ends, and there is a new one at that server.
func TestSetDomainsOfOtherServer(t *testing.T) {
	names := []string{"t.example.com", "t.example.org", "u.example.com", "u.example.org"}
	privkey, pubkey := newKey(t)
	r := newDomainRouter(t, names...)
	r.lead(newTwin(t, privkey, names...), names[:2]...)
	r.lead(newTwin(t, privkey, names...), names[2:]...)
	tunnel := newDomainsClient(t, pubkey, r.resolver(), names[:2]...)
	exchange(t, dialWith(t, tunnel), 5000)
	start := time.Now()
	if err := tunnel.SetDomains(mustParseNames(t, names[2:]...)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a new session", func() bool {
		conn := dialWith(t, tunnel)
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		conn.Write(make([]byte, 100))
		_, err := io.ReadFull(conn, make([]byte, 100))
		return err == nil
	})
	if took := time.Since(start); took > 8*time.Second {
		t.Errorf("took %v", took)
	}
	exchange(t, dialWith(t, tunnel), 5000)
}

// If nothing answers for a while through any domain, the session waits, and what is known about the domains stays: the connection goes on through
// the right ones, and the wrong one does not get the packets.
func TestSilenceWithDomains(t *testing.T) {
	names := []string{"t.example.com", "t.example.org", "t.example.net"}
	privkey, pubkey := newKey(t)
	server, other := newTwin(t, privkey, names...), newTwin(t, privkey, names...)
	for _, test := range []struct {
		n, wrong int  // the number of domains, and which one leads to another server, or -1
		restarts bool // whether all lead to another server after the silence
	}{{2, -1, false}, {3, -1, false}, {2, 0, false}, {2, 1, false}, {3, 0, false}, {2, -1, true}, {3, -1, true}} {
		t.Run(fmt.Sprintf("%+v", test), func(t *testing.T) {
			t.Parallel()
			r := newDomainRouter(t, names...)
			r.lead(server, names...)
			var log logText
			tunnel := newDomainsClient(t, pubkey, r.resolver(), names[:test.n]...)
			quickOutages(tunnel)
			tunnel.IdleTimeout = 2 * time.Second // the session waits for 24 seconds
			tunnel.Logger = slog.New(slog.NewTextHandler(&log, nil))
			states := recordStates(tunnel)
			conn := dialWith(t, tunnel)
			for range 5 {
				exchange(t, conn, 10_000)
			}
			if test.wrong >= 0 {
				r.lead(other, names[test.wrong])
				waitFor(t, "the warning", func() bool {
					exchange(t, conn, 1000)
					return log.count("leads to another server") == 1
				})
			}
			r.lead("", names...)
			upload := make(chan struct{})
			go func() {
				defer close(upload)
				if !test.restarts {
					exchange(t, conn, 50_000)
				}
			}()
			time.Sleep(8 * time.Second)
			if n := states.count(client.StateDisconnected); n == 0 {
				t.Error("the silence is not reported")
			}
			before := make(map[string]int)
			for _, name := range names {
				before[name] = r.count(name)
			}
			if test.restarts {
				r.lead(other, names...)
				start := time.Now()
				exchange(t, dialWith(t, tunnel), 1000)
				if took := time.Since(start); took > 8*time.Second {
					t.Errorf("a new session took %v", took)
				}
				return
			}
			r.lead(server, names...)
			if test.wrong >= 0 {
				r.lead(other, names[test.wrong])
			}
			start := time.Now()
			select {
			case <-upload:
				t.Logf("the upload goes on and ends after %.1f s", time.Since(start).Seconds())
			case <-time.After(20 * time.Second):
				t.Fatal("the upload does not go on")
			}
			for range 5 {
				exchange(t, conn, 20_000)
			}
			for i, name := range names[:test.n] {
				n := r.count(name) - before[name]
				if i == test.wrong && n > 60 || i != test.wrong && n < 100 {
					t.Errorf("%d queries for %s after the silence", n, name)
				}
			}
			if n := log.count(" ready"); n != 1 {
				t.Errorf("%d sessions", n)
			}
			if last := states.all()[len(states.all())-1]; last.state != client.StateConnected {
				t.Errorf("the last state is %v", last)
			}
		})
	}
}

// If a query has almost no room for data, the client uses ClientIDs of 2 bytes, for all domains. That works as with one domain if the server
// does not understand them, and if the first domain does not work or leads to another server.
func TestShortIDWithDomains(t *testing.T) {
	names := []string{"t.example.com", "t.example.org"}
	privkey, pubkey := newKey(t)
	otherKey, _ := newKey(t)
	two := func(privkey []byte, size int) (addr string) {
		d, err := newDomains(mustParseNames(t, names...))
		if err != nil {
			t.Fatal(err)
		}
		return newServerOfSize(t, privkey, d, size, echoAll)
	}
	both, onlyFour, onlyTwo, wrongKey, polite := two(privkey, 0), two(privkey, 4), two(privkey, 2), two(otherKey, 0), newPoliteServer(t)
	for _, test := range []struct {
		what  string
		leads [2]string
		size  int // in the end, or 0 if it can be any
		most  time.Duration
	}{
		{"both sizes", [2]string{both, both}, 2, 3 * time.Second},
		{"only 2", [2]string{onlyTwo, onlyTwo}, 2, 3 * time.Second},
		{"only 4", [2]string{onlyFour, onlyFour}, 4, 3 * time.Second},
		{"first silent", [2]string{"", both}, 2, 3 * time.Second},
		{"first another key", [2]string{wrongKey, both}, 2, 7 * time.Second},
		{"second another key", [2]string{both, wrongKey}, 2, 3 * time.Second},
		{"first polite", [2]string{polite, both}, 0, 7 * time.Second},
		{"second polite", [2]string{both, polite}, 0, 7 * time.Second},
		{"first silent, only 4", [2]string{"", onlyFour}, 4, 5 * time.Second},
	} {
		t.Run(test.what, func(t *testing.T) {
			t.Parallel()
			r := newDomainRouter(t, names...)
			for i, server := range test.leads {
				r.lead(server, names[i])
			}
			tunnel := newDomainsClient(t, pubkey, r.resolver(), names...)
			tunnel.TunnelServer.MaxQnameLen = tightNames
			var log logText
			tunnel.Logger = slog.New(slog.NewTextHandler(&log, nil))
			start := time.Now()
			conn := dialWith(t, tunnel)
			exchange(t, conn, 500)
			took := time.Since(start)
			if took > test.most {
				t.Errorf("connecting took %v", took)
			}
			r.mu.Lock()
			clear(r.sizes)
			r.mu.Unlock()
			for range 5 {
				exchange(t, conn, 1000)
			}
			r.mu.Lock()
			defer r.mu.Unlock()
			t.Logf("%.1f s, sizes %v", took.Seconds(), r.sizes)
			if other := 6 - test.size; test.size > 0 && (r.sizes[other] > 0 || r.sizes[test.size] == 0) {
				t.Errorf("sizes of the ClientIDs: %v", r.sizes)
			}
			if n := log.count(" ready"); n != 1 {
				t.Errorf("%d sessions", n)
			}
		})
	}
}

// If the first domain is slow at the start, the handshake goes on through another one. But its queries still reach the server, which then has two
// sessions. With one ClientID for both, it would repeat the packets of one of them in its answers, and the client would ask again and again.
func TestSlowFirstDomain(t *testing.T) {
	names := []string{"t.example.com", "t.example.org"}
	server, pubkey := newServerFor(t, echoAll, names...)
	for _, maxQnameLen := range []int{0, tightNames} {
		for _, what := range []string{"queries", "answers"} {
			t.Run(fmt.Sprintf("slow %s, names of %d", what, maxQnameLen), func(t *testing.T) {
				t.Parallel()
				r := newDomainRouter(t, names...)
				r.lead(server, names...)
				slow := map[string]map[string]time.Duration{"queries": r.slow, "answers": r.late}[what]
				set := func(d time.Duration) {
					r.mu.Lock()
					defer r.mu.Unlock()
					slow[names[0]] = d
				}
				set(time.Second) // far more than the client waits for, also on a slow machine
				// If a poll through the second domain came to the server after the handshake, its answer would already be the one to the handshake. And if
				// it was answered before the handshake begins, that would go through the second domain at once. Both happen on a slow machine.
				r.mu.Lock()
				r.inTurn = true
				r.mu.Unlock()
				tunnel := newDomainsClient(t, pubkey, r.resolver(), names...)
				tunnel.TunnelServer.MaxQnameLen = maxQnameLen
				asked := func() int { return r.count(names[0]) + r.count(names[1]) }
				start := time.Now()
				if err := tunnel.Connect(t.Context()); err != nil {
					t.Fatal(err)
				}
				if took := time.Since(start); took > 3*time.Second {
					t.Errorf("connecting took %v", took)
				}
				before := asked() // the client has not sent any data yet
				time.Sleep(1800 * time.Millisecond)
				first := asked() - before
				set(0)
				conn := dialWith(t, tunnel)
				exchange(t, conn, 100)
				time.Sleep(2 * time.Second)
				before = asked()
				time.Sleep(6 * time.Second)
				later := asked() - before
				t.Logf("%d queries in 1.8 s after connecting, %d in 6 s of an idle tunnel", first, later)
				if first > 60 || later > 60 {
					t.Errorf("%d queries in 1.8 s after connecting, %d in 6 s of an idle tunnel", first, later)
				}
				exchange(t, conn, 20_000)
				r.mu.Lock()
				defer r.mu.Unlock()
				all := 0
				for id, convs := range r.convs {
					if all += len(convs); len(convs) > 1 {
						t.Errorf("%d handshakes with the ClientID %x", len(convs), id)
					}
				}
				if all < 2 {
					t.Errorf("%d handshakes, so this test shows nothing", all)
				}
			})
		}
	}
}

// fail makes the resolver fail for these domains: kind is "silent", "refused", "forged" (an error that only the server may give), or "" for none.
func (r *domainRouter) fail(kind, server string, names ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, name := range names {
		r.servers[name], r.rcodes[name] = server, 0
		switch kind {
		case "silent":
			r.servers[name] = ""
		case "refused":
			r.rcodes[name] = 5
		case "forged":
			r.rcodes[name] = dns.RcodeNameError
		}
	}
}

// newDomainRouters returns several resolvers, which lead all domains to this server, and the list for a client.
func newDomainRouters(t *testing.T, n int, server string, names ...string) (routers []*domainRouter, list []client.Resolver) {
	t.Helper()
	for range n {
		r := newDomainRouter(t, names...)
		r.lead(server, names...)
		routers, list = append(routers, r), append(list, r.resolver())
	}
	return routers, list
}

// With several domains and several resolvers, one connection goes on whatever fails as long as one pair works: a single pair, a domain at all
// resolvers, a resolver for all domains, or both. Later, all of them get queries again. ResolverStatus can say so a minute later.
func TestPairsFail(t *testing.T) {
	names := []string{"t.example.com", "t.example.org"}
	server, pubkey := newServerFor(t, echoAll, names...)
	for _, kind := range []string{"silent", "refused", "forged"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			routers, list := newDomainRouters(t, 3, server, names...)
			tunnel := newDomainsClient(t, pubkey, client.Resolver{}, names...)
			tunnel.Resolver, tunnel.Resolvers = client.Resolver{}, list
			var log logText
			tunnel.Logger = slog.New(slog.NewTextHandler(&log, nil))
			conn := dialWith(t, tunnel)
			var counts []int // the queries of each pair in the last exchange
			allInUse := func() bool {
				var before []int
				counts = nil
				for _, list := range []*[]int{&before, &counts} {
					for _, r := range routers {
						for _, name := range names {
							*list = append(*list, r.count(name))
						}
					}
					if list == &before {
						exchange(t, conn, 10_000)
					}
				}
				all := 0
				for i := range counts {
					counts[i] -= before[i]
					all += counts[i]
				}
				return slices.Min(counts) >= max(all/len(counts)/10, 1) // not its fair share: the client may prefer others, above all on a slow computer
			}
			defer func() {
				if t.Failed() {
					t.Logf("queries of the pairs in the last exchange: %v", counts)
				}
			}()
			waitFor(t, "all six pairs in use", allInUse)
			for _, test := range []struct {
				what  string
				fails func(resolver, domain int) bool
			}{
				{"one pair", func(r, d int) bool { return r == 0 && d == 0 }},
				{"a domain", func(_, d int) bool { return d == 0 }},
				{"a resolver", func(r, _ int) bool { return r == 1 }},
				{"a domain and a resolver", func(r, d int) bool { return r == 1 || d == 0 }},
			} {
				set := func(kind string) {
					for i, r := range routers {
						for d, name := range names {
							if test.fails(i, d) {
								r.fail(kind, server, name)
							}
						}
					}
				}
				set(kind)
				start, slowest := time.Now(), time.Duration(0)
				for time.Since(start) < 4*time.Second {
					at := time.Now()
					exchange(t, conn, 2000)
					slowest = max(slowest, time.Since(at))
				}
				if slowest > 3*time.Second {
					t.Errorf("%s fails: an exchange took %v", test.what, slowest)
				}
				for i, s := range tunnel.ResolverStatus() {
					if !test.fails(i/2, i%2) && s.State != client.ResolverInUse && s.State != client.ResolverWaiting {
						t.Errorf("%s fails: resolver %d for %s is %v (%v)", test.what, i/2, s.Domain, s.State, s.Err)
					}
				}
				set("")
				back := time.Now()
				waitFor(t, "all pairs in use after "+test.what, allInUse)
				t.Logf("%s: slowest exchange %.1f s, all back after %.1f s", test.what, slowest.Seconds(), time.Since(back).Seconds())
			}
			if n := log.count(" ready"); n != 1 {
				t.Errorf("%d sessions", n)
			}
			if n := log.count("another server"); n != 0 {
				t.Errorf("%d wrong verdicts", n)
			}
		})
	}
}

// A domain that leads to another server is found at each of several resolvers, and no other pair is left out.
func TestWrongDomainWithResolvers(t *testing.T) {
	names := []string{"t.example.com", "t.example.org", "t.example.net"}
	privkey, pubkey := newKey(t)
	otherKey, _ := newKey(t)
	server := newTwin(t, privkey, names...)
	for what, other := range map[string]string{"another key": newTwin(t, otherKey, names...), "the same key": newTwin(t, privkey, names...), "no word": newPoliteServer(t)} {
		for wrong := 1; wrong < len(names); wrong++ {
			t.Run(fmt.Sprintf("%s, domain %d", what, wrong), func(t *testing.T) {
				t.Parallel()
				routers, list := newDomainRouters(t, 4, server, names...)
				for _, r := range routers {
					r.lead(other, names[wrong])
				}
				tunnel := newDomainsClient(t, pubkey, client.Resolver{}, names...)
				tunnel.Resolver, tunnel.Resolvers = client.Resolver{}, list
				var log logText
				tunnel.Logger = slog.New(slog.NewTextHandler(&log, nil))
				conn := dialWith(t, tunnel)
				start := time.Now()
				waitFor(t, "the states", func() bool {
					exchange(t, conn, 10_000)
					for i, s := range tunnel.ResolverStatus() {
						if want := i%3 == wrong; want != (s.State == client.ResolverUnusable) || !want && s.State != client.ResolverInUse {
							return false
						}
					}
					return true
				})
				t.Logf("all states after %.1f s", time.Since(start).Seconds())
				for range 5 {
					exchange(t, conn, 20_000)
				}
				for i, name := range names {
					n := log.count("the domain " + name + " leads to another server")
					if i == wrong && n != len(routers) || i != wrong && n > 0 {
						t.Errorf("%d warnings about %s", n, name)
					}
				}
				if n := log.count(" ready"); n != 1 {
					t.Errorf("%d sessions", n)
				}
			})
		}
	}
}

// The first domain is right, and the second one leads to a server with another key that is much nearer. Each client connects soon.
func TestConnectSecondWrong(t *testing.T) {
	names := []string{"t.example.com", "t.example.org"}
	privkey, pubkey := newKey(t)
	otherKey, _ := newKey(t)
	right, wrong := newTwin(t, privkey, names...), newTwin(t, otherKey, names...)
	for i := range 8 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			r := newDomainRouter(t, names...)
			r.lead(right, names[0])
			r.lead(wrong, names[1])
			r.mu.Lock()
			r.slow[names[0]], r.late[names[0]] = 60*time.Millisecond, 60*time.Millisecond
			r.mu.Unlock()
			tunnel := newDomainsClient(t, pubkey, r.resolver(), names...)
			start := time.Now()
			if err := tunnel.Connect(t.Context()); err != nil {
				t.Fatalf("after %v: %v", time.Since(start), err)
			}
			if took := time.Since(start); took > 2500*time.Millisecond {
				t.Errorf("connecting took %v", took)
			}
		})
	}
}

// If all domains lead to servers with another key, an attempt ends after HandshakeTimeout, as with one domain.
func TestAttemptWithWrongDomains(t *testing.T) {
	names := []string{"t.example.com", "t.example.org", "t.example.net"}
	_, pubkey := newKey(t)
	otherKey, _ := newKey(t)
	server := newTwin(t, otherKey, names...)
	for n := 1; n <= 3; n++ {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			t.Parallel()
			r := newDomainRouter(t, names...)
			r.lead(server, names...)
			tunnel := newDomainsClient(t, pubkey, r.resolver(), names[:n]...)
			tunnel.HandshakeTimeout = 8 * time.Second
			start := time.Now()
			err := tunnel.Connect(t.Context())
			var failure *client.ConnectError
			if took := time.Since(start); !errors.As(err, &failure) || !failure.Acknowledged || took < 7*time.Second || took > 9500*time.Millisecond {
				t.Errorf("%v after %v", err, took)
			}
		})
	}
}

// The first domains lead to a server with another key, and the time for an attempt is too short to go through all of them: the next attempts do not all
// begin with the same one.
func TestShortAttempts(t *testing.T) {
	names := []string{"t.example.com", "t.example.org", "t.example.net"}
	privkey, pubkey := newKey(t)
	otherKey, _ := newKey(t)
	right, wrong := newTwin(t, privkey, names...), newTwin(t, otherKey, names...)
	for _, n := range []int{2, 3} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			t.Parallel()
			r := newDomainRouter(t, names...)
			r.lead(wrong, names[:n-1]...)
			r.lead(right, names[n-1])
			tunnel := newDomainsClient(t, pubkey, r.resolver(), names[:n]...)
			tunnel.HandshakeTimeout = 2 * time.Second
			attempts, err := 1, tunnel.Connect(t.Context())
			for ; err != nil && attempts < 8; attempts++ {
				err = tunnel.Connect(t.Context())
			}
			if err != nil || attempts > n+1 {
				t.Errorf("%v after %d attempts", err, attempts)
			}
		})
	}
}

// SetDomains, SetResolvers and Reset come at any moment of a handshake, also just when its domain has answered. Afterwards, the tunnel connects.
func TestChangesWhileConnecting(t *testing.T) {
	names := []string{"t.example.com", "t.example.org", "t.example.net"}
	privkey, pubkey := newKey(t)
	otherKey, _ := newKey(t)
	right, wrong := newTwin(t, privkey, names...), newTwin(t, otherKey, names...)
	for i := range 12 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			r := newDomainRouter(t, names...)
			r.lead(right, names...)
			r.lead(wrong, names[0])
			r.mu.Lock()
			for j, name := range names {
				r.late[name] = time.Duration(20*(len(names)-j)) * time.Millisecond // the first one is the farthest
			}
			r.mu.Unlock()
			tunnel := newDomainsClient(t, pubkey, client.Resolver{}, names...)
			tunnel.Resolvers = []client.Resolver{r.resolver()}
			ctx, cancel := context.WithCancel(t.Context())
			var wg sync.WaitGroup
			wg.Go(func() {
				for ctx.Err() == nil {
					tunnel.Connect(ctx)
				}
			})
			for start := time.Now(); time.Since(start) < 4*time.Second; time.Sleep(rand.N(60 * time.Millisecond)) {
				switch n := 1 + rand.IntN(len(names)); rand.IntN(6) {
				case 0:
					tunnel.Reset()
				case 1:
					tunnel.SetResolvers([]client.Resolver{r.resolver()})
				default:
					list := slices.Clone(names)
					rand.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
					if err := tunnel.SetDomains(mustParseNames(t, list[:n]...)); err != nil {
						t.Error(err)
					}
				}
			}
			cancel()
			wg.Wait()
			if err := tunnel.SetDomains(mustParseNames(t, names[1:]...)); err != nil {
				t.Fatal(err)
			}
			exchange(t, dialWith(t, tunnel), 2000)
		})
	}
}

// SetDomains with a longer domain while the connection to the resolver is being opened: the session begins with room for it.
func TestSetLongerDomainWhileOpening(t *testing.T) {
	names := []string{"t.example.com", "a-longer-name.example.org"}
	server, pubkey := newServerFor(t, echoAll, names...)
	for _, then := range [][]string{names[1:], names} {
		t.Run(fmt.Sprint(len(then)), func(t *testing.T) {
			t.Parallel()
			resolver := newDomainResolver(t, server, names...)
			r := client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: resolver.addr}
			opening := make(chan struct{}, 100)
			tunnel := newDomainsClient(t, pubkey, client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
				opening <- struct{}{}
				time.Sleep(300 * time.Millisecond)
				return r.PacketConn(ctx)
			}}, names[0])
			states := recordStates(tunnel)
			go func() {
				<-opening
				time.Sleep(100 * time.Millisecond)
				if err := tunnel.SetDomains(mustParseNames(t, then...)); err != nil {
					t.Error(err)
				}
			}()
			conn := dialWith(t, tunnel)
			exchange(t, conn, 5000)
			resolver.counts()
			for range 5 {
				exchange(t, conn, 5000)
			}
			if counts := resolver.counts(); counts[names[1]] < 50 {
				t.Errorf("queries: %v", counts)
			}
			time.Sleep(time.Second)
			tunnel.Reset() // it must not find out only now that the session does not fit
			exchange(t, conn, 5000)
			if n := states.count(client.StateDisconnected); n > 0 {
				t.Errorf("the session was lost %d times", n)
			}
		})
	}
}

// Several domains over each transport: one session, both domains in use, and a block of one of them does not break it.
func TestDomainsOverTransports(t *testing.T) {
	trustTestServers(t)
	names := []string{"t.example.com", "t.example.org"}
	server, pubkey := newServerFor(t, echoAll, names...)
	for kind, resolverKind := range map[string]string{"TCP": "TCP", "DoT": "DoT", "DoH": "DoH/2"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			behind := newDomainResolver(t, server, names...)
			front := startResolver(t, resolverKind, behind.addr)
			r := map[string]client.Resolver{
				"TCP": {ResolverType: client.ResolverTypeTCP, ResolverAddr: front.addr},
				"DoT": {ResolverType: client.ResolverTypeDOT, ResolverAddr: front.addr},
				"DoH": {ResolverType: client.ResolverTypeDOH, ResolverAddr: "https://" + front.addr + "/dns-query"},
			}[kind]
			tunnel := newDomainsClient(t, pubkey, r, names...)
			var log logText
			tunnel.Logger = slog.New(slog.NewTextHandler(&log, nil))
			conn := dialWith(t, tunnel)
			// share returns which part of the queries is for the first domain. ResolverStatus can say a minute later that one is in use.
			share := func() float64 {
				behind.counts()
				exchange(t, conn, 10_000)
				counts := behind.counts()
				return float64(counts[names[0]]) / float64(counts[names[0]]+counts[names[1]])
			}
			both := func() bool { x := share(); return x > 0.25 && x < 0.75 }
			waitFor(t, "both domains in use", both)
			behind.counts()
			for range 5 {
				exchange(t, conn, 10_000)
			}
			if counts := behind.counts(); counts[names[0]] < 50 || counts[names[1]] < 50 {
				t.Errorf("queries: %v", counts)
			}
			behind.block(names[0], true)
			slowest := time.Duration(0)
			for start := time.Now(); time.Since(start) < 5*time.Second; {
				at := time.Now()
				exchange(t, conn, 2000)
				slowest = max(slowest, time.Since(at))
			}
			waitFor(t, "the rest of the blocked domain", func() bool { return share() < 0.1 })
			behind.block(names[0], false)
			waitFor(t, "both domains in use again", both)
			t.Logf("slowest exchange in the block: %.1f s", slowest.Seconds())
			if n := log.count(" ready"); n != 1 || slowest > 5*time.Second || log.count("another server") > 0 {
				t.Errorf("%d sessions, an exchange took %v, log %q", n, slowest, log.text.String())
			}
		})
	}
}
