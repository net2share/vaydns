package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/turbotunnel"
)

// tightNames is a MaxQnameLen with which a query below t.example.com has room for 2 bytes of data beside a ClientID of 4 bytes, and for 4
// beside one of 2.
const tightNames = 66

// refusals counts how often a client has begun with 2 bytes, and the server did not understand them, by its log. mtu is the last effective
// MTU there.
type refusals struct {
	atomic.Int64
	mtu atomic.Pointer[string]
}

func (r *refusals) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("the server does not understand client IDs of 2 bytes")) {
		r.Add(1)
	}
	if _, mtu, ok := bytes.Cut(p, []byte("effective MTU ")); ok {
		mtu := string(mtu[:2])
		r.mtu.Store(&mtu)
	}
	return len(p), nil
}

func (r *refusals) logger() *slog.Logger {
	return slog.New(slog.NewTextHandler(r, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// idCounter is a resolver that counts the queries with ClientIDs of each size, and loses some.
type idCounter struct {
	sizes [5]atomic.Int64
	mu    sync.Mutex
	convs map[uint32]int // the size in the packets of each KCP conversation
	loss  float64        // of the queries, and of the answers
	off   atomic.Bool    // whether it loses all of them
	most  atomic.Int64   // if it is above 0, only so many queries get through
	blind atomic.Bool    // whether the answers to packets come from empty, and polls get none
	calm  bool           // whether empty is only for blind
	empty string         // a server whose answers are always empty, or "": three of ten answers are from there
	polls atomic.Int64   // while it is blind. The client sends two at once after an empty answer, and without one only after long pauses
}

func (c *idCounter) start(t *testing.T, server string) (addr string) {
	c.convs = make(map[uint32]int)
	return newSwitch(t, func(payload []byte) (time.Duration, []string) {
		for _, size := range []int{turbotunnel.DefaultClientIDSize, oldIDSize} {
			if !fitsIDSize(payload, size) {
				continue
			}
			c.sizes[size].Add(1)
			if hasPacketAt(payload, size) {
				packet := payload[size:]
				if packet[0] == 0 { // a filler
					packet = packet[1:]
				}
				c.mu.Lock()
				c.convs[binary.LittleEndian.Uint32(packet[1:])] = size
				c.mu.Unlock()
			}
			break
		}
		if c.off.Load() || rand.Float64() < 1-(1-c.loss)*(1-c.loss) {
			return 0, nil
		}
		if n := c.most.Load(); n > 0 && c.sizes[2].Load()+c.sizes[4].Load() > n {
			return 0, nil
		}
		if c.blind.Load() {
			if !hasPacketAt(payload, oldIDSize) {
				c.polls.Add(1)
				return 0, nil
			}
			return 0, []string{c.empty}
		}
		if c.empty != "" && !c.calm && rand.Float64() < 0.3 {
			return 0, []string{c.empty}
		}
		return 10 * time.Millisecond, []string{server}
	})
}

func (c *idCounter) counts() (short, long int64) { return c.sizes[2].Load(), c.sizes[4].Load() }

// attempt makes the tunnel connect once, and returns with which sizes it has begun a conversation for that. Queries of the attempt before can
// still be on their way, so counts would not show it.
func (c *idCounter) attempt(t *testing.T, tunnel *client.Tunnel) (short, long bool, err error) {
	c.mu.Lock()
	before := maps.Clone(c.convs)
	c.mu.Unlock()
	err = tunnel.Connect(t.Context())
	c.mu.Lock()
	defer c.mu.Unlock()
	for conv, size := range c.convs {
		if _, ok := before[conv]; !ok {
			short, long = short || size == oldIDSize, long || size == turbotunnel.DefaultClientIDSize
		}
	}
	return short, long, err
}

// withoutSilence returns an OnState that passes on all states but a silence, in which the session still waits.
func withoutSilence(states chan<- client.State) func(client.State, error) {
	return func(state client.State, err error) {
		if !errors.As(err, new(*client.SilentError)) {
			states <- state
		}
	}
}

// loseSession makes the tunnel lose its session, for which it needs a short IdleTimeout: that takes 12 times as long.
func (c *idCounter) loseSession(t *testing.T, states <-chan client.State) {
	t.Helper()
	c.off.Store(true)
	for state := range states {
		if state == client.StateDisconnected {
			break
		}
	}
	time.Sleep(100 * time.Millisecond) // the last queries of the session
	c.off.Store(false)
}

// When a query has almost no room for data, the client begins with 2 bytes, and stays with them. If the server does not understand them, it
// connects again with 4 at once, and later sessions of the tunnel begin with 4. With more room, nothing is different.
func TestShortID(t *testing.T) {
	privkey, pubkey := newKey(t)
	for _, test := range []struct {
		accepts     int // the server, 0 for both sizes
		maxQnameLen int
		size        int // that the client uses in the end
		refused     int64
		mtu         string // in the log
	}{
		{0, tightNames, 2, 0, "28"}, {2, tightNames, 2, 0, "28"}, {4, tightNames, 4, 1, "28"},
		{0, 0, 4, 0, "48"}, {4, 0, 4, 0, "48"}, {0, 71, 4, 0, "30"}, // the first one with room for 6 bytes
	} {
		t.Run(fmt.Sprintf("server for %d, names of %d", test.accepts, test.maxQnameLen), func(t *testing.T) {
			var refused refusals
			var counter idCounter
			addr := counter.start(t, newSizedServer(t, privkey, test.accepts))
			tunnel := newClient(t, addr, pubkey)
			defer tunnel.Close()
			tunnel.TunnelServer.MaxQnameLen, tunnel.Logger = test.maxQnameLen, refused.logger()
			start := time.Now()
			conn := dialWith(t, tunnel)
			if err := roundTrip(conn, 500); err != nil {
				t.Fatal(err)
			}
			if took := time.Since(start); took > 5*time.Second {
				t.Errorf("took %v", took)
			}
			if mtu := refused.mtu.Load(); mtu == nil || *mtu != test.mtu {
				t.Errorf("the log says an effective MTU of %v", mtu)
			}
			short, long := counter.counts()
			if test.size == 2 && long > 0 || test.size == 4 && test.refused == 0 && short > 0 || test.refused > 0 && (short == 0 || short > 20 || long == 0) {
				t.Errorf("%d queries with 2 bytes, %d with 4", short, long)
			}
			// The same session with another list of resolvers, and then a new one.
			resolver := client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: addr}
			if err := tunnel.SetResolvers([]client.Resolver{resolver, {ResolverType: client.ResolverTypeUDP, ResolverAddr: "127.0.0.1:9"}}); err != nil {
				t.Fatal(err)
			}
			tunnel.Reset()
			if err := roundTrip(dialWith(t, tunnel), 500); err != nil {
				t.Fatal(err)
			}
			shortLater, longLater := counter.counts()
			if test.size == 2 && longLater > 0 || test.size == 4 && shortLater != short {
				t.Errorf("later, %d queries with 2 bytes, %d with 4", shortLater-short, longLater-long)
			}
			if n := refused.Load(); n != test.refused {
				t.Errorf("%d messages, expected %d", n, test.refused)
			}
		})
	}
}

// With heavy losses, and also with empty answers that are not from the server, every tunnel connects. If an attempt with 2 bytes fails, for
// whatever reason, the next one is with 4.
func TestShortIDWithLoss(t *testing.T) {
	privkey, pubkey := newKey(t)
	nobody := newSizedServer(t, privkey, 8)
	for _, test := range []struct {
		accepts int
		empty   string
	}{{0, ""}, {4, ""}, {4, nobody}} {
		server := newSizedServer(t, privkey, test.accepts)
		for i := range 5 {
			t.Run(fmt.Sprintf("server for %d, empty answers of others %v, %d", test.accepts, test.empty != "", i), func(t *testing.T) {
				t.Parallel()
				var refused refusals
				counter := idCounter{loss: 0.2, empty: test.empty}
				tunnel := newClient(t, counter.start(t, server), pubkey)
				defer tunnel.Close()
				tunnel.TunnelServer.MaxQnameLen, tunnel.Logger = tightNames, refused.logger()
				tunnel.HandshakeTimeout = 8 * time.Second // each attempt with 4 bytes hardly ever needs so long
				wasShort := false
				for attempt := 1; ; attempt++ {
					short, long, err := counter.attempt(t, tunnel)
					if short && wasShort {
						t.Error("two attempts with 2 bytes in a row")
					}
					if err == nil {
						if test.accepts == 4 && !long {
							t.Error("connected with 2 bytes to a server for 4")
						}
						break
					}
					if attempt == 6 {
						t.Fatal(err)
					}
					t.Logf("attempt %d, 2 bytes %v, 4 bytes %v: %v", attempt, short, long, err)
					wasShort = short && !long
				}
				if n := refused.Load(); n > 1 {
					t.Errorf("connected again with 4 bytes %d times", n)
				}
				if err := roundTrip(dialWith(t, tunnel), 200); err != nil {
					t.Error(err)
				}
			})
		}
	}
}

// A server for only 4 bytes answers with an error to the polls of a client with 2 if they ask for another type than TXT. Then the attempt with
// 2 bytes fails, but not the next one, and the tunnel stays with 4.
func TestShortIDAllTypes(t *testing.T) {
	serveAllTypes(t)
	privkey, pubkey := newKey(t)
	server := newSizedServer(t, privkey, 4)
	for _, recordType := range []string{"null", "cname", "a", "aaaa", "mx", "ns", "srv", "caa", "private", "https", "ptr"} {
		t.Run(recordType, func(t *testing.T) {
			t.Parallel()
			var counter idCounter
			tunnel := newClient(t, counter.start(t, server), pubkey)
			defer tunnel.Close()
			states := make(chan client.State, 100)
			tunnel.OnState = withoutSilence(states)
			tunnel.TunnelServer.MaxQnameLen, tunnel.TunnelServer.RecordType, tunnel.Logger = tightNames, recordType, new(refusals).logger()
			tunnel.HandshakeTimeout, tunnel.IdleTimeout, tunnel.KeepAlive = 4*time.Second, time.Second, 200*time.Millisecond
			if short, long, err := counter.attempt(t, tunnel); err == nil || !short || long {
				t.Fatalf("first attempt: 2 bytes %v, 4 bytes %v, %v", short, long, err)
			}
			if short, _, err := counter.attempt(t, tunnel); err != nil || short {
				t.Fatalf("second attempt: 2 bytes %v, %v", short, err)
			}
			<-states // of the first attempt
			for range 2 {
				counter.loseSession(t, states)
				if short, _, err := counter.attempt(t, tunnel); err != nil || short {
					t.Errorf("a later session: 2 bytes %v, %v", short, err)
				}
			}
			if err := roundTrip(dialWith(t, tunnel), 200); err != nil {
				t.Error(err)
			}
		})
	}
}

// If nobody answers, that says nothing about the size: each attempt has only one of them, in turns. A session with 4 bytes after that is no
// reason to stay with them.
func TestShortIDAfterOutage(t *testing.T) {
	privkey, pubkey := newKey(t)
	var refused refusals
	var counter idCounter
	tunnel := newClient(t, counter.start(t, newSizedServer(t, privkey, 0)), pubkey)
	defer tunnel.Close()
	states := make(chan client.State, 100)
	tunnel.OnState = withoutSilence(states)
	tunnel.TunnelServer.MaxQnameLen, tunnel.Logger = tightNames, refused.logger()
	tunnel.HandshakeTimeout, tunnel.IdleTimeout, tunnel.KeepAlive = 2*time.Second, time.Second, 200*time.Millisecond
	counter.off.Store(true)
	for i := range 3 {
		start := time.Now()
		if short, long, err := counter.attempt(t, tunnel); err == nil || short != (i%2 == 0) || long == short {
			t.Errorf("attempt %d without an answer: 2 bytes %v, 4 bytes %v, %v", i, short, long, err)
		}
		if took := time.Since(start); took > 3*time.Second {
			t.Errorf("attempt %d took %v", i, took)
		}
		<-states
	}
	counter.off.Store(false)
	if short, _, err := counter.attempt(t, tunnel); err != nil || short {
		t.Fatalf("the attempt after a failure with 2 bytes: 2 bytes %v, %v", short, err)
	}
	counter.loseSession(t, states)
	if short, long, err := counter.attempt(t, tunnel); err != nil || !short || long {
		t.Errorf("the next session: 2 bytes %v, 4 bytes %v, %v", short, long, err)
	}
	if n := refused.Load(); n > 0 {
		t.Errorf("%d refusals", n)
	}
}

// What an attempt says about the size depends on how it ends. In all these cases, the server understands both, so a later session has 2 bytes.
func TestShortIDEndedAttempt(t *testing.T) {
	privkey, pubkey := newKey(t)
	server, nobody := newSizedServer(t, privkey, 0), newSizedServer(t, privkey, 8)
	alone := newSizedServer(t, privkey, 0) // at server, the queries of others can end the wait for an acknowledgement
	for _, test := range []struct {
		what  string
		begin func(c *idCounter) // what the resolver does during the first attempt
		end   func(c *idCounter)
		isNow bool // whether Reset or SetResolvers ends that, else it fails by itself
		next  int  // the size that comes after it
	}{
		{"ended without an answer", func(c *idCounter) { c.off.Store(true) }, func(c *idCounter) { c.off.Store(false) }, true, 2},
		{"ended after empty answers", func(c *idCounter) { c.blind.Store(true) }, func(c *idCounter) { c.blind.Store(false) }, true, 4},
		{"failed after the server has acknowledged packets", func(c *idCounter) { c.most.Store(5) }, func(c *idCounter) { c.most.Store(0) }, false, 4},
	} {
		for _, call := range []string{"Reset", "SetResolvers"} {
			if !test.isNow && call != "Reset" {
				continue
			}
			t.Run(test.what+", "+call, func(t *testing.T) {
				t.Parallel()
				counter, server := idCounter{}, server
				if !test.isNow {
					server = alone
				}
				addr := counter.start(t, server)
				tunnel := newClient(t, addr, pubkey)
				defer tunnel.Close()
				states := make(chan client.State, 100)
				tunnel.OnState = withoutSilence(states)
				tunnel.TunnelServer.MaxQnameLen, tunnel.Logger = tightNames, new(refusals).logger()
				tunnel.HandshakeTimeout, tunnel.IdleTimeout, tunnel.KeepAlive = 4*time.Second, time.Second, 200*time.Millisecond
				counter.empty, counter.calm = nobody, true
				test.begin(&counter)
				var last map[uint32]int
				if test.isNow {
					done := make(chan error, 1)
					go func() { done <- tunnel.Connect(t.Context()) }()
					if counter.blind.Load() {
						waitFor(t, "an empty answer", func() bool { return counter.polls.Load() >= 2 })
					} else {
						time.Sleep(500 * time.Millisecond)
					}
					counter.mu.Lock()
					last = maps.Clone(counter.convs)
					counter.mu.Unlock()
					test.end(&counter)
					if call == "Reset" {
						tunnel.Reset()
					} else if err := tunnel.SetResolvers([]client.Resolver{{ResolverType: client.ResolverTypeUDP, ResolverAddr: addr}}); err != nil {
						t.Fatal(err)
					}
					if err := <-done; err != nil {
						t.Fatal(err)
					}
				} else {
					var failure *client.ConnectError
					if _, _, err := counter.attempt(t, tunnel); !errors.As(err, &failure) || !failure.Acknowledged {
						t.Fatalf("the first attempt: %v", err)
					}
					<-states
					counter.mu.Lock()
					last = maps.Clone(counter.convs)
					counter.mu.Unlock()
					test.end(&counter)
					if err := tunnel.Connect(t.Context()); err != nil {
						t.Fatal(err)
					}
				}
				counter.mu.Lock()
				for conv, size := range counter.convs {
					if _, ok := last[conv]; !ok && size != test.next {
						t.Errorf("the next attempt has %d bytes, expected %d", size, test.next)
					}
				}
				counter.mu.Unlock()
				counter.loseSession(t, states)
				if short, long, err := counter.attempt(t, tunnel); err != nil || !short || long {
					t.Errorf("a later session: 2 bytes %v, 4 bytes %v, %v", short, long, err)
				}
			})
		}
	}
}

// A size that is set is the only one, however much room there is.
func TestShortIDOnlyIfNotSet(t *testing.T) {
	privkey, pubkey := newKey(t)
	server := newSizedServer(t, privkey, 0)
	for _, size := range []int{2, 4} {
		var counter idCounter
		tunnel := newClient(t, counter.start(t, server), pubkey)
		tunnel.TunnelServer.MaxQnameLen, tunnel.TunnelServer.ClientIDSize = tightNames, size
		if err := roundTrip(dialWith(t, tunnel), 200); err != nil {
			t.Fatal(err)
		}
		tunnel.Close()
		if short, long := counter.counts(); (short > 0) != (size == 2) || (long > 0) != (size == 4) {
			t.Errorf("ClientIDSize %d: %d queries with 2 bytes, %d with 4", size, short, long)
		}
	}
}
