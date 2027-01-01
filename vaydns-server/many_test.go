package main

import (
	"context"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/net2share/vaydns/client"
)

// The rules of a client with several resolvers are tested in client/many_test.go, in simulated
// time.

// front is a resolver in front of a server that can be reached in two ways, over UDP and over DoH
// (without TLS), on the same port. Each of them can be blocked: then it drops everything.
type front struct {
	udp, doh               client.Resolver
	udpBlocked, dohBlocked atomic.Bool
	overUDP, overDoH       atomic.Int64 // queries that were not dropped
}

func newFront(t *testing.T, server string) *front { return newFarFront(t, server, 0, 0) }

// newFarFront is like newFront, but over UDP, each query and each answer needs delay, and this share of
// them gets lost.
func newFarFront(t *testing.T, server string, delay time.Duration, loss float64) *front {
	t.Helper()
	f := new(front)
	exchange := func(query []byte) []byte {
		conn, err := net.Dial("udp", server)
		if err != nil {
			return nil
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		conn.Write(query)
		answer := make([]byte, 4096)
		n, err := conn.Read(answer)
		if err != nil {
			return nil
		}
		return answer[:n]
	}
	web := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query, _ := io.ReadAll(r.Body)
		if f.dohBlocked.Load() {
			<-r.Context().Done()
			return
		}
		f.overDoH.Add(1)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(exchange(query))
	}))
	socket, ln := listenUDPAndTCP(t)
	web.Listener.Close()
	web.Listener = ln
	web.Start()
	t.Cleanup(func() { web.CloseClientConnections(); web.Close() })
	addr := web.Listener.Addr().String()
	go func() {
		for {
			query := make([]byte, 4096)
			n, from, err := socket.ReadFrom(query)
			if err != nil {
				return
			}
			if f.udpBlocked.Load() {
				continue
			}
			f.overUDP.Add(1)
			go func() {
				if rand.Float64() < loss {
					return
				}
				time.Sleep(delay)
				if answer := exchange(query[:n]); answer != nil && rand.Float64() >= loss {
					time.Sleep(delay)
					socket.WriteTo(answer, from)
				}
			}()
		}
	}()
	f.udp = client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: addr}
	f.doh = client.Resolver{ResolverType: client.ResolverTypeDOH, ResolverAddr: "http://" + addr + "/dns-query"}
	return f
}

func newClientWith(t *testing.T, pubkey string, resolvers ...client.Resolver) *client.Tunnel {
	t.Helper()
	server, err := client.NewTunnelServer("t.example.com", pubkey)
	if err != nil {
		t.Fatal(err)
	}
	tunnel := &client.Tunnel{TunnelServer: server, Resolvers: resolvers}
	t.Cleanup(func() { tunnel.Close() })
	return tunnel
}

func dialWith(t *testing.T, tunnel *client.Tunnel) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	conn, err := tunnel.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// The same resolver over UDP and over DoH counts as two, and each is judged by itself: if one way is
// blocked from the beginning, the other one carries the session. When it is the other way round
// later, the open connection goes on.
func TestSameResolverTwoWays(t *testing.T) {
	for _, first := range []string{"udp", "doh"} {
		t.Run(first+" blocked first", func(t *testing.T) {
			server, pubkey := newEchoServer(t)
			f := newFront(t, server)
			blockedFirst, other := &f.udpBlocked, &f.dohBlocked
			works, worksLater := &f.overDoH, &f.overUDP
			if first == "doh" {
				blockedFirst, other, works, worksLater = other, blockedFirst, worksLater, works
			}
			blockedFirst.Store(true)
			conn := dialWith(t, newClientWith(t, pubkey, f.udp, f.doh))
			for range 3 {
				if err := echo(conn); err != nil {
					t.Fatalf("with one way blocked: %v", err)
				}
			}
			if works.Load() == 0 || worksLater.Load() != 0 {
				t.Errorf("%d and %d queries went over the open way and the blocked one", works.Load(), worksLater.Load())
			}
			blockedFirst.Store(false)
			other.Store(true)
			if err := echo(conn); err != nil {
				t.Fatalf("after the other way was blocked: %v", err)
			}
			if worksLater.Load() == 0 {
				t.Error("no query went over the way that is open now")
			}
		})
	}
}

// SetResolvers keeps the session, whatever changes: more resolvers, fewer, and only new ones. A list
// that can never work changes nothing.
func TestSetResolvers(t *testing.T) {
	server, pubkey := newEchoServer(t)
	a, b := newFront(t, server), newFront(t, server)
	tunnel := newClientWith(t, pubkey, a.udp)
	conn := dialWith(t, tunnel)
	for _, step := range []struct {
		name string
		list []client.Resolver
		uses []*atomic.Int64 // some of these get queries after it, and the others none
		not  []*atomic.Int64
	}{
		{"one more", []client.Resolver{a.udp, a.doh}, []*atomic.Int64{&a.overUDP, &a.overDoH}, []*atomic.Int64{&b.overUDP}},
		{"without the first", []client.Resolver{a.doh}, []*atomic.Int64{&a.overDoH}, []*atomic.Int64{&a.overUDP, &b.overUDP}},
		{"only new ones", []client.Resolver{b.udp, b.doh}, []*atomic.Int64{&b.overUDP, &b.overDoH}, []*atomic.Int64{&a.overUDP, &a.overDoH}},
	} {
		if err := tunnel.SetResolvers(step.list); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if err := echo(conn); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		time.Sleep(200 * time.Millisecond) // for what was under way before
		var before, after int64
		count := func(list []*atomic.Int64) (n int64) {
			for _, c := range list {
				n += c.Load()
			}
			return n
		}
		before = count(step.not)
		used := count(step.uses)
		for range 3 {
			if err := echo(conn); err != nil {
				t.Fatalf("%s: %v", step.name, err)
			}
		}
		if after = count(step.not); after != before {
			t.Errorf("%s: a resolver that is not in the list got %d queries", step.name, after-before)
		}
		if count(step.uses) == used {
			t.Errorf("%s: the resolvers in the list got no query", step.name)
		}
	}
	for name, list := range map[string][]client.Resolver{
		"at least one resolver": nil,
		"Resolvers[1]":          {a.udp, {ResolverType: client.ResolverTypeUDP, ResolverAddr: "no port"}},
	} {
		if err := tunnel.SetResolvers(list); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("SetResolvers(%v): %v", list, err)
		}
	}
	if err := echo(conn); err != nil {
		t.Errorf("after an error of SetResolvers: %v", err)
	}
}

// A tunnel that has used Resolver so far keeps its session as well.
func TestSetResolversInsteadOfOne(t *testing.T) {
	server, pubkey := newEchoServer(t)
	f := newFront(t, server)
	tunnel := newClient(t, server, pubkey)
	defer tunnel.Close()
	conn := dialWith(t, tunnel)
	if err := echo(conn); err != nil {
		t.Fatal(err)
	}
	if err := tunnel.SetResolvers([]client.Resolver{f.udp, f.doh}); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(20 * time.Second); f.overUDP.Load()+f.overDoH.Load() == 0; {
		if err := echo(conn); err != nil {
			t.Fatal(err)
		}
		if time.Now().After(end) {
			t.Fatal("the new resolvers get no queries")
		}
	}
	if err := echo(conn); err != nil {
		t.Errorf("the open connection: %v", err)
	}
}

// After SetResolvers, the resolver that a tunnel has used so far gets nothing more, also if none of the
// new ones can be reached: everybody on the way may see the domain in its queries. The session waits
// for one that works.
func TestSetResolversLeavesOld(t *testing.T) {
	server, pubkey := newEchoServer(t)
	refused := client.Resolver{ResolverType: client.ResolverTypeDOT, ResolverAddr: "127.0.0.1:9", Fingerprints: "none"}
	for _, before := range []string{"Resolver", "Resolvers", "old steps"} {
		t.Run(before, func(t *testing.T) {
			t.Parallel()
			f := newFront(t, server)
			tunnel := newClientWith(t, pubkey)
			tunnel.Resolver = f.udp
			var conn net.Conn
			switch before {
			case "Resolver":
				conn = dialWith(t, tunnel)
			case "Resolvers":
				tunnel.Resolver, tunnel.Resolvers = client.Resolver{}, []client.Resolver{f.udp}
				conn = dialWith(t, tunnel)
			case "old steps":
				tunnel.Resolver, tunnel.Resolvers = client.Resolver{}, []client.Resolver{f.udp}
				conn = connectTunnel(t, tunnel)
			}
			if err := echo(conn); err != nil {
				t.Fatal(err)
			}
			go conn.Write(make([]byte, 20000)) // so that much is to be sent
			time.Sleep(50 * time.Millisecond)
			if err := tunnel.SetResolvers([]client.Resolver{refused}); err != nil {
				t.Fatal(err)
			}
			// What was sent before can still arrive, on a slow computer also later. TestNothingAfterLeave in client is about that.
			n := f.overUDP.Load()
			for range 20 {
				before := n
				time.Sleep(500 * time.Millisecond)
				if n = f.overUDP.Load(); n == before {
					break
				}
			}
			time.Sleep(4 * time.Second)
			if n = f.overUDP.Load() - n; n > 0 {
				t.Errorf("the old resolver got %d queries", n)
			}
			if err := tunnel.SetResolvers([]client.Resolver{refused, f.doh}); err != nil {
				t.Fatal(err)
			}
			conn.SetDeadline(time.Now().Add(15 * time.Second))
			if _, err := io.CopyN(io.Discard, conn, 20000); err != nil {
				t.Errorf("the open connection, with a resolver that works: %v", err)
			}
		})
	}
}

// SetResolvers also closes the connection of before at once, with all that waits there.
func TestSetResolversClosesOld(t *testing.T) {
	server, pubkey := newEchoServer(t)
	f := newFront(t, server)
	tunnel := newClientWith(t, pubkey)
	old := closingConn{closed: new(atomic.Bool), sent: new(atomic.Int32)}
	tunnel.Resolver = client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
		var err error
		old.PacketConn, err = f.udp.PacketConn(ctx)
		return old, err
	}}
	conn := dialWith(t, tunnel)
	if err := echo(conn); err != nil {
		t.Fatal(err)
	}
	go conn.Write(make([]byte, 100000))
	time.Sleep(50 * time.Millisecond)
	if err := tunnel.SetResolvers([]client.Resolver{{ResolverType: client.ResolverTypeTCP, ResolverAddr: "127.0.0.1:9"}}); err != nil {
		t.Fatal(err)
	}
	sent := old.sent.Load()
	begin := time.Now()
	waitFor(t, "the end of the old connection", old.closed.Load)
	if d := time.Since(begin); d > 3*time.Second {
		t.Errorf("it was closed after %v", d)
	}
	if n := old.sent.Load() - sent; n > 1 { // one may have been on its way
		t.Errorf("it has got %d more queries", n)
	}
}

// A new list ends the pause after failures.
func TestSetResolversDuringPause(t *testing.T) {
	server, pubkey := newEchoServer(t)
	f := newFront(t, server)
	refused := client.Resolver{ResolverType: client.ResolverTypeTCP, ResolverAddr: "127.0.0.1:9"}
	for _, before := range []string{"Resolver", "Resolvers"} {
		t.Run(before, func(t *testing.T) {
			t.Parallel()
			tunnel := newClientWith(t, pubkey, refused)
			if before == "Resolver" {
				tunnel.Resolver, tunnel.Resolvers = refused, nil
			}
			tunnel.ReconnectMinDelay, tunnel.ReconnectMaxDelay = 50*time.Millisecond, time.Hour
			states := recordStates(tunnel)
			go tunnel.Serve(t.Context(), newMemoryListener())
			waitFor(t, "seven failures", func() bool { return states.count(client.StateDisconnected) == 7 }) // now it is 3.2 s
			begin := time.Now()
			if err := tunnel.SetResolvers([]client.Resolver{refused, f.udp}); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "a session", func() bool { return states.count(client.StateConnected) == 1 })
			if d := time.Since(begin); d > 1500*time.Millisecond {
				t.Errorf("there was a session %v after SetResolvers", d)
			}
		})
	}
}

// onLines runs a test with resolvers that are 170 ms away, without and with losses.
func onLines(t *testing.T, test func(t *testing.T, newFront func(server string) *front)) {
	for _, loss := range []float64{0, 0.1} {
		t.Run(fmt.Sprint("loss ", loss), func(t *testing.T) {
			t.Parallel()
			test(t, func(server string) *front { return newFarFront(t, server, 85*time.Millisecond, loss) })
		})
	}
}

// A new list helps an attempt to connect that is under way: it does not have to fail first.
func TestSetResolversDuringAttempt(t *testing.T) {
	server, pubkey := newEchoServer(t)
	onLines(t, func(t *testing.T, newFront func(string) *front) {
		silent, alsoSilent, good := newFront(server), newFront(server), newFront(server)
		silent.udpBlocked.Store(true)
		alsoSilent.udpBlocked.Store(true)
		tunnel := newClientWith(t, pubkey, silent.udp, alsoSilent.udp)
		tunnel.HandshakeTimeout = 2 * time.Minute
		states := recordStates(tunnel)
		connected := make(chan error, 1)
		go func() { connected <- tunnel.Connect(t.Context()) }()
		time.Sleep(4 * time.Second)
		begin := time.Now()
		if err := tunnel.SetResolvers([]client.Resolver{alsoSilent.udp, good.udp}); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-connected:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(15 * time.Second):
			t.Fatal("no session 15 seconds after SetResolvers")
		}
		t.Logf("connected after %v", time.Since(begin))
		onlyFirstSession(t, states)
	})
}

// When all resolvers in use have failed, a new list brings the session back, with its open connections.
func TestSetResolversAfterFailure(t *testing.T) {
	server, pubkey := newEchoServer(t)
	onLines(t, func(t *testing.T, newFront func(string) *front) {
		first, second, good := newFront(server), newFront(server), newFront(server)
		tunnel := newClientWith(t, pubkey, first.udp, second.udp)
		states := recordStates(tunnel)
		conn := dialWith(t, tunnel)
		if err := roundTrip(conn, 3000); err != nil {
			t.Fatal(err)
		}
		first.udpBlocked.Store(true)
		second.udpBlocked.Store(true)
		time.AfterFunc(4*time.Second, func() {
			if err := tunnel.SetResolvers([]client.Resolver{second.udp, good.udp}); err != nil {
				t.Error(err)
			}
		})
		begin := time.Now()
		echoWithin(t, conn, 14*time.Second) // the session would end after 15
		t.Logf("the connection goes on after %v", time.Since(begin)-4*time.Second)
		if err := roundTrip(conn, 3000); err != nil {
			t.Error(err)
		}
		onlyFirstSession(t, states)
	})
}

// When all resolvers have asked for a pause, the error says so.
func TestPauseOfSeveral(t *testing.T) {
	_, pubkey := newEchoServer(t)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(web.Close)
	var resolvers []client.Resolver
	for _, path := range []string{"/one", "/two"} {
		resolvers = append(resolvers, client.Resolver{ResolverType: client.ResolverTypeDOH, ResolverAddr: web.URL + path})
	}
	tunnel := newClientWith(t, pubkey, resolvers...)
	tunnel.HandshakeTimeout = 300 * time.Millisecond
	const text = "waits for the DoH resolver"
	waitFor(t, "the pause", func() bool { return strings.Contains(tunnel.Connect(t.Context()).Error(), text) })
	var others []error
	for range 10 { // now, nothing at all is sent
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		if err := tunnel.Connect(ctx); !strings.Contains(err.Error(), text) {
			others = append(others, err)
		}
		cancel()
	}
	if len(others) > 3 { // on a busy machine, the time can be over before the client has looked at the pause
		t.Errorf("%d of 10 errors during the pause do not name it: %v", len(others), others[0])
	}
}

// Resolver and Resolvers together are an error, because one of them would have no effect.
func TestResolverAndResolvers(t *testing.T) {
	_, pubkey := newEchoServer(t)
	r := client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: "127.0.0.1:9"}
	tunnel := newClientWith(t, pubkey, r)
	tunnel.Resolver = r
	if err := tunnel.Connect(t.Context()); err == nil || !strings.Contains(err.Error(), "set only one of them") {
		t.Errorf("Connect returned %v", err)
	}
}

// combined is what a program can use to combine resolvers itself, as the guide has shown until v0.3:
// each query goes to the next one.
type combined struct {
	net.PacketConn // for the other methods
	conns          []net.PacketConn
	next           atomic.Int32
	answers        chan []byte
	ctx            context.Context
}

func combine(resolvers ...client.Resolver) client.Resolver {
	return client.Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
		c := &combined{answers: make(chan []byte), ctx: ctx}
		for _, r := range resolvers {
			conn, err := r.PacketConn(ctx)
			if err != nil {
				return nil, err
			}
			c.PacketConn, c.conns = conn, append(c.conns, conn)
			go func() {
				for {
					p := make([]byte, 4096)
					n, _, err := conn.ReadFrom(p)
					if err != nil {
						return
					}
					select {
					case c.answers <- p[:n]:
					case <-ctx.Done():
						return
					}
				}
			}()
		}
		return c, nil
	}}
}

func (c *combined) WriteTo(p []byte, addr net.Addr) (int, error) {
	return c.conns[int(c.next.Add(1))%len(c.conns)].WriteTo(p, addr)
}

func (c *combined) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case answer := <-c.answers:
		return copy(p, answer), nil, nil
	case <-c.ctx.Done():
		return 0, nil, net.ErrClosed
	}
}

func (c *combined) Close() error {
	for _, conn := range c.conns {
		conn.Close()
	}
	return nil
}

// A program that combines resolvers itself with Open can go on doing so, alone and as one entry of
// Resolvers, also after Reset.
func TestOwnCombination(t *testing.T) {
	server, pubkey := newEchoServer(t)
	for _, alone := range []bool{true, false} {
		t.Run(fmt.Sprint("alone ", alone), func(t *testing.T) {
			t.Parallel()
			a, b, other := newFront(t, server), newFront(t, server), newFront(t, server)
			tunnel := newClientWith(t, pubkey)
			if alone {
				tunnel.Resolver = combine(a.udp, b.doh)
			} else {
				tunnel.Resolvers = []client.Resolver{combine(a.udp, b.doh), other.udp}
			}
			conn := dialWith(t, tunnel)
			if err := roundTrip(conn, 20000); err != nil {
				t.Fatal(err)
			}
			tunnel.Reset()
			if err := roundTrip(conn, 20000); err != nil {
				t.Fatalf("after Reset: %v", err)
			}
			if a.overUDP.Load() == 0 || b.overDoH.Load() == 0 {
				t.Errorf("the resolvers got %d and %d queries", a.overUDP.Load(), b.overDoH.Load())
			}
			if alone {
				return
			}
			a.udpBlocked.Store(true)
			b.dohBlocked.Store(true)
			if err := roundTrip(conn, 5000); err != nil {
				t.Errorf("when the combined ones are silent: %v", err)
			}
		})
	}
}

// The old steps use all Resolvers as well.
func TestOldStepsWithSeveral(t *testing.T) {
	server, pubkey := newEchoServer(t)
	resolvers, dead := allKinds(t, server, pubkey, newNetwork())
	tunnel := newClientWith(t, pubkey, resolvers...)
	conn := connectTunnel(t, tunnel)
	if err := roundTrip(conn, 10000); err != nil {
		t.Fatal(err)
	}
	for i := range dead[1:] {
		dead[i].Store(true)
	}
	if err := roundTrip(conn, 2000); err != nil {
		t.Errorf("with one that works: %v", err)
	}
}

// allKinds returns a resolver of each kind in front of the server, and what makes it silent. All of
// their connections are from network.
func allKinds(t *testing.T, server, pubkey string, network *network) (resolvers []client.Resolver, dead []*atomic.Bool) {
	t.Helper()
	trustTestServers(t)
	f := newFront(t, server)
	f.udp.DialContext = network.dial
	resolvers, dead = append(resolvers, f.udp), append(dead, &f.udpBlocked)
	for _, kind := range []struct {
		name, prefix, suffix string
		resolverType         client.ResolverType
	}{
		{"TCP", "", "", client.ResolverTypeTCP},
		{"DoT", "", "", client.ResolverTypeDOT},
		{"DoH/2", "https://", "/dns-query", client.ResolverTypeDOH},
	} {
		r := startResolver(t, kind.name, server)
		resolvers = append(resolvers, client.Resolver{ResolverType: kind.resolverType, ResolverAddr: kind.prefix + r.addr + kind.suffix, DialContext: network.dial})
		dead = append(dead, &r.dead)
	}
	return resolvers, dead
}

// Resolvers of all kinds carry one session together. Whichever of them is the only one that answers,
// the open connection goes on.
func TestSeveralKinds(t *testing.T) {
	server, pubkey := newEchoServer(t)
	resolvers, dead := allKinds(t, server, pubkey, newNetwork())
	conn := dialWith(t, newClientWith(t, pubkey, resolvers...))
	if err := roundTrip(conn, 20000); err != nil {
		t.Fatalf("with all of them: %v", err)
	}
	for i, r := range resolvers {
		dead[i].Store(false)
		for j := range dead {
			if j != i {
				dead[j].Store(true)
			}
		}
		if err := roundTrip(conn, 2000); err != nil {
			t.Fatalf("with %s only: %v", r.ResolverType, err)
		}
	}
}

// After a change of the network, Reset brings the session back with its streams, and nothing stays open
// after Close.
func TestResetSeveral(t *testing.T) {
	server, pubkey := newEchoServer(t)
	network := newNetwork()
	resolvers, _ := allKinds(t, server, pubkey, network)
	tunnel := newClientWith(t, pubkey, resolvers...)
	states := recordStates(tunnel)
	conn := dialWith(t, tunnel)
	echoWithin(t, conn, 20*time.Second)
	for range 3 {
		network.change()
		tunnel.Reset()
		echoWithin(t, conn, 5*time.Second)
		time.Sleep(time.Second) // so that the next one takes effect at once
	}
	onlyFirstSession(t, states)
	tunnel.Close()
	waitFor(t, "the end of all connections", func() bool { return network.open.Load() == 0 })
}

// After SetResolvers, the limit of the field Resolver does not count any more, also in the same session.
func TestLimitOfResolverBeforeList(t *testing.T) {
	server, pubkey := newEchoServer(t)
	first, next := newFront(t, server), newFront(t, server)
	tunnel := newClientWith(t, pubkey)
	tunnel.Resolver = first.udp
	tunnel.Resolver.RPS = 20
	conn := dialWith(t, tunnel)
	if err := echo(conn); err != nil {
		t.Fatal(err)
	}
	if err := tunnel.SetResolvers([]client.Resolver{next.udp}); err != nil {
		t.Fatal(err)
	}
	go conn.Write(make([]byte, 1<<20))
	go io.Copy(io.Discard, conn)
	for end := time.Now().Add(20 * time.Second); next.overUDP.Load() < 1000; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("only %d queries in 20 s", next.overUDP.Load())
		}
	}
}
