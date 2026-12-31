package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
)

// smallNetwork is where the queries of smallResolver usually seem to come from.
var smallNetwork = net.IPv4(192, 0, 2, 1)

// twoNetworks is the UDP socket of a server. Queries for responses of 512 bytes seem to come from small,
// and all others from large. On all systems, tests have only one network.
type twoNetworks struct {
	net.PacketConn
	large             net.IP
	small             atomic.Pointer[net.IP]
	refused, answered atomic.Int32 // responses to small with an error, and without one
	truncated         atomic.Int32 // of the latter
	overTCP           atomic.Int32 // queries of smallResolver over TCP

	// If it is not 0, small has so many networks: queries over UDP come from each of them in turn, and those over TCP from the
	// last one, which asks over UDP only after a while.
	many, next atomic.Int32
}

func (c *twoNetworks) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err != nil {
		return n, addr, err
	}
	ip := c.large
	if n > 12 && binary.BigEndian.Uint16(p[n-8:]) == 512 {
		ip = *c.small.Load()
		if many := c.many.Load(); many > 0 {
			n := c.next.Add(1)
			if n < 20*many {
				many--
			}
			ip = net.IPv4(198, 18, byte(n%many), 1)
		}
	}
	return n, &net.UDPAddr{IP: ip, Port: addr.(*net.UDPAddr).Port}, nil
}

func (c *twoNetworks) WriteTo(p []byte, addr net.Addr) (int, error) {
	udp := addr.(*net.UDPAddr)
	real := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: udp.Port}
	if udp.IP.Equal(c.large) {
		return c.PacketConn.WriteTo(p, real)
	}
	if p[3]&0xf != dns.RcodeNoError {
		c.refused.Add(1)
	} else {
		c.answered.Add(1)
		if p[2]&0x02 != 0 {
			c.truncated.Add(1)
		}
	}
	return c.PacketConn.WriteTo(p, real)
}

// smallNetworkListener is the same for TCP, which only smallResolver uses. When isBlocked is set, nothing
// arrives any more, as behind a firewall.
type smallNetworkListener struct {
	net.Listener
	networks  *twoNetworks
	isBlocked *atomic.Bool
}

func (l smallNetworkListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return smallNetworkConn{conn, l.networks, l.isBlocked}, nil
}

type smallNetworkConn struct {
	net.Conn
	networks  *twoNetworks
	isBlocked *atomic.Bool
}

func (c smallNetworkConn) Read(p []byte) (int, error) {
	for {
		n, err := c.Conn.Read(p)
		if err != nil || !c.isBlocked.Load() {
			return n, err
		}
	}
}

func (c smallNetworkConn) RemoteAddr() net.Addr {
	ip := *c.networks.small.Load()
	if many := c.networks.many.Load(); many > 0 {
		ip = net.IPv4(198, 18, byte(many-1), 1)
	}
	return &net.TCPAddr{IP: ip, Port: c.Conn.RemoteAddr().(*net.TCPAddr).Port}
}

// A client uses two resolvers at the same time, and one of them accepts only small responses. The
// server must not take its queries for late repeats of the other one: neither while both work, nor when
// the other one stops.
func TestSmallResolverBesideLarge(t *testing.T) {
	for _, test := range []struct {
		name        string
		tcp         bool // whether the server can be asked over TCP
		size, times int  // of the messages, which must be small without TCP
	}{{"TCP", true, 20000, 1}, {"no TCP", false, 50, 20}} {
		t.Run(test.name, func(t *testing.T) {
			conn, stream, isStopped, _ := newSmallBesideLarge(t, test.tcp)
			for _, what := range []string{"with both resolvers", "after the end of the other one"} {
				refused, answered := conn.refused.Load(), conn.answered.Load()
				for range test.times {
					if err := roundTrip(stream, test.size); err != nil {
						t.Fatalf("%s: %v", what, err)
					}
				}
				if n := conn.refused.Load() - refused; n > 0 {
					t.Errorf("%s: the server has refused %d queries of the resolver for small responses", what, n)
				}
				if conn.answered.Load() == answered {
					t.Errorf("%s: that resolver has got no answer", what)
				}
				isStopped.Store(true)
			}
		})
	}
}

// As long as queries come over TCP, the resolver is told to use it again and again.
func TestSmallResolverWhileTCPWorks(t *testing.T) {
	conn, stream, _, _ := newSmallBesideLarge(t, true)
	for start := time.Now(); time.Since(start) < noTCPDelay+500*time.Millisecond; {
		if err := roundTrip(stream, 2000); err != nil {
			t.Fatal(err)
		}
	}
	truncated := conn.truncated.Load()
	for range 5 {
		if err := roundTrip(stream, 20000); err != nil {
			t.Fatal(err)
		}
	}
	if n := conn.truncated.Load() - truncated; n < 5 {
		t.Errorf("only %d responses were truncated", n)
	}
}

// When TCP stops after it has worked, the data must not go into truncated responses any more, because
// nobody can fetch it.
func TestSmallResolverWhenTCPStops(t *testing.T) {
	conn, stream, _, isBlocked := newSmallBesideLarge(t, true)
	isBlocked.Store(true)
	for start := time.Now(); time.Since(start) < noTCPDelay+500*time.Millisecond; {
		if err := roundTrip(stream, 2000); err != nil {
			t.Fatal(err)
		}
	}
	truncated, answered := conn.truncated.Load(), conn.answered.Load()
	for range 5 {
		if err := roundTrip(stream, 20000); err != nil {
			t.Fatal(err)
		}
	}
	truncated, answered = conn.truncated.Load()-truncated, conn.answered.Load()-answered
	if truncated > 3 || answered < 20 {
		t.Errorf("%d of %d responses were truncated", truncated, answered)
	}
}

// The resolver for large responses stops, and TCP of the other one hangs for a moment, for example because a packet gets lost. The
// session must go on as soon as TCP works again. Also when the first one comes back.
func TestSmallResolverWhenTCPHangs(t *testing.T) {
	for _, test := range []struct {
		hangs, away time.Duration // away is how long the first one is, or 0 for ever
		isNew       bool          // whether the other one has not used TCP yet
	}{
		{500 * time.Millisecond, 0, false}, {1500 * time.Millisecond, 0, false}, {3 * time.Second, 0, false}, {time.Hour, 4 * time.Second, false},
		{1500 * time.Millisecond, 0, true}, {4 * time.Second, 0, true},
	} {
		t.Run(fmt.Sprintf("hangs %v, away %v, new %v", test.hangs, test.away, test.isNew), func(t *testing.T) {
			t.Parallel()
			conn, stream, isStopped, isBlocked := newSmallBesideLarge(t, true)
			if test.isNew {
				conn.small.Store(&net.IP{192, 0, 3, 1})
			}
			isStopped.Store(true)
			isBlocked.Store(true)
			time.AfterFunc(test.hangs, func() { isBlocked.Store(false) })
			if test.away > 0 {
				time.AfterFunc(test.away, func() { isStopped.Store(false) })
			}
			start := time.Now()
			for range 3 {
				if err := roundTrip(stream, 5000); err != nil {
					t.Fatalf("after %v: %v", time.Since(start), err)
				}
			}
			if d := time.Since(start); d > 18*time.Second { // the session would end after 20 s
				t.Errorf("the data needed %v", d)
			}
		})
	}
}

// A large resolver that accepts only small responses over UDP asks from many networks, but has one TCP connection, from one of them. The
// server must learn that TCP works for all of them, and not refuse their queries. That one can be the last to ask over UDP.
func TestSmallResolverWithManyNetworks(t *testing.T) {
	conn, stream, isStopped, _ := newSmallBesideLarge(t, true)
	conn.many.Store(48)
	isStopped.Store(true)
	for start := time.Now(); ; {
		refused, answered := conn.refused.Load(), conn.answered.Load()
		if err := roundTrip(stream, 20000); err != nil {
			t.Fatalf("after %v: %v", time.Since(start), err)
		}
		refused, answered = conn.refused.Load()-refused, conn.answered.Load()-answered
		if answered > 20 && refused*50 <= answered { // some are under way when the resolver is told
			return
		}
		if time.Since(start) > 15*time.Second {
			t.Fatalf("the server still refuses %d of %d queries", refused, refused+answered)
		}
	}
}

// newSmallBesideLarge returns the socket of a server, a stream of a client that uses it through both
// resolvers, and what stops the large one and TCP.
func newSmallBesideLarge(t *testing.T, withTCP bool) (conn *twoNetworks, stream net.Conn, isStopped, isBlocked *atomic.Bool) {
	t.Helper()
	return newSmallBesideLargeFrom(t, withTCP, net.IPv4(127, 0, 0, 1), smallNetwork)
}

// newSmallBesideLargeFrom is the same, with the addresses that the queries seem to come from.
func newSmallBesideLargeFrom(t *testing.T, withTCP bool, large, small net.IP) (conn *twoNetworks, stream net.Conn, isStopped, isBlocked *atomic.Bool) {
	t.Helper()
	isStopped, isBlocked = new(atomic.Bool), new(atomic.Bool)
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { upstream.Close() })
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); io.Copy(conn, conn) }()
		}
	}()
	udp, tcp := listenUDPAndTCP(t)
	addr := udp.LocalAddr().String()
	conn = &twoNetworks{PacketConn: udp, large: large}
	conn.small.Store(&small)
	var listener net.Listener
	if withTCP {
		listener = smallNetworkListener{tcp, conn, isBlocked}
	}
	privkey, err := noise.GeneratePrivkey()
	if err != nil {
		t.Fatal(err)
	}
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	goRun(t, conn, func() {
		run(privkey, oneDomain(domain), upstream.Addr().String(), conn, listener, nil, defaultIdleTimeout, defaultKeepAlive,
			100, 100, turbotunnel.QueueOverflowDrop, turbotunnel.WireConfig{ClientIDSize: turbotunnel.DefaultClientIDSize})
	})

	var tooLarge atomic.Int32
	largeResolver := newRelay(t, addr, func(answer []byte) []byte {
		if isStopped.Load() {
			return nil
		}
		return answer
	})
	tunnel, _ := newOpenTunnel(t, hex.EncodeToString(noise.PubkeyFromPrivkey(privkey)), []client.Resolver{
		{ResolverType: client.ResolverTypeUDP, ResolverAddr: largeResolver},
		{ResolverType: client.ResolverTypeUDP, ResolverAddr: smallResolver(t, addr, &conn.overTCP, &tooLarge)},
	})
	stream = connectTunnel(t, tunnel)
	// Before the first query over TCP, the server does not know that it can use that.
	for range 100 {
		if !withTCP || conn.overTCP.Load() > 0 {
			break
		}
		if err := roundTrip(stream, 5000); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(100 * time.Millisecond) // for the answers to what was under way then
	return conn, stream, isStopped, isBlocked
}
