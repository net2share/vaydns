package main

import (
	"bytes"
	"io"
	"math/rand"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/net2share/vaydns/turbotunnel"
)

// A DNS router on the same computer can ask from another loopback address for each network of a resolver,
// so that the server can tell the resolvers of a client apart. These addresses are networks like all
// others: 127.0.0.0/8 is not one sender.

func loopback(network byte) net.IP { return net.IPv4(127, 0, network, 1) }

// What the server learns from the queries of one loopback address, over UDP or TCP, does not count for
// another one.
func TestLoopbackNetworks(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sender := new(twoNetworks) // of the queries over TCP
	queries := newTCPQueries(smallNetworkListener{ln, sender, new(atomic.Bool)}, 10, time.Minute)
	t.Cleanup(queries.Close)
	paths := newClientPaths(queries)
	now := time.Unix(1e9, 0)
	addr := func(network byte) net.Addr { return &net.UDPAddr{IP: loopback(network), Port: 53} }
	small := func(what string, network byte, late, always, tcp bool) {
		t.Helper()
		if isLate, isSmall, canUseTCP := paths.small(id, addr(network), true, now); isLate != late || isSmall != always || canUseTCP != tcp {
			t.Errorf("%s: late %v, always small %v, can use TCP %v, expected %v, %v and %v", what, isLate, isSmall, canUseTCP, late, always, tcp)
		}
	}
	askOverTCP := func(network byte) { // and what recvLoop does then
		t.Helper()
		ip := loopback(network)
		sender.small.Store(&ip)
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.Write([]byte("\x00\x01q"))
		_, from := next(t, queries)
		paths.arrived(id, from, nil)
		paths.overTCP(id, now, &now) // in time for a truncated response
	}

	paths.full(id, addr(1), now)
	small("the second address", 2, false, true, false)
	small("the first one, which has asked for a full-size response", 1, true, false, false)
	paths.toldNetwork(id, addr(2), now)
	askOverTCP(2)
	small("the second one after its query over TCP", 2, false, true, true)
	if queries.worksFor(addr(1)) {
		t.Error("TCP works for the first address, because the second one has used it")
	}

	// A third one, in the middle of a session, is new. It is told to use TCP, too.
	small("the third one", 3, false, true, false)
	if !paths.tryNew(id, addr(3), now) {
		t.Error("the third address is not told to use TCP")
	}
	paths.toldNetwork(id, addr(3), now)
	askOverTCP(3)
	small("the third one after its query over TCP", 3, false, true, true)
	small("the second one beside the third one", 2, false, true, true)
	// For a network that has asked for full-size responses, any query of the client over TCP counts.
	small("the first one beside the third one", 1, true, false, true)
	paths.get(id, func(path *clientPath) {
		if n := len(path.networks); n != 3 {
			t.Errorf("%d networks, expected 3", n)
		}
	})
}

// A client uses two resolvers, one of them only for small responses, and the queries of each come from
// another loopback address. While data goes in both directions, those of the second resolver begin to come
// from a third address. The server learns what that one accepts, and the session and the transfer go on.
func TestThirdLoopbackAddressInSession(t *testing.T) {
	conn, stream, _, _ := newSmallBesideLargeFrom(t, true, loopback(1), loopback(2))
	refused, answered := conn.refused.Load(), conn.answered.Load()
	stream.SetDeadline(time.Now().Add(60 * time.Second))
	data := make([]byte, 200_000)
	rand.Read(data)
	go stream.Write(data)
	got := make([]byte, len(data))
	half := len(data) / 2
	if _, err := io.ReadFull(stream, got[:half]); err != nil {
		t.Fatal(err)
	}
	if n := conn.refused.Load() - refused; n > 0 {
		t.Errorf("with two addresses, the server has refused %d queries of the resolver for small responses", n)
	}
	if conn.answered.Load() == answered {
		t.Error("that resolver has got no answer")
	}

	third, overTCP := loopback(3), conn.overTCP.Load()
	conn.small.Store(&third)
	if _, err := io.ReadFull(stream, got[half:]); err != nil {
		t.Fatalf("after the change of the address: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Error("the data has changed")
	}
	if conn.overTCP.Load() == overTCP {
		t.Error("the third address was never told to use TCP")
	}
	refused = conn.refused.Load()
	if err := roundTrip(stream, 20000); err != nil {
		t.Fatal(err)
	}
	if n := conn.refused.Load() - refused; n > 0 {
		t.Errorf("the server has refused %d queries from the third address", n)
	}
}
