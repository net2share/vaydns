package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/kcpcheck"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
)

// newSizedServer starts an echo server that accepts only ClientIDs of size bytes.
func newSizedServer(t *testing.T, privkey []byte, size int) (addr string) {
	t.Helper()
	return newFilteredServer(t, privkey, size, new(segmentFilter))
}

// newFilteredServer is the same with a filter for its answers.
func newFilteredServer(t *testing.T, privkey []byte, size int, filter *segmentFilter) (addr string) {
	t.Helper()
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
	dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dnsConn.Close() })
	goRun(t, dnsConn, func() {
		run(privkey, oneDomain(dns.Name{[]byte("t"), []byte("example"), []byte("com")}), upstream.Addr().String(), filteredConn{dnsConn, filter}, nil, nil,
			defaultIdleTimeout, defaultKeepAlive, 100, 100, turbotunnel.QueueOverflowDrop, turbotunnel.WireConfig{ClientIDSize: size})
	})
	return dnsConn.LocalAddr().String()
}

func newKey(t *testing.T) (privkey []byte, pubkey string) {
	t.Helper()
	privkey, err := noise.GeneratePrivkey()
	if err != nil {
		t.Fatal(err)
	}
	return privkey, hex.EncodeToString(noise.PubkeyFromPrivkey(privkey))
}

// newSwitch passes each query on to the servers that choose returns for its payload, and the
// answer of the first one back after delay.
func newSwitch(t *testing.T, choose func(payload []byte) (delay time.Duration, servers []string)) (addr string) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	goRun(t, conn, func() {
		for {
			buf := make([]byte, 4096)
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			query, err := dns.MessageFromWireFormat(buf[:n])
			if err != nil {
				t.Error(err)
				return
			}
			_, payload := responseFor(&query, dns.Name{[]byte("t"), []byte("example"), []byte("com")})
			delay, servers := choose(payload)
			var conns []net.Conn
			for _, server := range servers { // here, so that the order of the queries stays the same
				out, err := net.Dial("udp", server)
				if err != nil { // A busy system may have no memory for a socket. Then the query is lost.
					t.Log(err)
					for _, out := range conns {
						out.Close()
					}
					conns = nil
					break
				}
				out.Write(buf[:n])
				conns = append(conns, out)
			}
			if len(conns) == 0 {
				continue
			}
			go func() {
				conns[0].SetReadDeadline(time.Now().Add(5 * time.Second))
				n, err := conns[0].Read(buf)
				for _, out := range conns {
					out.Close()
				}
				if err == nil {
					time.Sleep(delay)
					conn.WriteTo(buf[:n], addr)
				}
			}()
		}
	})
	return conn.LocalAddr().String()
}

// uses2 is what the client logs when it finds an old server.
const uses2 = "using client IDs of 2 bytes, because the server does not answer to those of 4 bytes"

// worksWithBoth returns whether a query with 4 bytes also works with a server for 2. That takes the
// third byte for the length of a packet, so it finds the real one if this is 1, or 2 before a
// filler.
func worksWithBoth(payload []byte) bool {
	if idSizeOf(payload) != 4 || len(payload) < 4 {
		return false
	}
	for r := bytes.NewReader(payload[2:]); ; {
		p, err := nextPacket(r)
		if err != nil {
			return false
		}
		if kcpcheck.Valid(p) {
			return true
		}
	}
}

// The client finds the size that the server understands, over every kind of UDP connection.
// Several tunnels of a program do not disturb each other.
func TestFindIDSize(t *testing.T) {
	hook := recordLog(t, log.InfoLevel)
	privkey, pubkey := newKey(t)
	servers := map[int]string{2: newSizedServer(t, privkey, 2), 4: newSizedServer(t, privkey, 4)}
	t.Run("tunnels", func(t *testing.T) {
		for size, addr := range servers {
			for name, resolver := range map[string]client.Resolver{
				"UDP":           {ResolverType: client.ResolverTypeUDP, ResolverAddr: addr},
				"shared socket": {ResolverType: client.ResolverTypeUDP, ResolverAddr: addr, UDPSharedSocket: true},
				"Open": {Open: func(ctx context.Context) (net.PacketConn, error) {
					return client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: addr}.PacketConn(ctx)
				}},
			} {
				t.Run(fmt.Sprintf("%s, server with %d bytes", name, size), func(t *testing.T) {
					t.Parallel()
					tunnel := newClient(t, addr, pubkey)
					tunnel.Resolver = resolver
					defer tunnel.Close()
					if err := roundTrip(connectTunnel(t, tunnel), 10_000); err != nil {
						t.Error(err)
					}
				})
			}
		}
	})
	// One in 256 IDs of 4 bytes also works with the old server.
	if n := logged(hook, uses2); n < 2 || n > 3 {
		t.Errorf("%d tunnels use 2 bytes, expected 3", n)
	}
}

// On a server for all types, that works with each of them: a query with a wrong size gets an answer without
// data, and not an error, which would say nothing about the size.
func TestFindIDSizeWithAllTypes(t *testing.T) {
	serveAllTypes(t)
	hook := recordLog(t, log.InfoLevel)
	otherDefaultInfo.reset()
	privkey, pubkey := newKey(t)
	addr := newSizedServer(t, privkey, 2)
	t.Run("tunnels", func(t *testing.T) {
		for _, name := range []string{"txt", "null", "https", "65400", "aaaa", "cname", "ptr", "ns", "a"} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				tunnel := newClient(t, addr, pubkey)
				defer tunnel.Close()
				tunnel.TunnelServer.RecordType = name
				if err := roundTrip(connectTunnel(t, tunnel), 10_000); err != nil {
					t.Error(err)
				}
			})
		}
	})
	if n := logged(hook, "a client uses client IDs of 4 bytes, but the server accepts only 2"); n != 1 {
		t.Errorf("%d messages about the size", n)
	}
}

// If the client cannot find the size, both sides say what is wrong, with each type.
func TestWrongIDSizeWithAllTypes(t *testing.T) {
	serveAllTypes(t)
	hook := recordLog(t, log.InfoLevel)
	privkey, pubkey := newKey(t)
	addr := newSizedServer(t, privkey, 0)
	for _, name := range []string{"txt", "https", "cname", "aaaa", "a"} {
		// About one in 100 of the random IDs of 8 bytes looks like another size to the server: it
		// can read the packets after it, or it warns about 7 bytes. So there are three attempts.
		for attempt := 1; ; attempt++ {
			hook.Reset()
			idSizeWarning.reset()
			tunnel := newClient(t, addr, pubkey)
			tunnel.TunnelServer.RecordType = name
			tunnel.TunnelServer.ClientIDSize = 8
			tunnel.HandshakeTimeout = 3 * time.Second // the server believes type a only after a while
			err := tunnel.Connect(t.Context())
			tunnel.Close()
			isRight := err != nil && strings.Contains(err.Error(), "it uses another client ID size")
			hasWarning := logged(hook, "a client with client IDs of 8 bytes cannot connect: the server accepts 4 or 2 bytes") > 0
			if isRight && hasWarning {
				break
			}
			if attempt == 3 {
				t.Errorf("%s: %v, warning: %v", name, err, hasWarning)
				break
			}
		}
	}
}

// A server that uses another size answers, but never completes a handshake. The log says why.
func TestFindNoIDSize(t *testing.T) {
	hook := recordLog(t, log.InfoLevel)
	privkey, pubkey := newKey(t)
	tunnel := newClient(t, newSizedServer(t, privkey, 8), pubkey)
	done := make(chan error, 1)
	go func() { done <- tunnel.ListenAndServe("127.0.0.1:0") }()
	waitFor(t, "the warning", func() bool { return logged(hook, "client IDs neither of 4 bytes nor of 2: set ClientIDSize") > 0 })
	tunnel.Close()
	<-done
	if n := logged(hook, "using client IDs"); n > 0 {
		t.Errorf("%d messages about a size", n)
	}
}

// A server with client IDs of another size answers, but never gets further. With several domains, it can also be another server, and the log names the
// domain. With only one, also after SetDomains, the advice is about the size. TestFindNoIDSize is for a tunnel that never had several.
func TestFindNoIDSizeWithDomains(t *testing.T) {
	names := []string{"t.example.com", "t.example.org"}
	const size, domain = "client IDs neither of 4 bytes nor of 2: set ClientIDSize", "the server of the domain t.example.com answers, but not to this tunnel: the domain may lead to another server than the others"
	for _, test := range []struct{ first, then, wanted, other string }{{"both", "", domain, size}, {"both", "one", size, domain}, {"one", "", size, domain}} {
		t.Run(test.first+test.then, func(t *testing.T) {
			hook := recordLog(t, log.InfoLevel)
			privkey, pubkey := newKey(t)
			list := names
			if test.first == "one" {
				list = names[:1]
			}
			tunnel := newDomainsClient(t, pubkey, client.Resolver{ResolverType: client.ResolverTypeUDP, ResolverAddr: newSizedServer(t, privkey, 8)}, list...)
			if test.then == "one" {
				if err := tunnel.SetDomains(mustParseNames(t, names[:1]...)); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			go func() { done <- tunnel.ListenAndServe("127.0.0.1:0") }()
			waitFor(t, "a warning", func() bool { return logged(hook, size)+logged(hook, domain) > 0 })
			tunnel.Close()
			<-done
			if n, others := logged(hook, test.wanted), logged(hook, test.other); n != 1 || others > 0 {
				t.Errorf("%d warnings as expected, %d others", n, others)
			}
		})
	}
}

// When the server is updated, or an older one comes back, the client connects again.
func TestIDSizeAfterUpdate(t *testing.T) {
	hook := recordLog(t, log.DebugLevel)
	privkey, pubkey := newKey(t)
	var servers []string
	sizes := []int{2, 2, 4, 2} // after two connections with 2 bytes, the client begins with them
	for _, size := range sizes {
		servers = append(servers, newSizedServer(t, privkey, size))
	}
	var current atomic.Int32
	var lucky atomic.Bool
	tunnel := newClient(t, newSwitch(t, func(payload []byte) (time.Duration, []string) {
		if worksWithBoth(payload) {
			lucky.Store(true)
		}
		return 0, []string{servers[current.Load()]}
	}), pubkey)
	tunnel.IdleTimeout, tunnel.KeepAlive = time.Second, 200*time.Millisecond
	tunnel.ReconnectMinDelay, tunnel.SessionCheckInterval = 10*time.Millisecond, 10*time.Millisecond
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	done := make(chan error, 1)
	go func() { done <- tunnel.ListenAndServe(addr) }()
	defer func() { tunnel.Close(); <-done }()

	for i, size := range sizes {
		current.Store(int32(i))
		waitFor(t, fmt.Sprintf("server %d with %d bytes", i, size), func() bool {
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				return false
			}
			defer conn.Close()
			return echo(conn) == nil
		})
	}
	var found []string
	for _, entry := range hook.AllEntries() {
		if _, size, ok := strings.Cut(entry.Message, "using client IDs of "); ok {
			found = append(found, size[:1])
		}
	}
	if got := strings.Join(found, " "); got != "2 4 2" && !lucky.Load() {
		t.Errorf("found sizes %s, expected 2 4 2", got)
	}
}

// What the client has found out is still known when ListenAndServe is called again after Close.
// It logs it where the program wants it.
func TestIDSizeOfLaterSessions(t *testing.T) {
	privkey, pubkey := newKey(t)
	server := newSizedServer(t, privkey, 2)
	var long atomic.Int32 // queries with 4 bytes
	var lucky atomic.Bool
	tunnel := newClient(t, newSwitch(t, func(payload []byte) (time.Duration, []string) {
		if worksWithBoth(payload) {
			lucky.Store(true)
		}
		if idSizeOf(payload) == 4 {
			long.Add(1)
		}
		return 0, []string{server}
	}), pubkey)
	var mu sync.Mutex
	var out bytes.Buffer
	tunnel.Logger = slog.New(slog.NewTextHandler(lockedWriter{&mu, &out}, nil))
	for i, searches := range []bool{true, true, false} {
		long.Store(0)
		addr := freeAddr(t)
		done := make(chan error, 1)
		go func() { done <- tunnel.ListenAndServe(addr) }()
		waitFor(t, "the tunnel", func() bool {
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				return false
			}
			defer conn.Close()
			return echo(conn) == nil
		})
		tunnel.Close()
		<-done
		if lucky.Load() {
			t.Skip("the server for 2 bytes has understood an ID of 4")
		}
		if n := long.Load(); n > 0 != searches {
			t.Errorf("call %d: %d queries with 4 bytes, expected some: %v", i, n, searches)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if n := strings.Count(out.String(), uses2); n != 1 {
		t.Errorf("%d messages about the size, expected 1:\n%s", n, out.String())
	}
}

// A program can keep the connection to the resolver and begin again with InitiateKCPConn.
// The first attempt must work after the server has changed.
func TestIDSizeOfNextKCPConn(t *testing.T) {
	privkey, pubkey := newKey(t)
	servers := map[int]string{2: newSizedServer(t, privkey, 2), 4: newSizedServer(t, privkey, 4)}
	for _, sizes := range [][]int{{2, 4, 2}, {4, 2, 2, 2, 4}} {
		t.Run(fmt.Sprint(sizes), func(t *testing.T) {
			t.Parallel()
			var current atomic.Int32
			current.Store(int32(sizes[0]))
			tunnel := newClient(t, newSwitch(t, func([]byte) (time.Duration, []string) {
				return 0, []string{servers[int(current.Load())]}
			}), pubkey)
			defer tunnel.Close()
			stream := connectTunnel(t, tunnel)
			for i, size := range sizes {
				if i > 0 {
					current.Store(int32(size))
					for _, step := range []func() error{
						func() error { return tunnel.InitiateKCPConn(0) }, tunnel.InitiateNoiseChannel, tunnel.InitiateSmuxSession,
					} {
						if err := step(); err != nil {
							t.Fatalf("server %d: %v", i, err)
						}
					}
					var err error
					if stream, err = tunnel.OpenStream(); err != nil {
						t.Fatal(err)
					}
				}
				if err := roundTrip(stream, 1000); err != nil {
					t.Fatalf("server %d: %v", i, err)
				}
			}
		})
	}
}

// keepBusy sends queries of other clients to a server until the test ends. So the server does
// not wait before it answers a query, and the first answers have no data.
func keepBusy(t *testing.T, addr string) {
	t.Helper()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { close(done); conn.Close() })
	go func() {
		for i := uint32(0); ; i++ {
			payload := append(turbotunnel.NewClientID(4).Bytes(), binary.BigEndian.AppendUint32(nil, i)...)
			query, _ := (&dns.Message{ID: uint16(i), Flags: 0x0100, Question: []dns.Question{{
				Name: dns.Name{[]byte(base32Encoding.EncodeToString(payload)), []byte("t"), []byte("example"), []byte("com")},
				Type: dns.RRTypeTXT, Class: dns.ClassIN}}}).WireFormat()
			conn.Write(query)
			select {
			case <-done:
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
}

// The search also works with a low rate limit. KCP repeats packets faster then than the client
// can send them.
func TestFindIDSizeWithRateLimit(t *testing.T) {
	privkey, pubkey := newKey(t)
	tunnel := newClient(t, newSizedServer(t, privkey, 2), pubkey)
	tunnel.TunnelServer.RPS = 2
	tunnel.HandshakeTimeout = time.Minute
	defer tunnel.Close()
	start := time.Now()
	stream := connectTunnel(t, tunnel)
	if took := time.Since(start); took > 15*time.Second {
		t.Errorf("it took %v", took)
	}
	if err := roundTrip(stream, 100); err != nil {
		t.Error(err)
	}
}

// The client must not take a server with many clients for an old one, also if the answers to
// its next queries get lost.
func TestIDSizeWithBusyServer(t *testing.T) {
	privkey, pubkey := newKey(t)
	server := newSizedServer(t, privkey, 0)
	keepBusy(t, server)
	for lost := range 4 {
		t.Run(fmt.Sprintf("%d polls lost", lost), func(t *testing.T) {
			t.Parallel()
			for range 2 {
				var polls atomic.Int32
				var usesOther atomic.Bool
				tunnel := newClient(t, newSwitch(t, func(payload []byte) (time.Duration, []string) {
					if idSizeOf(payload) == 2 {
						usesOther.Store(true)
					}
					if len(payload) == 4+pollNonceLen && polls.Add(1) <= int32(lost) {
						return time.Minute, []string{server}
					}
					return 0, []string{server}
				}), pubkey)
				if err := roundTrip(connectTunnel(t, tunnel), 1000); err != nil {
					t.Error(err)
				}
				tunnel.Close()
				if usesOther.Load() {
					t.Error("the client uses 2 bytes")
				}
			}
		})
	}
}

// A server that accepts both sizes, and gets the handshake with both, has two sessions. The
// client must not mix them up, whichever answers first.
func TestIDSizesBothAccepted(t *testing.T) {
	hook := recordLog(t, log.InfoLevel)
	privkey, pubkey := newKey(t)
	servers := map[int]string{2: newSizedServer(t, privkey, 2), 4: newSizedServer(t, privkey, 4)}
	neither := newSizedServer(t, privkey, 8)
	for _, faster := range []int{2, 4} {
		hook.Reset()
		var both atomic.Bool // whether the client uses both sizes
		tunnel := newClient(t, newSwitch(t, func(payload []byte) (time.Duration, []string) {
			size := idSizeOf(payload)
			if size == 2 {
				both.Store(true)
			}
			switch {
			case !both.Load(): // the first answers of the server with 4 bytes get lost
				return 0, []string{neither, servers[4]}
			case size == faster:
				return 0, []string{servers[size]}
			}
			return 700 * time.Millisecond, []string{servers[size]} // KCP repeats packets earlier
		}), pubkey)
		stream := connectTunnel(t, tunnel)
		// Two servers and the client log that the session is ready.
		waitFor(t, "both servers", func() bool { return logged(hook, " ready") >= 3 })
		for range 20 {
			if err := roundTrip(stream, 1000); err != nil {
				t.Fatalf("%d bytes answered first: %v", faster, err)
			}
		}
		tunnel.Close()
		if old := logged(hook, uses2) > 0; old != (faster == 2) {
			t.Errorf("%d bytes answered first, but the client uses 2 bytes: %v", faster, old)
		}
	}
}
