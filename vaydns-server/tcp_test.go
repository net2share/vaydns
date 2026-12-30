package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
	log "github.com/sirupsen/logrus"
)

// fakeTCPConn is a connection that only has an address.
type fakeTCPConn struct{ net.Conn }

func (fakeTCPConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53} }

// newTestTCPQueries accepts DNS over TCP. The function that it returns opens a
// connection.
func newTestTCPQueries(t *testing.T, maxConns int, timeout time.Duration) (*tcpQueries, func() net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	queries := newTCPQueries(ln, maxConns, timeout)
	t.Cleanup(queries.Close)
	return queries, func() net.Conn {
		t.Helper()
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		return conn
	}
}

// next returns the next query and its connection.
func next(t *testing.T, queries *tcpQueries) (string, *tcpConn) {
	t.Helper()
	time.AfterFunc(20*time.Second, func() { queries.listener.Close() })
	var buf [maxQuery]byte
	n, addr, err := queries.ReadFrom(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	return string(buf[:n]), addr.(*tcpConn)
}

func hasEnded(conn net.Conn) bool {
	_, err := conn.Read(make([]byte, 1))
	return err != nil && !errors.Is(err, os.ErrDeadlineExceeded)
}

func TestTCPQueries(t *testing.T) {
	queries, dial := newTestTCPQueries(t, 10, time.Minute)
	conn := dial()
	conn.Write([]byte("\x00\x03one\x00\x03two\x00"))
	time.Sleep(10 * time.Millisecond)
	conn.Write([]byte("\x05thr"))
	time.Sleep(10 * time.Millisecond)
	conn.Write([]byte("ee"))
	var peer *tcpConn
	for _, expected := range []string{"one", "two", "three"} {
		var query string
		if query, peer = next(t, queries); query != expected {
			t.Fatalf("query %q, expected %q", query, expected)
		}
	}
	long := bytes.Repeat([]byte("x"), 1000)
	peer.respond([]byte("1"))
	peer.respond(long)
	got := make([]byte, 3+2+len(long))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "\x00\x011\x03\xe8"+string(long) {
		t.Errorf("responses %.20q, %v", got, err)
	}

	// Something else than DNS ends the connection.
	conn.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	if !hasEnded(conn) {
		t.Error("the connection is still open")
	}
}

// Connections without queries end, and first of all if there are too many.
func TestTCPQueriesIdle(t *testing.T) {
	const timeout = time.Second
	queries, dial := newTestTCPQueries(t, 3, timeout)
	start := time.Now()
	conns := []net.Conn{dial(), dial(), dial()}
	for _, i := range []int{1, 2, 0} {
		time.Sleep(20 * time.Millisecond) // The clock of Windows is coarse.
		conns[i].Write([]byte("\x00\x01q"))
		next(t, queries)
	}
	conns = append(conns, dial())
	if !hasEnded(conns[1]) || time.Since(start) >= timeout {
		t.Errorf("the connection without a query for the longest time was not closed at once")
	}
	conns[2].Write([]byte("\x00\x01q"))
	if _, peer := next(t, queries); peer.RemoteAddr().String() != conns[2].LocalAddr().String() {
		t.Error("query from another connection")
	}
	for _, i := range []int{0, 3, 2} {
		if !hasEnded(conns[i]) {
			t.Errorf("connection %d is still open", i)
		}
	}
	if took := time.Since(start); took < timeout {
		t.Errorf("they were closed after %v", took)
	}
}

// fakeConn is a connection from some address.
type fakeConn struct {
	net.Conn
	addr   netip.AddrPort
	closed bool
}

func (c *fakeConn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.addr) }
func (c *fakeConn) Close() error         { c.closed = true; return nil }

// A network with many connections cannot drive out the others, even if it uses all of
// its own.
func TestTCPQueriesPerNetwork(t *testing.T) {
	queries, _ := newTestTCPQueries(t, 10, time.Minute)
	conns := make(map[string]*fakeConn)
	last := time.Now().Add(-time.Second)
	add := func(addr string) {
		t.Helper()
		conns[addr] = &fakeConn{addr: netip.MustParseAddrPort(addr)}
		conn := &tcpConn{Conn: conns[addr]}
		queries.add(conn)
		last = last.Add(time.Millisecond) // The clock of Windows is not that fine.
		queries.conns[conn] = last
		if !strings.HasPrefix(addr, "192.0.2.") { // the others are in use
			queries.conns[conn] = last.Add(-10 * time.Second)
		}
	}
	expectClosed := func(addrs ...string) {
		t.Helper()
		for addr, conn := range conns {
			if conn.closed != slices.Contains(addrs, addr) {
				t.Errorf("%s: closed %v", addr, conn.closed)
			}
		}
	}
	add("203.0.113.1:1")
	add("[2001:db8::1]:1")
	for i := range 8 {
		add(fmt.Sprintf("192.0.2.%d:%d", i, i+1))
	}
	expectClosed()
	add("192.0.2.9:9")
	expectClosed("192.0.2.0:1")
	add("203.0.113.1:2")
	add("198.51.100.1:1")
	expectClosed("192.0.2.0:1", "192.0.2.1:2", "192.0.2.2:3")
}

// A resolver that sends queries, but does not read, must not stop the server.
func TestTCPQueriesStalled(t *testing.T) {
	const timeout = time.Second
	before := tcpWaiting.Load()
	queries, dial := newTestTCPQueries(t, 10, timeout)
	conn := dial()
	conn.Write([]byte("\x00\x01q"))
	_, peer := next(t, queries)
	start := time.Now()
	go func() {
		for {
			if _, err := conn.Write([]byte("\x00\x01q")); err != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	go func() {
		for {
			if _, _, err := queries.ReadFrom(make([]byte, 1)); err != nil {
				return
			}
		}
	}()
	stop := time.AfterFunc(20*time.Second, func() { peer.Close() })
	defer stop.Stop()
	for {
		for range maxTCPResponses { // Every pause may last 16 ms on Windows.
			peer.respond(make([]byte, 1000))
		}
		time.Sleep(time.Microsecond)
		queries.mu.Lock()
		n := len(queries.conns)
		queries.mu.Unlock()
		if n == 0 {
			break
		}
	}
	if took := time.Since(start); took < timeout || took > 15*time.Second {
		t.Errorf("the connection was closed after %v", took)
	}
	for tcpWaiting.Load() > before { // until send has ended
		if time.Since(start) > 20*time.Second {
			t.Fatalf("%d bytes are still counted", tcpWaiting.Load()-before)
		}
		time.Sleep(time.Millisecond)
	}
}

// The responses that wait on all connections together are limited, but every
// connection can still get a few.
func TestTCPWaitingResponses(t *testing.T) {
	before := tcpWaiting.Load()
	response := make([]byte, 4000)
	var conns []*tcpConn
	total := 0
	for range 2 * maxTCPWaiting / (maxTCPResponses * len(response)) {
		client, server := net.Pipe()
		client.Close() // so that writing fails
		conn := &tcpConn{Conn: server, responses: make(chan []byte, maxTCPResponses)}
		for range maxTCPResponses {
			conn.respond(response)
		}
		if n := len(conn.responses); n < tcpFewResponses {
			t.Fatalf("connection %d got %d responses", len(conns), n)
		} else if len(conns) == 0 && n != maxTCPResponses { // below the limit
			t.Fatalf("the first connection got %d responses", n)
		}
		total += len(conn.responses) * (2 + len(response))
		conns = append(conns, conn)
	}
	if limit := maxTCPWaiting + len(conns)*tcpFewResponses*(2+len(response)); total > limit {
		t.Errorf("%d bytes wait, more than %d", total, limit)
	}
	for _, conn := range conns {
		conn.send(make(chan struct{}))
		conn.respond(response) // too late
	}
	if n := tcpWaiting.Load() - before; n != 0 {
		t.Errorf("%d bytes are still counted after the connections have ended", n)
	}
}

// The kernel must not take megabytes for a resolver that does not read.
func TestTCPWriteBuffer(t *testing.T) {
	queries, dial := newTestTCPQueries(t, 10, time.Minute)
	conn := dial()
	conn.(*net.TCPConn).SetReadBuffer(4096)
	conn.Write([]byte("\x00\x01q"))
	_, peer := next(t, queries)
	total := 0
	for buf := make([]byte, 16<<10); ; {
		peer.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
		n, err := peer.Write(buf)
		if total += n; err != nil {
			break
		}
	}
	if total > 8*tcpWriteBuffer {
		t.Errorf("%d bytes are waiting", total)
	}
}

// messages is a socket that delivers some messages, and keeps what is sent.
type messages struct {
	net.PacketConn
	queries [][]byte
	addrs   []net.Addr
	sent    [][]byte
}

func (m *messages) ReadFrom(p []byte) (int, net.Addr, error) {
	if len(m.queries) == 0 {
		return 0, nil, io.EOF
	}
	query, addr := m.queries[0], m.addrs[0]
	m.queries, m.addrs = m.queries[1:], m.addrs[1:]
	return copy(p, query), addr, nil
}

func (m *messages) WriteTo(p []byte, _ net.Addr) (int, error) {
	m.sent = append(m.sent, bytes.Clone(p))
	return len(p), nil
}

// A response is never larger than what the resolver announced. If it does not
// fit, the resolver has to use TCP, or gets an error if that does not work. The
// data waits for a query that has room for it.
func TestResponseSizes(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	udp := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
	defer func(saved uint16) { recordType = saved }(recordType)
	for name, qtype := range map[string]uint16{"txt": dns.RRTypeTXT, "aaaa": dns.RRTypeAAAA, "cname": dns.RRTypeCNAME} {
		recordType = qtype
		sizes := sizesBelow(testDomain)
		capacity := sizes[maxNameLen]
		for _, dataSize := range []int{0, 60, capacity - 2} {
			for _, size := range []uint16{0, 512, 600, 1231, 1232, 4096} {
				for _, tcp := range []string{"works", "unknown", "none"} {
					query := testQuery(t, []byte(id))
					ask := func(size uint16) []byte { // the OPT record is at the end
						q := bytes.Clone(query)
						binary.BigEndian.PutUint16(q[len(q)-8:], size)
						return q
					}
					noOPT := bytes.Clone(query[:len(query)-11])
					noOPT[11] = 0 // additional records
					tcpAddr := &tcpConn{Conn: fakeTCPConn{}, responses: make(chan []byte, 1)}
					conn := &messages{queries: [][]byte{ask(size), noOPT, ask(size), ask(4096)}, addrs: []net.Addr{udp, udp, tcpAddr, udp}}
					var queries *tcpQueries
					if tcp != "none" {
						queries, _ = newTestTCPQueries(t, 1, time.Second)
						queries.networks.Set(networkOf(&net.TCPAddr{IP: net.IPv4(192, 0, 2, 200)}), tcp == "works", time.Minute)
						if tcp == "unknown" {
							queries.networks.DeleteAll()
						}
					}
					ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
					if dataSize > 0 {
						ttConn.WriteTo(make([]byte, dataSize), id)
					}
					ch := make(chan *record, 4)
					paths := newClientPaths(queries)
					if tcp == "works" { // also for this client
						paths.get(id, func(path *clientPath) { path.overTCP = time.Now() })
					}
					if err := recvLoop(oneDomain(testDomain), conn, ttConn, newRecentAnswers(), paths, newShortNames(), ch, nil, &ServerStats{}, turbotunnel.WireConfig{ClientIDSize: 2}); err != io.EOF {
						t.Fatal(err)
					}
					close(ch)
					if err := sendLoop(conn, paths, ttConn, newSessionTable(time.Minute), ch); err != nil {
						t.Fatal(err)
					}
					ttConn.Close()

					responses := append(conn.sent, (<-tcpAddr.responses)[2:])
					var parsed []dns.Message
					for _, response := range responses {
						m, err := dns.MessageFromWireFormat(response)
						if err != nil {
							t.Fatalf("%s: response %x, %v", name, response, err)
						}
						parsed = append(parsed, m)
					}
					full := parsed[2] // the one for 4096 bytes
					if len(full.Answer) == 0 || len(full.Answer[0].Data) < dataSize/len(full.Answer) || full.Flags != 0x8400 {
						t.Fatalf("%s, %d bytes of data: %+v", name, dataSize, full)
					}
					if !reflect.DeepEqual(parsed[3].Answer, full.Answer) || parsed[3].Flags != full.Flags {
						t.Errorf("%s, %d bytes of data: another response over TCP: %+v", name, dataSize, parsed[3])
					}
					for i, limit := range []int{max(512, int(size)), 512} {
						expected := full
						// See TestSmallerRepeatedQueries. The first late query is for finding
						// out whether TCP works.
						late := i == 1 && size >= 1232 && name != "cname"
						if len(responses[2]) > limit || late {
							expected.Answer = nil
							if tcp != "none" { // all four queries are the same one, see TestTruncatedAgain
								expected.Flags |= 0x0200
							} else {
								expected.Flags |= dns.RcodeFormatError
							}
						}
						if len(responses[i]) > limit || !reflect.DeepEqual(parsed[i].Answer, expected.Answer) || parsed[i].Flags != expected.Flags {
							t.Errorf("%s, %d bytes of data for %d bytes, TCP %s: %+v", name, dataSize, limit, tcp, parsed[i])
						}
					}
				}
			}
		}
	}
}

// While a query for a small response waits, the same one for a larger response
// can come. If there is only the small one, the data waits for the next query.
func TestResponseSizesLater(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	server, small := udpPair(t)
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
	defer ttConn.Close()
	ch := make(chan *record)
	defer close(ch)
	sizes := sizesBelow(testDomain)
	capacity := sizes[maxNameLen]
	go sendLoop(server, newClientPaths(nil), ttConn, newSessionTable(time.Minute), ch)
	large := &tcpConn{Conn: fakeTCPConn{}, responses: make(chan []byte, 1)}
	ask := func(ans *answer, addr net.Addr, size int) {
		t.Helper()
		query, err := dns.MessageFromWireFormat(testQuery(t, []byte(id)))
		if err != nil {
			t.Fatal(err)
		}
		resp, _ := responseFor(&query, testDomain)
		ch <- &record{Resp: resp, Addr: addr, ClientID: id, Answer: ans, Size: size}
	}
	expectFormErr := func() {
		t.Helper()
		buf := make([]byte, 4096)
		small.SetReadDeadline(time.Now().Add(20 * time.Second))
		n, err := small.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if m, err := dns.MessageFromWireFormat(buf[:n]); err != nil || m.Rcode() != dns.RcodeFormatError {
			t.Errorf("response for 512 bytes: %+v, %v", m, err)
		}
	}
	expectData := func(data []byte) {
		t.Helper()
		m, err := dns.MessageFromWireFormat((<-large.responses)[2:])
		if err != nil || m.Flags != 0x8400 || len(m.Answer) != 1 {
			t.Fatalf("large response: %+v, %v", m, err)
		}
		if got, err := dns.DecodeRDataTXT(m.Answer[0].Data); err != nil || !bytes.Equal(got[2:], data) {
			t.Errorf("%d bytes of data, %v", len(got), err)
		}
	}

	both := emptyAnswer()
	ask(both, small.LocalAddr(), 512)
	ask(both, large, 65535)
	first := bytes.Repeat([]byte("1"), capacity-2)
	ttConn.WriteTo(first, id)
	expectFormErr()
	expectData(first)

	ask(emptyAnswer(), small.LocalAddr(), 512)
	second := bytes.Repeat([]byte("2"), capacity-2)
	ttConn.WriteTo(second, id)
	expectFormErr()
	ask(emptyAnswer(), large, 65535)
	expectData(second)
}

// Resolvers are told to use TCP when that works, and once a minute otherwise.
func TestTCPWorksFor(t *testing.T) {
	const warning = "no query has arrived over TCP"
	hook := recordLog(t, log.WarnLevel)
	queries, dial := newTestTCPQueries(t, 10, time.Minute)
	expect := func(addr string, works, try bool) {
		t.Helper()
		udp := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(addr), 53))
		if w, y := queries.worksFor(udp), queries.shouldTry(udp); w != works || y != try {
			t.Errorf("%s: works %t, try %t", addr, w, y)
		}
	}
	expect("192.0.2.1", false, true)
	expect("192.0.2.200", false, false)
	expect("::ffff:192.0.2.1", false, false)
	expect("192.0.3.1", false, true)
	expect("2001:db8:1:2::1", false, true)
	expect("2001:db8:1:3::1", false, false)
	expect("2001:db8:2::1", false, true)
	for network, item := range queries.networks.Items() {
		if ttl := item.TTL(); ttl != tcpTryTime {
			t.Errorf("the next try is after %v", ttl)
		}
		// More large responses do not put it off.
		next := item.ExpiresAt()
		expect(network.Addr().String(), false, false)
		if !item.ExpiresAt().Equal(next) {
			t.Error("the next try is put off")
		}
		queries.networks.Set(network, false, time.Nanosecond)
	}
	time.Sleep(20 * time.Millisecond) // The clock of Windows is coarse.
	if logged(hook, warning) > 0 {
		t.Error("a warning after a short time")
	}
	queries.firstTry = time.Now().Add(-time.Minute)
	for range 2 {
		expect("192.0.2.1", false, true)
		expect("192.0.2.1", false, false)
		queries.networks.DeleteAll()
	}
	if n := logged(hook, warning); n != 1 {
		t.Errorf("%d warnings", n)
	}

	// The sendLoops use this at the same time.
	var wg sync.WaitGroup
	var tries atomic.Int32
	counted := queries.tries
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 200 {
				if queries.shouldTry(&net.UDPAddr{IP: net.IPv4(10, byte(i/2), byte(j), 1)}) {
					tries.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	counted = queries.tries - counted
	if n := tries.Load(); n != 800 || counted != 800 {
		t.Errorf("%d tries, %d counted, expected 800", n, counted)
	}
	queries.networks.DeleteAll()

	expect("127.0.0.1", false, true)
	dial().Write([]byte("\x00\x01q"))
	if _, addr := next(t, queries); ipOf(addr) != netip.MustParseAddr("127.0.0.1") {
		t.Errorf("the resolver is %v", ipOf(addr))
	}
	expect("127.0.0.1", true, false)
	expect("127.0.0.99", true, false)
	for _, item := range queries.networks.Items() {
		if ttl := item.TTL(); ttl != tcpWorksTime {
			t.Errorf("TCP is used for %v", ttl)
		}
	}
	queries.networks.DeleteAll()
	queries.warn = sync.Once{}
	hook.Reset()
	expect("127.0.0.1", false, true)
	if logged(hook, warning) > 0 {
		t.Error("a warning although TCP works")
	}

	queries = nil // no listener
	expect("127.0.0.1", false, false)
}

// smallResolver is a resolver that accepts 512 bytes over UDP. It asks again
// over one TCP connection when a response is truncated.
func smallResolver(t *testing.T, server string, overTCP, tooLarge *atomic.Int32) (addr string) {
	t.Helper()
	front, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Dial("tcp", server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close(); tcp.Close() })
	type waiting struct {
		id   uint16
		addr net.Addr
	}
	var mu sync.Mutex
	pending := make(map[uint16]waiting)
	go func() {
		for {
			var size [2]byte
			if _, err := io.ReadFull(tcp, size[:]); err != nil {
				return
			}
			response := make([]byte, binary.BigEndian.Uint16(size[:]))
			if _, err := io.ReadFull(tcp, response); err != nil {
				return
			}
			if len(response) > 512 {
				tooLarge.Add(1)
			}
			mu.Lock()
			w := pending[binary.BigEndian.Uint16(response)]
			mu.Unlock()
			binary.BigEndian.PutUint16(response, w.id)
			front.WriteTo(response, w.addr)
		}
	}()
	go func() {
		for {
			buf := make([]byte, 4096)
			n, clientAddr, err := front.ReadFrom(buf)
			if err != nil {
				return
			}
			query := buf[:n]
			go func() {
				udp, err := net.Dial("udp", server)
				if err != nil {
					return
				}
				defer udp.Close()
				binary.BigEndian.PutUint16(query[n-8:], 512) // in the OPT record
				udp.Write(query)
				udp.SetReadDeadline(time.Now().Add(5 * time.Second))
				response := make([]byte, 4096)
				n, err := udp.Read(response)
				if err != nil {
					return
				}
				if response[2]&0x02 == 0 {
					front.WriteTo(response[:n], clientAddr)
					return
				}
				mu.Lock()
				defer mu.Unlock()
				id := uint16(overTCP.Add(1))
				pending[id] = waiting{binary.BigEndian.Uint16(query), clientAddr}
				binary.BigEndian.PutUint16(query, id)
				tcp.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...))
			}()
		}
	}()
	return front.LocalAddr().String()
}

// listenUDPAndTCP listens on the same port for UDP and TCP. TCP is first, because Windows
// reserves whole ranges of ports for it, which UDP does not notice. It also reserves ranges
// for UDP and gives out ports in order, so that further attempts take a port from elsewhere.
func listenUDPAndTCP(t *testing.T) (net.PacketConn, net.Listener) {
	t.Helper()
	var err error
	port := 0
	for range 20 { // the port may be in use for UDP
		var ln net.Listener
		ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		port = 10000 + rand.Intn(20000) // not from the range that the system gives out
		if err != nil {
			continue
		}
		var conn net.PacketConn
		if conn, err = net.ListenPacket("udp", ln.Addr().String()); err == nil {
			t.Cleanup(func() { conn.Close(); ln.Close() })
			return conn, ln
		}
		ln.Close()
	}
	t.Fatal(err)
	return nil, nil
}

// A tunnel works through a resolver that needs DNS over TCP.
func TestTunnelOverTCP(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); io.Copy(conn, conn) }()
		}
	}()
	dnsConn, dnsListener := listenUDPAndTCP(t)
	addr := dnsConn.LocalAddr().String()
	privkey, err := noise.GeneratePrivkey()
	if err != nil {
		t.Fatal(err)
	}
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error)
	go func() {
		done <- run(privkey, oneDomain(domain), upstream.Addr().String(), dnsConn, dnsListener, nil, defaultIdleTimeout, defaultKeepAlive,
			100, 100, turbotunnel.QueueOverflowDrop, turbotunnel.WireConfig{ClientIDSize: turbotunnel.DefaultClientIDSize})
	}()

	var overTCP, tooLarge atomic.Int32
	resolver, err := client.NewResolver(client.ResolverTypeUDP, smallResolver(t, addr, &overTCP, &tooLarge))
	if err != nil {
		t.Fatal(err)
	}
	server, err := client.NewTunnelServer("t.example.com", hex.EncodeToString(noise.PubkeyFromPrivkey(privkey)))
	if err != nil {
		t.Fatal(err)
	}
	tunnel, err := client.NewTunnel(resolver, server)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	if err := tunnel.InitiateResolverConnection(); err != nil {
		t.Fatal(err)
	}
	if err := tunnel.InitiateDNSPacketConn(tunnel.TunnelServer.Addr); err != nil {
		t.Fatal(err)
	}
	if err := tunnel.InitiateKCPConn(tunnel.TunnelServer.MTU); err != nil {
		t.Fatal(err)
	}
	if err := tunnel.InitiateNoiseChannel(); err != nil {
		t.Fatal(err)
	}
	if err := tunnel.InitiateSmuxSession(); err != nil {
		t.Fatal(err)
	}
	stream, err := tunnel.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	stream.SetDeadline(time.Now().Add(60 * time.Second))
	data := make([]byte, 50_000)
	rand.Read(data)
	go stream.Write(data)
	got := make([]byte, len(data))
	if _, err := io.ReadFull(stream, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Error("wrong data")
	}
	// Some queries over TCP come when another one has got the data.
	if all, large := overTCP.Load(), tooLarge.Load(); large < int32(len(data)/2000) || large < all*3/4 {
		t.Errorf("%d of %d responses over TCP were too large for UDP", large, all)
	}

	dnsConn.Close()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the server is still running")
	}
	if conn, err := net.Dial("tcp", addr); err == nil {
		conn.Close()
		t.Error("the server still listens on TCP")
	}
}

// A refused query is no try whether TCP works: nobody would notice its success.
func TestRefusedQuery(t *testing.T) {
	queries, _ := newTestTCPQueries(t, 1, time.Second)
	query, err := dns.MessageFromWireFormat(testQuery(t, []byte("ab")))
	if err != nil {
		t.Fatal(err)
	}
	resp, _ := responseFor(&query, testDomain)
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
	conn := &messages{}
	if err := sendResponse(conn, newClientPaths(queries), &record{Resp: resp, Addr: addr}); err != nil {
		t.Fatal(err)
	}
	if got, err := dns.MessageFromWireFormat(conn.sent[0]); err != nil || got.Rcode() != dns.RcodeFormatError || got.Flags&0x0200 != 0 {
		t.Errorf("%v, %v", got, err)
	}
	if !queries.shouldTry(addr) {
		t.Error("the try is used up")
	}
}

// If a client has a resolver that asks for full-size responses, and another one that asks for small ones from
// two networks, none of which has used TCP, that one is told only once to use it for a response that is too
// large.
func TestLargeResponseToTwoNetworks(t *testing.T) {
	queries, _ := newTestTCPQueries(t, 1, time.Second)
	paths, conn := newClientPaths(queries), &messages{}
	paths.full("abcd", addrIn(3), time.Now())
	for i := range 2 {
		query, err := dns.MessageFromWireFormat(testQuery(t, []byte("abcd1234")))
		if err != nil {
			t.Fatal(err)
		}
		resp, _ := responseFor(&query, testDomain)
		ans := emptyAnswer()
		ans.ready, ans.payload = true, make([]byte, 600)
		rec := &record{Resp: resp, Addr: addrIn(i + 1), ClientID: "abcd", Answer: ans, Size: 512}
		if err := sendResponse(conn, paths, rec); err != nil {
			t.Fatal(err)
		}
		got, err := dns.MessageFromWireFormat(conn.sent[i])
		if err != nil {
			t.Fatal(err)
		}
		if isTruncated := got.Flags&0x0200 != 0; isTruncated != (i == 0) || isTruncated == (got.Rcode() == dns.RcodeFormatError) {
			t.Errorf("response %d: flags %#x", i, got.Flags)
		}
	}
}

// When a response that tells the resolver to use TCP gets lost, the resolver repeats its query, and is told
// once more. That is no new try, which there is only once a minute.
func TestTruncatedAgain(t *testing.T) {
	queries, _ := newTestTCPQueries(t, 1, time.Second)
	paths, conn := newClientPaths(queries), &messages{}
	first, second := emptyAnswer(), emptyAnswer()
	for i, test := range []struct {
		ans         *answer
		isTruncated bool
	}{{first, true}, {first, true}, {second, false}, {first, true}} {
		query, err := dns.MessageFromWireFormat(testQuery(t, []byte("abcd1234")))
		if err != nil {
			t.Fatal(err)
		}
		resp, _ := responseFor(&query, testDomain)
		test.ans.ready, test.ans.payload = true, make([]byte, 600)
		if err := sendResponse(conn, paths, &record{Resp: resp, Addr: addrIn(1), ClientID: "abcd", Answer: test.ans, Size: 512}); err != nil {
			t.Fatal(err)
		}
		got, err := dns.MessageFromWireFormat(conn.sent[i])
		if err != nil {
			t.Fatal(err)
		}
		if isTruncated := got.Flags&0x0200 != 0; isTruncated != test.isTruncated {
			t.Errorf("response %d: flags %#x", i, got.Flags)
		}
	}
}

// failingListener has no connections, but errors that pass.
type failingListener struct {
	net.Listener
	calls atomic.Int32
}

func (l *failingListener) Accept() (net.Conn, error) {
	if l.calls.Add(1) == 1 {
		return nil, errors.New("too many open files")
	}
	return l.Listener.Accept()
}

// An error of accept passes, and nothing is left of connections that have ended.
func TestTCPQueriesEnd(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	queries := newTCPQueries(&failingListener{Listener: ln}, 100, time.Minute)
	defer queries.Close()
	for range 20 {
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn.Write([]byte("\x00\x01q"))
		next(t, queries)
		conn.Close()
	}
	buf := make([]byte, 1<<20)
	for start := time.Now(); ; time.Sleep(10 * time.Millisecond) {
		n := bytes.Count(buf[:runtime.Stack(buf, true)], []byte("(*tcpConn).send("))
		if n == 0 {
			break
		}
		if time.Since(start) > 20*time.Second {
			t.Fatalf("%d connections still have a sender", n)
		}
	}
}
