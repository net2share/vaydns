package client

import (
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// keptResolver is a testResolver whose client keeps its socket. It remembers the
// sockets that the client opens.
type keptResolver struct {
	*testResolver
	mu      sync.Mutex
	sockets []syscall.RawConn
}

func newKeptResolver(t *testing.T, perSocket int, timeout time.Duration, ignoreErrors bool) *keptResolver {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	r := &keptResolver{}
	control := func(network, address string, c syscall.RawConn) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.sockets = append(r.sockets, c)
		return nil
	}
	c, _, err := NewUDPPacketConn(conn.LocalAddr(), control, 1, timeout, ignoreErrors, 32, turbotunnel.QueueOverflowDrop)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.perSocket = perSocket // before the first query
	c.keptTime = time.Hour  // the tests count queries, however slow the computer is
	r.testResolver = &testResolver{conn, t, c}
	return r
}

// send gives the client a query with id to send.
func (r *keptResolver) send(id uint16) {
	p := make([]byte, 12)
	binary.BigEndian.PutUint16(p, id)
	r.c.WriteTo(p, r.LocalAddr())
}

// next returns the ID and the source address of the next query.
func (r *keptResolver) next() (uint16, string) {
	r.t.Helper()
	r.SetReadDeadline(time.Now().Add(20 * time.Second))
	p := make([]byte, 100)
	_, addr, err := r.ReadFrom(p)
	if err != nil {
		r.t.Fatal(err)
	}
	return binary.BigEndian.Uint16(p), addr.String()
}

// query sends a query with id and returns its source address.
func (r *keptResolver) query(id uint16) string {
	r.t.Helper()
	r.send(id)
	got, addr := r.next()
	if got != id {
		r.t.Fatalf("got query %d, expected %d", got, id)
	}
	return addr
}

func (r *keptResolver) reply(addr string, id, rcode uint16) {
	a, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		r.t.Fatal(err)
	}
	r.answer(a, id, rcode)
}

// none fails if a query arrives.
func (r *keptResolver) none() {
	r.t.Helper()
	r.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, _, err := r.ReadFrom(make([]byte, 100)); err == nil {
		r.t.Fatal("the worker did not wait for the answer to its query")
	}
}

func (r *keptResolver) closed(i int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sockets[i].Control(func(uintptr) {}) != nil
}

func (r *keptResolver) waitClosed(i int) {
	r.t.Helper()
	for n := 0; !r.closed(i); n++ {
		if n == 1000 {
			r.t.Fatalf("socket %d is still open", i)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestSocketForSeveralQueries(t *testing.T) {
	r := newKeptResolver(t, 3, 20*time.Second, true)
	var addrs []string
	start := time.Now()
	for id := uint16(1); id <= 7; id++ {
		addrs = append(addrs, r.query(id))
		r.reply(addrs[id-1], id, dns.RcodeNoError)
		r.received()
	}
	for i := 1; i < len(addrs); i++ {
		if same := addrs[i] == addrs[i-1]; same != (i%3 != 0) {
			t.Errorf("queries %d and %d from the same port: %v", i, i+1, same)
		}
	}
	// A socket without unanswered queries is closed at once.
	r.waitClosed(0)
	r.waitClosed(1)
	if d := time.Since(start); d > lateAnswerTime-time.Second {
		t.Errorf("closed after %v", d)
	}
}

// With one query per socket, a socket takes one answer, as without the setting.
func TestOneQueryPerSocket(t *testing.T) {
	r := newKeptResolver(t, 1, testUDPTimeout, true)
	addr := r.query(1)
	r.waitIdle()
	start := time.Now()
	r.reply(addr, 9, dns.RcodeNoError)
	r.received()
	r.waitClosed(0)
	// Not only when the time for late answers is over.
	if d := time.Since(start); d > lateAnswerTime-2*time.Second {
		t.Errorf("closed after %v", d)
	}
}

// Every answer is used: late ones, second ones and ones with an unknown ID. But
// only the answer to its own query ends the wait of a worker.
func TestKeptSocketAnswers(t *testing.T) {
	r := newKeptResolver(t, 100, 20*time.Second, true)
	addr := r.query(1)
	r.send(2)
	r.reply(addr, 7, dns.RcodeNoError)
	r.reply(addr, 7, dns.RcodeNoError)
	for range 2 {
		if id := r.received(); id != 7 {
			t.Errorf("received answer %d, expected 7", id)
		}
	}
	r.reply(addr, 1, dns.RcodeServerFailure) // counted and ignored
	r.none()
	if n := atomic.LoadUint64(&r.c.forgedStats.Total); n != 1 {
		t.Errorf("%d forged answers counted, expected 1", n)
	}
	r.reply(addr, 1, dns.RcodeNoError)
	if id, from := r.next(); id != 2 || from != addr {
		t.Errorf("got query %d from %s, expected 2 from %s", id, from, addr)
	}
	r.received()
	r.reply(addr, 1, dns.RcodeNoError) // a second answer
	if id := r.received(); id != 1 {
		t.Errorf("received answer %d, expected 1", id)
	}
}

// After a forged answer, the worker goes on at once, as often as there are real answers. The
// real one still counts.
func TestKeptSocketForgedAnswers(t *testing.T) {
	for _, perSocket := range []int{keepSocket, 100} {
		r := newKeptResolver(t, perSocket, 20*time.Second, true)
		for id := uint16(1); id <= 3; id += 2 {
			addr := r.query(id)
			r.reply(addr, id, dns.RcodeNameError)
			r.query(id + 1)
			r.send(id + 2)
			r.reply(addr, id, dns.RcodeNameError) // forged again, for the first query
			r.reply(addr, id+1, dns.RcodeNameError)
			r.none()
			r.reply(addr, id, dns.RcodeNoError)
			if got := r.received(); got != id {
				t.Errorf("received answer %d, expected %d", got, id)
			}
			r.none() // the forged answer to the second query came before that
			r.reply(addr, id+1, dns.RcodeNoError)
			if got := r.received(); got != id+1 {
				t.Errorf("received answer %d, expected %d", got, id+1)
			}
			if got, _ := r.next(); got != id+2 {
				t.Fatalf("got query %d, expected %d", got, id+2)
			}
			r.reply(addr, id+2, dns.RcodeNoError)
			r.received()
		}
	}
}

// It does not pause then, also when it leaves the socket after this query.
func TestKeptSocketNoPauseAfterForgedAnswers(t *testing.T) {
	for name, leaves := range map[string]bool{"keeps the socket": false, "leaves the socket": true} {
		r := newKeptResolver(t, 2, 20*time.Second, true)
		if leaves {
			r.reply(r.query(0), 0, dns.RcodeNoError)
			r.received()
		}
		const rounds = 20
		start := time.Now()
		for id := uint16(1); id <= 2*rounds; id += 2 {
			first := r.query(id)
			r.reply(first, id, dns.RcodeNameError)
			r.reply(r.query(id+1), id+1, dns.RcodeNoError)
			r.reply(first, id, dns.RcodeNoError)
			for range 2 {
				r.received()
			}
		}
		if d := time.Since(start); d > rounds*50*time.Millisecond {
			t.Errorf("%s: %d rounds took %v", name, rounds, d)
		}
	}
}

// Many forged answers to one query count as one.
func TestKeptSocketRepeatedForgery(t *testing.T) {
	r := newKeptResolver(t, 100, 20*time.Second, true)
	addr := r.query(1)
	r.reply(addr, 1, dns.RcodeNameError)
	r.query(2)
	r.c.credit.Store(1)
	r.reply(addr, 1, dns.RcodeNameError)
	r.reply(addr, 9, dns.RcodeServerFailure) // when this one has arrived, the other one is done
	eventually(t, "the answers do not arrive", func() bool { return atomic.LoadUint64(&r.c.forgedStats.Total) == 3 })
	if n := r.c.credit.Load(); n != 1 {
		t.Errorf("credit %d, expected 1", n)
	}
}

// With -udp-accept-errors, an error answer is passed on, and the one to the
// worker's own query ends the wait.
func TestKeptSocketErrorAnswers(t *testing.T) {
	r := newKeptResolver(t, 100, 20*time.Second, false)
	addr := r.query(1)
	r.send(2)
	r.reply(addr, 7, dns.RcodeServerFailure)
	if id := r.received(); id != 7 {
		t.Errorf("received answer %d, expected 7", id)
	}
	r.none()
	r.reply(addr, 1, dns.RcodeServerFailure)
	if id, _ := r.next(); id != 2 {
		t.Errorf("got query %d, expected 2", id)
	}
	for id := uint16(2); id < 5; id++ { // also when they are truncated
		r.reply(addr, id, 0x0200)
		r.query(id + 1)
	}
}

// A worker leaves a socket on which nothing answers. It still takes late answers
// there.
func TestSilentSocket(t *testing.T) {
	r := newKeptResolver(t, 1000, testUDPTimeout, true)
	first := r.query(1)
	r.reply(first, 99, dns.RcodeNoError) // any answer counts
	r.received()
	for id := uint16(2); id < 2+silentQueries; id++ {
		if r.query(id) != first {
			t.Fatalf("query %d from another port", id)
		}
	}
	r.waitIdle() // the worker has left the socket
	r.reply(first, 2, dns.RcodeNoError)
	if id := r.received(); id != 2 {
		t.Errorf("received answer %d, expected 2", id)
	}
	if r.query(100) == first {
		t.Fatalf("the same port after %d queries without an answer", silentQueries)
	}
}

// A socket that is left takes the late answers to all of its queries, and is
// closed with the last one, or after lateAnswerTime.
func TestLeftSocket(t *testing.T) {
	r := newKeptResolver(t, 2, testUDPTimeout, true)
	first := r.query(1)
	r.query(2)
	second := r.query(3)
	r.query(4)
	r.waitIdle()
	start := time.Now()
	if first == second || r.closed(0) || r.closed(1) {
		t.Fatal("expected two sockets that wait for late answers")
	}
	r.reply(first, 1, dns.RcodeNoError)
	r.received()
	if r.closed(0) {
		t.Fatal("closed with a query unanswered")
	}
	r.reply(first, 2, dns.RcodeNoError)
	r.received()
	r.waitClosed(0)
	if d := time.Since(start); d > lateAnswerTime-time.Second {
		t.Errorf("the socket with all answers was closed after %v", d)
	}
	r.waitClosed(1)
	if d := time.Since(start); d < lateAnswerTime-time.Second {
		t.Errorf("closed after %v, expected %v", d, lateAnswerTime)
	}
}

// The sockets that are left count to the limited number of late sockets.
func TestLeftSocketsAreLimited(t *testing.T) {
	r := newKeptResolver(t, 2, testUDPTimeout, true)
	for id := uint16(1); id <= 8; id += 2 {
		r.reply(r.query(id), id, dns.RcodeNoError) // so the pauses stay short
		r.query(id + 1)
	}
	r.waitIdle()
	start := time.Now()
	r.waitClosed(0) // three are left of four
	if d := time.Since(start); d > time.Second {
		t.Errorf("closed after %v, expected at once", d)
	}
	if r.closed(1) || r.closed(2) || r.closed(3) {
		t.Error("the latest sockets are closed")
	}
}

// With -1 a worker keeps its socket, also when nothing answers on it, until the
// socket fails.
func TestKeepSocket(t *testing.T) {
	r := newKeptResolver(t, -1, testUDPTimeout, true)
	first := r.query(1)
	for id := uint16(2); id <= silentQueries+2; id++ {
		if r.query(id) != first {
			t.Fatalf("query %d from another port", id)
		}
	}
	r.waitIdle()
	if r.closed(0) {
		t.Error("the socket is closed")
	}
}

// With -1 there is no pause after a query without answer, with a number there
// is.
func TestKeptSocketPause(t *testing.T) {
	const queries = 5
	for perSocket, pauses := range map[int]bool{-1: false, 10: true} {
		r := newKeptResolver(t, perSocket, testUDPTimeout, true)
		start := time.Now()
		for id := uint16(1); id <= queries; id++ {
			r.query(id)
		}
		// The pauses are 100, 200, 400 and 800 ms on average, and at least half of that.
		if d := time.Since(start); (d > (queries-1)*testUDPTimeout+750*time.Millisecond) != pauses {
			t.Errorf("%d queries per socket: %d unanswered queries took %v", perSocket, queries, d)
		}
	}
}

// A worker pauses after it could not open a socket or send, also with -1, so
// that it cannot spin.
func TestKeptSocketPauseAfterErrors(t *testing.T) {
	for _, perSocket := range []int{-1, 10} {
		for name, fail := range map[string]struct {
			open  int32 // attempts to open a socket that fail
			query []byte
		}{
			"open": {open: 6}, // two attempts for each of three queries
			"send": {query: make([]byte, 1<<16)},
		} {
			conn, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			var attempts atomic.Int32
			control := func(network, address string, c syscall.RawConn) error {
				if attempts.Add(1) <= fail.open {
					return syscall.EMFILE
				}
				return nil
			}
			c, _, err := NewUDPPacketConn(conn.LocalAddr(), control, 1, testUDPTimeout, true, 32, turbotunnel.QueueOverflowDrop)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.perSocket = perSocket
			r := &testResolver{conn, t, c}
			start := time.Now()
			for range 3 {
				if fail.query == nil {
					c.WriteTo([]byte("query"), conn.LocalAddr())
				} else {
					c.WriteTo(fail.query, conn.LocalAddr())
				}
			}
			r.query()
			if d := time.Since(start); d < 350*time.Millisecond { // at least half of 100, 200 and 400 ms
				t.Errorf("%d queries per socket, %s: no pauses after three errors: %v", perSocket, name, d)
			}
		}
	}
}

// A late answer to the previous query means that this one may be late, too: no
// pause, as without the setting.
func TestKeptSocketNoPauseWithLateAnswers(t *testing.T) {
	r := newKeptResolver(t, 1000, testUDPTimeout, true)
	const queries = 12
	start := time.Now()
	addr := r.query(1)
	for id := uint16(2); id <= queries; id++ {
		next := r.query(id)
		r.reply(addr, id-1, dns.RcodeNoError)
		if next != addr {
			t.Fatalf("query %d from another port", id)
		}
	}
	if d := time.Since(start); d > 40*testUDPTimeout {
		t.Errorf("%d queries took %v, expected about %v", queries, d, (queries-1)*testUDPTimeout)
	}
}

func TestKeptSocketFails(t *testing.T) {
	r := newKeptResolver(t, 1000, 20*time.Second, true)
	c := r.c
	var kept *keptSocket
	send := func() chan error {
		done := make(chan error, 1)
		go func() { done <- c.sendKept(&kept, []byte{0, 1}, new(atomic.Bool)) }()
		return done
	}
	result := func(done chan error) error {
		t.Helper()
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			t.Fatal("the query does not return")
			return nil
		}
	}
	answer := func() string {
		done := send()
		_, addr := r.next()
		r.reply(addr, 1, dns.RcodeNoError)
		if err := result(done); err != nil {
			t.Fatal(err)
		}
		return addr
	}

	first := answer()
	// The socket fails while there is nothing to send.
	kept.conn.Close()
	<-kept.failed
	if addr := answer(); addr == first {
		t.Error("the failed socket is still used")
	}

	// It fails while the worker waits.
	s := kept
	done := send()
	r.next()
	s.conn.Close()
	if err := result(done); err == nil || kept != nil {
		t.Errorf("got %v and socket %v", err, kept)
	}

	// The query cannot be sent.
	answer()
	s = kept
	if err := c.sendKept(&kept, []byte(strings.Repeat("x", 1<<16)), new(atomic.Bool)); err == nil || kept != nil {
		t.Errorf("got %v and socket %v", err, kept)
	}
	if !isClosed(s.conn) {
		t.Error("the socket is open after an error")
	}
	if n := c.sockets.Load(); n != 0 {
		t.Errorf("%d sockets are counted, expected 0", n)
	}
}

// A socket that fails while its worker leaves it has no reader any more, so it does
// not wait for late answers.
func TestLeaveFailedSocket(t *testing.T) {
	r := newKeptResolver(t, 2, testUDPTimeout, true)
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	s := &keptSocket{conn: conn, failed: make(chan struct{}), waiting: make([]keptQuery, 1)}
	close(s.failed)
	r.c.leave(s, time.Now().Add(time.Hour))
	if !isClosed(conn) {
		t.Error("the socket is still open")
	}
}

// The socket of an idle worker is open, so it counts. When files run short, it gives
// way, and the next query gets a new one.
func TestIdleSocketGivesWay(t *testing.T) {
	r := newKeptResolver(t, keepSocket, 10*time.Second, true)
	first := r.query(1)
	r.reply(first, 1, dns.RcodeNoError)
	r.received()
	r.waitIdle()
	if n := r.c.sockets.Load(); n != 1 {
		t.Errorf("%d sockets are counted, expected 1", n)
	}
	r.c.closeLate()
	if n := r.c.sockets.Load(); n != 0 || !r.closed(0) {
		t.Errorf("%d sockets are counted, closed: %v", n, r.closed(0))
	}

	// A worker that waits for an answer keeps it.
	second := r.query(2)
	r.c.closeLate()
	if n := r.c.sockets.Load(); n != 1 || r.closed(1) {
		t.Errorf("%d sockets are counted, closed: %v", n, r.closed(1))
	}
	r.reply(second, 2, dns.RcodeNoError)
	if id := r.received(); id != 2 {
		t.Errorf("answer %d", id)
	}
	r.waitIdle()
	r.c.Close()
	r.waitClosed(1)
	for i := 0; r.c.sockets.Load() != 0; i++ {
		if i == 1000 {
			t.Fatalf("%d sockets are counted after Close", r.c.sockets.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A socket that its worker has left does not count any more.
func TestLeftSocketDoesNotCount(t *testing.T) {
	r := newKeptResolver(t, 2, testUDPTimeout, true)
	for id := range uint16(2) {
		r.query(id)
		r.waitIdle()
	}
	if n := r.c.sockets.Load(); n != 0 || r.closed(0) {
		t.Errorf("%d sockets are counted, closed: %v", n, r.closed(0))
	}
}

func TestKeptSocketClose(t *testing.T) {
	r := newKeptResolver(t, 1000, 20*time.Second, true)
	r.query(1)
	r.c.Close()
	r.waitClosed(0)
}

// A socket that stays in use remembers only the latest unanswered queries.
func TestKeptSocketForgetsQueries(t *testing.T) {
	r := newKeptResolver(t, 1000, time.Millisecond, true)
	var kept *keptSocket
	for id := range 2 * keptQueries {
		if err := r.c.sendKept(&kept, []byte{0, byte(id)}, new(atomic.Bool)); err != nil {
			t.Fatal(err)
		}
		kept.silent.Store(0) // as after an answer to something else
	}
	kept.mu.Lock()
	defer kept.mu.Unlock()
	if n := len(kept.waiting); n != keptQueries || kept.waiting[n-1].id != 2*keptQueries-1 {
		t.Errorf("%d queries remembered, the latest is %d", n, kept.waiting[n-1].id)
	}
	kept.conn.Close()
}

// The setting of the Resolver reaches the workers.
func TestQueriesPerSocketOfResolver(t *testing.T) {
	resolver, err := NewResolver(ResolverTypeUDP, "127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	resolver.UDPQueriesPerSocket = 10
	server, err := NewTunnelServer("t.example.com", strings.Repeat("01", 32))
	if err != nil {
		t.Fatal(err)
	}
	tunnel, err := NewTunnel(resolver, server)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	if err := tunnel.InitiateResolverConnection(); err != nil {
		t.Fatal(err)
	}
	if n := tunnel.resolverConn.(*UDPPacketConn).perSocket; n != 10 {
		t.Errorf("%d queries per socket, expected 10", n)
	}
}

// A kept socket is read on after a long datagram (an error on Windows only).
func TestKeptSocketLongDatagram(t *testing.T) {
	r := newKeptResolver(t, 100, 20*time.Second, true)
	query := dns.Message{Question: []dns.Question{{Name: dns.Name{[]byte("test")}, Type: dns.RRTypeTXT, Class: dns.ClassIN}}}
	p, err := query.WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	r.c.WriteTo(p, r.LocalAddr())
	answer := longThenAnswer(t, r.PacketConn)
	if got := readPacket(t, r.c); string(got) != string(answer) {
		t.Errorf("got %x", got)
	}
}

// A query with the ID of one that has no answer yet is that query again, so it leaves the port. An answer
// to the first one still arrives.
func TestKeptSocketRepeatedQuery(t *testing.T) {
	r := newKeptResolver(t, 5, 20*time.Second, true)
	first := r.query(1)
	r.reply(first, 1, dns.RcodeNameError) // forged, so the worker goes on
	again := r.query(1)
	if again == first {
		t.Error("the repeated query came from the same port")
	}
	r.reply(again, 1, dns.RcodeNoError)
	if id := r.received(); id != 1 {
		t.Errorf("received the answer to %d", id)
	}
	if other := r.query(2); other != again {
		t.Error("another query came from another port")
	}
	r.reply(first, 1, dns.RcodeNoError)
	if id := r.received(); id != 1 {
		t.Errorf("received the answer to %d instead of the late one", id)
	}
}
