package client

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

const testUDPTimeout = 50 * time.Millisecond

// testResolver receives the queries of a UDPPacketConn with one worker.
type testResolver struct {
	net.PacketConn
	t *testing.T
	c *UDPPacketConn
}

func newTestResolver(t *testing.T, dialerControl func(network, address string, c syscall.RawConn) error) *testResolver {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	c, _, err := NewUDPPacketConn(conn.LocalAddr(), dialerControl, 1, testUDPTimeout, true, 32, turbotunnel.QueueOverflowDrop)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &testResolver{conn, t, c}
}

// query lets c send a query and returns its source address.
func (r *testResolver) query() net.Addr {
	r.t.Helper()
	r.c.WriteTo([]byte("query"), r.LocalAddr())
	r.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, addr, err := r.ReadFrom(make([]byte, 100))
	if err != nil {
		r.t.Fatal(err)
	}
	return addr
}

// answer sends an empty DNS message with the given ID.
func (r *testResolver) answer(addr net.Addr, id, rcode uint16) {
	p := make([]byte, 12)
	binary.BigEndian.PutUint16(p, id)
	binary.BigEndian.PutUint16(p[2:], 0x8000|rcode)
	r.WriteTo(p, addr)
}

// received returns the ID of the next answer that c passes on.
func (r *testResolver) received() uint16 {
	r.t.Helper()
	ch := make(chan uint16, 1)
	go func() {
		p := make([]byte, 100)
		if _, _, err := r.c.ReadFrom(p); err == nil {
			ch <- binary.BigEndian.Uint16(p)
		}
	}()
	select {
	case id := <-ch:
		return id
	case <-time.After(10 * time.Second):
		r.t.Fatal("no answer received")
		return 0
	}
}

// waitIdle waits until the worker has given up on its query.
func (r *testResolver) waitIdle() {
	r.t.Helper()
	idle := func() bool {
		r.c.closing.Lock()
		defer r.c.closing.Unlock()
		return int(r.c.sockets.Load()) == len(r.c.idle)
	}
	for i := 0; !idle(); i++ {
		if i == 1000 {
			r.t.Fatal("the worker still waits for an answer")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestLateAnswer(t *testing.T) {
	r := newTestResolver(t, nil)
	addr := r.query()
	r.waitIdle()
	time.Sleep(4 * testUDPTimeout)
	r.answer(addr, 1, dns.RcodeServerFailure) // forged
	r.answer(addr, 2, dns.RcodeNoError)
	if id := r.received(); id != 2 {
		t.Errorf("received answer %d, expected 2", id)
	}
	if n := atomic.LoadUint64(&r.c.forgedStats.Total); n != 1 {
		t.Errorf("%d forged answers counted, expected 1", n)
	}
}

// A worker does not pause between queries whose answers arrive late.
func TestNoPauseWithLateAnswers(t *testing.T) {
	r := newTestResolver(t, nil)
	const queries = 8
	start := time.Now()
	addr := r.query()
	for i := 1; i < queries; i++ {
		next := r.query()
		r.answer(addr, uint16(i), dns.RcodeNoError)
		addr = next
	}
	if d := time.Since(start); d < (queries-1)*testUDPTimeout || d > 40*testUDPTimeout {
		t.Errorf("%d queries took %v, expected about %v", queries, d, (queries-1)*testUDPTimeout)
	}
}

// Without answers, the pauses get longer.
func TestPauseWithoutAnswers(t *testing.T) {
	r := newTestResolver(t, nil)
	start := time.Now()
	for i := 0; i < 4; i++ {
		r.query()
	}
	// 100, 200 and 400 ms on average, and at least half of that.
	if d, least := time.Since(start), 3*testUDPTimeout+350*time.Millisecond; d < least {
		t.Errorf("four queries took %v, expected at least %v", d, least)
	}

	// An answer ends the pauses, and they start short again.
	r.answer(r.query(), 1, dns.RcodeNoError)
	start = time.Now()
	for i := 0; i < 3; i++ {
		r.query()
	}
	if d := time.Since(start); d > 700*time.Millisecond {
		t.Errorf("three queries after an answer took %v, expected about %v", d, 2*testUDPTimeout+300*time.Millisecond)
	}
}

// After a forged answer, the worker goes on with the next query at once, as often as there are
// real answers. The real one can still arrive.
func TestForgedAnswer(t *testing.T) {
	for name, forge := range map[string]func(r *testResolver, addr net.Addr){
		"NXDOMAIN":     func(r *testResolver, addr net.Addr) { r.answer(addr, 1, dns.RcodeNameError) },
		"wrong answer": func(r *testResolver, addr net.Addr) { r.answer(addr, 1, dns.RcodeNoError) },
		"truncated":    func(r *testResolver, addr net.Addr) { r.answer(addr, 1, 0x0200) },
	} {
		r := newTestResolver(t, nil)
		isAnswer := func(resp *dns.Message) bool { return resp.ID == 2 || resp.Flags&0x0200 != 0 }
		r.c.isAnswer.Store(&isAnswer)
		forge = func(forge func(r *testResolver, addr net.Addr)) func(r *testResolver, addr net.Addr) {
			return func(r *testResolver, addr net.Addr) {
				forge(r, addr)
				if name == "truncated" && r.received() != 1 { // the session has to know
					t.Error("a truncated answer is not passed on")
				}
			}
		}(forge)
		start := time.Now()
		const rounds = 30
		for i := range rounds {
			first := r.query()
			forge(r, first)
			second := r.query()
			if d := time.Since(start); d > rounds*testUDPTimeout/2 {
				t.Fatalf("%s: %d rounds took %v", name, i, d)
			}
			for _, addr := range []net.Addr{first, second} {
				r.answer(addr, 2, dns.RcodeNoError)
				if id := r.received(); id != 2 {
					t.Fatalf("%s: received answer %d, expected 2", name, id)
				}
			}
		}

		// Without real answers, the worker waits and pauses as without any.
		forge(r, r.query())
		start = time.Now()
		for range 3 {
			forge(r, r.query())
		}
		addr := r.query()
		if d, least := time.Since(start), 3*testUDPTimeout+300*time.Millisecond; d < least {
			t.Errorf("%s: three queries with forged answers only took %v, expected at least %v", name, d, least)
		}

		// One real answer is enough again.
		r.answer(addr, 2, dns.RcodeNoError)
		r.received()
		start = time.Now()
		forge(r, r.query())
		r.query()
		if d := time.Since(start); d > testUDPTimeout {
			t.Errorf("%s: after a real answer, the worker went on after %v", name, d)
		}
	}
}

// A truncated response that has a record all the same is a real one: the session uses its data. So
// the next query follows at once, however many of these there are.
func TestTruncatedAnswerWithData(t *testing.T) {
	r := newTestResolver(t, nil)
	isAnswer := func(*dns.Message) bool { return true }
	r.c.isAnswer.Store(&isAnswer)
	response := (&dns.Message{
		ID: 1, Flags: 0x8000 | 0x0200,
		Answer: []dns.RR{{Type: dns.RRTypeTXT, Class: dns.ClassIN, Data: []byte("\x01x")}},
	})
	p, err := response.WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	const rounds = 20
	for i := range rounds {
		if _, err := r.WriteTo(p, r.query()); err != nil {
			t.Fatal(err)
		}
		if id := r.received(); id != 1 {
			t.Fatalf("received answer %d, expected 1", id)
		}
		if d := time.Since(start); d > rounds*testUDPTimeout/2 {
			t.Fatalf("%d queries took %v", i+1, d)
		}
	}
}

// When there is a forged answer before each real one, no real one gets lost, even if there are
// many more queries than sockets for late answers.
func TestForgedAnswersFirst(t *testing.T) {
	resolver, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	const workers, queries = 10, 100
	c, _, err := NewUDPPacketConn(resolver.LocalAddr(), nil, workers, time.Second, true, queries, turbotunnel.QueueOverflowDrop)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := &testResolver{resolver, t, c}
	go func() {
		buf := make([]byte, 100)
		for {
			_, addr, err := resolver.ReadFrom(buf)
			if err != nil {
				return
			}
			id := binary.BigEndian.Uint16(buf)
			r.answer(addr, id, dns.RcodeNameError)
			time.AfterFunc(100*time.Millisecond, func() { r.answer(addr, id, dns.RcodeNoError) })
		}
	}()
	// If a timer is late, more queries wait for their real answer. So not all are sent at once, and there is always a socket for each.
	underWay := make(chan struct{}, workers+workers/2)
	go func() {
		for id := range uint16(queries) {
			underWay <- struct{}{}
			c.WriteTo(binary.BigEndian.AppendUint16(nil, id), resolver.LocalAddr())
		}
	}()
	got := make(map[uint16]bool)
	for len(got) < queries {
		got[r.received()] = true
		<-underWay
	}
	if limit := c.maxCredit(); limit != workers/2 || c.credit.Load() > limit {
		t.Errorf("%d workers may go on, expected at most %d", c.credit.Load(), workers/2)
	}
}

type deadlineConn struct {
	net.PacketConn
	deadlines chan time.Time
}

func (c deadlineConn) SetReadDeadline(t time.Time) error {
	c.deadlines <- t
	return c.PacketConn.SetReadDeadline(t)
}

// The real answer may come as late as without a forged one before it.
func TestDeadlineAfterForgedAnswer(t *testing.T) {
	for timeout, expected := range map[time.Duration]time.Duration{testUDPTimeout: lateAnswerTime, 20 * time.Second: 20 * time.Second} {
		resolver, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer resolver.Close()
		deadlines := make(chan time.Time, 10)
		open := func(context.Context) (net.PacketConn, error) {
			conn, err := net.ListenPacket("udp", "127.0.0.1:0")
			return deadlineConn{conn, deadlines}, err
		}
		c := newUDPPacketConn(context.Background(), resolver.LocalAddr(), open, false, 1, timeout, true, connectOptions{queueSize: 32})
		defer c.Close()
		r := &testResolver{resolver, t, c}
		start := time.Now()
		r.answer(r.query(), 1, dns.RcodeNameError)
		<-deadlines // for the first answer
		if d := <-deadlines; d.Before(start.Add(expected)) || d.After(time.Now().Add(expected)) {
			t.Errorf("timeout %v: until %v after the query, expected %v", timeout, d.Sub(start), expected)
		}
	}
}

// It does not change whether the worker pauses after the next query.
func TestNoPauseWithLateAndForgedAnswers(t *testing.T) {
	r := newTestResolver(t, nil)
	const rounds = 8
	start := time.Now()
	for range rounds {
		late := r.query()
		forged := r.query()
		r.answer(late, 1, dns.RcodeNoError)
		r.received()
		r.answer(forged, 1, dns.RcodeNameError)
	}
	if d := time.Since(start); d > 40*testUDPTimeout {
		t.Errorf("%v, expected about %v", d, rounds*testUDPTimeout)
	}
}

// With SERVFAIL or REFUSED, the resolver may have too much to do.
func TestPauseAfterError(t *testing.T) {
	for _, rcode := range []uint16{dns.RcodeServerFailure, dns.RcodeRefused} {
		r := newTestResolver(t, nil)
		start := time.Now()
		r.answer(r.query(), 1, rcode)
		r.query()
		if d, least := time.Since(start), testUDPTimeout+50*time.Millisecond; d < least {
			t.Errorf("RCODE %d: the next query came after %v, expected at least %v", rcode, d, least)
		}
	}
}

// When answers come in time, a single lost query is enough for a pause: the path may
// be full.
func TestPauseAfterLoss(t *testing.T) {
	r := newTestResolver(t, nil)
	r.answer(r.query(), 1, dns.RcodeNoError)
	r.received()
	start := time.Now()
	r.query()
	r.query()
	if d, least := time.Since(start), testUDPTimeout+50*time.Millisecond; d < least {
		t.Errorf("the next query came after %v, expected at least %v", d, least)
	}
}

func TestPauseAfterErrors(t *testing.T) {
	var attempts atomic.Int32
	r := newTestResolver(t, func(network, address string, c syscall.RawConn) error {
		if attempts.Add(1) <= 6 { // two attempts for each of three queries
			return syscall.EMFILE
		}
		return nil
	})
	start := time.Now()
	for i := 0; i < 3; i++ {
		r.c.WriteTo([]byte("query"), r.LocalAddr())
	}
	r.query()
	if d := time.Since(start); d < 350*time.Millisecond { // at least half of 100, 200 and 400 ms
		t.Errorf("no pauses after three errors: %v", d)
	}
}

// Sockets are closed after an answer, after a late one and after an error.
func TestSocketsAreClosed(t *testing.T) {
	var sockets []syscall.RawConn
	r := newTestResolver(t, func(network, address string, c syscall.RawConn) error {
		sockets = append(sockets, c)
		return nil
	})
	closed := func(i int) bool { return sockets[i].Control(func(uintptr) {}) != nil }

	r.answer(r.query(), 0, dns.RcodeNoError)
	r.waitIdle()
	if !closed(0) {
		t.Error("the socket is open after an answer")
	}
	addr := r.query()
	r.waitIdle()
	if closed(1) {
		t.Error("the socket was closed before the late answer")
	}
	r.answer(addr, 1, dns.RcodeNoError)
	for i := 0; !closed(1); i++ {
		if i == 1000 {
			t.Fatal("the socket is open after a late answer")
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.c.WriteTo(make([]byte, 1<<16), r.LocalAddr()) // too long
	r.query()
	r.waitIdle()
	if !closed(2) {
		t.Error("the socket is open after an error")
	}
}

// Only the latest sockets stay open for a late answer.
func TestLateSocketsAreLimited(t *testing.T) {
	r := newTestResolver(t, nil)
	var addrs []net.Addr
	for i := 0; i < 5; i++ {
		addrs = append(addrs, r.query())
	}
	r.waitIdle()
	for i, addr := range addrs {
		r.answer(addr, uint16(i), dns.RcodeNoError)
	}
	const limit = 3 // three times the number of workers
	for i := len(addrs) - limit; i < len(addrs); i++ {
		if id := r.received(); id < uint16(len(addrs)-limit) {
			t.Errorf("received answer %d, expected only the last %d", id, limit)
		}
	}
	if n := cap(r.c.late); n != limit {
		t.Errorf("up to %d sockets wait for a late answer, expected %d", n, limit)
	}
}

func isClosed(conn net.PacketConn) bool {
	return errors.Is(conn.SetDeadline(time.Now().Add(time.Minute)), net.ErrClosed)
}

func TestCloseWithLateSockets(t *testing.T) {
	r := newTestResolver(t, nil)
	r.query()
	r.waitIdle()
	if n := len(r.c.late); n != 1 {
		t.Fatalf("%d sockets wait for a late answer, expected 1", n)
	}
	late := <-r.c.late
	if isClosed(late) {
		t.Fatal("the socket was closed too early")
	}
	r.c.late <- late
	r.query() // the worker still waits for the answer when c is closed
	r.c.Close()
	if !isClosed(late) {
		t.Error("the socket is still open after Close")
	}
	r.waitIdle()
	if n := len(r.c.late); n != 0 {
		t.Errorf("%d sockets are still open after Close", n)
	}
}

// Late sockets give way when no socket can be opened, for example because of too
// many open files. If another worker closes them already, the next attempt waits
// for it.
func TestLateSocketsGiveWay(t *testing.T) {
	var r *testResolver
	var attempts atomic.Int32
	r = newTestResolver(t, func(network, address string, c syscall.RawConn) error {
		attempts.Add(1)
		if len(r.c.late) > 0 {
			return syscall.EMFILE
		}
		return nil
	})
	r.query()
	r.waitIdle()
	r.query()
	r.waitIdle()

	attempts.Store(0)
	r.c.closing.Lock()
	r.c.WriteTo([]byte("query"), r.LocalAddr())
	time.Sleep(4 * testUDPTimeout)
	if n := attempts.Load(); n > 1 {
		t.Errorf("%d attempts while the sockets are being closed, expected 1", n)
	}
	r.c.closing.Unlock()
	r.query()
}

// Answers that cannot be from the tunnel server are most likely forged. The client
// goes on waiting for the real one, except when there will be none, or with
// UDPAcceptErrors.
func TestForgedAnswers(t *testing.T) {
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("\x00\x04real")
	cname, err := dns.EncodeRDataCNAME(payload, domain)
	if err != nil {
		t.Fatal(err)
	}
	const truncated = 0x0200
	for _, test := range []struct {
		recordType   string
		rrType       uint16
		data         [][]byte
		acceptErrors bool
		perSocket    int
	}{
		{"txt", dns.RRTypeTXT, [][]byte{dns.EncodeRDataTXT(payload)}, false, 1},
		{"null", dns.RRTypeNULL, [][]byte{payload}, false, 1},
		{"cname", dns.RRTypeCNAME, [][]byte{cname}, false, 1},
		{"private", dns.RRTypePRIVATE, [][]byte{payload}, false, 1},
		{"https", dns.RRTypeHTTPS, [][]byte{dns.EncodeRDataHTTPS(payload)}, false, 1},
		{"ptr", dns.RRTypePTR, [][]byte{cname}, false, 1},
		{"a", dns.RRTypeA, dns.EncodeRDataA(payload), false, 1},
		{"aaaa", dns.RRTypeAAAA, dns.EncodeRDataAAAA(payload), false, 1},
		{"txt", dns.RRTypeTXT, nil, true, 1},
		{"txt", dns.RRTypeTXT, [][]byte{dns.EncodeRDataTXT(payload)}, false, 10},
		{"txt", dns.RRTypeTXT, nil, true, keepSocket},
	} {
		r := newTestResolver(t, nil)
		r.c.responseTimeout = time.Minute
		r.c.ignoreErrors = !test.acceptErrors
		r.c.perSocket = test.perSocket
		tunnel := withSettings(&Tunnel{
			TunnelServer: TunnelServer{RecordType: test.recordType},
			resolverConn: r.c, remoteAddr: r.LocalAddr(), forgedStats: r.c.forgedStats, isAnswer: r.c.isAnswer,
		})
		if err := tunnel.InitiateDNSPacketConn(domain); err != nil {
			t.Fatal(err)
		}
		defer tunnel.dnsPacketConn.Close()
		// next returns a function that answers the next query of the tunnel.
		next := func() func(flags, rrType uint16, data ...[]byte) {
			t.Helper()
			tunnel.dnsPacketConn.WriteTo([]byte("data"), tunnel.remoteAddr) // no need to wait for a poll
			r.SetReadDeadline(time.Now().Add(10 * time.Second))
			buf := make([]byte, 4096)
			n, addr, err := r.ReadFrom(buf)
			if err != nil {
				t.Fatal(err)
			}
			query, err := dns.MessageFromWireFormat(buf[:n])
			if err != nil {
				t.Fatal(err)
			}
			return func(flags, rrType uint16, data ...[]byte) {
				resp := &dns.Message{ID: query.ID, Flags: 0x8180 | flags, Question: query.Question}
				for _, data := range data {
					resp.Answer = append(resp.Answer, dns.RR{Name: query.Question[0].Name, Type: rrType, Class: dns.ClassIN, Data: data})
				}
				p, err := resp.WireFormat()
				if err != nil {
					t.Fatal(err)
				}
				r.WriteTo(p, addr)
			}
		}

		// Without another answer, the next query comes only after the timeout.
		next()(truncated, test.rrType)
		if test.acceptErrors {
			next()(0, test.rrType)
			next()
			continue
		}

		answer := next()
		answer(dns.RcodeNameError, test.rrType)
		answer(0, test.rrType) // without a record
		answer(0, dns.RRTypeMX, []byte{0, 0, 0})
		answer(0, dns.RRTypeA, []byte{10, 10, 34, 34})
		answer(0, dns.RRTypeA, []byte{0, 0, 0, 0})
		time.Sleep(10 * time.Millisecond)
		answer(0, test.rrType, test.data...)
		received := make(chan string, 1)
		go func() {
			buf := make([]byte, 100)
			n, _, _ := tunnel.dnsPacketConn.ReadFrom(buf)
			received <- string(buf[:n])
		}()
		select {
		case p := <-received:
			if p != "real" {
				t.Errorf("%s: received %q", test.recordType, p)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("%s: the real answer is lost", test.recordType)
		}
		if n := atomic.LoadUint64(&r.c.forgedStats.Total); n != 5 {
			t.Errorf("%s: %d forged answers, expected 5", test.recordType, n)
		}
	}
}
