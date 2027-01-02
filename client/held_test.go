package client

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/line"
	"github.com/net2share/vaydns/internal/smux"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

// While data is held back, only questions leave, and everything else after the next answer.
func TestHoldBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 100, "")
		defer conn.Close()
		domain, err := dns.ParseName("t.example.com")
		if err != nil {
			t.Fatal(err)
		}
		c := newDNSPacketConn(conn, turbotunnel.DummyAddr{}, domain, nil, nil, 0, 0, turbotunnel.WireConfig{ClientIDSize: 4}, nil, 0, 100, "", nil)
		defer c.Close()
		live := newLiveness()
		c.live.Store(live)
		queue := conn.OutgoingQueue(turbotunnel.DummyAddr{})
		leave := func(what string, expected int) {
			t.Helper()
			synctest.Wait()
			n := len(queue)
			for range n {
				<-queue
			}
			if n != expected {
				t.Errorf("%s: %d queries, expected %d", what, n, expected)
			}
		}
		live.answered()
		live.holdBack(time.Second)
		if live.held.Load() != nil {
			t.Error("held back just after an answer")
		}
		time.Sleep(20 * time.Second)
		for range len(queue) {
			<-queue
		}
		live.holdBack(time.Second)
		write := func() {
			for i := range 10 {
				c.WriteTo(fmt.Appendf(nil, "data %d", i), turbotunnel.DummyAddr{})
			}
		}
		write()
		leave("data at the beginning", 1) // the loop was waiting for it
		time.Sleep(time.Minute)
		leave("data, for a minute", 0)
		for range 3 {
			c.sendFirst([]byte("question"))
			leave("a question", 1)
		}
		c.sendFirst([]byte("question"))
		c.sendFirst([]byte{})
		leave("a question with an empty one", 2)
		live.answered()
		leave("after an answer", 9)
		write()
		leave("later data", 10)
	})
}

// After a silence, the packets leave in the order of their segments, whatever the order in which they have got into the queue: the server can
// pass on nothing before it has the first one. Packets without data come before them.
func TestOrderAfterHoldBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 100, "")
		defer conn.Close()
		domain, err := dns.ParseName("t.example.com")
		if err != nil {
			t.Fatal(err)
		}
		c := newDNSPacketConn(conn, turbotunnel.DummyAddr{}, domain, nil, nil, 0, 0, turbotunnel.WireConfig{ClientIDSize: 4}, nil, 0, 100, "", nil)
		defer c.Close()
		live := newLiveness()
		c.live.Store(live)
		queue := conn.OutgoingQueue(turbotunnel.DummyAddr{})
		numbers := func() (got []uint32) {
			synctest.Wait()
			for range len(queue) {
				if p := packetIn(t, <-queue, domain); len(p) >= kcp.IKCP_OVERHEAD {
					got = append(got, binary.LittleEndian.Uint32(p[kcp.IKCP_SN_OFFSET:]))
				}
			}
			return got
		}
		write := func(numbers ...uint32) {
			for _, number := range numbers {
				cmd, data := byte(kcp.IKCP_CMD_PUSH), "data"
				if number == 99 {
					cmd, data = kcp.IKCP_CMD_WASK, ""
				}
				c.WriteTo(kcpSegment(cmd, 0, number, 0, data), turbotunnel.DummyAddr{})
			}
		}
		const last = 1<<32 - 1 // of the numbers, before they begin again
		for _, held := range []bool{true, false} {
			live.answered()
			time.Sleep(20 * time.Second)
			numbers()
			if held {
				live.holdBack(time.Second)
			}
			write(7) // the loop was waiting for it
			if got := numbers(); !slices.Equal(got, []uint32{7}) {
				t.Fatalf("at the beginning: %d", got)
			}
			if !held {
				write(3, 1, 2)
				if got := numbers(); !slices.Equal(got, []uint32{3, 1, 2}) {
					t.Errorf("without a silence: %d", got)
				}
				continue
			}
			write(3, 1, last, 99, 2, 0, last-1)
			time.Sleep(time.Minute)
			if got := numbers(); len(got) > 0 {
				t.Errorf("in the silence: %d", got)
			}
			live.answered()
			if got := numbers(); !slices.Equal(got, []uint32{99, last - 1, last, 0, 1, 2, 3}) {
				t.Errorf("after the silence: %d", got)
			}
		}
	})
}

// While the queue is sorted, nobody may write: an empty queue means to KCP's side that what was in it is lost.
func TestNoWriteWhileSorting(t *testing.T) {
	t.Parallel()
	queue := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 100, "")
	defer queue.Close()
	live := newLiveness()
	c := &DNSPacketConn{QueuePacketConn: queue, addr: turbotunnel.DummyAddr{}, drops: true}
	c.live.Store(live)
	for _, number := range []uint32{3, 2, 1} {
		queue.WriteTo(kcpSegment(kcp.IKCP_CMD_PUSH, 0, number, 0, "data"), c.addr)
	}
	outgoing := queue.OutgoingQueue(c.addr)
	live.writing.Lock()
	sorted := make(chan struct{})
	go func() {
		c.sortQueue(outgoing)
		close(sorted)
	}()
	select {
	case <-sorted:
		t.Fatal("the queue was sorted while somebody writes")
	case <-time.After(100 * time.Millisecond): // not with synctest, which does not know that a mutex waits
	}
	if n := len(outgoing); n != 3 {
		t.Errorf("%d packets in the queue while somebody writes, expected 3", n)
	}
	live.writing.Unlock()
	<-sorted
	if p := <-outgoing; binary.LittleEndian.Uint32(p[kcp.IKCP_SN_OFFSET:]) != 1 {
		t.Error("the queue is not sorted after that")
	}
}

// After that, the line knows the new order: what still waits needs no copy.
func TestLineKnowsSortedQueue(t *testing.T) {
	queue := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 100, "")
	defer queue.Close()
	live := newLiveness()
	live.conv.Store(1)
	c := questionConn(live, nil)
	c.QueuePacketConn, c.addr, c.drops = queue, turbotunnel.DummyAddr{}, true
	outgoing := queue.OutgoingQueue(c.addr)
	write := func(numbers ...uint32) {
		for _, number := range numbers {
			livePacketConn{c, live}.write(kcpSegment(kcp.IKCP_CMD_PUSH, 0, number, 0, "data"), c.addr)
		}
	}
	leave := func() uint32 {
		p := <-outgoing
		c.leaves(p, len(outgoing))
		return binary.LittleEndian.Uint32(p[kcp.IKCP_SN_OFFSET:])
	}
	write(0, 1, 2)
	for range 3 {
		leave()
	}
	write(2, 0, 1) // copies
	c.sortQueue(outgoing)
	if first := leave(); first != 0 || len(outgoing) != 2 {
		t.Fatalf("the first one is %d, and %d wait behind it", first, len(outgoing))
	}
	if write(1, 2); len(outgoing) != 2 {
		t.Errorf("%d packets wait, expected 2: there are copies of those that wait already", len(outgoing))
	}
}

// A question and the empty one behind it both leave, also if the loop is busy with an earlier query, here because of a limit.
func TestQuestionsWithLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 100, "")
		defer conn.Close()
		domain, err := dns.ParseName("t.example.com")
		if err != nil {
			t.Fatal(err)
		}
		c := newDNSPacketConn(conn, turbotunnel.DummyAddr{}, domain, nil, NewRateLimiter(2), 0, 0, turbotunnel.WireConfig{ClientIDSize: 4}, nil, 0, 100, "", nil)
		defer c.Close()
		live := newLiveness()
		c.live.Store(live)
		live.answered()
		time.Sleep(20 * time.Second)
		live.holdBack(time.Second)
		c.WriteTo([]byte("data"), turbotunnel.DummyAddr{}) // the loop was waiting for it
		time.Sleep(5 * time.Second)
		queue := conn.OutgoingQueue(turbotunnel.DummyAddr{})
		for range len(queue) {
			<-queue
		}
		for range 2 { // the limit lets one or two go at once
			c.sendFirst([]byte("question"))
			synctest.Wait()
		}
		c.sendFirst([]byte("question"))
		c.sendFirst([]byte{})
		time.Sleep(5 * time.Second)
		if n := len(queue); n != 4 {
			t.Errorf("%d of 4 queries have left", n)
		}
	})
}

// While data is held back, there are few new keepalives. What programs send still goes to KCP.
func TestFewKeepalivesWhileHeldBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clientConn, serverConn := net.Pipe()
		defer serverConn.Close()
		var written atomic.Int64
		go func() {
			b := make([]byte, 4096)
			for {
				n, err := serverConn.Read(b)
				if err != nil {
					return
				}
				written.Add(int64(n))
			}
		}()
		live := newLiveness()
		tunnel := withSettings(&Tunnel{KeepAlive: time.Second})
		sess, err := smux.Client(liveChannel{struct {
			io.Reader
			io.Writer
			io.Closer
		}{clientConn, clientConn, clientConn}, live}, tunnel.smuxConfig())
		if err != nil {
			t.Fatal(err)
		}
		defer sess.Close()
		keepalives := func(what string, expected int64) {
			t.Helper()
			time.Sleep(500 * time.Millisecond)
			before := written.Load()
			time.Sleep(20 * time.Second)
			if n := (written.Load() - before) / smuxHeader; n != expected {
				t.Errorf("%s: %d keepalives in 20 seconds, expected %d", what, n, expected)
			}
		}
		keepalives("as usual", 20)
		live.answered()
		time.Sleep(20 * time.Second)
		live.holdBack(time.Second)
		keepalives("held back", 5)
		before := written.Load()
		stream, err := sess.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		stream.Write([]byte("data"))
		synctest.Wait()
		if n := written.Load() - before; n != 2*smuxHeader+4 {
			t.Errorf("a new stream and its data: %d bytes, expected %d", n, 2*smuxHeader+4)
		}
		live.answered()
		keepalives("after an answer", 20)
	})
}

// Nothing but the questions can end a silence while data is held back, so they do not get rarer.
func TestQuestionsWhileHeldBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		live := newLiveness()
		r := &resetting{s: &session{live: live}, replaced: time.Now()}
		next := func(what string, expected time.Duration) {
			t.Helper()
			start := time.Now()
			r.ask()
			<-r.probe
			if d := time.Since(start); d != expected {
				t.Errorf("%s: the next question after %v, expected %v", what, d, expected)
			}
		}
		live.answered()
		next("a new connection", probeInterval)
		time.Sleep(time.Minute)
		next("after a minute", slowProbeInterval)
		live.holdBack(time.Second)
		next("held back, and the losses are not known", leastHeldPause)
		live.part.part = 1
		next("held back on a good path", mostHeldPause)
	})
}

// If something drops the data of the questions, those without them still get an answer.
func TestEmptyQuestionWhileHeldBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		live := newLiveness()
		live.remember(kcpSegment(kcp.IKCP_CMD_PUSH, 0, 7, 0, "data"))
		urgent := make(chan []byte, 2)
		r := &resetting{s: &session{live: live}, link: &link{tr: transport{dnsPacketConn: questionConn(live, urgent)}}, replaced: time.Now()}
		ask := func(what string, expected string) {
			t.Helper()
			var got string
			for range 9 {
				r.ask()
				for range len(urgent) {
					if p := <-urgent; len(p) > 0 {
						got += "d"
					} else if p != nil { // sendLoop takes nil for no question
						got += "-"
					}
				}
			}
			if got != expected {
				t.Errorf("%s: %s, expected %s", what, got, expected)
			}
		}
		live.answered()
		ask("as usual", "ddddddddd")
		time.Sleep(time.Minute)
		live.holdBack(time.Second)
		ask("held back", "ddd-ddd-ddd-")
		r.isWanted = true
		ask("somebody waits for the first one", "d-dd-ddd-ddd-")
	})
}

// What a program sends in a silence does not block what comes after it, not even the keepalives: what has left as a question makes room.
func TestRoomWhileHeldBack(t *testing.T) {
	t.Parallel()
	const segment, packets = 24, 17 // one more than may wait
	conn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 100, "")
	defer conn.Close()
	live := newLiveness()
	live.line = line.New(segment)
	live.conv.Store(1)
	c := questionConn(live, make(chan []byte, 2))
	c.QueuePacketConn, c.drops = conn, true
	live.answered()
	live.answer.Store(live.now() - int64(time.Minute))
	live.holdBack(time.Second)
	live.line.Taken(packets * segment)
	for i := range uint32(packets) {
		livePacketConn{c, live}.WriteTo(kcpSegment(kcp.IKCP_CMD_PUSH, 0, i, 0, strings.Repeat("x", segment)), turbotunnel.DummyAddr{})
	}
	hasRoom := make(chan struct{})
	go func() {
		defer close(hasRoom)
		live.line.Wait(t.Context().Done())
	}()
	live.question()
	select {
	case <-hasRoom:
		t.Fatal("there is room although 16 packets wait")
	case <-time.After(100 * time.Millisecond):
	}
	live.question()
	select {
	case <-hasRoom:
	case <-time.After(5 * time.Second):
		t.Fatal("two packets have left as questions, but there is no room")
	}
}

// Each packet with new data of the silence has its turn as a question, first the one that was sent least often. What KCP repeats does not
// count as new.
func TestNewDataWhileHeldBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		live := newLiveness()
		urgent := make(chan []byte, 2)
		r := &resetting{s: &session{live: live}, link: &link{tr: transport{dnsPacketConn: questionConn(live, urgent)}}, replaced: time.Now()}
		ask := func(what string, expected ...uint32) {
			t.Helper()
			var got []uint32
			for range expected {
				r.ask()
				for range len(urgent) {
					if p := <-urgent; len(p) > 0 {
						got = append(got, binary.LittleEndian.Uint32(p[kcp.IKCP_SN_OFFSET:]))
						if passed := binary.LittleEndian.Uint32(p[8:]); passed != uint32(time.Since(live.start).Milliseconds()) {
							t.Errorf("%s: the time in it is %d ms", what, passed)
						}
					}
				}
			}
			if !slices.Equal(got, expected) {
				t.Errorf("%s: %d, expected %d", what, got, expected)
			}
		}
		send := func(numbers ...uint32) {
			for _, number := range numbers {
				p := kcpSegment(kcp.IKCP_CMD_PUSH, 0, number, 0, "data")
				binary.LittleEndian.PutUint32(p[8:], uint32(time.Since(live.start).Milliseconds()))
				live.remember(p)
			}
		}
		live.answered()
		send(0, 1, 2, 1)
		ask("as usual", 1, 1)
		time.Sleep(time.Minute)
		live.holdBack(time.Second)
		ask("nothing new", 1, 1)
		send(3, 4, 2)
		ask("a keepalive", 3, 4, 3, 4, 3)
		time.Sleep(time.Second)
		send(5, 6)
		ask("the next one", 5, 6, 5, 6, 4, 5, 6, 3)
		live.answered()
		send(7)
		time.Sleep(time.Minute)
		live.holdBack(time.Second)
		ask("the next silence", 7, 7)
	})
}

// When a program opens a connection or sends something in a silence, the next question goes at once, but at most once each wantedPause:
// otherwise, many programs would cause many queries. Without a silence, nothing changes.
func TestWantedWhileHeldBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, remote := net.Pipe()
		defer local.Close()
		go io.Copy(io.Discard, remote)
		live := newLiveness()
		channel := liveChannel{local, live}
		isWanted := func() bool {
			select {
			case <-live.waiting:
				return true
			default:
				return false
			}
		}
		for _, held := range []bool{false, true} {
			live.answered()
			time.Sleep(time.Minute)
			if held {
				live.holdBack(time.Second)
			}
			live.nextPacket()
			if got := isWanted(); got != held {
				t.Errorf("held back: %v, a new connection: %v", held, got)
			}
			channel.Write(make([]byte, 100))
			if got := isWanted(); got != held {
				t.Errorf("held back: %v, data: %v", held, got)
			}
			channel.Write(make([]byte, smuxHeader))
			if isWanted() {
				t.Errorf("held back: %v, a keepalive counts", held)
			}
		}
		r := &resetting{s: &session{live: live}, link: &link{tr: transport{dnsPacketConn: questionConn(live, make(chan []byte, 2))}}, replaced: time.Now()}
		r.wanted()
		if r.probe != nil {
			t.Error("a question although none is due")
		}
		for i, test := range []struct{ since, expected time.Duration }{{0, 0}, {leastHeldPause / 2, leastHeldPause / 2}, {wantedPause, 0}} {
			r.ask()
			time.Sleep(test.since)
			start := time.Now()
			r.wanted()
			<-r.probe
			if d := time.Since(start); d != test.expected || r.isWanted != (test.expected == 0) {
				t.Errorf("number %d: the next question after %v, expected %v", i, d, test.expected)
			}
		}
		live.answered()
		r.ask()
		start := time.Now()
		r.wanted()
		if <-r.probe; time.Since(start) != probeInterval {
			t.Errorf("after the silence, the next question comes after %v", time.Since(start))
		}
	})
}

// With several resolvers, each question goes to more than one.
func TestQuestionsToSeveralResolvers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var all []*lineResolver
		for i := range 1 + questionCopies {
			all = append(all, &lineResolver{rtt: time.Duration(50+i) * time.Millisecond})
		}
		l := newLine(t, all...)
		defer l.Close()
		l.run(20*time.Second, 5*time.Millisecond)
		for _, r := range all {
			r.set(lost)
		}
		domain, err := dns.ParseName("t.example.com")
		if err != nil {
			t.Fatal(err)
		}
		c := newDNSPacketConn(l.manyConn, turbotunnel.DummyAddr{}, domain, nil, nil, 0, 0, turbotunnel.WireConfig{ClientIDSize: 4}, nil, 0, 100, "", nil)
		defer c.Close()
		live := newLiveness()
		c.live.Store(live)
		live.answered()
		time.Sleep(20 * time.Second)
		live.holdBack(time.Second)
		c.WriteTo([]byte("data"), turbotunnel.DummyAddr{}) // the loop was waiting for it
		time.Sleep(time.Second)
		begin := time.Now()
		const questions = 5
		for range questions {
			c.sendFirst([]byte("question"))
			time.Sleep(mostHeldPause)
		}
		for i, r := range all {
			if n := r.count(begin); n != questions {
				t.Errorf("resolver %d got %d of %d questions", i, n, questions)
			}
		}
	})
}

// In a silence, the questions reach every domain of every resolver in turn, also one that was much slower before: it can be the only one that
// comes back.
func TestDomainsQuestions(t *testing.T) {
	names := []string{"a.example", "b.example"}
	for _, n := range []int{1, 2} {
		for _, back := range names {
			synctest.Test(t, func(t *testing.T) {
				var all []*lineResolver
				for range n {
					all = append(all, &lineResolver{rtt: 50 * time.Millisecond})
				}
				l, counts := newDomainLine(t, names, all...)
				for _, c := range counts {
					c.set(names[1], func([]time.Time) string { return "late" })
				}
				l.open(t, all...)
				defer l.Close()
				l.run(20*time.Second, 10*time.Millisecond)
				for _, c := range counts {
					c.set(names[0], allLost)
					c.set(names[1], allLost)
				}
				l.run(20*time.Second, 50*time.Millisecond)
				begin := time.Now()
				ask := func() {
					l.sendFor(true, true, true)
					time.Sleep(mostHeldPause)
				}
				for range 50 {
					ask()
				}
				for i, c := range counts {
					for _, name := range names {
						if got := c.count(name, begin); got < 24 || got > 27 { // the other copies are looks
							t.Errorf("%d resolvers: number %d got %d of 50 questions for %s", n, i, got, name)
						}
					}
				}
				counts[n-1].set(back, nil)
				begin = time.Now()
				for range 2 {
					ask()
				}
				if counts[n-1].count(back, begin) == 0 {
					t.Errorf("%d resolvers: only %s is back, and gets no question", n, back)
				}
			})
		}
	}
}

// In a silence, each question goes to one domain of a resolver. When all of them are back, each gets a share again at once, and not only after the
// usual time between two looks.
func TestAllDomainsAfterSilence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		names := []string{"a.example", "b.example", "c.example"}
		r := &lineResolver{rtt: 50 * time.Millisecond}
		l, counts := newDomainLine(t, names, r)
		l.open(t, r)
		defer l.Close()
		l.run(20*time.Second, 10*time.Millisecond)
		for _, name := range names {
			counts[0].set(name, allLost)
		}
		l.run(20*time.Second, 50*time.Millisecond)
		for range 50 {
			l.sendFor(true, true, true)
			time.Sleep(mostHeldPause)
		}
		for _, name := range names {
			counts[0].set(name, nil)
		}
		l.sendFor(true, true, true)
		time.Sleep(mostHeldPause)
		begin := time.Now()
		l.run(500*time.Millisecond, 10*time.Millisecond)
		for _, name := range names {
			if got := counts[0].count(name, begin); got < 5 {
				t.Errorf("%s got %d of 50 queries after the silence", name, got)
			}
		}
	})
}

// A question does not wait in the limit of one resolver: after a long silence, all that comes later would stand behind hundreds of them.
func TestQuestionsWithResolverLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		all := []*lineResolver{{rtt: 50 * time.Millisecond}, {rtt: 60 * time.Millisecond}}
		var list []Resolver
		for i, r := range all {
			one := r.resolver()
			one.RPS = []float64{2, 50}[i]
			list = append(list, one)
		}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		l.openWith(t, list...)
		defer l.Close()
		l.run(10*time.Second, 100*time.Millisecond)
		for _, r := range all {
			r.set(lost)
		}
		for range 300 {
			l.waitForRoom(t.Context().Done(), nil) // as sendLoop
			l.sendFor(true, true, true)
			time.Sleep(leastHeldPause)
		}
		for i, e := range l.entries {
			if wait := e.limiter.leftNow(time.Now()); wait > time.Second {
				t.Errorf("the next query for resolver %d has to wait for %v", i, wait)
			}
		}
	})
}

// A question has a packet of the session, so it does not go to a pair whose server most likely does not have that, however long it had none.
func TestQuestionsOnlyToServerOfSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newServerLine(t, []string{"a.example", "b.example"}, &lineResolver{rtt: 50 * time.Millisecond})
		defer s.Close()
		s.set("a.example", ours(1))
		s.set("b.example", ours(1))
		s.una = 1
		s.packets(5 * time.Second)
		s.manyConn.mu.Lock()
		defer s.manyConn.mu.Unlock()
		right, other := s.way(0, 0), s.way(0, 1)
		other.asked = right.asked.Add(-time.Minute)
		for _, test := range []struct {
			server   whichServer
			expected *way
		}{{ourServer, other}, {suspectServer, right}} {
			other.server = test.server
			s.mark(packetInfo{conv: s.conv, una: 1, isQuestion: true})
			if got := s.waysToAsk(time.Now()); len(got) != 1 || got[0] != test.expected {
				t.Errorf("the second domain has server %d: the question goes to %d ways, not to the right one", test.server, len(got))
			}
		}
	})
}

// A question that gets no answer is not asked again like other queries, also if the resolver loses many: the next one follows soon.
func TestNoCopiesOfQuestions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &lineResolver{rtt: 50 * time.Millisecond}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		l.openWith(t, r.udp("192.0.2.1:53")) // only over UDP is the same resolver asked again
		defer l.Close()
		l.run(10*time.Second, 10*time.Millisecond)
		r.set(lost)
		time.Sleep(10 * time.Second)
		for _, isQuestion := range []bool{true, false} {
			l.manyConn.mu.Lock()
			l.spare, l.ways[0].unseen = maxSpare, 2*manyLost
			l.manyConn.mu.Unlock()
			begin := time.Now()
			const queries = 20
			for range queries {
				l.sendFor(false, false, isQuestion)
				time.Sleep(mostHeldPause)
			}
			if n := r.count(begin); (n == queries) != isQuestion {
				t.Errorf("questions: %v: the resolver got %d queries for %d", isQuestion, n, queries)
			}
			time.Sleep(10 * time.Second)
		}
	})
}

// A new session over the same connection does not wait for the end of a silence that the old one was in.
func TestNewSessionWhileHeldBack(t *testing.T) {
	t.Parallel()
	conn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 100, "")
	defer conn.Close()
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	c := newDNSPacketConn(conn, turbotunnel.DummyAddr{}, domain, nil, nil, 0, 0, turbotunnel.WireConfig{ClientIDSize: 4}, nil, 0, 100, "", nil)
	defer c.Close()
	old := newLiveness()
	c.live.Store(old)
	old.answered()
	time.Sleep(20 * time.Millisecond)
	old.holdBack(10 * time.Millisecond)
	c.WriteTo([]byte("data"), turbotunnel.DummyAddr{}) // the loop was waiting for it
	queue := conn.OutgoingQueue(turbotunnel.DummyAddr{})
	<-queue
	c.WriteTo([]byte("data"), turbotunnel.DummyAddr{})
	select {
	case <-queue:
		t.Fatal("the old session holds nothing back")
	case <-time.After(100 * time.Millisecond):
	}
	tunnel := withSettings(&Tunnel{})
	session, _, err := tunnel.openKCP(&transport{resolverConn: conn, remoteAddr: turbotunnel.DummyAddr{}, dnsPacketConn: c}, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	session.Write([]byte("handshake"))
	for range 2 { // the first one is from before
		select {
		case <-queue:
		case <-time.After(5 * time.Second):
			t.Fatal("the new session sends nothing")
		}
	}
}

// Only questions can end a silence while data is held back. So nothing is held back while there are none: a new connection to the resolver
// may not open. And if an answer has ended them, but not the silence, they begin again.
func TestNoHoldBackWithoutQuestions(t *testing.T) {
	s, _ := echoSession(t)
	server := sessionWithBuffer(t, 256<<10)
	synctest.Test(t, func(t *testing.T) {
		tunnel := withSettings(new(Tunnel))
		tunnel.applyDefaults()
		l := newLink(tunnel)
		defer l.cancel(nil)
		live := newLiveness()
		live.quiet, live.patience = time.Second, time.Hour
		live.sess.Store(server)
		s.live = live
		l.tr.dnsPacketConn = questionConn(live, make(chan []byte, 2))
		r := &resetting{link: l, s: s, reported: time.Now(), opened: make(chan *opening), done: make(chan struct{})}
		defer close(r.done)
		live.answered()
		time.Sleep(tunnel.silentTime())
		questions, later := make(chan time.Time), make(chan time.Time)
		for _, test := range []struct {
			what         string
			probe, retry <-chan time.Time
			held         bool
		}{
			{"the connection is not open yet", nil, later, false},
			{"questions", questions, later, true},
			{"questions, for longer", questions, later, true},
			{"Reset, and the connection does not open", nil, later, false},
			{"one answer, and silence again", nil, nil, false},
		} {
			r.probe, r.retry, r.lookAt = test.probe, test.retry, time.Now()
			r.checkSilence()
			if held := live.held.Load() != nil; held != test.held {
				t.Errorf("%s: held back: %v", test.what, held)
			}
			if r.retry == nil {
				t.Errorf("%s: there is no attempt to connect to the resolver again", test.what)
			}
		}
	})
}

// With QueueOverflowBlock, KCP waits for room in the queue in a silence. After it, everything leaves.
func TestFullQueueAfterHoldBack(t *testing.T) {
	t.Parallel()
	const size, packets = 10, 30
	conn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 2*packets, "")
	defer conn.Close()
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	c := newDNSPacketConn(conn, turbotunnel.DummyAddr{}, domain, nil, nil, 0, 0, turbotunnel.WireConfig{ClientIDSize: 4}, nil, 0, size, turbotunnel.QueueOverflowBlock, nil)
	defer c.Close()
	live := newLiveness()
	live.conv.Store(1)
	c.live.Store(live)
	live.answered()
	time.Sleep(20 * time.Millisecond)
	live.holdBack(10 * time.Millisecond)
	written := make(chan struct{})
	go func() {
		defer close(written)
		for i := range uint32(packets) {
			livePacketConn{c, live}.WriteTo(kcpSegment(kcp.IKCP_CMD_PUSH, 0, i, 0, "data"), turbotunnel.DummyAddr{})
		}
	}()
	select {
	case <-written:
		t.Fatal("the queue has room for everything")
	case <-time.After(200 * time.Millisecond):
	}
	live.answered()
	select {
	case <-written:
	case <-time.After(5 * time.Second):
		t.Fatal("after the silence, nothing leaves")
	}
}

// After a silence, a download must not run dry on a path that loses many queries. So some leave without an answer, but only for a short
// time, only for a program that may wait for data, and not more than the limit allows.
func TestQueriesAfterHoldBack(t *testing.T) {
	for _, test := range []struct {
		name               string
		held, isOpen       bool
		limit              float64
		least, most, later int // queries within fetchTime, and within the same time after that
	}{
		{"open connection", true, true, 0, 49, 51, 6},
		{"no connection", true, false, 0, 0, 5, 5},
		{"nothing held back", false, true, 0, 0, 5, 5},
		{"limit", true, true, 4, 19, 22, 6},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				conn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 100, "")
				defer conn.Close()
				domain, err := dns.ParseName("t.example.com")
				if err != nil {
					t.Fatal(err)
				}
				var limiter *RateLimiter
				if test.limit > 0 {
					limiter = NewRateLimiter(test.limit)
				}
				c := newDNSPacketConn(conn, turbotunnel.DummyAddr{}, domain, nil, limiter, 0, 0, turbotunnel.WireConfig{ClientIDSize: 4}, nil, 0, 100, "", nil)
				defer c.Close()
				clientConn, serverConn := net.Pipe()
				defer serverConn.Close()
				go io.Copy(io.Discard, serverConn)
				sess, err := smux.Client(clientConn, new(Tunnel).smuxConfig())
				if err != nil {
					t.Fatal(err)
				}
				defer sess.Close()
				if test.isOpen {
					if _, err := sess.OpenStream(); err != nil {
						t.Fatal(err)
					}
				}
				live := newLiveness()
				live.sess.Store(sess)
				c.live.Store(live)
				queue := conn.OutgoingQueue(turbotunnel.DummyAddr{})
				queries := func() (n int) {
					time.Sleep(fetchTime)
					for n = 0; len(queue) > 0; n++ {
						<-queue
					}
					return n
				}
				live.answered()
				time.Sleep(20 * time.Second)
				if test.held {
					live.holdBack(time.Second)
				}
				time.Sleep(30 * time.Second)
				queries()
				live.answered()
				if n := queries(); n < test.least || n > test.most {
					t.Errorf("%d queries right after the silence, expected %d to %d", n, test.least, test.most)
				}
				if n := queries(); n > test.later {
					t.Errorf("%d queries after that, expected at most %d", n, test.later)
				}
			})
		})
	}
}

func questionConn(live *liveness, urgent chan []byte) *DNSPacketConn {
	c := &DNSPacketConn{urgent: urgent}
	c.live.Store(live)
	return c
}

// sessionWithBuffer returns a session with a server that buffers so many bytes for a stream, and that has read something of one if there are any.
func sessionWithBuffer(t *testing.T, buffer int) *smux.Session {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	config := new(Tunnel).smuxConfig()
	if buffer > 0 {
		config.MaxStreamBuffer = buffer
	}
	server, err := smux.Server(serverConn, config)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := smux.Client(clientConn, new(Tunnel).smuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sess.Close(); server.Close() })
	go func() {
		if stream, err := server.AcceptStream(); err == nil {
			io.Copy(io.Discard, stream)
		}
	}()
	if buffer > 0 {
		stream, err := sess.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		stream.Write([]byte("x"))
		for deadline := time.Now().Add(20 * time.Second); sess.PeerBuffer() == 0; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the server does not say how much it buffers")
			}
		}
	}
	return sess
}

// With a server that may be older than v0.3.0, everything goes on as without holdBack: nothing is held back, and after an answer in the
// middle of a silence, the questions do not begin again.
func TestNoHoldBackWithOldServer(t *testing.T) {
	s, _ := echoSession(t)
	for _, test := range []struct {
		name   string
		buffer int
		isNew  bool
	}{
		{"not known", 0, false},
		{"old dnstt", 64 << 10, false},
		{"less than any new one", 256<<10 - 1, false},
		{"v0.3.0 or later", 256 << 10, true},
		{"with a large window", 1<<20 - 1, true},
		{"v0.2.9, or with a very large window", 1 << 20, false},
	} {
		server := sessionWithBuffer(t, test.buffer)
		synctest.Test(t, func(t *testing.T) {
			tunnel := withSettings(new(Tunnel))
			tunnel.applyDefaults()
			l := newLink(tunnel)
			defer l.cancel(nil)
			live := newLiveness()
			live.quiet, live.patience = time.Second, time.Hour
			s.live = live
			l.tr.dnsPacketConn = questionConn(live, make(chan []byte, 2))
			r := &resetting{link: l, s: s, reported: time.Now(), opened: make(chan *opening), done: make(chan struct{})}
			defer close(r.done)
			live.answered()
			time.Sleep(tunnel.silentTime())
			r.probe, r.retry, r.lookAt = make(chan time.Time), make(chan time.Time), time.Now()
			r.checkSilence()
			if live.held.Load() != nil {
				t.Errorf("%s: held back in the handshake", test.name)
			}
			live.sess.Store(server)
			r.checkSilence()
			if held := live.held.Load() != nil; held != test.isNew {
				t.Errorf("%s: held back: %v", test.name, held)
			}
			live.release()
			r.probe, r.retry, r.lookAt = nil, nil, time.Now()
			r.checkSilence()
			if again := r.retry != nil; again != test.isNew {
				t.Errorf("%s: the questions begin again: %v", test.name, again)
			}
		})
	}
}
