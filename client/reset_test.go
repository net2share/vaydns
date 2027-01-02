package client

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// kcpSegment returns a segment of the conversation 1.
func kcpSegment(cmd byte, ts, sn, una uint32, data string) []byte {
	p := binary.LittleEndian.AppendUint32(nil, 1)
	p = append(p, cmd, 0, 0, 1)
	for _, v := range []uint32{ts, sn, una, uint32(len(data))} {
		p = binary.LittleEndian.AppendUint32(p, v)
	}
	return append(p, data...)
}

// again returns only the data, as if it was sent now.
func TestSendAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		queue := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 16, "")
		defer queue.Close()
		live := newLiveness()
		live.conv.Store(1)
		conn := livePacketConn{queue, live}
		if p := live.again(); p != nil {
			t.Errorf("%x before the first data", p)
		}
		data := append(kcpSegment(kcp.IKCP_CMD_ACK, 70, 5, 6, ""), kcpSegment(kcp.IKCP_CMD_PUSH, 100, 7, 6, "one")...)
		data = append(data, kcpSegment(kcp.IKCP_CMD_PUSH, 200, 8, 6, "two")...)
		conn.WriteTo(kcpSegment(kcp.IKCP_CMD_PUSH, 90, 6, 6, "older"), turbotunnel.DummyAddr{})
		conn.WriteTo(data, turbotunnel.DummyAddr{})
		conn.WriteTo(kcpSegment(kcp.IKCP_CMD_ACK, 300, 6, 7, ""), turbotunnel.DummyAddr{}) // has no data
		clear(data)                                                                        // KCP uses its buffer again
		time.Sleep(10 * time.Second)
		expected := string(kcpSegment(kcp.IKCP_CMD_PUSH, 10100, 7, 6, "one")) + string(kcpSegment(kcp.IKCP_CMD_PUSH, 10200, 8, 6, "two"))
		for range 2 {
			if got := string(live.again()); got != expected {
				t.Errorf("got  %x\nwant %x", got, expected)
			}
		}
	})
}

// A server before v0.3.0 that has forgotten the session begins a new one, and has none of
// its segments then. Only answers over the new connection count.
func TestServerKnowsSession(t *testing.T) {
	ack := func(una uint32) []byte { return kcpSegment(kcp.IKCP_CMD_ACK, 1, 1, una, "") }
	for i, test := range []struct {
		packets [][]byte
		known   bool
	}{
		{nil, false},
		{[][]byte{ack(0)}, false}, // the first segment got lost
		{[][]byte{ack(1)}, true},
		{[][]byte{ack(0), ack(9)}, true},
		{[][]byte{append([]byte{2}, ack(9)[1:]...)}, false}, // the session of another client
		{[][]byte{{1, 0, 0, 0}}, false},                     // the server says that it has lost the session
		{[][]byte{bytes.Repeat([]byte{1}, 30)}, false},
	} {
		msg, err := (&dns.Message{Flags: 0x8400, Answer: []dns.RR{{Type: dns.RRTypeTXT, Class: dns.ClassIN, Data: dns.EncodeRDataTXT(payloadOf(test.packets...))}}}).WireFormat()
		if err != nil {
			t.Fatal(err)
		}
		queue := turbotunnel.NewQueuePacketConn(nil, 0, 0, "")
		tr := &dnsTransport{PacketConn: &responses{list: [][]byte{msg, msg}}, known: &knownSession{conv: 1}}
		(&DNSPacketConn{rrType: dns.RRTypeTXT, QueuePacketConn: queue}).recvLoop(tr, tr, nil)
		if known := tr.known.yes.Load(); known != test.known || tr.answers.Load() != 2 {
			t.Errorf("%d: known %v after %d answers, want %v", i, known, tr.answers.Load(), test.known)
		}
	}
}

// After Reset, a session that would end soon gets some time, but not without a limit.
func TestGiveTime(t *testing.T) {
	const maxSilence = 15 * time.Second
	for _, test := range []struct{ silent, left time.Duration }{
		{2 * time.Second, 13 * time.Second},
		{14 * time.Second, 5 * time.Second},
		{20 * time.Second, 5 * time.Second},
		{31 * time.Second, 0},
	} {
		l := newLiveness()
		l.start = l.start.Add(-time.Hour)
		l.wait.Store(l.now() - int64(test.silent))
		l.giveTime(5 * time.Second)
		if left, _ := l.left(maxSilence, 0); max(left, 0).Round(time.Second) != test.left {
			t.Errorf("silent for %v: %v left, want %v", test.silent, left, test.left)
		}
	}
}

// brokenConn returns err from ReadFrom after fail, and always from WriteTo then.
type brokenConn struct {
	net.PacketConn
	fail chan struct{}
	err  error
}

func (c brokenConn) ReadFrom([]byte) (int, net.Addr, error) { <-c.fail; return 0, nil, c.err }
func (c brokenConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case <-c.fail:
		return 0, c.err
	default:
		return len(p), nil
	}
}

// DNSPacketConn goes on with the next transport, even if the last one has failed, and
// does not report errors of the old one.
func TestReplaceTransport(t *testing.T) {
	for _, when := range []string{"before", "after"} {
		t.Run(when, func(t *testing.T) {
			first := brokenConn{fail: make(chan struct{}), err: errors.New("broken")}
			c := NewDNSPacketConn(first, turbotunnel.DummyAddr{}, testDomain(t), nil, 0, 0, turbotunnel.WireConfig{ClientIDSize: 4}, nil, 0, 16, "")
			defer c.Close()
			if when == "before" {
				close(first.fail)
				c.WriteTo([]byte("x"), turbotunnel.DummyAddr{})
				eventually(t, "no errors of both loops", func() bool { return len(c.TransportErrors()) == 2 })
			}
			second := &countingPacketConn{sent: make(chan net.Addr, 100), closed: make(chan struct{})}
			defer close(second.closed)
			addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
			c.replace(second, addr, new(knownSession))
			if when == "after" {
				close(first.fail)
			}
			c.WriteTo([]byte("x"), turbotunnel.DummyAddr{})
			select {
			case got := <-second.sent:
				if got != addr {
					t.Errorf("sent to %v", got)
				}
			case <-time.After(20 * time.Second):
				t.Fatal("nothing is sent with the second transport")
			}
			time.Sleep(50 * time.Millisecond)
			select {
			case err := <-c.TransportErrors():
				t.Errorf("error of the old transport: %v", err)
			default:
			}
		})
	}
}

// After Reset, answers come over two connections for some time. What the log says once, it
// still says once.
func TestTwoReceiveLoops(t *testing.T) {
	hook := logtest.NewGlobal()
	msg, err := (&dns.Message{Flags: 0x8400, Answer: []dns.RR{{Type: dns.RRTypeA, Class: dns.ClassIN, Data: []byte{0, 1, 5, 0}}}}).WireFormat() // of an old server
	if err != nil {
		t.Fatal(err)
	}
	c := &DNSPacketConn{rrType: dns.RRTypeA, QueuePacketConn: turbotunnel.NewQueuePacketConn(nil, 0, 0, "")}
	var loops sync.WaitGroup
	for range 2 {
		loops.Go(func() {
			c.recvLoop(&responses{list: slices.Repeat([][]byte{msg}, 100)}, &dnsTransport{known: new(knownSession)}, nil)
		})
	}
	loops.Wait()
	if n := logLines(hook, "the server is too old"); n != 1 {
		t.Errorf("%d warnings", n)
	}
}

// sendFirst neither waits nor loses the packet when the queue is full.
func TestSendFirst(t *testing.T) {
	for _, mode := range []turbotunnel.QueueOverflowMode{turbotunnel.QueueOverflowDrop, turbotunnel.QueueOverflowBlock} {
		sent := make(blockedConn)
		c := NewDNSPacketConn(sent, turbotunnel.DummyAddr{}, testDomain(t), nil, 0, 0, turbotunnel.WireConfig{ClientIDSize: 4}, nil, 0, 2, mode)
		for range 3 { // sendLoop has one of them
			c.WriteTo([]byte("queue"), turbotunnel.DummyAddr{})
			time.Sleep(10 * time.Millisecond)
		}
		c.sendFirst([]byte("FIRST"))
		c.sendFirst([]byte("OTHER"))
		for i, expected := range []string{"queue", "FIRST", "queue", "queue"} {
			select {
			case query := <-sent:
				message, err := dns.MessageFromWireFormat(query)
				if err != nil {
					t.Fatal(err)
				}
				prefix, _ := message.Question[0].Name.TrimSuffix(testDomain(t))
				payload, err := base32Encoding.DecodeString(strings.ToUpper(string(bytes.Join(prefix, nil))))
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(payload), expected) {
					t.Errorf("%s: query %d has %q, want %q", mode, i, payload, expected)
				}
			case <-time.After(20 * time.Second):
				t.Fatalf("%s: no query %d", mode, i)
			}
		}
		c.Close()
	}
}

// blockedConn passes on what is sent to whoever waits for it.
type blockedConn chan []byte

func (c blockedConn) ReadFrom([]byte) (int, net.Addr, error) { select {} }
func (c blockedConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c <- bytes.Clone(p)
	return len(p), nil
}
func (c blockedConn) Close() error                     { return nil }
func (c blockedConn) LocalAddr() net.Addr              { return turbotunnel.DummyAddr{} }
func (c blockedConn) SetDeadline(time.Time) error      { return nil }
func (c blockedConn) SetReadDeadline(time.Time) error  { return nil }
func (c blockedConn) SetWriteDeadline(time.Time) error { return nil }

type countingPacketConn struct {
	net.PacketConn
	sent   chan net.Addr
	closed chan struct{}
}

func (c *countingPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.closed
	return 0, nil, net.ErrClosed
}
func (c *countingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case c.sent <- addr:
	default:
	}
	return len(p), nil
}

// The old connection does not connect again, but still takes answers.
func TestRetire(t *testing.T) {
	t.Run("DoT", func(t *testing.T) {
		var dials atomic.Int32
		hook := logtest.NewGlobal()
		received, ended := make(chan struct{}), make(chan struct{})
		end := sync.OnceFunc(func() { close(ended) })
		addr := dotServer(t, func(_ int, conn *net.TCPConn) {
			p, err := readMessage(conn)
			if err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
			writeAnswer(conn, p)
			<-received
			conn.SetLinger(0) // the network is gone
			conn.Close()
			end()
		})
		conn := newDoTConn(t, addr, func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			return dialTCP(ctx, network, addr)
		})
		go func() { time.Sleep(50 * time.Millisecond); conn.retire() }()
		mustEcho(t, conn, "message")
		close(received)
		<-ended
		for range 4 { // the old connection may still take the first one
			conn.WriteTo(query("another"), turbotunnel.DummyAddr{})
			time.Sleep(100 * time.Millisecond)
		}
		if n := dials.Load(); n != 1 {
			t.Errorf("%d dials", n)
		}
		if logLines(hook, addr) > 0 { // others may be from an earlier test
			t.Errorf("logged about an old connection: %v", hook.AllEntries())
		}
	})
	t.Run("shared UDP", func(t *testing.T) {
		dials := make(chan struct{}, 10)
		first := brokenConn{fail: make(chan struct{}), err: errors.New("broken"), PacketConn: &countingPacketConn{}}
		c := newRedialingConn(context.Background(), first, func(context.Context) (net.PacketConn, error) {
			dials <- struct{}{}
			return nil, errors.New("not now")
		})
		c.dialed = c.dialed.Add(-time.Minute)
		c.retire()
		close(first.fail)
		c.WriteTo([]byte("x"), turbotunnel.DummyAddr{})
		time.Sleep(50 * time.Millisecond)
		if len(dials) > 0 {
			t.Error("it has connected again")
		}
	})
	t.Run("DoH", func(t *testing.T) {
		requests := make(chan *http.Request, 10)
		c := newHTTPPacketConn([]http.RoundTripper{hangingRequests(requests)}, &dohLimit{urlString: "https://192.0.2.1/"}, 1, 8, 16, "")
		c.WriteTo([]byte("one"), turbotunnel.DummyAddr{})
		request := <-requests
		c.retire()
		c.WriteTo([]byte("two"), turbotunnel.DummyAddr{})
		select {
		case <-requests:
			t.Error("another request")
		case <-request.Context().Done():
			t.Error("the first request has ended")
		case <-time.After(100 * time.Millisecond):
		}
		c.Close()
		select {
		case <-request.Context().Done():
		case <-time.After(20 * time.Second):
			t.Error("the first request goes on after Close")
		}
	})
	t.Run("DoH with an error", func(t *testing.T) {
		hook := logtest.NewGlobal()
		for _, retired := range []bool{false, true} {
			begun, fails := make(chan bool), make(chan bool)
			err := fmt.Errorf("broken, retired %v", retired)
			rt := roundTripFunc(func(*http.Request) (*http.Response, error) { begun <- true; <-fails; return nil, err })
			c := newHTTPPacketConn([]http.RoundTripper{rt}, &dohLimit{urlString: "https://192.0.2.1/"}, 1, 8, 16, "")
			c.WriteTo([]byte("one"), turbotunnel.DummyAddr{})
			<-begun
			if retired {
				c.retire()
			}
			close(fails)
			eventually(t, "the request goes on", func() bool {
				c.connsLock.Lock()
				defer c.connsLock.Unlock()
				return c.conns[0].underWay == 0
			})
			if logged := logLines(hook, err.Error()) > 0; logged == retired {
				t.Errorf("%v: is in the log: %v", err, logged)
			}
			c.Close()
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type hangingRequests chan *http.Request

func (h hangingRequests) RoundTrip(r *http.Request) (*http.Response, error) {
	h <- r
	<-r.Context().Done()
	return nil, r.Context().Err()
}

// Reset is for the session that there is, and not for the next one.
func TestResetOfLastSession(t *testing.T) {
	tunnel := &Tunnel{}
	tunnel.link = newLink(tunnel)
	defer tunnel.Close()
	tunnel.Reset()
	if len(tunnel.link.resets) != 0 {
		t.Error("Reset without a session")
	}
	s, _ := echoSession(t)
	tunnel.link.session = s
	tunnel.Reset()
	tunnel.Reset()
	if len(tunnel.link.resets) != 1 {
		t.Error("no Reset with a session")
	}
	tunnel.link.finish(newAttempt(), s, nil, 0)
	if len(tunnel.link.resets) != 0 {
		t.Error("the next session gets the Reset of the last one")
	}
}

// A call of Reset that was too late for the attempt, or too early after another one, counts for
// the session. After that, the next one without a session takes effect after a second.
func TestResetWhenSessionBegins(t *testing.T) {
	for _, a := range []aborts{{pending: true}, {later: true}, {}} {
		tunnel := &Tunnel{}
		tunnel.link = newLink(tunnel)
		s, _ := echoSession(t)
		called := a.pending || a.later
		a.last, a.interval = time.Now(), maxAbortInterval
		tunnel.link.aborts = a
		tunnel.link.finish(newAttempt(), s, nil, 0)
		if got := len(tunnel.link.resets) == 1; got != called {
			t.Errorf("%+v: the session gets the call: %v", a, got)
		}
		if a := tunnel.link.aborts; a.pending || a.later || a.interval != resetInterval {
			t.Errorf("after the beginning of the session: %+v", a)
		}
		tunnel.Close()
	}
}

// Reset can come while the client has found out by itself that the DoH connections are dead, and
// tries another one. The answer to that still counts, but nothing more is sent over the old
// connections. The new ones know nothing of the silence before, and a pause of the resolver goes
// on for both.
func TestRetireDuringAttempt(t *testing.T) {
	for _, refusing := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			p := newFakePath(true, time.Second/2)
			var answers atomic.Int32
			go func() {
				for buf := make([]byte, 4096); ; answers.Add(1) {
					if _, _, err := p.ReadFrom(buf); err != nil {
						return
					}
				}
			}()
			p.send(whenBusy, 5*time.Second)
			p.begin(p.kill)
			p.send(whenBusy, minPatience+time.Second/2)
			if opened := p.opened(); len(opened) != 1 {
				t.Fatalf("attempts after %v, expected one", opened)
			}
			var rts []http.RoundTripper
			for range numDoHConns {
				rts = append(rts, p.newTransport())
			}
			before := answers.Load()
			p.retire()
			next := newHTTPPacketConn(rts, p.limit, numDoHConns, requestsPerConn, 100, turbotunnel.QueueOverflowDrop)
			next.newTransport = p.newTransport
			p.begin(func() { p.refusing = refusing })
			for range 9 * 200 {
				p.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
				next.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
				time.Sleep(whenBusy)
			}
			p.lock.Lock()
			for i, c := range p.conns {
				last := c.requests[len(c.requests)-1].Sub(p.start)
				if i < p.before && last > 0 {
					t.Errorf("refusing %v: a request %v after the end of the old connection %d", refusing, last, i)
				}
				if refusing && last > 2*time.Second { // the first answer came after 1.5
					t.Errorf("a request %v after the beginning, during the pause", last)
				}
			}
			p.lock.Unlock()
			if n := answers.Load() - before; n != 1 && !refusing {
				t.Errorf("%d answers over the old connections, expected that to the attempt", n)
			}
			if opened := p.opened(); len(opened) > numDoHConns || !next.probed.IsZero() {
				t.Errorf("refusing %v: new connections after %v, the last attempt %v", refusing, opened, next.probed)
			}
			next.Close()
			next.running.Wait()
			p.end(t)
		})
	}
}

// closeFunc is an io.Closer.
type closeFunc func()

func (f closeFunc) Close() error { f(); return nil }

// If Reset comes in the moment in which a handshake succeeds, its connection is closed, so the
// attempt has not succeeded, but it has not failed for another reason either.
func TestResetAtEndOfHandshake(t *testing.T) {
	failure := errors.New("failed")
	for _, test := range []struct {
		done          bool // whether the context ends before the handshake does
		err, expected error
	}{
		{false, nil, nil}, {false, failure, failure}, {true, nil, context.Canceled}, {true, failure, context.Canceled},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		closed := make(chan struct{})
		err := untilDone(ctx, closeFunc(func() { close(closed) }), func() error {
			if test.done {
				cancel()
				<-closed
			}
			return test.err
		})
		if err != test.expected {
			t.Errorf("done %v, %v: returned %v", test.done, test.err, err)
		}
		cancel() // after that, the connection belongs to the session
		time.Sleep(10 * time.Millisecond)
		select {
		case <-closed:
			if !test.done {
				t.Error("the connection of the session is closed")
			}
		default:
		}
	}
}

// Without a session, a call of Reset too early after another one takes effect later, unless
// there is a new attempt before. That needs a new connection then.
func TestResetLater(t *testing.T) {
	for _, attempt := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			tunnel := &Tunnel{}
			l := newLink(tunnel)
			tunnel.link = l
			defer tunnel.Close()
			l.running = true
			var ended atomic.Int32
			begin := func() { l.setAbort(func() { ended.Add(1) }) }
			begin()
			tunnel.Reset()
			begin()
			time.Sleep(300 * time.Millisecond)
			l.tries = 1
			for range 3 {
				tunnel.Reset()
			}
			if n := ended.Load(); n != 1 {
				t.Fatalf("%d attempts have ended", n)
			}
			expected := int32(2)
			if attempt {
				begin()
				if expected = 1; l.tries != 0 {
					t.Error("the next attempt uses the old connection")
				}
			}
			time.Sleep(time.Minute)
			if n := ended.Load(); n != expected {
				t.Errorf("another attempt %v: %d attempts have ended, want %d", attempt, n, expected)
			}
		})
	}
}

// The server has forgotten the session only if several answers have come over the new
// connection and none over a connection since Reset is for the session.
func TestForgotten(t *testing.T) {
	const no, early = -1, -2 // early is only at the first look
	for _, test := range []struct {
		name    string
		answers []int64 // how many have come over the new connection, every probeInterval
		known   int     // from which look on one is for the session
		expects int     // which look finds out that it is forgotten
	}{
		{"forgotten", []int64{4, 6, 7, 8}, no, 3},
		{"only few answers", []int64{1, 1, 2, 2, 3, 3, 4}, no, 6},
		{"answers only over the old connection", []int64{0, 0, 0, 0, 0, 0, 0}, no, no},
		{"slow connection", []int64{0, 0, 0, 0, 0, 9, 12, 14}, 7, no},
		{"slow and forgotten", []int64{0, 0, 0, 0, 0, 9, 12, 14, 15}, no, 8},
		{"many answers at once, the question is lost", []int64{1, 9, 19, 29}, 3, no},
		{"an answer over the connection before this one", []int64{0, 0}, 1, no},
		{"the network is gone after an early answer", []int64{1, 1, 1, 1}, early, no},
	} {
		synctest.Test(t, func(t *testing.T) {
			tr := &dnsTransport{known: new(knownSession)}
			r := &resetting{link: &link{tr: transport{dnsPacketConn: &DNSPacketConn{current: tr}}}, known: tr.known}
			got := no
			for i, answers := range test.answers {
				r.probe = time.After(probeInterval)
				<-r.probe
				tr.answers.Store(answers)
				tr.known.yes.Store(test.known >= 0 && i >= test.known || test.known == early && i == 0)
				if r.forgotten() {
					got = i
				}
				if got == i || r.probe == nil {
					break
				}
			}
			if asks := r.probe != nil; got != test.expects || asks != (test.known < 0) {
				t.Errorf("%s: forgotten at look %d, want %d; asks: %v", test.name, got, test.expects, asks)
			}
		})
	}
}

// After a pause of the whole computer, what has arrived meanwhile is read first. An answer after a silence does not say yet that the
// server still has the session.
func TestCheckSilence(t *testing.T) {
	s, _ := echoSession(t)
	server := sessionWithBuffer(t, 256<<10)
	synctest.Test(t, func(t *testing.T) {
		var got []error
		tunnel := withSettings(&Tunnel{OnState: func(_ State, err error) { got = append(got, err) }})
		tunnel.applyDefaults()
		l := newLink(tunnel)
		defer l.cancel(nil)
		live := newLiveness()
		live.quiet = time.Second
		live.sess.Store(server)
		s.live = live
		r := &resetting{link: l, s: s, lookAt: time.Now()}
		check := func(what string, next time.Duration, states int) {
			t.Helper()
			d := r.checkSilence()
			synctest.Wait()
			if d != next || len(got) != states {
				t.Errorf("%s: looks again after %v, expected %v; states: %v, expected %d", what, d, next, got, states)
			}
		}
		live.answered()
		time.Sleep(time.Hour)
		check("after a pause", resumeTime, 0)
		r.lookAt, r.reported = time.Now(), time.Now() // it was silent
		live.answered()
		check("after the first answer", silencePace, 0)
		live.outage.Store(nil) // as survived does it
		check("the session goes on", tunnel.silentTime(), 1)
		live.patience = time.Minute
		live.returns.times = maxReturns
		live.wait.Store(live.now())
		time.Sleep(tunnel.silentTime())
		r.lookAt = time.Now()
		check("the session does not wait any more", silencePace, 1)
		live.returns.times = 0
		live.answered()
		r.reported, r.probe = time.Now(), make(chan time.Time)
		time.Sleep(tunnel.silentTime())
		r.lookAt = time.Now()
		check("still no answer", silencePace, 2)
		if live.held.Load() == nil {
			t.Error("in a long silence, nothing is held back")
		}
		live.answered()
		if live.held.Load() != nil {
			t.Error("after an answer, data is still held back")
		}
		r.lookAt = time.Now()
		check("after this answer", silencePace, 2)
		if live.held.Load() != nil {
			t.Error("data is held back although there was an answer")
		}
		live.wait.Store(0)
		if d := live.waitsFor(); d != time.Minute {
			t.Errorf("while no program takes its data, the session waits for %v", d)
		}
		if len(got) > 0 && got[0] != nil {
			t.Errorf("the state has the error %v", got[0])
		}
	})
}

// New connections wait while the server does not answer, and then until it has shown that it still has the session.
func TestIsSilent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tunnel := withSettings(&Tunnel{OpenStreamTimeout: 25 * time.Second})
		tunnel.applyDefaults()
		live := newLiveness()
		live.quiet = tunnel.quietBeforeOutage()
		l, s := &link{settings: tunnel}, &session{live: live}
		check := func(what string, expected bool) {
			t.Helper()
			if got := l.isSilent(s); got != expected {
				t.Errorf("%s: silent is %v", what, got)
			}
		}
		live.answered()
		time.Sleep(19 * time.Second)
		check("after 19 seconds", false)
		time.Sleep(time.Second)
		check("after 20 seconds", true)
		live.answered()
		check("after the first answer", true)
		live.outage.Store(nil) // as survived does it
		check("the session goes on", false)
	})
}

// A packet from before an outage does not say that the server still has the session. So Dial goes on waiting.
func TestLifeAfterOutage(t *testing.T) {
	s, _ := echoSession(t)
	l := &link{settings: &Tunnel{OpenStreamTimeout: time.Minute}}
	s.live.outage.Store(new(outage))
	heard, done := s.live.nextPacket(), make(chan error, 1)
	go func() { done <- l.waitForLife(t.Context(), s, heard) }()
	s.live.received()
	select {
	case err := <-done:
		t.Fatalf("it does not wait any more: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	s.live.outage.Store(nil) // as survived does it
	s.live.received()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

// After the end of a session, the new connection is used again if the server has said over it
// that it has lost the session.
func TestStateAfterReset(t *testing.T) {
	now := time.Now()
	for _, test := range []struct {
		name            string
		began, replaced time.Duration // how long ago, or 0 for never
		waits           bool          // whether no answer has come for the session
		answers         int64
		reason          error
		expected        afterReset
	}{
		{"silence, lost", 3 * time.Second, 2 * time.Second, true, 1, errLost, answersAgain},
		{"silence, lost, no answer over the new connection", 3 * time.Second, 2 * time.Second, true, 0, errLost, noReset},
		{"silence until the end", time.Minute, time.Minute, true, 0, errors.New("silent"), noReset},
		{"never called", 0, 0, false, 9, errLost, noReset},
		{"long ago", time.Minute, time.Minute, false, 9, errLost, noReset},
		{"lost", 3 * time.Second, 2 * time.Second, true, 1, errLost, serverAnswers},
		{"lost soon after an answer", 3 * time.Second, 2 * time.Second, false, 5, errLost, serverAnswers},
		{"no answer over the new connection", 3 * time.Second, 2 * time.Second, true, 0, errLost, noAnswer},
		{"no new connection yet", 3 * time.Second, 20 * time.Second, true, 9, errLost, noAnswer},
		{"broken", 3 * time.Second, 2 * time.Second, true, 5, errors.New("broken"), noAnswer},
		{"silent for long", time.Minute, time.Minute, true, 0, errors.New("silent"), noAnswer},
	} {
		tr := &dnsTransport{}
		tr.answers.Store(test.answers)
		r := &resetting{link: &link{tr: transport{dnsPacketConn: &DNSPacketConn{current: tr}}}}
		r.bySilence = strings.HasPrefix(test.name, "silence")
		if test.began > 0 {
			r.began, r.replaced = now.Add(-test.began), now.Add(-test.replaced)
		}
		if test.waits {
			r.retry = make(chan time.Time)
		}
		if got := r.state(test.reason); got != test.expected {
			t.Errorf("%s: %v, want %v", test.name, got, test.expected)
		}
	}
}

// Open may return a connection of another type after Reset.
func TestTypeAfterReset(t *testing.T) {
	addr := turbotunnel.DummyAddr{}
	open := func(udp bool) net.PacketConn {
		if !udp {
			return &resolverConn{PacketConn: turbotunnel.NewQueuePacketConn(addr, 0, 0, "")}
		}
		c, _, err := NewUDPPacketConn(addr, nil, 1, testUDPTimeout, true, 1, "")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	tunnel := &Tunnel{}
	defer tunnel.Close()
	l := newLink(tunnel)
	first := open(true)
	l.tr = transport{resolverConn: first, isAnswer: new(answerFilter),
		dnsPacketConn: NewDNSPacketConn(first, addr, testDomain(t), nil, 0, 0, turbotunnel.WireConfig{ClientIDSize: 4}, nil, 0, 16, "")}
	defer l.tr.dnsPacketConn.Close()
	s, _ := echoSession(t)
	r := &resetting{link: l, s: s, known: new(knownSession), wait: time.Millisecond}
	for _, udp := range []bool{false, true, false} {
		conn := open(udp)
		defer conn.Close()
		o := &opening{cancel: func() {}, tr: transport{resolverConn: conn, isAnswer: l.tr.isAnswer, remoteAddr: addr}}
		r.openings = []*opening{o}
		r.use(o)
		if got := s.live.datagrams.Load(); got != udp {
			t.Errorf("%T: over UDP: %v", conn, got)
		}
	}
}

type closingPacketConn struct {
	net.PacketConn
	closed *bool
}

func (c closingPacketConn) Close() error { *c.closed = true; return nil }

// On a slow path, new connections get more time, but not without a limit.
func TestPace(t *testing.T) {
	const s = time.Second
	for _, test := range []struct{ roundTrip, wait, longest time.Duration }{
		{0, 3 * s, 4 * s}, {s / 2, 3 * s, 4 * s}, {s, 4 * s, 8 * s}, {2 * s, 8 * s, 16 * s}, {9 * s, 10 * s, 20 * s},
	} {
		if wait, longest := pace(test.roundTrip); wait != test.wait || longest != test.longest {
			t.Errorf("round trip %v: %v and %v", test.roundTrip, wait, longest)
		}
	}
	for _, test := range []struct{ last, since, expected time.Duration }{
		{0, time.Hour, s}, {0, s, s}, {s, s, 2 * s}, {2 * s, 15 * s, 4 * s}, {4 * s, 4 * s, 8 * s}, {8 * s, 8 * s, 8 * s}, {8 * s, 16 * s, s},
	} {
		if got := nextInterval(test.last, test.since, 8*s); got != test.expected {
			t.Errorf("after %v, %v ago: %v, want %v", test.last, test.since, got, test.expected)
		}
	}
}

// The next session uses the connection to the resolver if that works, and begins at once, also
// if nobody calls Dial.
func TestLostAfterReset(t *testing.T) {
	for _, after := range []afterReset{noReset, noAnswer, serverAnswers} {
		tunnel := withSettings(&Tunnel{})
		l := newLink(tunnel)
		closed := false
		l.tr = transport{resolverConn: closingPacketConn{closed: &closed}}
		s, _ := echoSession(t)
		s.began = s.began.Add(-time.Minute)
		l.session = s
		l.lost(s, after, errLost)
		if kept := !closed && l.tries%2 == 1; kept != (after == serverAnswers) {
			t.Errorf("%v: the connection is used again: %v", after, kept)
		}
		if begins := l.attempt != nil; begins != (after != noReset) {
			t.Errorf("%v: the next session begins by itself: %v", after, begins)
		}
	}
}

// Without a session, frequent calls of Reset have an effect less and less often, so that an
// attempt can succeed.
func TestAborts(t *testing.T) {
	var a aborts
	now := time.Now()
	var got []int
	for s := range 200 {
		if a.ok(now.Add(time.Duration(s) * time.Second)) {
			got = append(got, s)
		}
	}
	if expected := []int{0, 1, 3, 7, 15, 31, 63, 95, 127, 159, 191}; !slices.Equal(got, expected) {
		t.Errorf("after %v seconds, expected %v", got, expected)
	}
	if later := now.Add(300 * time.Second); !a.ok(later) || a.ok(later.Add(resetInterval/2)) || !a.ok(later.Add(resetInterval)) {
		t.Error("it does not begin again after some time without calls")
	}
	a = aborts{pending: true, last: now, interval: maxAbortInterval}
	a.connected()
	if a.pending || a.ok(now.Add(resetInterval/2)) || !a.ok(now.Add(resetInterval)) {
		t.Error("it does not begin again after a session")
	}
}

func testDomain(t *testing.T) dns.Name {
	t.Helper()
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	return domain
}
