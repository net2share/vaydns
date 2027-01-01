package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// poolServer is a TCP resolver that answers each message after delay.
type poolServer struct {
	delay    time.Duration
	conns    atomic.Int64 // how many there have been
	open     atomic.Int64
	broken   atomic.Int64 // how many had more than window messages under way
	refuse   atomic.Int64 // messages refused
	messages atomic.Int64 // all
	cut      atomic.Int64 // connections that were reset with messages under way
	lost     atomic.Int64 // messages, up to lose of them without an answer
	newest   atomic.Pointer[chan struct{}]

	window      int           // with more messages under way, a connection stops for good
	spares      int64         // but this connection only after its first answer
	newConns    atomic.Int64  // it ends more new connections in a second with their first message
	slots       int           // it works on so many messages of a connection at the same time
	mixesUp     int           // with more messages under way, it sends a FORMERR for an ID that it has never got, and ends the connection
	formErr     int           // the answer to one in so many messages is a FORMERR without the question
	longTail    bool          // one in 20 answers takes up to 2 seconds longer
	newestFirst bool          // and takes the newest or the oldest one next, in turn, instead of the oldest
	one         bool          // it ends the older connections when there is a new one
	most        int           // how many connections it answers on; it ends others with the first message
	rate        float64       // it refuses more messages per second on each connection, after 13 at once
	total       float64       // or on all connections together
	mute        atomic.Bool   // no answers at all
	lose        int           // no answers to so many messages, the first ones
	refuseFirst int           // it refuses so many messages, the first ones
	unlucky     int           // it ends one in so many new connections with the first message
	silent      int           // it gives no answer to one in so many messages
	forge       int           // instead of the answer to one in so many messages, it sends REFUSED, SERVFAIL or an empty one
	life        int           // it resets a connection after so many answers
	dies        bool          // each connection stops for good after some answers, 5 to 84
	failing     bool          // it answers every other message with SERVFAIL
	hold        time.Duration // it holds back each message for so long, or until the next one
	all         chan struct{} // it works on so many messages of all connections at the same time
	breakAll    atomic.Int64  // no answers on the first ones
	heals       int           // until there are so many answers on later ones, if not 0
	later       atomic.Int64  // how many there were
	held        chan struct{} // if not nil, no answers before it is closed
	slowNext    time.Duration // how much longer the answers take on all but the first one
	slowFirst   time.Duration // and on the first one
}

func (s *poolServer) start(t *testing.T) string {
	var last atomic.Pointer[net.TCPConn]
	var all sync.Mutex
	allTokens, allLast := 13.0, time.Now()
	var begun []time.Time
	return dotServer(t, func(_ int, conn *net.TCPConn) {
		number := s.conns.Add(1)
		if old := last.Swap(conn); s.one && old != nil {
			old.Close()
		}
		open := s.open.Add(1)
		defer s.open.Add(-1)
		tooFast := false
		if most := int(s.newConns.Load()); most > 0 {
			all.Lock()
			now := time.Now()
			begun = slices.DeleteFunc(begun, func(t time.Time) bool { return now.Sub(t) > time.Second })
			if tooFast = len(begun) >= most; !tooFast {
				begun = append(begun, now)
			}
			all.Unlock()
		}
		var mu sync.Mutex
		working := make(chan struct{}, max(s.slots, 1))
		order := new(bothEnds)
		underWay, answers, stopped := 0, 0, false
		tokens, last := 13.0, time.Now()
		for {
			p, err := readMessage(conn)
			if err != nil {
				return
			}
			if s.most > 0 && int(open) > s.most || tooFast || s.unlucky > 0 && number%int64(s.unlucky) == 0 {
				return
			}
			tooMany := false
			if s.total > 0 {
				all.Lock()
				allTokens = min(13, allTokens+time.Since(allLast).Seconds()*s.total)
				allLast = time.Now()
				if tooMany = allTokens < 1; !tooMany {
					allTokens--
				}
				all.Unlock()
			}
			n := s.messages.Add(1)
			tooMany = n <= int64(s.refuseFirst) || tooMany
			if s.forge > 0 && rand.IntN(s.forge) == 0 {
				p[3] = p[3]&0xf0 | []byte{dns.RcodeRefused, dns.RcodeRefused, dns.RcodeServerFailure, dns.RcodeNoError}[n%4]
				mu.Lock()
				writeAnswer(conn, p)
				mu.Unlock()
				continue
			}
			if s.rate > 0 || tooMany {
				tokens = min(13, tokens+time.Since(last).Seconds()*s.rate)
				last = time.Now()
				if tokens < 1 || tooMany {
					s.refuse.Add(1)
					p[3] = p[3]&0xf0 | dns.RcodeRefused
					mu.Lock()
					writeAnswer(conn, p)
					mu.Unlock()
					continue
				}
				tokens--
			}
			mu.Lock()
			underWay++
			if s.window > 0 && underWay > s.window && !stopped && (number != s.spares || answers > 0) {
				stopped = true
				s.broken.Add(1)
			}
			if s.mixesUp > 0 && underWay > s.mixesUp {
				s.broken.Add(1)
				writeMessage(conn, []byte{p[0] | 0x80, p[1], 0x80, dns.RcodeFormatError, 0, 0, 0, 0, 0, 0, 0, 0})
				mu.Unlock()
				return
			}
			if s.formErr > 0 && n%int64(s.formErr) == 0 {
				s.broken.Add(1)
				writeMessage(conn, []byte{p[0], p[1], 0x80, dns.RcodeFormatError, 0, 0, 0, 0, 0, 0, 0, 0})
			}
			mu.Unlock()
			if s.silent > 0 && rand.IntN(s.silent) == 0 || s.mute.Load() || number <= s.breakAll.Load() || s.lost.Add(1) <= int64(s.lose) {
				continue
			}
			go func() {
				if s.held != nil {
					<-s.held
				}
				if number > 1 {
					time.Sleep(s.slowNext)
				} else {
					time.Sleep(s.slowFirst)
				}
				if s.hold > 0 {
					next := make(chan struct{})
					if last := s.newest.Swap(&next); last != nil {
						close(*last)
					}
					select {
					case <-next:
					case <-time.After(s.hold):
					}
				}
				if s.newestFirst {
					order.enter(s.slots)
					defer order.leave()
				} else if s.slots > 0 {
					working <- struct{}{}
					defer func() { <-working }()
				}
				if s.all != nil {
					s.all <- struct{}{}
					defer func() { <-s.all }()
				}
				time.Sleep(s.delay)
				if s.longTail && rand.IntN(20) == 0 {
					time.Sleep(min(time.Duration(rand.ExpFloat64()*float64(300*time.Millisecond)), 2*time.Second))
				}
				mu.Lock()
				defer mu.Unlock()
				underWay--
				if stopped || s.dies && answers >= 5+int(number)*37%80 {
					return
				}
				if s.failing && p[1]%2 == 0 {
					p[3] = p[3]&0xf0 | dns.RcodeServerFailure
				}
				if number > 1 && s.later.Add(1) == int64(s.heals) {
					s.breakAll.Store(0)
				}
				writeAnswer(conn, append(p, make([]byte, 20)...)) // with data, unlike a forged one
				if answers++; answers == s.life {
					stopped = true
					if underWay > 0 {
						s.cut.Add(1)
					}
					conn.SetLinger(0)
					conn.Close()
				}
			}()
		}
	})
}

// bothEnds lets some goroutines work at the same time. The next one is in turn the one that has
// waited for the shortest time and for the longest.
type bothEnds struct {
	mu      sync.Mutex
	working int
	newest  bool
	waiting []chan struct{}
}

func (b *bothEnds) enter(most int) {
	b.mu.Lock()
	if b.working < most {
		b.working++
		b.mu.Unlock()
		return
	}
	turn := make(chan struct{})
	b.waiting = append(b.waiting, turn)
	b.mu.Unlock()
	<-turn
}

func (b *bothEnds) leave() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.waiting) == 0 {
		b.working--
		return
	}
	i := 0
	if b.newest = !b.newest; b.newest {
		i = len(b.waiting) - 1
	}
	close(b.waiting[i])
	b.waiting = slices.Delete(b.waiting, i, i+1)
}

// poolTest is a TLSPacketConn with several connections, and the answers it gets.
type poolTest struct {
	*TLSPacketConn
	t       *testing.T
	mu      sync.Mutex
	answers map[string]int
	refused int
	sent    int
	most    int          // work goes on only with fewer messages without an answer, if not 0
	late    atomic.Int64 // by how much a timer was too late at most, in nanoseconds
}

// If a timer is so late, the computer is too busy for the times that a test expects.
const tooLate = 50 * time.Millisecond

// errorf is like t.Errorf, but if the computer was too busy, the test is skipped. That ends it at
// once, so the caller must not hold a lock without a defer that unlocks it.
func (c *poolTest) errorf(format string, args ...any) {
	c.t.Helper()
	if late := time.Duration(c.late.Load()); late > tooLate {
		c.t.Skipf("the computer is too busy, a timer was %v late: "+format, append([]any{late}, args...)...)
	}
	c.t.Errorf(format, args...)
}

// watchTimers measures how late timers are, until the end of the test.
func (c *poolTest) watchTimers(ctx context.Context) {
	const interval = 10 * time.Millisecond
	for ctx.Err() == nil {
		start := time.Now()
		time.Sleep(interval)
		if late := int64(time.Since(start) - interval); late > c.late.Load() {
			c.late.Store(late)
		}
	}
}

// hasGoroutines returns whether there are goroutines that newPoolTest has labelled with the name
// of the test. Others may run at the same time.
func hasGoroutines(name string) bool {
	var buf bytes.Buffer
	pprof.Lookup("goroutine").WriteTo(&buf, 1)
	return strings.Contains(buf.String(), fmt.Sprintf("%q:%q", "test", name))
}

func newPoolTest(t *testing.T, addr string, dial, more dialFunc, limit *tcpLimit) *poolTest {
	t.Helper()
	var conn *TLSPacketConn
	var err error
	// All goroutines that begin in this function, and in these, get the label.
	pprof.Do(context.Background(), pprof.Labels("test", t.Name()), func(ctx context.Context) {
		conn, err = newTLSPacketConn(ctx, addr, dial, more, limit, 1000, turbotunnel.QueueOverflowDrop, nil)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		conn.Close()
		waitUntil(t, "the end of all goroutines", func() bool { return !hasGoroutines(t.Name()) })
	})
	c := &poolTest{TLSPacketConn: conn, t: t, answers: make(map[string]int)}
	go c.watchTimers(t.Context())
	go func() {
		var buf [100]byte
		for {
			n, _, err := conn.ReadFrom(buf[:])
			if err != nil {
				return
			}
			c.mu.Lock()
			if buf[3]&0xf == dns.RcodeRefused {
				c.refused++
			} else {
				c.answers[strings.TrimRight(textOf(buf[:n]), "\x00")]++
			}
			c.mu.Unlock()
		}
	}()
	return c
}

// send sends n messages with IDs of their own.
func (c *poolTest) send(n int) {
	c.t.Helper()
	for range n {
		c.sent++
		p := query(fmt.Sprint("message ", c.sent))
		p[0], p[1] = byte(c.sent>>8), byte(c.sent)
		if _, err := c.WriteTo(p, turbotunnel.DummyAddr{}); err != nil {
			c.t.Fatal(err)
		}
	}
}

func (c *poolTest) answered() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.answers)
}

// hasAnswers returns whether the first n messages have an answer.
func (c *poolTest) hasAnswers(n int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range n {
		if c.answers[fmt.Sprint("message ", i+1)] == 0 {
			return false
		}
	}
	return true
}

// mustAnswerAll waits until all messages have an answer.
func (c *poolTest) mustAnswerAll() {
	c.t.Helper()
	waitUntil(c.t, "all answers", func() bool { return c.answered() == c.sent })
}

// openConns returns how many connections the client uses.
func (c *poolTest) openConns() int {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	return len(c.conns)
}

// underWayOn returns how many messages are under way on the ith connection.
func (c *poolTest) underWayOn(i int) int {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	if i >= len(c.conns) {
		return 0
	}
	return len(c.conns[i].underWay)
}

// work sends messages, as many as the client takes, until done.
func (c *poolTest) work(what string, done func() bool) {
	c.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if len(c.OutgoingQueue(turbotunnel.DummyAddr{})) < 50 && (c.most == 0 || c.sent-c.answered() < c.most) {
			c.send(20)
		}
		if done() {
			return
		}
		if time.Now().After(deadline) {
			c.errorf("waited 20 seconds for %s", what)
			c.t.FailNow()
		}
	}
}

// workOnTrials is like work, but without a pause after a failed trial. When the computer is busy,
// the number of answers changes a lot, so one may fail.
func (c *poolTest) workOnTrials(what string, limit *tcpLimit, done func() bool) {
	c.t.Helper()
	c.work(what, func() bool {
		limit.mu.Lock()
		limit.hold = backOff{}
		limit.mu.Unlock()
		return done()
	})
}

// failed returns whether a trial has failed, or a connection was refused.
func (l *tcpLimit) failed() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return time.Now().Before(l.hold.until)
}

// With little to do, there is one connection.
func TestPoolOneConnection(t *testing.T) {
	t.Parallel()
	server := &poolServer{}
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, newTCPLimit(maxTCPConns, true))
	for range 50 {
		c.send(3)
		c.mustAnswerAll()
	}
	if n := server.conns.Load(); n != 1 {
		c.errorf("%d connections", n)
	}
}

// If the resolver has no limit for a connection, more do not help, and the client goes back
// to one.
func TestPoolNoLimit(t *testing.T) {
	setAnswerTimeout(t, time.Second)
	server := &poolServer{delay: 20 * time.Millisecond, all: make(chan struct{}, 40)}
	limit := newTCPLimit(maxTCPConns, true)
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
	c.most = 500
	c.connMu.Lock()
	first := c.conns[0]
	c.connMu.Unlock()
	c.work("the end of a trial", limit.failed)
	start := time.Now()
	c.work("the end of the others", func() bool { return server.open.Load() == 1 })
	if d := time.Since(start); d > workingTime/2 {
		c.errorf("they have ended after %v", d)
	}
	c.connMu.Lock()
	defer c.connMu.Unlock()
	if len(c.conns) != 1 || c.conns[0] != first {
		c.errorf("the oldest connection is not the one that stays")
	}
	if n := server.conns.Load(); n != 2 {
		c.errorf("%d connections, expected 2 for the trial", n)
	}
}

// If the resolver works only on a few messages of each connection, more connections help. They
// end when there is little to do.
func TestPoolFewAtATime(t *testing.T) {
	setAnswerTimeout(t, time.Second)
	server := &poolServer{delay: 20 * time.Millisecond, slots: 5}
	limit := newTCPLimit(maxDoTConns, false)
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
	c.most = 500
	c.workOnTrials("8 connections", limit, func() bool {
		conns, use, trial := limit.useConns(time.Now())
		return conns == 8 && use == 8 && !trial
	})
	if n := server.open.Load(); n != 8 {
		c.errorf("%d connections are open", n)
	}
	c.mustAnswerAll()
	waitUntil(t, "the end of the others", func() bool {
		c.connMu.Lock()
		defer c.connMu.Unlock()
		for _, conn := range c.conns {
			conn.used = time.Now().Add(-workingTime)
		}
		return server.open.Load() == 1
	})
	c.send(3)
	c.mustAnswerAll()
}

// The same if it takes long, as when the server is far away. In the trial, the new connection
// gets only a few messages, or the answers to many of them would still come when the trial goes
// on without it.
func TestPoolFewAtATimeSlow(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: 100 * time.Millisecond, slots: 5}
	limit := newTCPLimit(maxTCPConns, true)
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
	c.most = 200
	c.workOnTrials("more connections", limit, func() bool {
		conns, _, trial := limit.useConns(time.Now())
		return conns >= someConns && !trial
	})

}

// Some devices on the way stop a connection for good when there are more than one or two
// messages under way. The client finds that out once.
func TestPoolConnectionStops(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		window int
		broken int64 // at most so many connections; some more if the computer is busy
	}{{2, 3}, {1, 2 + 2*someConns}} {
		t.Run(fmt.Sprint(test.window), func(t *testing.T) {
			t.Parallel()
			server := &poolServer{delay: 10 * time.Millisecond, window: test.window}
			limit := newTCPLimit(maxTCPConns, true)
			c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
			// These have to go another way soon, because they are the handshake of a session.
			start, polls := time.Now(), 0
			c.send(3)
			waitUntil(t, "all answers", func() bool {
				if int(time.Since(start)/(300*time.Millisecond)) > polls { // as a tunnel does
					c.send(1)
					polls++
				}
				return c.hasAnswers(3)
			})
			if d := time.Since(start); d > 15*time.Second {
				c.errorf("the first answers took %v", d)
			}
			c.work("4 connections", func() bool { return server.open.Load() >= 4 })
			before := c.answered()
			c.work("300 answers", func() bool { return c.answered() >= before+300 })
			if n := server.broken.Load(); n > test.broken {
				c.errorf("%d connections had too many messages under way", n)
			}
			if window, _ := limit.onEach(time.Now(), false, true); window == 0 || window > test.window {
				c.errorf("%d messages at the same time", window)
			}
		})
	}
}

// With much to do as well, hardly any but the first connection gets too many messages.
func TestPoolStopsWhenBusy(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: 10 * time.Millisecond, window: 2}
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, newTCPLimit(maxTCPConns, true))
	c.work("4 connections", func() bool { return server.open.Load() >= someConns })
	if n := server.broken.Load(); n > 3 {
		c.errorf("%d connections had too many messages under way", n)
	}
}

// A device on the way counts the messages that get no answer as well. This is about connections that work: when none of them answers, the
// oldest one gets all messages that wait, see next.
func TestPoolLostWithWindow(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: 10 * time.Millisecond, silent: 20}
	limit := newTCPLimit(maxTCPConns, true)
	limit.window, limit.conns, limit.until, limit.tryWindow = 2, someConns, time.Now().Add(time.Hour), time.Now().Add(time.Hour)
	limit.hold.until = time.Now().Add(time.Hour) // no trial
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
	start, tried := time.Now(), false
	c.work("3 seconds", func() bool {
		c.connMu.Lock()
		defer c.connMu.Unlock()
		tried = tried || slices.ContainsFunc(c.conns, func(conn *tcpConn) bool { return conn.tried })
		return time.Since(start) > 3*time.Second
	})
	if tried {
		c.errorf("a connection that works got more than two messages")
	}
}

// When a connection stops with two messages under way while others go on, two are too many. The one
// more that it gets then is not the reason.
func TestPoolSmallerWindow(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: 10 * time.Millisecond}
	limit := newTCPLimit(maxTCPConns, true)
	limit.window, limit.conns, limit.until, limit.tryWindow = 2, someConns, time.Now().Add(time.Hour), time.Now().Add(time.Hour)
	limit.hold.until = time.Now().Add(time.Hour) // no trial, because a stop in it has another meaning
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
	c.work("answers on several connections", func() bool { return server.open.Load() == someConns && c.answered() >= 100 })
	server.breakAll.Store(1)
	c.work("a window of 1", func() bool {
		window, _ := limit.onEach(time.Now(), false, true)
		return window == 1
	})
}

// If the resolver ends new connections when there are too many in a second, the client does not
// go on opening more and more, and does not take that for another limit.
func TestPoolFewPerSecond(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		newConns int64 // per second
		least    int   // answers
	}{{5, 1000}, {1, 300}} {
		t.Run(fmt.Sprint(test.newConns), func(t *testing.T) {
			t.Parallel()
			server := &poolServer{delay: 5 * time.Millisecond, life: 200}
			limit := newTCPLimit(maxTCPConns, true)
			limit.hold.until = time.Now().Add(time.Hour) // no trial, whose connection may be refused
			c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
			c.work("a life", func() bool { return limit.lifeOfConns(time.Now()) > 0 })
			server.newConns.Store(test.newConns)
			conns, good, start := server.conns.Load(), c.answered(), time.Now()
			c.work("5 seconds", func() bool { return time.Since(start) > 5*time.Second })
			n, answers := server.conns.Load()-conns, c.answered()-good
			// The resolver ends about 5 per second without an answer.
			if tooMany := int(n) - answers/200; tooMany > 6*5 || answers < test.least {
				c.errorf("%d answers on %d connections", answers, n)
			}
			if window, _ := limit.onEach(time.Now(), false, true); window != 0 {
				c.errorf("a window of %d messages", window)
			}
			limit.mu.Lock()
			pause := limit.hold.duration
			limit.mu.Unlock()
			if pause != 0 {
				c.errorf("this counts as too many connections")
			}
			t.Logf("%d answers on %d connections", answers, n)
		})
	}
}

// When there is no connection, the client opens one. If one that was to replace another is ready
// just before, and the resolver ends the first, that does not mean that it is one too many.
func TestPoolReconnectRefused(t *testing.T) {
	t.Parallel()
	addr := dotServer(t, func(n int, conn *net.TCPConn) {
		for n != 3 { // It ends this one at once, and the first one after an answer.
			p, err := readMessage(conn)
			if err != nil {
				return
			}
			writeAnswer(conn, p)
			if n == 1 {
				return
			}
		}
	})
	limit := newTCPLimit(maxTCPConns, true)
	var pool atomic.Pointer[poolTest]
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if c := pool.Load(); c != nil {
			conn, err := dialTCP(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			c.add(conn, time.Now(), asNext)
		}
		return dialTCP(ctx, network, addr)
	}
	c := newPoolTest(t, addr, dial, dialTCP, limit)
	pool.Store(c)
	c.send(1)
	c.mustAnswerAll()
	waitUntil(t, "the end of the first one", func() bool { return c.openConns() == 0 })
	c.send(1)
	c.mustAnswerAll()
	tokens, pause := 0.0, time.Duration(0)
	waitUntil(t, "the refused one", func() bool {
		limit.mu.Lock()
		defer limit.mu.Unlock()
		tokens, pause = limit.replaced.tokens, limit.hold.duration
		return tokens < 0 || pause > 0
	})
	if pause > 0 {
		c.errorf("no more connections for %v", pause)
	}
}

// From time to time, one connection tries more messages at the same time. When that fails, only
// this one breaks.
func TestPoolTriesMore(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: 10 * time.Millisecond, window: 2}
	limit := newTCPLimit(maxTCPConns, true)
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
	start := time.Now()
	last, answered, longest := start, 0, time.Duration(0)
	c.work("two tries", func() bool {
		now := time.Now()
		if n := c.answered(); n > answered {
			answered, last = n, now
		}
		if now.Sub(start) > 3*time.Second {
			longest = max(longest, now.Sub(last))
		}
		return now.Sub(start) > 3*windowRetry+3*time.Second
	})
	if n := server.broken.Load(); n < 2 || n > 4 {
		c.errorf("%d connections had too many messages under way", n)
	}
	if window, _ := limit.onEach(time.Now(), false, true); window != 2 {
		c.errorf("a window of %d messages", window)
	}
	if longest > time.Second {
		c.errorf("no answers for %v", longest)
	}
}

// If all connections stop when there are as many as possible, one of them has to go, so that
// there can be another one.
func TestPoolAllStop(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: 5 * time.Millisecond, window: 4}
	limit := newTCPLimit(maxTCPConns, true)
	limit.window, limit.conns, limit.until = 4, maxTCPConns, time.Now().Add(time.Hour)
	limit.tryWindow = time.Now().Add(time.Hour)
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
	c.work("all connections", func() bool { return c.openConns() == maxTCPConns })
	server.breakAll.Store(server.conns.Load())
	time.Sleep(100 * time.Millisecond)
	good, start := c.answered(), time.Now()
	c.work("100 answers", func() bool { return c.answered() >= good+100 })
	if d := time.Since(start); d > 4*time.Second {
		c.errorf("that took %v", d)
	}
}

// The next connection is opened before the old one has got all messages of its life, so there is
// always one for the next message.
func TestPoolNextInTime(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: 5 * time.Millisecond, life: 200}
	limit := newTCPLimit(maxTCPConns, true)
	var pool atomic.Pointer[poolTest]
	var early, late atomic.Int32
	more := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if life := limit.lifeOfConns(time.Now()); life > 0 { // so there was a connection before
			c := pool.Load()
			c.connMu.Lock()
			passed := life
			for _, conn := range c.conns {
				passed = min(passed, conn.passed)
			}
			c.connMu.Unlock()
			if passed < life {
				early.Add(1)
			} else {
				late.Add(1)
			}
		}
		return dialTCP(ctx, network, addr)
	}
	c := newPoolTest(t, server.start(t), dialTCP, more, limit)
	pool.Store(c)
	c.work("a life", func() bool { return limit.lifeOfConns(time.Now()) > 0 })
	good := c.answered()
	c.most = c.sent - good + 40 // some have been lost
	c.work("2000 answers", func() bool { return c.answered() >= good+2000 })
	// On a slow machine, more may be called too late, although that was decided in time.
	if early.Load() < 3 {
		c.errorf("%d connections in time, %d too late", early.Load(), late.Load())
	}
}

// If the resolver resets each connection after some answers, the client opens the next one a
// little before, and no message gets lost, also with several connections.
func TestPoolLife(t *testing.T) {
	t.Parallel()
	for _, window := range []int{0, 2} {
		t.Run(fmt.Sprintf("window=%d", window), func(t *testing.T) {
			t.Parallel()
			server := &poolServer{delay: 5 * time.Millisecond, life: 64, window: window}
			limit := newTCPLimit(maxTCPConns, true)
			limit.hold.until = time.Now().Add(time.Hour) // no trial, because an end in it has another meaning
			c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
			c.work("a life", func() bool { return limit.lifeOfConns(time.Now()) > 0 })
			// Some of those that were open then may get too many.
			good := c.answered()
			c.work("300 answers", func() bool { return c.answered() >= good+300 })
			good, cut, conns := c.answered(), server.cut.Load(), server.conns.Load()
			c.work("1000 answers", func() bool { return c.answered() >= good+1000 })
			if n := server.cut.Load() - cut; n > 0 {
				c.errorf("%d connections were reset with messages under way", n)
			}
			if n := server.conns.Load() - conns; n > 1000/40+maxTCPConns {
				c.errorf("%d new connections for 1000 answers", n)
			}
			limit.mu.Lock()
			pause := limit.hold.duration
			limit.mu.Unlock()
			if pause > 0 {
				c.errorf("the end of a connection counts as a refused one: a pause of %v", pause)
			}
			if n := server.open.Load(); window == 0 && n > 3 {
				c.errorf("%d connections at the same time", n)
			}
		})
	}
}

// If there are no answers for some time, and then the old connection has some, no one is broken.
func TestPoolLateAnswers(t *testing.T) {
	t.Parallel()
	held := make(chan struct{})
	server := &poolServer{delay: 5 * time.Millisecond, held: held, slowNext: 100 * time.Millisecond}
	limit := newTCPLimit(maxTCPConns, true)
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
	c.connMu.Lock()
	first := c.conns[0]
	c.connMu.Unlock()
	c.send(5)
	waitUntil(t, "messages on a connection to compare", func() bool {
		if len(c.OutgoingQueue(turbotunnel.DummyAddr{})) == 0 { // as a tunnel does
			c.send(1)
		}
		return server.conns.Load() == 2 && c.underWayOn(1) > 0
	})
	close(held)
	c.work("300 answers", func() bool { return c.answered() >= 300 })
	if window, _ := limit.onEach(time.Now(), false, true); window != 0 || server.conns.Load() != 2 {
		c.errorf("a window of %d messages, %d connections", window, server.conns.Load())
	}
	c.connMu.Lock()
	defer c.connMu.Unlock()
	if !slices.Contains(c.conns, first) {
		c.errorf("the old connection is closed")
	}
}

// Only a connection beside others that has given some answers shows that the resolver allows more than
// one: it may have ended the other one for it.
func TestPoolAcceptedBesideOthers(t *testing.T) {
	q := query("message")
	for _, beside := range []bool{true, false} {
		c := &TLSPacketConn{limit: newTCPLimit(maxTCPConns, true), changed: make(chan struct{}, 1)}
		c.limit.refusals = 1
		conn := newTCPConn(nil)
		conn.beside, conn.begun = beside, time.Now()
		c.conns = []*tcpConn{conn}
		for i := 1; i <= 2*provenAnswers; i++ {
			conn.underWay = []sentMessage{{p: q, time: time.Now()}}
			c.gotAnswer(conn, q)
			if reset := c.limit.refusals == 0; reset != (beside && i >= provenAnswers) {
				t.Fatalf("beside %v, %d answers: %d refusals", beside, i, c.limit.refusals)
			}
		}
	}
}

// When all connections were silent and one gives an answer again, none of them is broken, and all
// can be used at once.
func TestPoolAllWereSilent(t *testing.T) {
	c := &TLSPacketConn{limit: newTCPLimit(maxTCPConns, true), changed: make(chan struct{}, 1)}
	before := time.Now().Add(-time.Minute)
	q := query("message")
	for range 3 {
		conn := newTCPConn(nil)
		conn.suspect, conn.waiting, conn.asked, conn.questions = true, before, before, 1
		conn.underWay = []sentMessage{{p: q, time: before}}
		c.conns = append(c.conns, conn)
	}
	c.gotAnswer(c.conns[0], q)
	for i, conn := range c.conns {
		if conn.suspect || !conn.waiting.IsZero() || !conn.asked.IsZero() || conn.questions != 0 || len(conn.underWay) != 0 {
			t.Errorf("connection %d: %+v", i, conn)
		}
	}
	if len(c.conns) != 3 {
		t.Errorf("%d connections are left", len(c.conns))
	}
}

// If it takes long to open the connection that shows that another one is broken, the network was
// away for some time, and that says nothing about a limit.
func TestPoolNetworkAway(t *testing.T) {
	t.Parallel()
	for _, away := range []bool{true, false} {
		t.Run(fmt.Sprintf("away=%v", away), func(t *testing.T) {
			t.Parallel()
			server := &poolServer{delay: 5 * time.Millisecond}
			limit := newTCPLimit(maxTCPConns, true)
			more := func(ctx context.Context, network, addr string) (net.Conn, error) {
				if away {
					time.Sleep(slowOpening)
				}
				return dialTCP(ctx, network, addr)
			}
			c := newPoolTest(t, server.start(t), dialTCP, more, limit)
			c.send(10)
			c.mustAnswerAll()
			server.breakAll.Store(1)
			good := c.answered()
			c.work("100 answers", func() bool { return c.answered() >= good+100 })
			waitUntil(t, "the end of the broken one", func() bool { return server.open.Load() == 1 || !away })
			if window, _ := limit.onEach(time.Now(), false, true); (window == 0) != away {
				c.errorf("a window of %d messages", window)
			}
		})
	}
}

// If connections stop again and again, whatever the client does, it always goes on with others
// after a short time.
func TestPoolConnectionsDie(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: 20 * time.Millisecond, dies: true}
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, newTCPLimit(maxTCPConns, true))
	start, last, answered, longest := time.Now(), time.Now(), 0, time.Duration(0)
	c.work("15 seconds", func() bool {
		now := time.Now()
		if n := c.answered(); n > answered {
			answered, last = n, now
		}
		longest = max(longest, now.Sub(last))
		return now.Sub(start) >= 15*time.Second
	})
	// It takes a bit more than a second to notice that they have stopped, twice if a new one
	// does that as well.
	if longest > 5*time.Second {
		c.errorf("no answers for %v", longest)
	}
	if n := server.conns.Load(); n < 5 || n > 32 {
		c.errorf("%d connections", n)
	}
	t.Logf("%d answers on %d connections, none for up to %v", answered, server.conns.Load(), longest)
}

// A SERVFAIL does not mean that the resolver wants fewer messages, even if it comes at once.
func TestPoolServerFailure(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: 5 * time.Millisecond, failing: true}
	limit := newTCPLimit(maxTCPConns, true)
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
	c.send(100)
	c.mustAnswerAll()
	if _, rate := limit.onEach(time.Now(), false, true); rate != 0 || server.conns.Load() != 1 {
		c.errorf("%v messages per second, %d connections", rate, server.conns.Load())
	}
	if n := server.messages.Load(); n != 100 {
		c.errorf("%d messages, expected 100", n)
	}
	c.connMu.Lock()
	defer c.connMu.Unlock()
	if c.good < 45 || c.good > 50 { // The last ones may not be counted yet.
		c.errorf("%d good answers, expected 50", c.good)
	}
}

// Some resolvers and networks forge answers, or give none for some time. That says nothing about
// a limit.
func TestPoolForgedAnswers(t *testing.T) {
	t.Parallel()
	for _, forge := range []int{20, 5, 2} {
		t.Run(fmt.Sprint("one in ", forge), func(t *testing.T) {
			t.Parallel()
			server := &poolServer{delay: 20 * time.Millisecond, forge: forge}
			limit := newTCPLimit(maxTCPConns, true)
			c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
			start := time.Now()
			c.work("5 seconds", func() bool { return time.Since(start) > 5*time.Second })
			if window, rate := limit.onEach(time.Now(), false, true); window != 0 || rate != 0 || server.conns.Load() > 2 { // one for a trial
				c.errorf("%d messages at the same time, %.0f per second, %d connections", window, rate, server.conns.Load())
			}
		})
	}
}

// While there are no answers at all, the client goes on sending as with a single connection, so it
// notices soon when there are some again.
func TestPoolSoonAgain(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: 20 * time.Millisecond}
	server.mute.Store(true)
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, newTCPLimit(maxTCPConns, true))
	start := time.Now()
	c.work("3 seconds", func() bool { return time.Since(start) > 3*time.Second })
	before := server.messages.Load()
	c.work("6 seconds", func() bool { return time.Since(start) > 6*time.Second })
	if n := server.messages.Load() - before; n < 200 {
		c.errorf("only %d messages in 3 seconds without answers", n)
	}
	server.mute.Store(false)
	c.work("200 answers", func() bool { return c.answered() >= 200 })
}

// When another connection works, a silent one gets only a single message more, even if there is no
// room on the others. So nothing gets lost with it.
func TestPoolNothingForSilentOne(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: 30 * time.Millisecond}
	limit := newTCPLimit(maxTCPConns, true)
	limit.window, limit.conns, limit.until, limit.tryWindow = 2, someConns, time.Now().Add(time.Hour), time.Now().Add(time.Hour)
	limit.hold.until = time.Now().Add(time.Hour) // no trial
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
	c.work("answers on several connections", func() bool { return server.open.Load() == someConns && c.answered() >= 100 })
	server.breakAll.Store(1)
	c.send(500)
	c.mustAnswerAll()
}

// IDs have only 16 bits, so two messages may have the same one. An answer to the older one that is
// taken for one to the newer one would look very fast.
func TestIsAnswerTo(t *testing.T) {
	message := func(name string, questions byte, rest string) []byte {
		return append([]byte{1, 2, 0, 0, 0, questions, 0, 0, 0, 0, 0, 0}, name+rest...)
	}
	const name, other = "\x05Abcde\x07example\x00\x00\x10\x00\x01", "\x05abcdf\x07example\x00\x00\x10\x00\x01"
	q := message(name, 1, "OPT")
	otherID := message(name, 1, "data")
	otherID[1]++
	for what, test := range map[string]struct {
		answer []byte
		is     bool
	}{
		"the answer":   {message(name, 1, "data"), true},
		"without data": {message(name, 1, ""), true},
		"lower case":   {message(strings.ToLower(name), 1, "data"), true},
		"no question":  {message("", 0, ""), true},
		"another name": {message(other, 1, "data"), false},
		"another ID":   {otherID, false},
		"cut":          {message(name[:8], 1, ""), false},
		"short":        {[]byte{1, 2}, false},
	} {
		if isAnswerTo(test.answer, q) != test.is {
			t.Errorf("%s: expected %v", what, test.is)
		}
	}
}

// A refused message goes again if only a part is refused, or if the rate is known. With an unknown
// limit, that would be of no use, except for the first few.
func TestPoolWorthRepeating(t *testing.T) {
	for _, test := range []struct {
		good, refused int
		rate          float64
		worth         bool
	}{{0, 1, 0, true}, {0, maxInVain, 0, true}, {0, maxInVain + 1, 0, false}, {40, 60, 0, true}, {38, 62, 0, false}, {5, 200, 0, false}, {5, 200, 18, true}} {
		limit := newTCPLimit(maxTCPConns, true)
		limit.rate = test.rate
		conn := &tcpConn{good: test.good, refused: test.refused}
		if got := conn.worthRepeating(limit); got != test.worth {
			t.Errorf("%+v: got %v", test, got)
		}
		limit.setNoRepeats(true)
		if conn.worthRepeating(limit) {
			t.Error("with a limited rate")
		}
	}
}

// The resolver may answer a message that was sent again from its cache, which says nothing about how
// long the tunnel server takes.
func TestPoolAnswerFromCache(t *testing.T) {
	c := &TLSPacketConn{limit: newTCPLimit(1, false), changed: make(chan struct{}, 1)}
	conn := new(tcpConn)
	c.conns = []*tcpConn{conn}
	for again, fastest := range map[bool]bool{true: false, false: true} {
		c.limit.newPath(0)
		p := query("message")
		conn.underWay = []sentMessage{{p: p, time: time.Now(), again: again}}
		c.gotAnswer(conn, append(slices.Clone(p), make([]byte, 20)...))
		if len(conn.underWay) != 0 || c.limit.fastest > 0 != fastest {
			t.Errorf("sent again: %v, the fastest answer took %v", again, c.limit.fastest)
		}
	}
}

func TestPoolMarksSentAgain(t *testing.T) {
	t.Parallel()
	server := &poolServer{refuseFirst: 1}
	limit := newTCPLimit(maxTCPConns, true)
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
	for _, known := range []bool{false, true} { // The first message is refused and goes again.
		c.send(1)
		c.mustAnswerAll()
		waitUntil(t, "its count", func() bool { return c.underWayOn(0) == 0 })
		limit.mu.Lock()
		fastest := limit.fastest
		limit.mu.Unlock()
		if fastest > 0 != known {
			c.errorf("the fastest answer took %v", fastest)
		}
	}
}

// After a trial, there is a maximum for each connection. Messages that have waited for much longer
// than answers take at the moment do not count for that, because they have lost their answers.
func TestPoolLostAnswers(t *testing.T) {
	now := time.Now()
	limit := newTCPLimit(maxDoTConns, false)
	limit.more(now, someConns)
	conn := newTCPConn(nil)
	conn.answers = 100
	c := &TLSPacketConn{limit: limit, conns: []*tcpConn{conn}}
	for i := range 2 * noWindow { // The oldest one has waited for 1280 ms.
		conn.underWay = append(conn.underWay, sentMessage{time: now.Add(-10 * time.Millisecond * time.Duration(2*noWindow-i))})
	}
	for _, test := range []struct {
		slowest, before time.Duration
		busy            int
	}{{0, 0, 2 * noWindow}, {time.Second, 0, 2 * noWindow}, {0, time.Second, 2 * noWindow}, {100 * time.Millisecond, 310 * time.Millisecond, 62}, {100 * time.Millisecond, 0, 20}} {
		conn.slowest, conn.slowestBefore = test.slowest, test.before
		if n := conn.busyWith(now); n != test.busy {
			t.Errorf("%+v: busy with %d messages", test, n)
		}
		if next, _, _ := c.choose(now, someConns, someConns, 0, false); (next != nil) != (test.busy < noWindow) {
			t.Errorf("%+v: room %v", test, next != nil)
		}
	}
	if n := c.underWay(); n != 2*noWindow {
		t.Errorf("%d messages under way", n)
	}
}

// The longest time to an answer is that of this second and the last one with answers.
func TestPoolSlowest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // Time stands still, so it does not matter how busy the computer is.
		c := &TLSPacketConn{limit: newTCPLimit(1, false), changed: make(chan struct{}, 1)}
		conn := newTCPConn(nil)
		c.conns = []*tcpConn{conn}
		for i, took := range []time.Duration{300, 200, 100, 100} {
			p := query("message")
			conn.underWay = []sentMessage{{p: p, time: time.Now().Add(-took * time.Millisecond)}}
			c.second = time.Now().Add(-1100 * time.Millisecond) // so the second ends with this answer
			c.gotAnswer(conn, p)
			slowest := max(conn.slowest, conn.slowestBefore)
			if slowest < took*time.Millisecond || slowest > (took+90)*time.Millisecond {
				t.Errorf("answer %d took %v ms, the slowest one %v", i, int64(took), slowest)
			}
		}
		p := query("message")
		conn.underWay = []sentMessage{{p: p, time: time.Now()}}
		c.gotAnswer(conn, p) // in the next second
		if conn.slowestBefore < 100*time.Millisecond || conn.slowest > 90*time.Millisecond {
			t.Errorf("%v in this second and %v before", conn.slowest, conn.slowestBefore)
		}
	})
}

// Some answers take much longer than others. That says nothing about a limit, with much to do and
// with little.
func TestPoolLongTail(t *testing.T) {
	t.Parallel()
	for _, busy := range []bool{true, false} {
		t.Run(fmt.Sprintf("busy=%v", busy), func(t *testing.T) {
			t.Parallel()
			server := &poolServer{delay: 20 * time.Millisecond, longTail: true}
			limit := newTCPLimit(maxTCPConns, true)
			limit.hold.until = time.Now().Add(time.Hour) // no trial
			c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
			for start := time.Now(); time.Since(start) < 8*time.Second; time.Sleep(50 * time.Millisecond) {
				if busy {
					c.send(20)
				} else {
					c.send(1)
				}
			}
			if window, rate := limit.onEach(time.Now(), false, true); window != 0 || rate != 0 || limit.hold.duration > 0 {
				c.errorf("%d messages at the same time, %.0f per second, a pause of %v", window, rate, limit.hold.duration)
			}
			if n := server.conns.Load(); n > 5 {
				c.errorf("%d connections", n)
			}
		})
	}
}

// More connections help, also when the answers of a connection are not in order.
func TestPoolNotInOrder(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: 20 * time.Millisecond, slots: 3, newestFirst: true}
	limit := newTCPLimit(maxDoTConns, false)
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
	c.most = 500
	c.workOnTrials("4 connections", limit, func() bool {
		conns, _, trial := limit.useConns(time.Now())
		return conns >= someConns && !trial
	})
}

// Forged answers come at once, although the resolver still works on earlier messages. So they do not
// show that those are lost, and the maximum after a trial still holds.
func TestPoolForgedAndWaiting(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: 50 * time.Millisecond, slots: 5, forge: 3}
	limit := newTCPLimit(maxDoTConns, false)
	limit.more(time.Now(), someConns)
	limit.hold.until = time.Now().Add(time.Hour) // no trial
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
	start, most := time.Now(), 0
	c.work("4 seconds", func() bool {
		for i := range someConns {
			most = max(most, c.underWayOn(i))
		}
		return time.Since(start) > 4*time.Second
	})
	if most > 4*noWindow { // Without a maximum, there would be thousands.
		c.errorf("%d messages under way on a connection", most)
	}
}

// When another connection has answers after some time without any, the silent one gets the same
// questions. It has an answer as well, although this may take longer and the first questions may get
// lost, so nothing is wrong with it.
func TestPoolAsksAgain(t *testing.T) {
	t.Parallel()
	for _, heals := range []int{1, 3} {
		t.Run(fmt.Sprint(heals), func(t *testing.T) {
			t.Parallel()
			server := &poolServer{delay: 100 * time.Millisecond, slowFirst: 50 * time.Millisecond, heals: heals}
			server.breakAll.Store(1)
			limit := newTCPLimit(maxTCPConns, true)
			c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
			c.connMu.Lock()
			first := c.conns[0]
			c.connMu.Unlock()
			c.work("200 answers", func() bool { return c.answered() >= 200 })
			c.connMu.Lock()
			defer c.connMu.Unlock()
			if !slices.Contains(c.conns, first) {
				c.errorf("the first connection is closed")
			}
			if window, _ := limit.onEach(time.Now(), false, true); window != 0 {
				c.errorf("%d messages at the same time", window)
			}
		})
	}
}

// Only so many messages of connections without answers go again, first those of the last one.
func TestPoolRepeatsAtMost(t *testing.T) {
	c := &TLSPacketConn{limit: newTCPLimit(maxTCPConns, true)}
	for i := range 10 {
		conn := newTCPConn(nil)
		conn.underWay = make([]sentMessage, muchToDo)
		conn.underWay[0].n = i
		c.sendAgain(conn)
	}
	if len(c.toRepeat) != maxToRepeat || c.toRepeat[0].n != 9 || c.toRepeat[muchToDo].n != 8 {
		t.Errorf("%d messages, the first ones of connections %d and %d", len(c.toRepeat), c.toRepeat[0].n, c.toRepeat[muchToDo].n)
	}
}

// With a limited rate, a silent connection does not get the questions of others, because each one
// counts only once. It is given up after the same time if it does not answer its own messages.
func TestPoolNoQuestions(t *testing.T) {
	for _, repeats := range []bool{true, false} {
		c := &TLSPacketConn{limit: newTCPLimit(maxTCPConns, true), changed: make(chan struct{}, 1)}
		c.limit.setNoRepeats(!repeats)
		silent, works := newTCPConn(new(net.TCPConn)), newTCPConn(nil)
		silent.suspect, silent.waiting = true, time.Now().Add(-time.Minute)
		c.conns = []*tcpConn{silent, works}
		answer := func() {
			q := query("question")
			works.underWay = []sentMessage{{p: q, time: time.Now()}}
			c.gotAnswer(works, q)
		}
		answer()
		if len(silent.queue) != 1 && repeats || len(silent.queue) != 0 && !repeats {
			t.Errorf("repeats %v: %d questions", repeats, len(silent.queue))
		}
		silent.asked = silent.asked.Add(-time.Second)
		answer()
		if slices.Contains(c.conns, silent) {
			t.Errorf("repeats %v: it is not given up", repeats)
		}
	}
}

// With a window, a new connection that stops with two messages has got too many. With one, or
// without a window, the resolver does not want it.
func TestPoolStopWithoutAnswer(t *testing.T) {
	for _, test := range []struct {
		window, stuck, after int
		refused              bool
	}{{2, 2, 1, false}, {2, 1, 2, true}, {0, 2, 0, true}} {
		now := time.Now()
		limit := newTCPLimit(maxTCPConns, true)
		limit.window, limit.conns, limit.until, limit.tryWindow = test.window, someConns, now.Add(time.Hour), now.Add(time.Hour)
		conn := newTCPConn(new(net.TCPConn))
		conn.beside, conn.why, conn.begun, conn.stuck = true, asAnother, now, test.stuck
		c := &TLSPacketConn{limit: limit, conns: []*tcpConn{conn}}
		c.stop(conn, now, false)
		if window, _ := limit.onEach(now, false, true); window != test.after || limit.refusals > 0 != test.refused {
			t.Errorf("%+v: a window of %d, %d refused", test, window, limit.refusals)
		}
	}
}

// After retire, there are no new connections, also when there is none left.
func TestPoolRetiredOpensNone(t *testing.T) {
	for _, retired := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		c := &TLSPacketConn{limit: newTCPLimit(1, false), retired: retired, ctx: ctx, changed: make(chan struct{}, 1), unsent: []sentMessage{{p: query("message")}}}
		c.dial = func(ctx context.Context, _ bool) (net.Conn, time.Duration, error) { return nil, 0, ctx.Err() }
		c.QueuePacketConn = turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 1, turbotunnel.QueueOverflowDrop)
		passed, _ := c.pass()
		if passed || c.delay > 0 != !retired { // There is a delay after each attempt.
			t.Errorf("retired %v: passed %v, a delay of %v", retired, passed, c.delay)
		}
		c.QueuePacketConn.Close()
	}
}

// BIND 9.11 mixes up the messages of a connection when there are more than 23 at the same time. The
// client learns to send fewer.
func TestPoolMixedUp(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: 10 * time.Millisecond, mixesUp: 23}
	limit := newTCPLimit(maxTCPConns, true)
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
	c.work("a window", func() bool {
		window, _ := limit.onEach(time.Now(), false, true)
		return window == maxWindow
	})
	limit.mu.Lock()
	limit.tryWindow, limit.until = time.Now().Add(time.Hour), time.Now().Add(time.Hour)
	limit.mu.Unlock()
	good := c.answered()
	c.work("300 answers", func() bool { return c.answered() >= good+300 }) // Some connections still have more.
	good, broken := c.answered(), server.broken.Load()
	c.work("1000 answers", func() bool { return c.answered() >= good+1000 })
	if n := server.broken.Load() - broken; n > 0 {
		c.errorf("%d connections had too many messages under way", n)
	}
}

// Old resolvers without EDNS, and some devices, answer a query with FORMERR and without the question.
// Its ID is right, so the messages are not mixed up, however often this happens.
func TestPoolFormErr(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: 10 * time.Millisecond, formErr: 200}
	limit := newTCPLimit(maxTCPConns, true)
	limit.hold.until = time.Now().Add(time.Hour) // no trial
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
	c.work("some of these", func() bool { return server.broken.Load() >= 5 })
	good := c.answered()
	c.work("100 answers after that", func() bool { return c.answered() >= good+100 })
	if window, _ := limit.onEach(time.Now(), false, true); window != 0 {
		c.errorf("a window of %d messages", window)
	}
}

// An attempt to connect may hang, while another one would work. So there are more beside it, and the
// first connection counts, but an error only if no other attempt is left. The others end as well.
func TestDialBeside(t *testing.T) {
	const never = time.Hour
	broken := errors.New("broken")
	for _, test := range []struct {
		name   string
		alone  bool
		dialed time.Duration   // the last time
		takes  []time.Duration // how long each attempt takes; negative ones fail
		after  time.Duration
		took   time.Duration // the attempt that counts, if it works
		err    error
	}{
		{"fast", false, 0, []time.Duration{time.Second}, time.Second, time.Second, nil},
		{"slow", false, 0, []time.Duration{7 * time.Second, never, never}, 7 * time.Second, 7 * time.Second, nil},
		{"hangs", false, 0, []time.Duration{never, time.Second}, minDialPause + time.Second, time.Second, nil},
		{"two hang", false, 0, []time.Duration{never, never, time.Second}, 3*minDialPause + time.Second, time.Second, nil},
		{"slow network", false, time.Second, []time.Duration{never, time.Second}, 4 * time.Second, time.Second, nil},
		{"fails", false, 0, []time.Duration{-time.Second}, time.Second, 0, broken},
		// The fifth attempt would begin at the same time as all end.
		{"nothing works", false, 0, slices.Repeat([]time.Duration{never}, 5), dialTimeout, 0, context.DeadlineExceeded},
		{"ignores the end", false, 0, slices.Repeat([]time.Duration{100 * time.Second}, 5), 100 * time.Second, 100 * time.Second, nil},
		{"the first one ends with an error", false, 0, []time.Duration{-2500 * time.Millisecond, time.Second}, 3 * time.Second, time.Second, nil},
		{"only one at a time is allowed", false, 0, []time.Duration{2500 * time.Millisecond, -1}, 2500 * time.Millisecond, 2500 * time.Millisecond, nil},
		{"both fail", false, 0, []time.Duration{-2500 * time.Millisecond, -time.Second}, 3 * time.Second, 0, broken},
		{"alone", true, 0, []time.Duration{7 * time.Second}, 7 * time.Second, 7 * time.Second, nil},
		{"both work", false, 0, []time.Duration{3 * time.Second, 1500 * time.Millisecond}, 3 * time.Second, 3 * time.Second, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var begun, open atomic.Int64
				dial := dialFunc(func(ctx context.Context, _, _ string) (net.Conn, error) {
					takes := test.takes[begun.Add(1)-1]
					if takes < 0 {
						time.Sleep(-takes)
						return nil, broken
					}
					if takes == never {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					time.Sleep(takes) // also if ctx is done, as if it had just been open
					open.Add(1)
					return closeCounter{&open}, nil
				})
				limit := newTCPLimit(maxTCPConns, true)
				limit.dialed = test.dialed
				start := time.Now()
				conn, took, err := dial.to("", limit)(t.Context(), !test.alone)
				if after := time.Since(start); after != test.after || err == nil && took != test.took || !errors.Is(err, test.err) || (conn != nil) != (err == nil) {
					t.Errorf("%v, %v after %v, which took %v, expected %v after %v, which took %v", conn, err, after, took, test.err, test.after, test.took)
				}
				time.Sleep(2 * time.Minute)
				if n := open.Load(); n > 1 || err != nil && n > 0 {
					t.Errorf("%d connections are open", n)
				}
			})
		})
	}
}

// There are other attempts beside one that hangs when the tunnel starts, when no connection is open,
// and for one to compare with. Beside connections that work, there is no hurry.
func TestDialsWithOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dials atomic.Int64
		dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
			if dials.Add(1) == 1 {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			near, far := net.Pipe()
			t.Cleanup(func() { far.Close() })
			return near, nil
		}
		start := time.Now()
		c, err := newTLSPacketConn(t.Context(), "", dial, dial, newTCPLimit(maxTCPConns, true), 10, turbotunnel.QueueOverflowDrop, nil)
		if d := time.Since(start); err != nil || d != minDialPause {
			t.Fatalf("%v after %v", err, d)
		}
		defer c.Close()
		withOthers := false
		c.connMu.Lock()
		c.dial = func(_ context.Context, others bool) (net.Conn, time.Duration, error) {
			withOthers = others
			return nil, 0, errors.New("no connection")
		}
		c.more = c.dial
		c.connMu.Unlock()
		if c.open(); !withOthers {
			t.Error("no others when none is open")
		}
		for _, why := range []purpose{asAnother, asNext, toCompare} {
			if c.openMore(time.Now(), why); withOthers != (why == toCompare) {
				t.Errorf("purpose %d: others %v", why, withOthers)
			}
		}
	})
}

// closeCounter is a connection that counts down when it is closed.
type closeCounter struct{ open *atomic.Int64 }

func (c closeCounter) Read([]byte) (int, error)         { return 0, net.ErrClosed }
func (c closeCounter) Write([]byte) (int, error)        { return 0, net.ErrClosed }
func (c closeCounter) Close() error                     { c.open.Add(-1); return nil }
func (c closeCounter) LocalAddr() net.Addr              { return nil }
func (c closeCounter) RemoteAddr() net.Addr             { return nil }
func (c closeCounter) SetDeadline(time.Time) error      { return nil }
func (c closeCounter) SetReadDeadline(time.Time) error  { return nil }
func (c closeCounter) SetWriteDeadline(time.Time) error { return nil }

// While others are being opened, which may take long, there is one to compare with as well, but only
// one. If there would be more than the maximum, an open one makes room, but not the last one: then
// there is none to compare with.
func TestPoolComparesWhileDialing(t *testing.T) {
	for _, test := range []struct{ open, dialing, left, compare int }{{1, 1, 1, 1}, {2, 0, 2, 1}, {2, 1, 1, 1}, {3, 0, 2, 1}, {1, 2, 1, 0}} {
		ctx, cancel := context.WithCancel(t.Context())
		c := &TLSPacketConn{limit: newTCPLimit(3, true), passed: make(chan struct{}, 1), changed: make(chan struct{}, 1), dialingMore: test.dialing, ctx: ctx}
		c.QueuePacketConn = turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 1, turbotunnel.QueueOverflowDrop)
		for range test.open {
			conn := newTCPConn(new(net.TCPConn))
			conn.suspect, conn.waiting = true, time.Now().Add(-time.Minute)
			c.conns = append(c.conns, conn)
		}
		c.more = func(ctx context.Context, _ bool) (net.Conn, time.Duration, error) {
			<-ctx.Done()
			return nil, 0, ctx.Err()
		}
		dialing := func() (int, bool) {
			c.connMu.Lock()
			defer c.connMu.Unlock()
			return c.dialingMore, c.comparing
		}
		for i := range 2 {
			c.unsent, c.compared = []sentMessage{{p: query("message")}}, time.Time{}
			c.pass()
			if n, comparing := dialing(); n != test.dialing+test.compare || comparing != (test.compare > 0) {
				t.Errorf("%+v, call %d: %d are being opened, one to compare: %v", test, i, n, comparing)
			}
			if n := len(c.conns); n != test.left {
				t.Errorf("%+v, call %d: %d are open", test, i, n)
			}
		}
		cancel()
		waitUntil(t, "the end of the attempt", func() bool { n, comparing := dialing(); return n == test.dialing && !comparing })
		c.QueuePacketConn.Close()
	}
}

// The queue of a connection may be full when its last answer comes. It gets no more messages then, and
// none begins to wait for an answer, but the client has to notice that it has stopped.
func TestPoolFullQueue(t *testing.T) {
	t.Parallel()
	near, far := net.Pipe()
	defer far.Close()
	server := &poolServer{}
	addr := server.start(t)
	var dials atomic.Int64
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		if dials.Add(1) == 1 {
			return near, nil
		}
		return dialTCP(ctx, network, addr)
	}
	c := newPoolTest(t, addr, dial, dial, newTCPLimit(maxTCPConns, true))
	c.send(1)
	p, err := readMessage(far)
	if err != nil {
		t.Fatal(err)
	}
	c.send(100)
	waitUntil(t, "a full queue", func() bool {
		c.connMu.Lock()
		defer c.connMu.Unlock()
		return len(c.conns[0].queue) == cap(c.conns[0].queue) && c.blocked
	})
	writeAnswer(far, p)
	waitUntil(t, "answers on another connection", func() bool { return c.answered() > 10 })
}

// While no connection gives answers, new messages go to the oldest one, but not those that it has
// had before. They are for the next one.
func TestPoolKeepsForNext(t *testing.T) {
	now := time.Now()
	conn := newTCPConn(nil)
	conn.suspect, conn.waiting = true, now.Add(-time.Minute)
	c := &TLSPacketConn{limit: newTCPLimit(maxTCPConns, true), passed: make(chan struct{}, 1), conns: []*tcpConn{conn}, compared: now, ctx: t.Context()}
	c.QueuePacketConn = turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 1, turbotunnel.QueueOverflowDrop)
	defer c.QueuePacketConn.Close()
	c.toRepeat, c.unsent = []sentMessage{{p: query("old")}}, []sentMessage{{p: query("new")}}
	if passed, _ := c.pass(); !passed || len(c.toRepeat) != 1 || len(c.unsent) != 0 || textOf(<-conn.queue) != "new" {
		t.Errorf("passed %v, %d messages to repeat and %d others are left", passed, len(c.toRepeat), len(c.unsent))
	}
	if passed, _ := c.pass(); passed || len(c.toRepeat) != 1 {
		t.Error("the silent connection gets a message again")
	}
}

// While it is not clear whether a connection has got too many messages, others that are new get only
// two, but not those that have worked before.
func TestPoolFewWhileComparing(t *testing.T) {
	for _, test := range []struct {
		why     purpose
		answers int
		room    bool
	}{{toCompare, 1000, false}, {asAnother, provenAnswers - 1, false}, {asAnother, provenAnswers, true}} {
		silent, conn := newTCPConn(nil), newTCPConn(nil)
		silent.suspect = true
		conn.beside, conn.why, conn.answers = true, test.why, test.answers
		conn.underWay = make([]sentMessage, fewMessages)
		c := &TLSPacketConn{limit: newTCPLimit(maxTCPConns, true), conns: []*tcpConn{silent, conn}}
		if next, _, _ := c.choose(time.Now(), 2, 2, 0, false); (next != nil) != test.room {
			t.Errorf("%+v: room %v", test, next != nil)
		}
	}
}

// A silent connection has some time to answer the questions, even if the resolver is very fast.
func TestPoolQuestionTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // Time stands still, so it does not matter how busy the computer is.
		for _, test := range []struct {
			fastest, since time.Duration // since the first question
			stays          bool
		}{
			{5 * time.Millisecond, minQuestionTime - 50*time.Millisecond, true}, {5 * time.Millisecond, minQuestionTime, false},
			{time.Second, 2900 * time.Millisecond, true}, {time.Second, 3 * time.Second, false},
		} {
			now := time.Now()
			c := &TLSPacketConn{limit: newTCPLimit(maxTCPConns, true), changed: make(chan struct{}, 1)}
			c.limit.fastest = test.fastest
			silent, works := newTCPConn(new(net.TCPConn)), newTCPConn(nil)
			works.beside, works.why = true, toCompare
			silent.suspect, silent.waiting, silent.asked, silent.questions = true, now.Add(-time.Minute), now.Add(-test.since), maxQuestions
			c.conns = []*tcpConn{silent, works}
			q := query("question")
			works.underWay = []sentMessage{{p: q, time: now.Add(-test.fastest)}}
			if test.since <= test.fastest {
				t.Fatal("the message is from before the question")
			}
			c.gotAnswer(works, slices.Clone(q))
			if stays := slices.Contains(c.conns, silent); stays != test.stays || (works.why == toCompare) != stays {
				t.Errorf("%+v: stays %v, and the other one is still for that: %v", test, stays, works.why == toCompare)
			}
		}
	})
}

// The oldest connection may be broken, and the network away. So the last one also gets a message from
// time to time, to notice when the network is back.
func TestPoolLastGetsSome(t *testing.T) {
	now := time.Now()
	oldest, last := newTCPConn(nil), newTCPConn(nil)
	for _, conn := range []*tcpConn{oldest, last} {
		conn.suspect, conn.waiting = true, now.Add(-time.Minute)
		conn.underWay = make([]sentMessage, fewMessages)
	}
	c := &TLSPacketConn{limit: newTCPLimit(maxTCPConns, true), passed: make(chan struct{}, 1), conns: []*tcpConn{oldest, last}, compared: now, ctx: t.Context()}
	c.QueuePacketConn = turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 1, turbotunnel.QueueOverflowDrop)
	defer c.QueuePacketConn.Close()
	c.limit.window, c.limit.until = fewMessages, now.Add(time.Hour)
	last.used = now.Add(-time.Minute)
	for i, expected := range []*tcpConn{last, oldest, oldest} {
		c.unsent = []sentMessage{{p: query("message")}}
		if passed, _ := c.pass(); !passed || len(expected.queue) != 1 {
			t.Fatalf("message %d: passed %v, %d on the oldest connection and %d on the last one", i, passed, len(oldest.queue), len(last.queue))
		}
		<-expected.queue
	}
	if oldest.tried || last.tried {
		t.Error("this counts as if they had got too many messages before")
	}
}

// If the first connection has got many messages and gives no answers, the next one gets the last of
// them at once. During a handshake, there may be no others for some time.
func TestPoolRepeatsLast(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: 10 * time.Millisecond}
	server.breakAll.Store(1)
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, newTCPLimit(maxTCPConns, true))
	c.send(3*muchToDo - 1)
	waitUntil(t, "too long a time without an answer", func() bool {
		c.connMu.Lock()
		defer c.connMu.Unlock()
		conn := c.conns[0]
		return len(conn.underWay) == c.sent && len(conn.queue) == 0 && conn.silentFor(time.Now()) > c.limit.silence(c.sent)
	})
	c.send(1) // It notices that only when there is something to send.
	waitUntil(t, "the last answers", func() bool { return c.answered() >= muchToDo })
	c.mu.Lock()
	defer c.mu.Unlock()
	if n := len(c.answers); n != muchToDo || c.answers[fmt.Sprint("message ", 3*muchToDo)] == 0 {
		c.errorf("%d answers, expected those to the last %d messages", n, muchToDo)
	}
}

func TestPoolSilentAtTimes(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: 20 * time.Millisecond}
	server.mute.Store(true)
	limit := newTCPLimit(maxTCPConns, true)
	limit.hold.until = time.Now().Add(time.Hour) // no trial
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
	start := time.Now()
	c.work("12 seconds", func() bool {
		server.mute.Store(int(time.Since(start)/(2*time.Second))%2 == 0)
		return time.Since(start) > 12*time.Second
	})
	if window, rate := limit.onEach(time.Now(), false, true); window != 0 || rate != 0 || limit.hold.duration > 0 {
		c.errorf("%d messages at the same time, %.0f per second", window, rate)
	}
	// While there are no answers, some show whether only the first one is broken.
	if n := server.conns.Load(); n > 15 {
		c.errorf("%d connections", n)
	}
	if n := server.open.Load(); n > 6 {
		c.errorf("%d connections are open", n)
	}
}

// If the resolver answers so many messages per second on each connection, the client uses
// more connections, and does not send much more than that.
func TestPoolRefusedMessages(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: 5 * time.Millisecond, rate: 20}
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, newTCPLimit(maxTCPConns, true))
	c.work("16 connections", func() bool { return server.open.Load() == 16 })
	good, refused := c.answered(), server.refuse.Load()
	c.work("500 answers", func() bool { return c.answered() >= good+500 })
	// Until there is a rate, it is as many as it likes. After that, the rate may be a bit too high.
	if n := server.refuse.Load() - refused; n > 500 {
		c.errorf("%d messages were refused", n)
	}
}

// If the limit is for the client, there are only a few connections, and few refusals.
func TestPoolLimitForClient(t *testing.T) {
	setAnswerTimeout(t, time.Second)
	server := &poolServer{delay: 5 * time.Millisecond, total: 100}
	limit := newTCPLimit(maxTCPConns, true)
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
	c.work("a step that does not help", limit.failed)
	c.work("the end of the others", func() bool { return server.open.Load() <= 4 })
	good, refused := c.answered(), server.refuse.Load()
	c.work("300 answers", func() bool { return c.answered() >= good+300 })
	if n := server.refuse.Load() - refused; n > 900 { // Without a rate, there are thousands.
		_, rate := limit.onEach(time.Now(), false, true)
		c.errorf("%d messages were refused at %.0f per second on each", n, rate)
	}
	if n := server.open.Load(); n > 4 {
		c.errorf("%d connections", n)
	}
}

// A resolver may begin to refuse messages after a long time in which there was no limit.
func TestPoolLateRefusals(t *testing.T) {
	t.Parallel()
	server := &poolServer{}
	limit := newTCPLimit(1, false) // else other connections would help
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
	for range 100 {
		c.send(10)
		c.mustAnswerAll()
	}
	start := time.Now()
	learnRate(&limitTest{limit, t, start.Add(-2 * time.Second)})
	c.send(20)
	c.mustAnswerAll()
	if d := time.Since(start); d > 5*time.Second {
		c.errorf("20 messages took %v", d)
	}
}

// A message that the resolver has refused goes out again, but not without the permission.
func TestPoolRefusedAgain(t *testing.T) {
	t.Parallel()
	for _, repeats := range []bool{true, false} {
		t.Run(fmt.Sprintf("repeats=%v", repeats), func(t *testing.T) {
			t.Parallel()
			server := &poolServer{refuseFirst: 3}
			limit := newTCPLimit(maxTCPConns, true)
			limit.setNoRepeats(!repeats)
			c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
			c.send(10)
			if repeats {
				c.mustAnswerAll()
				return
			}
			waitUntil(t, "a result for each", func() bool {
				c.mu.Lock()
				defer c.mu.Unlock()
				return len(c.answers)+c.refused == 10
			})
			c.send(1)
			waitUntil(t, "the last answer", func() bool { return c.answered() == 8 })
			if n := server.messages.Load(); n != 11 {
				c.errorf("%d messages, expected 11", n)
			}
		})
	}
}

// A resolver may end connections by chance, some of them before the first answer. That does not mean
// that there may be fewer.
func TestPoolEndsByChance(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: 20 * time.Millisecond, window: 1, life: 50, unlucky: 4}
	limit := newTCPLimit(maxTCPConns, true)
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
	c.work("16 connections", func() bool { conns, _, _ := limit.useConns(time.Now()); return conns == maxTCPConns })
	before := server.conns.Load()
	c.work("20 more connections", func() bool { return server.conns.Load() >= before+20 })
	if conns, _, _ := limit.useConns(time.Now()); conns != maxTCPConns {
		c.errorf("only %d connections", conns)
	}
}

// If the resolver allows only one connection, the client goes on with that, whether the
// resolver ends the new ones or the older one, and does not try again soon.
func TestPoolOneAllowed(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name   string
		server *poolServer
	}{
		{"ends the new one", &poolServer{delay: 5 * time.Millisecond, slots: 5, most: 1}},
		{"ends the older one", &poolServer{delay: 5 * time.Millisecond, slots: 5, one: true}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			limit := newTCPLimit(maxTCPConns, true)
			c := newPoolTest(t, test.server.start(t), dialTCP, dialTCP, limit)
			c.work("the end of a trial", limit.failed)
			good, conns := c.answered(), test.server.conns.Load()
			c.work("300 answers", func() bool { return c.answered() >= good+300 })
			if n := test.server.conns.Load() - conns; n > 3 {
				c.errorf("%d more connections after the trial", n)
			}
			if conns > 12 {
				c.errorf("%d connections in the trial", conns)
			}
		})
	}
}

// If the resolver gives no answers for a long time, and refuses other connections, there are
// only a few attempts.
func TestPoolMuteAndRefused(t *testing.T) {
	t.Parallel()
	server := &poolServer{most: 1}
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, newTCPLimit(maxTCPConns, true))
	c.send(3)
	c.mustAnswerAll()
	server.mute.Store(true)
	start := time.Now()
	c.work("5 seconds", func() bool { return time.Since(start) > 5*time.Second })
	if n := server.conns.Load(); n < 2 || n > 5 { // The others come after 1, 2 and 4 seconds.
		c.errorf("%d connections", n)
	}
}

// Every open connection counts for the maximum, and also those that are being opened.
func TestPoolMayOpen(t *testing.T) {
	for _, test := range []struct {
		open, dialingMore int
		dialing, expected bool
	}{{maxDoTConns - 1, 0, false, true}, {maxDoTConns, 0, false, false}, {maxDoTConns - 1, 1, false, false}, {maxDoTConns - 1, 0, true, false}} {
		c := &TLSPacketConn{limit: newTCPLimit(maxDoTConns, false), dialingMore: test.dialingMore, dialing: test.dialing}
		for range test.open {
			c.conns = append(c.conns, &tcpConn{suspect: true})
		}
		if got := c.mayOpen(time.Now(), asAnother); got != test.expected {
			t.Errorf("%+v: %v", test, got)
		}
	}
	c := &TLSPacketConn{limit: newTCPLimit(maxDoTConns, false), retired: true}
	if c.mayOpen(time.Now(), asAnother) {
		t.Error("another connection after retire")
	}
}

// There are never more connections than the maximum, also if all of them stop, one after the
// other, and new ones come only slowly.
func TestPoolMaximum(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: time.Millisecond, window: 1}
	limit := newTCPLimit(maxTCPConns, true)
	limit.conns, limit.until = maxTCPConns, time.Now().Add(time.Hour)
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
	start, most := time.Now(), int64(0)
	c.work("5 seconds", func() bool {
		limit.mu.Lock()
		limit.window = 3 // It does not learn that there may be only one.
		limit.mu.Unlock()
		most = max(most, server.open.Load())
		return time.Since(start) > 5*time.Second
	})
	if n := server.conns.Load(); most > maxTCPConns || n > 1+int64(minuteBurst)+5 {
		c.errorf("%d connections at the same time, %d in 5 seconds", most, n)
	}
}

// A new connection that hangs does not hold up the messages, and ends with Close.
func TestPoolDialHangs(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: 20 * time.Millisecond, slots: 20}
	var calls, ended atomic.Int64
	more := func(ctx context.Context, _, _ string) (net.Conn, error) {
		calls.Add(1)
		<-ctx.Done()
		ended.Add(1)
		return nil, ctx.Err()
	}
	c := newPoolTest(t, server.start(t), dialTCP, more, newTCPLimit(maxTCPConns, true))
	c.work("another connection", func() bool { return calls.Load() > 0 })
	good := c.answered()
	start := time.Now()
	c.work("200 answers", func() bool { return c.answered() >= good+200 })
	if d := time.Since(start); d > 5*time.Second {
		c.errorf("the answers took %v", d)
	}
	c.Close()
	// Not noDoTGoroutines: other tests run at the same time.
	start = time.Now()
	waitUntil(t, "the end of the new connections", func() bool { return ended.Load() == calls.Load() })
	if d := time.Since(start); d > dialTimeout/2 {
		c.errorf("they ended after %v", d)
	}
}

// When there was no answer on any connection for some time, that says nothing about the
// number of messages or connections, and there is only one other connection to find that out.
func TestPoolMute(t *testing.T) {
	t.Parallel()
	for _, atStart := range []bool{true, false} {
		t.Run(fmt.Sprintf("atStart=%v", atStart), func(t *testing.T) {
			t.Parallel()
			server := &poolServer{delay: 5 * time.Millisecond}
			limit := newTCPLimit(maxTCPConns, true)
			c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
			if !atStart {
				c.send(10)
				c.mustAnswerAll()
			}
			server.mute.Store(true)
			start := time.Now()
			waitUntil(t, "4 seconds without answers", func() bool {
				if len(c.OutgoingQueue(turbotunnel.DummyAddr{})) == 0 {
					c.send(1)
				}
				return time.Since(start) > 4*time.Second
			})
			server.mute.Store(false)
			good := c.answered()
			start = time.Now()
			c.work("100 answers", func() bool { return c.answered() >= good+100 })
			if d := time.Since(start); d > 5*time.Second {
				c.errorf("it works after %v", d)
			}
			// The first one of these gives no answers, and the next one may give some just when
			// there are answers again. So it may look like a limit, but not for long.
			c.work("no small limit", func() bool {
				window, _ := limit.onEach(time.Now(), false, true)
				return window == 0 || window*c.openConns() >= noWindow
			})
			if d := time.Since(start); d > windowRetry+5*time.Second {
				c.errorf("a small limit for %v", d)
			}
			if limit.failed() {
				c.errorf("this counts as a refused connection")
			}
		})
	}
}

// With one message at a time, the connection to compare may give an answer before it breaks as well.
// Then the first one is found out before it, and the limit seems to be two. If each new connection got
// two messages then, it would break, and none could show that two are too many.
func TestPoolOneAtATime(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: 10 * time.Millisecond, window: 1, spares: 2}
	limit := newTCPLimit(maxTCPConns, true)
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
	c.work("a limit of one", func() bool { window, _ := limit.onEach(time.Now(), false, true); return window == 1 })
	if n := server.broken.Load(); n > 8 {
		c.errorf("%d connections had too many messages under way", n)
	}
}

// The server may hold back a single message for a second. The connection that shows if the
// first one is broken has only one, so it must not count as broken as well.
func TestPoolHeldMessage(t *testing.T) {
	t.Parallel()
	server := &poolServer{hold: time.Second, window: 1}
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, newTCPLimit(maxTCPConns, true))
	c.work("20 answers", func() bool { return c.answered() >= 20 })
	if n := server.broken.Load(); n > 5 {
		c.errorf("%d connections had too many messages under way", n)
	}
}

// Without a network, a failed attempt to open another connection says nothing about their
// number.
func TestPoolNoNetwork(t *testing.T) {
	t.Parallel()
	server := &poolServer{}
	attempts := make(chan struct{}, 100)
	more := func(context.Context, string, string) (net.Conn, error) {
		attempts <- struct{}{}
		return nil, errors.New("no network")
	}
	limit := newTCPLimit(maxTCPConns, true)
	c := newPoolTest(t, server.start(t), dialTCP, more, limit)
	c.send(3)
	c.mustAnswerAll()
	server.mute.Store(true)
	c.work("an attempt", func() bool { return len(attempts) > 0 })
	waitUntil(t, "its end", func() bool {
		c.connMu.Lock()
		defer c.connMu.Unlock()
		return c.dialingMore == 0
	})
	if limit.failed() {
		c.errorf("the client has fewer connections because of that")
	}
}

// Messages that get no answer do not take the room of others for ever.
func TestPoolLostMessages(t *testing.T) {
	setAnswerTimeout(t, time.Second)
	server := &poolServer{lose: 5}
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, newTCPLimit(maxTCPConns, true))
	c.send(20)
	waitUntil(t, "15 answers", func() bool { return c.answered() == 15 })
	underWay := func() int {
		return c.underWayOn(0)
	}
	if n := underWay(); n != 5 {
		c.errorf("%d messages under way, expected 5", n)
	}
	waitUntil(t, "no messages under way", func() bool { c.send(1); time.Sleep(50 * time.Millisecond); return underWay() == 0 })
}

// A connection that gives no answer is replaced soon, if another one works.
func TestPoolBrokenConnection(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: time.Millisecond}
	limit := newTCPLimit(maxTCPConns, true)
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, limit)
	for range maxLife/20 + 1 { // It has worked for long, so this is no limit.
		c.send(20)
		c.mustAnswerAll()
	}
	server.breakAll.Store(server.conns.Load())
	start := time.Now()
	good := c.answered()
	c.work("50 answers", func() bool { return c.answered() >= good+50 })
	if d := time.Since(start); d > 5*time.Second {
		c.errorf("it works after %v", d)
	}
	waitUntil(t, "the end of the broken one", func() bool { return c.openConns() == 1 })
	if window, _ := limit.onEach(time.Now(), false, true); window != 0 {
		c.errorf("a window of %d messages", window)
	}
}

// If a write waits because the other side does not read, that does not hold up Close.
func TestPoolBlockedWrite(t *testing.T) {
	t.Parallel()
	near, far := net.Pipe()
	defer far.Close()
	first := func(context.Context, string, string) (net.Conn, error) { return near, nil }
	more := func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	c := newPoolTest(t, "", first, more, newTCPLimit(maxTCPConns, true))
	c.send(200)
	waitUntil(t, "a silent connection", func() bool {
		c.connMu.Lock()
		defer c.connMu.Unlock()
		return c.conns[0].suspect && time.Since(c.conns[0].used) > time.Second
	})
	time.Sleep(300 * time.Millisecond) // pass has tried again
	done := make(chan struct{})
	go func() { c.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("Close does not return")
	}
}

// Two messages with the same ID on a connection are counted as two.
func TestPoolSameID(t *testing.T) {
	t.Parallel()
	server := &poolServer{held: make(chan struct{})}
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, newTCPLimit(maxTCPConns, true))
	for range 3 {
		p := query("message")
		c.WriteTo(p, turbotunnel.DummyAddr{})
	}
	underWay := func() int {
		return c.underWayOn(0)
	}
	waitUntil(t, "3 messages under way", func() bool { return underWay() == 3 })
	close(server.held)
	waitUntil(t, "no messages under way", func() bool { return underWay() == 0 })
}

// All connections end when the client closes the pool, also those that are being opened.
func TestPoolClose(t *testing.T) {
	t.Parallel()
	server := &poolServer{delay: time.Millisecond, window: 1}
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, newTCPLimit(maxTCPConns, true))
	c.work("several connections", func() bool { return server.open.Load() > 2 })
	c.Close()
	waitUntil(t, "the end of all connections", func() bool { return server.open.Load() == 0 })
}

// The caller can wait until there is room for a message, so that it decides late what to
// send.
func TestPoolWaitForRoom(t *testing.T) {
	t.Parallel()
	server := &poolServer{held: make(chan struct{})}
	limit := newTCPLimit(1, false)
	limit.window, limit.until, limit.tryWindow = 2, time.Now().Add(time.Hour), time.Now().Add(time.Hour)
	c := newPoolTest(t, server.start(t), dialTCP, nil, limit)
	c.waitForRoom(nil, nil) // returns at once
	c.send(3)
	waitUntil(t, "a message that waits", func() bool {
		c.connMu.Lock()
		defer c.connMu.Unlock()
		return len(c.unsent) == 1
	})
	room := make(chan struct{})
	go func() {
		c.waitForRoom(nil, nil)
		close(room)
	}()
	closed := make(chan struct{})
	close(closed)
	c.waitForRoom(closed, nil)
	select {
	case <-room:
		c.errorf("there is room although a message waits")
	case <-time.After(50 * time.Millisecond):
	}
	close(server.held)
	select {
	case <-room:
	case <-time.After(20 * time.Second):
		c.errorf("no room after the answers")
	}
	c.mustAnswerAll()
}

// After Reset, the old connections still get answers, but the client opens no other ones.
func TestPoolRetired(t *testing.T) {
	t.Parallel()
	server := &poolServer{hold: 300 * time.Millisecond}
	c := newPoolTest(t, server.start(t), dialTCP, dialTCP, newTCPLimit(maxTCPConns, true))
	c.send(1)
	waitUntil(t, "the message", func() bool { return server.messages.Load() == 1 })
	c.retire()
	c.mustAnswerAll()
	server.breakAll.Store(1)
	for range 20 { // It would open another one after about a second, to compare.
		c.send(1)
		time.Sleep(100 * time.Millisecond)
	}
	c.connMu.Lock()
	conn := c.conns[0]
	c.connMu.Unlock()
	conn.Close()
	waitUntil(t, "the end of the connection", func() bool { return c.openConns() == 0 })
	c.send(1)
	time.Sleep(300 * time.Millisecond)
	if n := server.conns.Load(); n != 1 {
		c.errorf("%d connections, expected 1", n)
	}
}

// waitingTransport is a transport without room at first.
type waitingTransport struct {
	net.PacketConn
	room chan struct{}
	sent chan []byte
}

func (c waitingTransport) waitForRoom(closed, replaced <-chan struct{}) {
	select {
	case <-c.room:
	case <-closed:
	case <-replaced:
	}
}

func (c waitingTransport) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.sent <- p
	return len(p), nil
}

func (c waitingTransport) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, io.EOF }

// While the transport has no room, the sender does not take messages out of its queue.
func TestSendLoopWaitsForRoom(t *testing.T) {
	c := &DNSPacketConn{
		clientID:        turbotunnel.NewClientID(4),
		domain:          dns.Name{[]byte("example"), []byte("com")},
		pollChan:        make(chan struct{}, pollLimit),
		rrType:          dns.RRTypeTXT,
		wireConfig:      turbotunnel.WireConfig{ClientIDSize: 4},
		addr:            turbotunnel.DummyAddr{},
		QueuePacketConn: turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 10, turbotunnel.QueueOverflowDrop),
	}
	use := func() waitingTransport {
		transport := waitingTransport{room: make(chan struct{}), sent: make(chan []byte, 10)}
		c.currentLock.Lock()
		defer c.currentLock.Unlock()
		if c.replaced != nil {
			close(c.replaced)
		}
		c.current, c.replaced = &dnsTransport{PacketConn: transport, addr: c.addr}, make(chan struct{})
		return transport
	}
	transport := use()
	done := make(chan struct{})
	go func() {
		c.sendLoop()
		close(done)
	}()
	for range 3 {
		c.WriteTo([]byte("data"), turbotunnel.DummyAddr{})
		c.pollChan <- struct{}{}
	}
	if n := len(c.OutgoingQueue(turbotunnel.DummyAddr{})); n != 3 {
		t.Errorf("%d messages wait, expected 3", n)
	}
	for range 3 {
		transport.room <- struct{}{}
		<-transport.sent
	}
	// Each message with data has taken the place of a poll.
	if n := len(c.pollChan); n != 0 {
		t.Errorf("%d polls are left", n)
	}

	// After Reset, the sender goes on with the new transport, although the old one has no room.
	next := use()
	c.WriteTo([]byte("data"), turbotunnel.DummyAddr{})
	next.room <- struct{}{}
	select {
	case <-next.sent:
	case <-time.After(20 * time.Second):
		t.Error("nothing sent with the new transport")
	}
	if n := len(transport.sent); n != 0 {
		t.Errorf("%d messages sent with the old one", n)
	}
	c.Close()
	<-done
}
