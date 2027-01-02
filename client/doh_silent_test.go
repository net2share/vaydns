package client

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/net2share/vaydns/turbotunnel"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

// fakePath is the way to a DoH resolver on the clock of a synctest bubble. Each transport
// stands for one connection.
type fakePath struct {
	http2 bool
	*HTTPPacketConn

	lock      sync.Mutex
	roundTrip time.Duration
	down      bool        // nothing gets through, and new connections wait
	refused   bool        // new connections fail at once
	blocked   bool        // connections that are opened from now on get no answer
	lose      int         // so many requests from now on get no answer
	refusing  bool        // the resolver answers that the client has to wait 10 s
	conns     []*fakeConn // those that had a request, in the order of the first one

	// These are for the current part of the test, since start.
	start   time.Time
	before  int             // the number of conns then
	answers []time.Duration // when they came
}

type fakeConn struct {
	path     *fakePath
	opened   time.Time
	requests []time.Time
	ended    time.Time // the last request
	dead     bool      // it gets no answers any more
	closed   bool
}

func newFakePath(http2 bool, roundTrip time.Duration) *fakePath {
	p := &fakePath{http2: http2, roundTrip: roundTrip, start: time.Now()}
	var rts []http.RoundTripper
	for range numDoHConns {
		rts = append(rts, p.newTransport())
	}
	p.HTTPPacketConn = newHTTPPacketConn(rts, new(dohLimit), numDoHConns, requestsPerConn, 100, turbotunnel.QueueOverflowDrop)
	p.HTTPPacketConn.newTransport = p.newTransport
	return p
}

func (p *fakePath) newTransport() http.RoundTripper { return &fakeConn{path: p} }

func (c *fakeConn) RoundTrip(req *http.Request) (*http.Response, error) {
	p := c.path
	p.lock.Lock()
	if len(c.requests) == 0 {
		c.opened = time.Now()
		p.conns = append(p.conns, c)
		if p.refused {
			c.requests, c.closed = append(c.requests, c.opened), true
			p.lock.Unlock()
			return nil, errors.New("refused")
		}
	}
	c.requests = append(c.requests, time.Now())
	defer func() {
		p.lock.Lock()
		c.ended = time.Now()
		p.lock.Unlock()
	}()
	lost := p.lose > 0
	if lost {
		p.lose--
	}
	wait := p.roundTrip
	if time.Since(c.opened) < 2*p.roundTrip { // for TCP and TLS
		wait += 2*p.roundTrip - time.Since(c.opened)
	}
	p.lock.Unlock()
	time.Sleep(wait)
	for {
		p.lock.Lock()
		if !c.dead && !p.down && !lost && !(p.blocked && c.opened.After(p.start)) {
			break
		}
		p.lock.Unlock()
		select {
		case <-req.Context().Done():
			return nil, req.Context().Err()
		case <-time.After(100 * time.Millisecond): // TCP sends again
		}
	}
	defer p.lock.Unlock()
	p.answers = append(p.answers, time.Since(p.start))
	w := httptest.NewRecorder()
	if p.refusing {
		w.Header().Set("Retry-After", "10")
		w.WriteHeader(http.StatusTooManyRequests)
	} else {
		answer(w)
	}
	resp := w.Result()
	if p.http2 {
		resp.ProtoMajor, resp.ProtoMinor = 2, 0
	}
	return resp, nil
}

// CloseIdleConnections closes the connection only if the last request did not end just now, like
// net/http.
func (c *fakeConn) CloseIdleConnections() {
	c.path.lock.Lock()
	defer c.path.lock.Unlock()
	c.closed = c.closed || time.Now().After(c.ended)
}

// begin starts a part of the test with a change.
func (p *fakePath) begin(change func()) {
	p.lock.Lock()
	defer p.lock.Unlock()
	p.start, p.before, p.answers = time.Now(), len(p.conns), nil
	change()
}

// kill makes all connections of now dead. New ones work.
func (p *fakePath) kill() {
	for _, c := range p.conns {
		c.dead = true
	}
}

// send sends a message every interval for d, and returns their number.
func (p *fakePath) send(interval, d time.Duration) (n int) {
	for start := time.Now(); time.Since(start) < d; time.Sleep(interval) {
		p.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
		n++
	}
	return n
}

// opened returns when connections were opened in this part of the test.
func (p *fakePath) opened() (times []time.Duration) {
	p.lock.Lock()
	defer p.lock.Unlock()
	for _, c := range p.conns[p.before:] {
		times = append(times, c.opened.Sub(p.start).Round(time.Second/10))
	}
	return times
}

// longest returns the longest time without an answer in this part of the test, which ends
// now.
func (p *fakePath) longest() (longest time.Duration) {
	p.lock.Lock()
	defer p.lock.Unlock()
	last := time.Duration(0)
	for _, t := range append(p.answers, time.Since(p.start)) {
		longest, last = max(longest, t-last), t
	}
	return longest
}

// end closes everything, and checks that all connections get closed.
func (p *fakePath) end(t *testing.T) {
	t.Helper()
	p.Close()
	p.running.Wait()
	time.Sleep(20 * time.Second)
	p.lock.Lock()
	defer p.lock.Unlock()
	for i, c := range p.conns {
		if !c.closed {
			t.Errorf("connection %d of %d is still open", i+1, len(p.conns))
		}
	}
}

// How often messages are sent: an idle tunnel has little to send, and a busy one needs
// several connections.
const (
	whenIdle = 2 * time.Second
	whenBusy = 5 * time.Millisecond
)

// soonest is when a new connection may be opened: the last answer may have come a round trip
// before the others got lost.
const soonest = minPatience - 200*time.Millisecond

// When all connections have died without a reset, the client must notice that long before
// the session ends, and open new ones, but only as many as it needs.
func TestDoHSilentConnections(t *testing.T) {
	for _, test := range []struct {
		name     string
		http2    bool
		interval time.Duration
		latest   time.Duration // the first new connection
		conns    int           // new connections in half a minute
	}{
		{"HTTP/2, idle", true, whenIdle, 8 * time.Second, 1},
		{"HTTP/2, busy", true, whenBusy, 5 * time.Second, 4},
		{"HTTP/1.1, idle", false, whenIdle, 8 * time.Second, 1},
		{"HTTP/1.1, busy", false, whenBusy, 5 * time.Second, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				hook := logtest.NewGlobal()
				defer log.StandardLogger().ReplaceHooks(make(log.LevelHooks))
				p := newFakePath(test.http2, time.Second/10)
				p.stats = &ForgedStats{path: new(pathStats)}
				p.send(whenBusy, 5*time.Second) // opens all connections
				p.send(test.interval, 5*time.Second)
				p.begin(p.kill)
				p.send(test.interval, 30*time.Second)
				opened := p.opened()
				if len(opened) != test.conns || opened[0] < soonest || opened[0] > test.latest {
					t.Errorf("new connections after %v, expected %d, the first after %v to %v", opened, test.conns, soonest, test.latest)
				}
				if longest := p.longest(); longest > test.latest+time.Second {
					t.Errorf("no answer for %v", longest)
				}
				var dead []*fakeConn
				p.begin(func() { dead = p.conns[:p.before-test.conns] })
				p.send(test.interval, 60*time.Second)
				if opened := p.opened(); len(opened) > 0 {
					t.Errorf("more connections later: after %v", opened)
				}
				p.send(whenBusy, 5*time.Second)
				p.lock.Lock()
				for i, c := range dead {
					if last := c.requests[len(c.requests)-1]; last.After(p.start) {
						t.Errorf("the dead connection %d has got requests again, the last one after %v", i+1, last.Sub(p.start))
					}
				}
				p.lock.Unlock()
				p.end(t)
				if warnings, errors := logLines(hook, "s, trying a new connection"), logLines(hook, "cannot send to the resolver"); warnings != 1 || errors > 0 && test.interval == whenBusy {
					t.Errorf("%d warnings and %d errors in the log", warnings, errors)
				}
				if p.stats.path.err.Load() == nil {
					t.Error("the errors of the old connections are not recorded")
				}
			})
		})
	}
}

// While nothing gets through, the client makes one attempt after the other, with one request
// each, and not more and more.
func TestDoHLongOutage(t *testing.T) {
	for _, http2 := range []bool{true, false} {
		for _, interval := range []time.Duration{whenIdle, whenBusy} {
			synctest.Test(t, func(t *testing.T) {
				p := newFakePath(http2, time.Second/10)
				p.send(whenBusy, 5*time.Second)
				p.send(interval, 25*time.Second)
				p.begin(func() { p.down = true })
				p.send(interval, 180*time.Second)
				opened := p.opened()
				first := min(len(opened), 5) // later, the first requests end, and next replaces their connections as well
				for i, at := range opened[:first] {
					// An idle client makes the attempt only with the next message.
					last, earliest := time.Duration(0), soonest
					if i > 0 {
						last, earliest = opened[i-1], min(minPatience<<i, 11*time.Second)-100*time.Millisecond // for rounding
					}
					if at-last < earliest {
						t.Errorf("attempt %d too early: %v", i+1, opened)
					}
				}
				if n := len(opened); n < 13 || n > 22 {
					t.Errorf("%d attempts: %v", n, opened)
				}
				p.lock.Lock()
				for _, c := range p.conns[p.before:][:first] {
					if len(c.requests) > 1 {
						t.Errorf("%d requests on a connection that has not answered", len(c.requests))
					}
				}
				p.lock.Unlock()
				p.begin(func() { p.down = false })
				p.send(interval, 10*time.Second)
				if longest := p.longest(); longest > 3*time.Second {
					t.Errorf("no answer for %v after the outage", longest)
				}
				p.end(t)
			})
		}
	}
}

// When no new connections are possible, but the old ones work, the client must go on with
// them, also if a query is lost or the resolver is silent for some time.
func TestDoHOnlyOldConnections(t *testing.T) {
	for _, http2 := range []bool{true, false} {
		for _, interval := range []time.Duration{10 * time.Second, whenIdle, whenBusy} {
			for _, refused := range []bool{true, false} {
				for _, silence := range []time.Duration{0, 6 * time.Second} {
					synctest.Test(t, func(t *testing.T) {
						p := newFakePath(http2, time.Second/10)
						p.send(whenBusy, 5*time.Second)
						p.send(interval, 20*time.Second)
						p.begin(func() { p.refused, p.blocked, p.lose, p.down = refused, !refused, 1, silence > 0 })
						p.send(interval, max(silence, time.Millisecond))
						p.lock.Lock()
						p.down = false
						p.lock.Unlock()
						p.send(interval, 30*time.Second)
						// The lost query, or those during the silence, and then the next one.
						if longest := p.longest(); longest > max(2*interval, silence)+interval+time.Second {
							t.Errorf("HTTP/2 %v, every %v, refused %v, silent for %v: no answer for %v", http2, interval, refused, silence, longest)
						}
						p.end(t)
					})
				}
			}
		}
	}
}

// An attempt gets only a copy of a message. When all connections are busy and no new ones are
// possible, the message must wait for one of the old ones.
func TestDoHAttemptsLoseNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newFakePath(true, time.Second/10)
		p.send(whenBusy/2, 5*time.Second)
		p.begin(func() { p.lose, p.blocked = numDoHConns*requestsPerConn-1, true })
		p.send(whenBusy/2, time.Second)
		time.Sleep(20 * time.Second) // until the queue is empty
		p.lock.Lock()
		before := len(p.answers)
		if p.lose > 0 {
			t.Errorf("there is room for %d more requests than expected", p.lose)
		}
		p.lock.Unlock()
		sent := p.send(time.Second/12, 15*time.Second) // a little more than the last place is enough for
		time.Sleep(10 * time.Second)
		if n := len(p.opened()); n != numDoHConns-1 {
			t.Errorf("%d attempts, expected one for each silent connection", n)
		}
		p.lock.Lock()
		if n := len(p.answers) - before; n != sent {
			t.Errorf("%d of %d messages were answered", n, sent)
		}
		p.lock.Unlock()
		p.end(t)
	})
}

// When new connections are refused as well, the client tries again soon, but not with every
// message.
func TestDoHSilentAndRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hook := logtest.NewGlobal()
		defer log.StandardLogger().ReplaceHooks(make(log.LevelHooks))
		p := newFakePath(true, time.Second/10)
		p.send(whenBusy, 5*time.Second)
		p.begin(func() { p.kill(); p.refused = true })
		p.send(whenBusy, 10*time.Second)
		if n := len(p.opened()); n < 5 || n > 7 {
			t.Errorf("%d attempts in 6 seconds: %v", n, p.opened())
		}
		if n := logLines(hook, "trying a new connection"); n != 1 {
			t.Errorf("%d warnings about them", n)
		}
		p.begin(func() { p.refused = false })
		p.send(whenBusy, 10*time.Second)
		if longest := p.longest(); longest > 2*time.Second {
			t.Errorf("no answer for %v", longest)
		}
		p.end(t)
	})
}

// When a resolver or the way to it is slow, the client must not take that for a dead
// connection again and again.
func TestDoHSlowAnswers(t *testing.T) {
	for _, roundTrip := range []time.Duration{time.Second, 3 * time.Second} {
		for _, interval := range []time.Duration{whenIdle, 50 * time.Millisecond} {
			synctest.Test(t, func(t *testing.T) {
				p := newFakePath(true, roundTrip)
				p.send(interval, 5*time.Minute)
				if opened := p.opened(); interval == whenIdle && len(opened) != 1 || len(opened) > numDoHConns {
					t.Errorf("round trip %v, every %v: connections after %v", roundTrip, interval, opened)
				}
				p.end(t)
			})
		}
	}
}

// When answers suddenly take longer, the client opens one connection too many, and goes on
// with the old ones as soon as they answer.
func TestDoHSlowerAnswers(t *testing.T) {
	for _, interval := range []time.Duration{whenIdle, whenBusy} {
		synctest.Test(t, func(t *testing.T) {
			p := newFakePath(true, time.Second/10)
			p.send(whenBusy, 5*time.Second)
			p.send(interval, 25*time.Second)
			p.begin(func() { p.roundTrip = 5 * time.Second })
			p.send(interval, 60*time.Second)
			if opened := p.opened(); len(opened) != 1 {
				t.Errorf("every %v: new connections after %v, expected one", interval, opened)
			}
			p.lock.Lock()
			for i, c := range p.conns {
				if used := time.Since(c.requests[len(c.requests)-1]) < 5*time.Second; used != (i == 0 || interval == whenBusy && i < 4) {
					t.Errorf("every %v: connection %d of %d in use: %v", interval, i+1, len(p.conns), used)
				}
			}
			p.lock.Unlock()
			p.end(t)
		})
	}
}

// When one of several busy connections dies, the others go on, and only that one is
// replaced, but not at once.
func TestDoHOneSilentConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hook := logtest.NewGlobal()
		defer log.StandardLogger().ReplaceHooks(make(log.LevelHooks))
		p := newFakePath(true, time.Second/10)
		p.send(whenBusy, 5*time.Second)
		p.begin(func() { p.conns[0].dead = true })
		p.send(whenBusy/2, 30*time.Second)
		if opened := p.opened(); len(opened) != 1 || opened[0] < 10800*time.Millisecond || opened[0] > 12*time.Second {
			t.Errorf("new connections after %v, expected one after 11 s", opened)
		}
		if longest := p.longest(); longest > time.Second {
			t.Errorf("no answer for %v", longest)
		}
		if n := logLines(hook, "no answer on one of the connections to the DoH resolver for 11s, trying a new one"); n != 1 {
			t.Errorf("%d warnings about it", n)
		}
		p.end(t)
	})
}

// When it was only slow, and a new one cannot be opened, it is used again.
func TestDoHOneSlowConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newFakePath(true, time.Second/10)
		p.send(whenBusy, 5*time.Second)
		p.begin(func() { p.conns[0].dead, p.refused = true, true })
		p.send(whenBusy/2, 20*time.Second)
		if opened := p.opened(); len(opened) != 1 {
			t.Errorf("new connections after %v, expected one", opened)
		}
		p.begin(func() { p.conns[0].dead = false })
		p.send(whenBusy/2, 10*time.Second)
		p.lock.Lock()
		if n := len(p.answers); n < 9*10*4*requestsPerConn {
			t.Errorf("only %d answers in 10 seconds", n)
		}
		p.lock.Unlock()
		p.end(t)
	})
}

// Over HTTP/1.1, every request has a connection of its own. When most of them die, the last
// one gives answers, but it is not enough, so the client must not wait for the others long.
func TestDoHSomeSilentRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newFakePath(false, time.Second/10)
		p.send(whenBusy, 5*time.Second)
		p.begin(func() { p.lose = requestsPerConn - 1 })
		p.send(whenBusy, 20*time.Second)
		if opened := p.opened(); len(opened) > 0 {
			t.Errorf("new transports after %v", opened)
		}
		p.lock.Lock()
		var few, many int
		for _, at := range p.answers {
			if at > time.Second && at < 11*time.Second {
				few++
			} else if at > 12*time.Second {
				many++
			}
		}
		p.lock.Unlock()
		if few > 10*10+5 || many < 8*10*requestsPerConn*9/10 {
			t.Errorf("%d answers in 10 seconds and later %d in 8, expected 100 and %d", few, many, 8*10*requestsPerConn)
		}
		p.end(t)
	})
}

// A pause that the resolver asks for is no silence.
func TestDoHSilentBeforePause(t *testing.T) {
	for _, http2 := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			p := newFakePath(http2, time.Second/10)
			p.send(whenBusy, 5*time.Second)
			// Some requests get no answer, and then the resolver asks for a pause.
			p.begin(func() { p.lose, p.refusing = requestsPerConn-1, true })
			p.send(whenBusy, 3*time.Second)
			p.lock.Lock()
			p.lose, p.refusing = 0, false
			p.lock.Unlock()
			p.send(whenBusy, 11*time.Second)
			if opened := p.opened(); len(opened) > 0 {
				t.Errorf("HTTP/2 %v: new connections after %v", http2, opened)
			}
			p.end(t)
		})
	}
}

// A transport of the program is neither replaced nor closed.
func TestDoHSilentTransportOfProgram(t *testing.T) {
	for _, http2 := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			p := newFakePath(http2, time.Second/10)
			p.HTTPPacketConn.newTransport = nil
			p.send(whenBusy, 5*time.Second)
			conns := 0
			p.begin(func() { conns, p.down = len(p.conns), true })
			p.send(whenBusy, 30*time.Second)
			p.begin(func() { p.down = false })
			p.send(whenBusy, 5*time.Second)
			if longest := p.longest(); longest > time.Second {
				t.Errorf("no answer for %v after the outage", longest)
			}
			p.begin(func() { p.lose = requestsPerConn - 1 })
			p.send(whenBusy, 15*time.Second)
			p.Close()
			p.running.Wait()
			time.Sleep(20 * time.Second)
			if len(p.conns) != conns {
				t.Errorf("%d connections, expected %d", len(p.conns), conns)
			}
			for i, c := range p.conns {
				if c.closed {
					t.Errorf("connection %d is closed", i+1)
				}
			}
		})
	}
}

// When all connections have died while the resolver holds the requests for a blocked domain, one of those may be the first on the new connection.
// That must not hide that it works.
func TestDoHSilentWithBlockedDomain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var areDead atomic.Bool
		var mu sync.Mutex
		var last time.Time // the last answer
		var longest time.Duration
		newTransport := func() http.RoundTripper {
			isOld := !areDead.Load()
			return roundTripFunc(func(req *http.Request) (*http.Response, error) {
				p, err := io.ReadAll(req.Body)
				if err != nil {
					return nil, err
				}
				time.Sleep(100 * time.Millisecond)
				if string(p) == "blocked" || isOld && areDead.Load() {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				mu.Lock()
				longest, last = max(longest, time.Since(last)), time.Now()
				mu.Unlock()
				w := httptest.NewRecorder()
				answer(w)
				resp := w.Result()
				resp.ProtoMajor, resp.ProtoMinor = 2, 0
				return resp, nil
			})
		}
		var rts []http.RoundTripper
		for range numDoHConns {
			rts = append(rts, newTransport())
		}
		c := newHTTPPacketConn(rts, new(dohLimit), numDoHConns, requestsPerConn, 100, turbotunnel.QueueOverflowDrop)
		c.newTransport = newTransport
		good, blocked := domainAddr{domain: "a.example"}, domainAddr{domain: "b.example"}
		c.openLane(good)
		c.openLane(blocked)
		last = time.Now()
		for i := range 30 * 20 {
			if i == 5*20 {
				areDead.Store(true)
			}
			if i%14 == 0 {
				c.WriteTo([]byte("good"), good)
			} else if i > 8*20 && i%4 == 1 { // so that it is the first one after the patience, and finds a place
				c.WriteTo([]byte("blocked"), blocked)
			}
			time.Sleep(50 * time.Millisecond)
		}
		mu.Lock()
		if longest = max(longest, time.Since(last)); longest > 6*time.Second {
			t.Errorf("no answer for %v", longest)
		}
		mu.Unlock()
		c.retire()
		c.Close()
		time.Sleep(time.Minute)
	})
}
