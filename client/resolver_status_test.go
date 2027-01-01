package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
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

// reports collects what OnResolverState gets, and checks that there is never more than one call at a time.
type reports struct {
	mu      sync.Mutex
	list    []ResolverStatus
	running atomic.Bool
	also    func(ResolverStatus)
}

func (r *reports) add(s ResolverStatus) {
	if !r.running.CompareAndSwap(false, true) {
		panic("two calls at once")
	}
	r.mu.Lock()
	r.list = append(r.list, s)
	also := r.also
	r.mu.Unlock()
	if also != nil {
		also(s)
	}
	r.running.Store(false)
}

// of returns the states of the resolver with this address, and when they came.
func (r *reports) of(addr string) (states []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.list {
		if s.Resolver.ResolverAddr == addr {
			states = append(states, s.State.String())
		}
	}
	return states
}

func (r *reports) last(addr string) ResolverStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range slices.Backward(r.list) {
		if s.Resolver.ResolverAddr == addr {
			return s
		}
	}
	return ResolverStatus{}
}

const addrA, addrB, addrC = "192.0.2.1:53", "192.0.2.2:53", "192.0.2.3:53"

// newStatusLine is newLine over UDP, with the reports of the states.
func newStatusLine(t *testing.T, resolvers ...*lineResolver) (*lineTunnel, *reports) {
	t.Helper()
	l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
	r := new(reports)
	l.memory.reportTo(new(stateQueue), &stateSource{onResolverState: r.add, log: l.log}, []dns.Name{{[]byte("t"), []byte("example"), []byte("com")}})
	var list []Resolver
	for i, resolver := range resolvers {
		list = append(list, resolver.udp([]string{addrA, addrB, addrC}[i]))
	}
	l.openWith(t, list...)
	return l, r
}

// timed returns how many times the condition of a resolver has measured.
func (l *lineTunnel) timed(i int) int64 {
	l.memory.mu.Lock()
	defer l.memory.mu.Unlock()
	return l.memory.conditions[i][0].timed
}

func (l *lineTunnel) statusOf(addr string) ResolverStatus {
	for _, s := range l.memory.status(nil) {
		if s.Resolver.ResolverAddr == addr {
			return s
		}
	}
	return ResolverStatus{}
}

func expectStates(t *testing.T, r *reports, addr, expected string) {
	t.Helper()
	synctest.Wait()
	if got := strings.Join(r.of(addr), ", "); got != expected {
		t.Errorf("%s was %q, expected %q", addr, got, expected)
	}
}

// One that works is in use, and one that is much slower waits. When the first one dies, it rests, and the other one is in use.
func TestResolverStatus(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near, far := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 600 * time.Millisecond}
		l, r := newStatusLine(t, near, far)
		defer l.Close()
		start := time.Now()
		l.run(time.Minute, 20*time.Millisecond)
		expectStates(t, r, addrA, "connecting, in use")
		expectStates(t, r, addrB, "connecting, waiting")
		s := l.statusOf(addrA)
		if s.State != ResolverInUse || s.Err != nil || !s.SilentSince.IsZero() || s.Answered != 1 || time.Since(s.LastAnswer) > time.Second || s.Since.Sub(start) > time.Second {
			t.Errorf("the near one: %+v", s)
		}
		if s.RoundTrip < 45*time.Millisecond || s.RoundTrip > 60*time.Millisecond || s.SlowRoundTrip < s.RoundTrip {
			t.Errorf("the near one needs %v and %v, expected 50 ms", s.RoundTrip, s.SlowRoundTrip)
		}
		if d := r.last(addrA).Domain.String(); d != "t.example.com" {
			t.Errorf("the domain is %q", d)
		}

		died := time.Now()
		near.set(lost)
		l.run(30*time.Second, 20*time.Millisecond)
		expectStates(t, r, addrA, "connecting, in use, resting")
		expectStates(t, r, addrB, "connecting, waiting, in use")
		s = r.last(addrA)
		if !errors.Is(s.Err, ErrNoAnswer) || s.Since.Before(died) || s.Since.Sub(died) > 5*time.Second || s.LastAnswer.After(died.Add(100*time.Millisecond)) || s.SilentSince.Before(s.LastAnswer) || s.SilentSince.Sub(died) > time.Second {
			t.Errorf("the near one after its death at %v: %+v", died, s)
		}

		// After some time, the tunnel hardly asks it any more.
		l.run(25*time.Minute, 200*time.Millisecond)
		expectStates(t, r, addrA, "connecting, in use, resting, unusable")
		near.set(nil)
		l.run(12*time.Minute, 200*time.Millisecond)
		expectStates(t, r, addrA, "connecting, in use, resting, unusable, in use")
		if s := l.statusOf(addrA); s.Err != nil || s.Answered < 0.9 {
			t.Errorf("the near one works again: %+v", s)
		}
	})
}

// One that has never answered is unusable after some time, with the reason, but only if another one works.
func TestResolverStatusUnusable(t *testing.T) {
	for _, test := range []struct {
		what   string
		reason error
	}{{"lost", ErrNoAnswer}, {"refused", ErrResolverRefused}, {"failed", ErrNoServer}, {"limited", ErrNoServer}, {"forged", ErrForged}} {
		t.Run(test.what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				good, bad := &lineResolver{rtt: 50 * time.Millisecond, what: lost}, &lineResolver{rtt: 60 * time.Millisecond, what: func(int, bool) string { return test.what }}
				l, r := newStatusLine(t, good, bad)
				defer l.Close()
				l.run(2*time.Minute, 100*time.Millisecond)
				expectStates(t, r, addrA, "connecting")
				expectStates(t, r, addrB, "connecting")
				if s := l.statusOf(addrB); !errors.Is(s.Err, test.reason) {
					t.Errorf("the reason is %v while nobody answers, expected %v", s.Err, test.reason)
				}
				good.set(nil)
				l.run(25*time.Second, 100*time.Millisecond)
				expectStates(t, r, addrA, "connecting, in use")
				expectStates(t, r, addrB, "connecting")
				good.set(lost) // the network
				l.run(5*time.Minute, 100*time.Millisecond)
				expectStates(t, r, addrA, "connecting, in use, resting")
				expectStates(t, r, addrB, "connecting")
				good.set(nil)
				back := time.Now()
				l.run(time.Minute, 100*time.Millisecond)
				expectStates(t, r, addrB, "connecting, unusable")
				good.set(lost)
				l.run(time.Minute, 100*time.Millisecond)
				good.set(nil)
				l.run(time.Minute, 100*time.Millisecond)
				expectStates(t, r, addrB, "connecting, unusable")
				if s := r.last(addrB); !errors.Is(s.Err, test.reason) || !s.LastAnswer.IsZero() || s.SilentSince.Before(back) || s.SilentSince.Sub(back) > time.Second || s.Answered != 0 || s.RoundTrip != 0 {
					t.Errorf("%+v, expected the reason %v", s, test.reason)
				}
				bad.set(nil)
				l.run(3*time.Minute, 100*time.Millisecond)
				expectStates(t, r, addrB, "connecting, unusable, in use")
				bad.set(lost) // what was before the last answer is no reason any more
				l.run(4*time.Minute, 100*time.Millisecond)
				if s := l.statusOf(addrB); s.State != ResolverResting || !errors.Is(s.Err, ErrNoAnswer) {
					t.Errorf("silent after it has worked: %+v", s)
				}
			})
		})
	}
}

// A limit for the size makes a resolver unusable, although it answers.
func TestResolverStatusSize(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		good, bad := &lineResolver{rtt: 60 * time.Millisecond}, &lineResolver{rtt: 50 * time.Millisecond, what: func(_ int, long bool) string {
			if long {
				return "lost"
			}
			return ""
		}}
		l, r := newStatusLine(t, good, bad)
		defer l.Close()
		for range 600 {
			l.ask(true)
			time.Sleep(50 * time.Millisecond)
			l.ask(false)
			time.Sleep(50 * time.Millisecond)
		}
		if s := r.last(addrB); s.State != ResolverUnusable || !errors.Is(s.Err, ErrSizeLimit) || !strings.Contains(s.Err.Error(), "short queries") {
			t.Errorf("one that answers only short queries: %+v", s)
		}
		bad.set(nil)
		l.run(15*time.Minute, 100*time.Millisecond) // a rest because of this is 10 minutes long
		if s := l.statusOf(addrB); s.State != ResolverInUse || s.Err != nil {
			t.Errorf("it answers long queries now: %+v", s)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		bad, good := &lineResolver{rtt: 30 * time.Millisecond, drops: 500}, &lineResolver{rtt: 40 * time.Millisecond, what: func(n int, _ bool) string {
			if n%10 == 0 { // losses that have nothing to do with the size
				return "lost"
			}
			return ""
		}}
		l, r := newStatusLine(t, good, bad)
		defer l.Close()
		l.run(time.Minute, 20*time.Millisecond)
		if s := r.last(addrB); s.State != ResolverUnusable || !errors.Is(s.Err, ErrSizeLimit) || !strings.Contains(s.Err.Error(), "bytes") {
			t.Errorf("one that loses all large answers: %+v", s)
		}
	})
}

// An idle tunnel asks rarely. So SilentSince says whether a question has no answer, and whether a resolver was tried at all.
func TestResolverStatusIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &lineResolver{rtt: 50 * time.Millisecond}
		l, _ := newStatusLine(t, a)
		defer l.Close()
		if s := l.statusOf(addrA); s.State != ResolverConnecting || s.Since.IsZero() || !s.SilentSince.IsZero() || s.Err != nil {
			t.Errorf("before the first query: %+v", s)
		}
		l.run(10*time.Second, 50*time.Millisecond)
		time.Sleep(time.Hour)
		if s := l.statusOf(addrA); s.State != ResolverInUse || !s.SilentSince.IsZero() || time.Since(s.LastAnswer) < time.Hour {
			t.Errorf("after an hour without a query: %+v", s)
		}
		a.set(lost)
		asked := time.Now()
		l.ask(true)
		time.Sleep(3 * time.Second)
		if s := l.statusOf(addrA); !s.SilentSince.Equal(asked) {
			t.Errorf("a question at %v without an answer: %+v", asked, s)
		}
		for range 4 {
			l.ask(true)
		}
		time.Sleep(20 * time.Second) // the state is a new one although nothing else happens
		if s := l.statusOf(addrA); s.State != ResolverResting {
			t.Errorf("some seconds after the last question: %+v", s)
		}
	})
}

// The numbers are about the last queries, and the reason about the time since the last answer.
func TestResolverStatusNumbers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		good, bad := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 50 * time.Millisecond, what: func(n int, _ bool) string {
			return []string{"", "late", "lost", "", "gave up"}[n%5] // 3 of 5 have an answer
		}}
		l, _ := newStatusLine(t, bad, good)
		defer l.Close()
		l.run(2*time.Minute, 5*time.Millisecond)
		if s := l.statusOf(addrA); s.Answered < 0.45 || s.Answered > 0.75 || s.RoundTrip != 50*time.Millisecond || s.SlowRoundTrip < 800*time.Millisecond {
			t.Errorf("%+v, expected 0.6, 50 ms and 850 ms", s)
		}

		// An answer that comes after all counts, if it is not too long ago.
		c := new(resolverCondition)
		number := c.count(false)
		c.count(false)
		c.answer(number, time.Now(), time.Second)
		if s := c.status(time.Time{}); s.Answered != 0.5 {
			t.Errorf("the share is %v after a late answer", s.Answered)
		}
		for range c.results {
			c.count(false)
		}
		c.answer(number, time.Now(), time.Second)
		if s := c.status(time.Time{}); s.Answered != 0 {
			t.Errorf("the share is %v after a very late answer", s.Answered)
		}

		// A poll that the server holds says nothing about the resolver.
		bad.set(func(int, bool) string { return "late" })
		good.set(nil)
		time.Sleep(5 * time.Second) // until nothing is under way
		held := l.timed(1)
		for range 20 {
			l.askWith(true, false)
			time.Sleep(3 * time.Second)
		}
		if n := l.timed(1) - held; n > 0 {
			t.Errorf("%d times of polls count", n)
		}

		for _, what := range []struct {
			what   string
			reason error
		}{{"refused", ErrResolverRefused}, {"gave up", ErrNoServer}, {"lost", ErrNoAnswer}} {
			bad.set(nil)
			l.run(12*time.Minute, 100*time.Millisecond)
			if s := l.statusOf(addrA); s.State != ResolverInUse || s.Err != nil || !s.SilentSince.IsZero() {
				t.Errorf("it works again: %+v", s)
			}
			bad.set(func(int, bool) string { return what.what })
			l.run(3*time.Minute, 100*time.Millisecond)
			if s := l.statusOf(addrA); s.State != ResolverResting || !errors.Is(s.Err, what.reason) || s.SilentSince.IsZero() {
				t.Errorf("%s: %+v", what.what, s)
			}
		}
	})
}

// After Reset, the old connection still brings answers for some seconds. They say nothing about the new network.
func TestResolverStatusReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &lineResolver{rtt: 50 * time.Millisecond, what: lost}
		l, r := newStatusLine(t, a)
		defer func() { l.Close() }()
		l.run(5*time.Second, 50*time.Millisecond)
		l.memory.forget()
		old := l.manyConn
		a.set(nil)
		l.run(10*time.Second, 50*time.Millisecond)
		expectStates(t, r, addrA, "connecting")
		if s := l.statusOf(addrA); s.State != ResolverConnecting || !s.Since.IsZero() || !s.LastAnswer.IsZero() {
			t.Errorf("after Reset, before the new connection: %+v", s)
		}
		old.update() // of a list, meanwhile
		l.openWith(t, l.memory.list...)
		old.Close()
		l.run(10*time.Second, 50*time.Millisecond)
		expectStates(t, r, addrA, "connecting, connecting, in use")
	})
}

// In a bad moment, all large answers under way get lost. That does not mean that the resolver loses all of them.
func TestResolverStatusBadMoment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		isBad := func() bool { d := time.Since(start); return 10*time.Second <= d && d < 10200*time.Millisecond }
		data := func() []byte {
			if isBad() {
				return make([]byte, 900)
			}
			return make([]byte, 1)
		}
		near, other := &lineResolver{rtt: 50 * time.Millisecond, data: data, what: func(int, bool) string {
			if isBad() {
				return "lost"
			}
			return ""
		}}, &lineResolver{rtt: 60 * time.Millisecond, data: data}
		l, r := newStatusLine(t, near, other)
		defer l.Close()
		l.run(11*time.Second, 5*time.Millisecond)
		l.manyConn.mu.Lock()
		n := l.ways[0].tooLarge
		l.manyConn.mu.Unlock()
		if n < manyTooLarge {
			t.Fatalf("only %d large answers were lost", n)
		}
		l.run(time.Minute, 20*time.Millisecond)
		if n := l.log.count("loses all answers"); n > 0 {
			t.Errorf("the log: %q", l.log.text)
		}
		if got := r.of(addrA); slices.Contains(got, "unusable") {
			t.Errorf("it was %q", got)
		}
	})
}

// If the network loses much, some queries without an answer say little about a resolver that has never answered.
func TestResolverStatusBadNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		other, silent := &lineResolver{rtt: 50 * time.Millisecond, what: func(n int, _ bool) string {
			if n%5 > 0 {
				return "lost"
			}
			return ""
		}}, &lineResolver{what: lost}
		l, r := newStatusLine(t, other, silent)
		defer l.Close()
		l.run(45*time.Second, 50*time.Millisecond)
		expectStates(t, r, addrB, "connecting")
		if s := l.statusOf(addrA); s.Answered < 0.15 || s.Answered > 0.3 {
			t.Errorf("the share of answers is %v, expected 0.2", s.Answered)
		}
		l.run(20*time.Minute, 200*time.Millisecond)
		expectStates(t, r, addrB, "connecting, unusable")
	})
}

// In an outage of the network, all of them rest, and none is unusable, however long it takes. The queries of that time do not count.
func TestResolverStatusOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 60 * time.Millisecond}
		l, r := newStatusLine(t, a, b)
		defer l.Close()
		l.run(20*time.Second, 50*time.Millisecond)
		a.set(lost)
		b.set(lost)
		l.run(40*time.Minute, 500*time.Millisecond)
		expectStates(t, r, addrA, "connecting, in use, resting")
		expectStates(t, r, addrB, "connecting, in use, resting")
		if s := l.statusOf(addrA); s.Answered < 0.9 {
			t.Errorf("the share of answers is %v after an outage of the network", s.Answered)
		}
		a.set(nil)
		b.set(nil)
		l.run(3*time.Second, 50*time.Millisecond)
		if s := l.statusOf(addrA); s.Answered < 0.9 {
			t.Errorf("the share of answers is %v soon after an outage of the network", s.Answered)
		}
		for _, addr := range []string{addrA, addrB} {
			if s := l.statusOf(addr); s.State == ResolverResting {
				t.Errorf("%s is still resting: %+v", addr, s)
			}
		}
		l.run(time.Minute, 50*time.Millisecond)
		expectStates(t, r, addrA, "connecting, in use, resting, in use")
		if s := l.statusOf(addrA); !s.SilentSince.IsZero() {
			t.Errorf("it answers again, but: %+v", s)
		}
		expectStates(t, r, addrB, "connecting, in use, resting, in use")
	})
}

// A program does not hear all the time from a resolver that goes back and forth.
// SilentSince stays the same over all rests, until an answer comes.
func TestResolverStatusSilentSince(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 60 * time.Millisecond}
		l, _ := newStatusLine(t, a, b)
		defer l.Close()
		l.run(20*time.Second, 50*time.Millisecond)
		a.set(lost)
		gone := time.Now()
		l.run(20*time.Second, 100*time.Millisecond)
		since := l.statusOf(addrA).SilentSince
		if since.Before(gone) || since.Sub(gone) > time.Second {
			t.Errorf("silent since %v after its last answer", since.Sub(gone))
		}
		tries := a.count(time.Time{})
		for range 60 {
			l.run(2*time.Second, 100*time.Millisecond)
			if s := l.statusOf(addrA); !s.SilentSince.Equal(since) {
				t.Fatalf("silent since %v later", s.SilentSince.Sub(since))
			}
		}
		if n := a.count(time.Time{}) - tries; n < 3 { // each one after a rest
			t.Errorf("only %d tries", n)
		}
		a.set(nil)
		l.run(time.Minute, 100*time.Millisecond)
		if s := l.statusOf(addrA); !s.SilentSince.IsZero() {
			t.Errorf("after an answer: %+v", s)
		}
	})
}

// One that is silent before an outage of all is no worse after it: only the time counts in which others have answered.
func TestResolverStatusSilentBeforeOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 60 * time.Millisecond}
		l, r := newStatusLine(t, a, b)
		defer l.Close()
		l.run(20*time.Second, 50*time.Millisecond)
		a.set(lost)
		l.run(2*time.Minute, 100*time.Millisecond)
		b.set(lost)
		l.run(20*time.Minute, 500*time.Millisecond)
		expectStates(t, r, addrA, "connecting, in use, waiting, resting")
		b.set(nil)
		back := time.Now()
		l.run(3*time.Second, 100*time.Millisecond)
		// A program that replaces one after a minute of silence must not do it because of the outage.
		if s := l.statusOf(addrA); s.SilentSince.Before(back) || s.State != ResolverResting {
			t.Errorf("silent since %v before the end of the outage: %+v", back.Sub(s.SilentSince), s)
		}
		l.run(9*time.Minute, 100*time.Millisecond)
		expectStates(t, r, addrA, "connecting, in use, waiting, resting")
		l.run(2*time.Minute, 100*time.Millisecond)
		expectStates(t, r, addrA, "connecting, in use, waiting, resting, unusable")
		b.set(lost) // another outage is no change for it
		l.run(2*time.Minute, 500*time.Millisecond)
		b.set(nil)
		l.run(2*time.Minute, 100*time.Millisecond)
		expectStates(t, r, addrA, "connecting, in use, waiting, resting, unusable")
	})
}

func TestResolverStatusBackAndForth(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		good, other := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 50 * time.Millisecond, what: func(int, bool) string {
			if int(time.Since(start)/(15*time.Second))%2 == 1 {
				return "lost"
			}
			return ""
		}}
		l, r := newStatusLine(t, good, other)
		defer l.Close()
		l.run(30*time.Minute, 50*time.Millisecond)
		expectStates(t, r, addrA, "connecting, in use")
		if n := len(r.of(addrB)); n < 4 || n > 14 {
			t.Errorf("%d reports in 30 minutes: %v", n, r.of(addrB))
		}
		// It works again after 15 seconds each time. So it must not count as resting for much longer, or a program throws it out.
		r.mu.Lock()
		defer r.mu.Unlock()
		var rests time.Time
		for _, s := range append(r.list, ResolverStatus{Resolver: r.list[1].Resolver, Since: time.Now()}) {
			if s.Resolver.ResolverAddr != addrB {
				continue
			}
			if d := s.Since.Sub(rests); !rests.IsZero() && d > 30*time.Second {
				t.Errorf("it was resting for %v", d)
			}
			rests = time.Time{}
			if s.State == ResolverResting {
				rests = s.Since
			}
		}
	})
}

// The program gets the Resolver back as it was, also one with Open. The order is that of the list, and one that is in it twice is there once.
func TestResolverStatusList(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b, c := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 50 * time.Millisecond}
		l, r := newStatusLine(t, a, b)
		defer func() { l.Close() }()
		l.run(10*time.Second, 50*time.Millisecond)
		since := l.statusOf(addrB).Since
		b2 := b.udp(addrB)
		b2.DialerControl = nil
		conns, _ := l.memory.set([]Resolver{c.resolver(), b2, c.udp(addrC), b2})
		for _, conn := range conns {
			conn.update()
		}
		l.run(10*time.Second, 50*time.Millisecond)
		list := l.memory.status(nil)
		var got []string
		for _, s := range list {
			got = append(got, fmt.Sprintf("%s %v %v", s.Resolver.ResolverAddr, s.Resolver.Open != nil, s.State))
		}
		if expected := []string{" true in use", addrB + " false in use", addrC + " false in use"}; !slices.Equal(got, expected) {
			t.Errorf("the list is %q, expected %q", got, expected)
		}
		if !l.statusOf(addrB).Since.Equal(since) {
			t.Error("the one that is still in the list has begun again")
		}
		expectStates(t, r, addrA, "connecting, in use") // it is out, and nothing more comes
		expectStates(t, r, addrB, "connecting, in use")
		expectStates(t, r, addrC, "connecting, in use")
		expectStates(t, r, "", "connecting, in use")

		// The connection of the program is opened again with the next one of the tunnel, but its state stays.
		l.Close()
		l.openWith(t, c.resolver())
		l.memory.set(l.memory.list) // Open: this is a new one
		l.memory.forget()
		if s := l.memory.status(nil); len(s) != 1 || s[0].State != ResolverConnecting || !s[0].Since.IsZero() {
			t.Errorf("after Reset: %+v", s)
		}
	})
}

// Also with the real tunnel: the states come before there is a session, the function may use the tunnel, and a panic does no harm.
func TestOnResolverState(t *testing.T) {
	silent, other := &lineResolver{what: lost}, &lineResolver{rtt: 20 * time.Millisecond}
	r := new(reports)
	var text bytes.Buffer // slog writes one line at a time, and it is read after Close
	tunnel := &Tunnel{
		Resolvers:        []Resolver{silent.udp(addrA)},
		TunnelServer:     TunnelServer{Addr: dns.Name{[]byte("t"), []byte("example"), []byte("com")}, PubKey: strings.Repeat("01", 32)},
		OnResolverState:  r.add,
		HandshakeTimeout: time.Second,
		Logger:           slog.New(slog.NewTextHandler(&text, nil)),
	}
	r.also = func(s ResolverStatus) {
		if len(tunnel.ResolverStatus()) == 0 {
			t.Error("no status")
		}
		switch {
		case s.Resolver.ResolverAddr == addrA:
			if err := tunnel.SetResolvers([]Resolver{other.udp(addrB)}); err != nil {
				t.Error(err)
			}
		case s.State == ResolverInUse:
			tunnel.Reset()
			r.running.Store(false)
			panic("oops")
		}
	}
	if s := tunnel.ResolverStatus(); s != nil {
		t.Errorf("before the tunnel connects: %+v", s)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := tunnel.Connect(ctx); err == nil {
		t.Error("there is a session without a server")
	}
	eventually(t, "Reset has no effect on the states", func() bool { return len(r.of(addrB)) >= 4 })
	tunnel.Close()
	if got := r.of(addrA); !slices.Equal(got, []string{"connecting"}) {
		t.Errorf("the first one was %q", got)
	}
	got := r.of(addrB)
	for i, state := range got {
		if state != []string{"connecting", "in use"}[i%2] {
			t.Errorf("the second one was %q", got)
			break
		}
	}
	time.Sleep(100 * time.Millisecond)
	n := len(r.of(addrB))
	time.Sleep(300 * time.Millisecond)
	if later := len(r.of(addrB)); later != n {
		t.Errorf("%d calls after Close", later-n)
	}
	if !strings.Contains(text.String(), "panic in OnResolverState: oops") {
		t.Errorf("the panic is not in the log: %s", text.String())
	}

	// Between two calls of Serve, the fields can change. Then, only the new function gets the states.
	tunnel = &Tunnel{TunnelServer: tunnel.TunnelServer, Logger: slog.New(slog.DiscardHandler)}
	defer tunnel.Close()
	first, second := new(reports), new(reports)
	for i, r := range []*reports{first, second} {
		addr := []string{addrA, addrB}[i]
		tunnel.OnResolverState, tunnel.Resolvers = r.add, []Resolver{silent.udp(addr)}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { tunnel.Serve(ctx, ln); close(done) }()
		eventually(t, "a state in Serve", func() bool { return len(r.of(addr)) > 0 })
		cancel()
		<-done
	}
	if list := first.of(addrB); len(list) > 0 {
		t.Errorf("the function of the first Serve also got %q of the second one", list)
	}
}

// If OnResolverState does not return, the states do not fill the memory, but the last one of each resolver is there.
func TestResolverStateQueue(t *testing.T) {
	block, blocked := make(chan struct{}), make(chan struct{}, 1)
	var got []ResolverStatus
	var q stateQueue
	link := &stateSource{onState: func(State, error) {}, onResolverState: func(s ResolverStatus) {
		select {
		case blocked <- struct{}{}:
			<-block
		default:
		}
		got = append(got, s)
	}}
	a, b := new(resolverCondition), new(resolverCondition)
	q.addResolver(link, a, ResolverStatus{})
	<-blocked
	blocked <- struct{}{} // only the first call waits
	for i := range 10 * maxStates {
		q.addResolver(link, a, ResolverStatus{Answered: float64(i)})
		q.addResolver(link, b, ResolverStatus{Answered: -float64(i)})
		q.add(link, StateDisconnected, errors.New("failed"))
	}
	if n := len(q.waiting); n > maxStates+3 {
		t.Errorf("%d states wait", n)
	}
	close(block)
	eventually(t, "the goroutine is still running", func() bool { q.mu.Lock(); defer q.mu.Unlock(); return !q.running })
	if n := len(got); got[n-2].Answered != 10*maxStates-1 || got[n-1].Answered != -(10*maxStates-1) {
		t.Errorf("the last states are %v and %v", got[n-2].Answered, got[n-1].Answered)
	}
	q.close(link)
	n := len(got)
	q.addResolver(link, a, ResolverStatus{})
	if q.running || len(got) != n {
		t.Error("a state after the end")
	}
}

// One whose connection does not open is unusable, too, with the error as the reason. An error while no other one works says nothing.
func TestResolverStatusBroken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		good := &lineResolver{rtt: 50 * time.Millisecond, what: lost}
		oops := errors.New("oops")
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		defer func() { l.Close() }()
		var works atomic.Bool
		l.openWith(t, good.udp(addrA), Resolver{Open: func(context.Context) (net.PacketConn, error) {
			if !works.Load() {
				return nil, oops
			}
			return lineConn{&lineResolver{rtt: 50 * time.Millisecond}, turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 4096, "")}, nil
		}})
		l.run(5*time.Minute, 100*time.Millisecond)
		if s := l.statusOf(""); s.State != ResolverConnecting || !errors.Is(s.Err, oops) || s.SilentSince.IsZero() {
			t.Errorf("while nobody answers: %+v", s)
		}
		good.set(nil)
		for l.statusOf(addrA).State != ResolverInUse {
			l.run(time.Second, 100*time.Millisecond)
		}
		for range 15 {
			if s := l.statusOf(""); s.State != ResolverConnecting {
				t.Fatalf("soon after the other one works: %+v", s)
			}
			l.run(time.Second, 100*time.Millisecond)
		}
		l.run(3*time.Minute, 100*time.Millisecond)
		if s := l.statusOf(""); s.State != ResolverUnusable || !errors.Is(s.Err, oops) {
			t.Errorf("after some minutes: %+v", s)
		}
		good.set(lost) // an outage of all does not make it better
		l.run(3*time.Minute, 100*time.Millisecond)
		if s := l.statusOf(""); s.State != ResolverUnusable {
			t.Errorf("after an outage of the other one: %+v", s)
		}
		good.set(nil)
		l.run(time.Minute, 100*time.Millisecond)
		works.Store(true)
		l.run(3*time.Minute, 100*time.Millisecond)
		if s := l.statusOf(""); s.State != ResolverInUse || s.Err != nil {
			t.Errorf("when it opens: %+v", s)
		}
	})
}

// throws returns which resolvers a program replaces that does what SilentSince is made for.
func throws(states []ResolverStatus) (list []string) {
	if !slices.ContainsFunc(states, func(s ResolverStatus) bool { return s.State == ResolverInUse }) {
		return nil
	}
	for _, s := range states {
		if s.State == ResolverUnusable || s.State == ResolverResting && time.Since(s.SilentSince) >= time.Minute {
			list = append(list, s.Resolver.ResolverAddr)
		}
	}
	return list
}

// openAgain is for a new session of the same tunnel, with this domain and new reports.
func (l *lineTunnel) openAgain(t *testing.T, domain string) *reports {
	t.Helper()
	l.Close()
	r := new(reports)
	name, err := dns.ParseName(domain)
	if err != nil {
		t.Fatal(err)
	}
	l.memory.reportTo(new(stateQueue), &stateSource{onResolverState: r.add, log: l.log}, []dns.Name{name})
	conn, err := openMany(t.Context(), l.memory, name, connectOptions{window: 256, forgedStats: &ForgedStats{log: l.log}, isAnswer: new(answerFilter)}, false)
	if err != nil {
		t.Fatal(err)
	}
	l.manyConn = conn
	go func() {
		var buf [4096]byte
		for {
			if _, _, err := conn.ReadFrom(buf[:]); err != nil {
				return
			}
		}
	}()
	synctest.Wait()
	return r
}

// The state and SilentSince change together. Else a program could replace a resolver at the moment when it works again.
func TestResolverStatusReturn(t *testing.T) {
	for _, pause := range []time.Duration{10 * time.Second, 2 * time.Second, 300 * time.Millisecond} { // the first ones are idle
		synctest.Test(t, func(t *testing.T) {
			a, b := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 60 * time.Millisecond}
			l, _ := newStatusLine(t, a, b)
			defer l.Close()
			l.run(20*time.Second, 50*time.Millisecond)
			b.set(lost)
			l.run(40*time.Second, 100*time.Millisecond)
			b.set(nil)
			back := time.Now()
			for i := range 6000 {
				if i%int(pause/(10*time.Millisecond)) == 0 {
					l.askWith(true, false)
				}
				time.Sleep(10 * time.Millisecond)
				synctest.Wait()
				s := l.statusOf(addrB)
				if isBack := s.LastAnswer.After(back); isBack && s.State == ResolverResting || s.State == ResolverResting && s.SilentSince.IsZero() {
					t.Fatalf("a query every %v, %v after the return: %+v", pause, time.Since(back), s)
				} else if list := throws(l.memory.status(nil)); isBack && len(list) > 0 {
					t.Fatalf("a query every %v, %v after the return: a program replaces %q", pause, time.Since(back), list)
				}
			}
		})
	}
}

// A tunnel with another domain knows nothing about its resolvers. With the same one, it goes on, and only the new function is called.
func TestResolverStatusServeAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 60 * time.Millisecond, what: lost}
		l, first := newStatusLine(t, a, b)
		defer func() { l.Close() }()
		l.run(2*time.Minute, 100*time.Millisecond)
		expectStates(t, first, addrB, "connecting, unusable")

		second := l.openAgain(t, "t.example.com")
		if s := l.statusOf(addrB); s.State != ResolverUnusable {
			t.Errorf("the same domain: %+v", s)
		}
		b.set(nil)
		l.run(15*time.Minute, 100*time.Millisecond)
		expectStates(t, first, addrB, "connecting, unusable")
		expectStates(t, second, addrB, "in use")

		third := l.openAgain(t, "u.example.com")
		for _, addr := range []string{addrA, addrB} {
			if s := l.statusOf(addr); s.State != ResolverConnecting || !s.LastAnswer.IsZero() || s.Answered != 0 || s.RoundTrip != 0 {
				t.Errorf("another domain: %+v", s)
			}
		}
		l.run(time.Minute, 100*time.Millisecond)
		expectStates(t, third, addrB, "connecting, in use")
		if d := third.last(addrB).Domain.String(); d != "u.example.com" {
			t.Errorf("the domain is %s", d)
		}
	})
	// The states are about the domain that was in use, not about a new one in the field.
	tunnel := &Tunnel{TunnelServer: TunnelServer{Addr: dns.Name{[]byte("new")}}}
	tunnel.ownMemory().set([]Resolver{new(lineResolver).udp(addrA)})
	for _, domain := range []string{"new", "old"} { // before the first session, and after one
		if list := tunnel.ResolverStatus(); len(list) != 1 || list[0].Domain.String() != domain {
			t.Errorf("expected the domain %q: %+v", domain, list)
		}
		tunnel.ownMemory().reportTo(new(stateQueue), new(stateSource), []dns.Name{{[]byte("old")}})
	}
}

// failSwitch is for connections from Open: while it is on, they fail, also those that are open.
type failSwitch struct {
	mu    sync.Mutex
	on    bool
	conns []net.PacketConn
}

func (f *failSwitch) set(on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.on = on; on {
		for _, conn := range f.conns {
			conn.Close()
		}
		f.conns = nil
	}
}

// openLine is a tunnel with two resolvers from Open.
func openLine(t *testing.T, a, b *lineResolver) (*lineTunnel, [2]*failSwitch) {
	l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
	switches := [2]*failSwitch{new(failSwitch), new(failSwitch)}
	var list []Resolver
	for i, r := range []*lineResolver{a, b} {
		list = append(list, Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
			f := switches[i]
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.on {
				return nil, errors.New("no route")
			}
			conn, err := r.resolver().Open(ctx)
			f.conns = append(f.conns, conn)
			return conn, err
		}})
	}
	l.openWith(t, list...)
	return l, switches
}

// When the connection to a resolver fails after it has worked, no query can be overdue. It still is silent, and unusable after some time,
// but not if that happens to all of them.
func TestResolverStatusFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, fails := openLine(t, &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 60 * time.Millisecond})
		defer l.Close()
		status := func(i int) ResolverStatus { return l.memory.status(nil)[i] }
		l.run(20*time.Second, 50*time.Millisecond)
		time.Sleep(3 * time.Second) // nothing is under way
		fails[1].set(true)
		failed := time.Now()
		l.run(10*time.Second, 200*time.Millisecond)
		if s := status(1); s.State != ResolverResting || s.Err == nil || s.SilentSince.Before(failed) || s.SilentSince.Sub(failed) > time.Second {
			t.Errorf("10 seconds after it has failed at %v: %+v", failed, s)
		}
		l.run(9*time.Minute, 200*time.Millisecond)
		if s := status(1); s.State != ResolverResting {
			t.Errorf("after 9 minutes: %+v", s)
		}
		l.run(2*time.Minute, 200*time.Millisecond)
		if s := status(1); s.State != ResolverUnusable {
			t.Errorf("after 11 minutes: %+v", s)
		}
		fails[1].set(false)
		l.run(2*time.Minute, 200*time.Millisecond)
		if s := status(1); s.State != ResolverInUse || !s.SilentSince.IsZero() {
			t.Errorf("when it works again: %+v", s)
		}

		time.Sleep(3 * time.Second) // nothing is under way again
		fails[0].set(true)
		fails[1].set(true)
		synctest.Wait()
		l.run(20*time.Minute, 500*time.Millisecond)
		fails[0].set(false) // the other one follows later
		for status(0).State != ResolverInUse {
			l.run(100*time.Millisecond, 50*time.Millisecond)
		}
		l.run(20*time.Second, 200*time.Millisecond)
		if s := status(1); s.State != ResolverResting || time.Since(s.SilentSince) > 30*time.Second {
			t.Errorf("20 seconds after an outage of both: silent for %v, %+v", time.Since(s.SilentSince), s)
		}
	})
}

// Open can hang without an error. Then, no query is overdue either.
func TestResolverStatusHangs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		good := &lineResolver{rtt: 50 * time.Millisecond}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		l.openWith(t, good.udp(addrA), Resolver{Open: func(ctx context.Context) (net.PacketConn, error) { <-ctx.Done(); return nil, ctx.Err() }})
		defer l.Close()
		l.run(20*time.Second, 200*time.Millisecond)
		if s := l.statusOf(""); s.State != ResolverConnecting || !errors.Is(s.Err, ErrNoAnswer) {
			t.Errorf("after 20 seconds: %+v", s)
		}
		l.run(20*time.Second, 200*time.Millisecond)
		if s := l.statusOf(""); s.State != ResolverUnusable || !errors.Is(s.Err, ErrNoAnswer) {
			t.Errorf("after 40 seconds: %+v", s)
		}
	})
}

// A new session knows nothing about a resolver with Open. But its state goes on, also when an outage has ended the last session.
func TestResolverStatusOpenAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 60 * time.Millisecond}
		l, _ := openLine(t, a, b)
		defer func() { l.Close() }()
		status := func(i int) ResolverStatus { return l.memory.status(nil)[i] }
		l.openAgain(t, "t.example.com")
		l.run(20*time.Second, 50*time.Millisecond)
		l.openAgain(t, "t.example.com")
		if s := status(0); s.State != ResolverInUse {
			t.Errorf("a new session: %+v", s)
		}
		l.run(20*time.Second, 50*time.Millisecond)
		a.set(lost)
		b.set(lost)
		l.run(15*time.Second, 200*time.Millisecond)
		since := status(0).SilentSince
		for range 4 {
			l.openAgain(t, "t.example.com")
			l.run(300*time.Millisecond, 200*time.Millisecond)
			if s := status(0); s.State != ResolverResting {
				t.Fatalf("a new session has just begun in the outage: %+v", s)
			}
			l.run(20*time.Second, 200*time.Millisecond)
			if s := status(0); s.State != ResolverResting || !s.SilentSince.Equal(since) {
				t.Fatalf("silent since %v, a new session in the outage: %+v", since, s)
			}
		}
		b.set(nil)
		back := time.Now()
		l.run(10*time.Second, 200*time.Millisecond)
		if s := status(0); s.State != ResolverResting || s.SilentSince.Before(back) {
			t.Errorf("the other one is back since %v: %+v", back, s)
		}
		l.run(11*time.Minute, 200*time.Millisecond)
		if s := status(0); s.State != ResolverUnusable {
			t.Errorf("silent for 11 minutes: %+v", s)
		}
	})
	synctest.Test(t, func(t *testing.T) { // the same for one that has never answered
		l, _ := openLine(t, &lineResolver{what: lost}, &lineResolver{rtt: 60 * time.Millisecond})
		defer func() { l.Close() }()
		l.openAgain(t, "t.example.com")
		l.run(time.Minute, 100*time.Millisecond)
		l.openAgain(t, "t.example.com")
		for range 100 {
			if s := l.memory.status(nil)[0]; s.State != ResolverUnusable {
				t.Fatalf("a new session: %+v", s)
			}
			l.run(100*time.Millisecond, 50*time.Millisecond)
		}
	})
}

// A new one has 30 seconds in which others work. An outage of all is not part of that.
func TestResolverStatusNewBeforeOutage(t *testing.T) {
	for _, outage := range []time.Duration{40 * time.Second, 5 * time.Minute} {
		synctest.Test(t, func(t *testing.T) {
			a, b := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 60 * time.Millisecond, what: lost}
			l, r := newStatusLine(t, a, b)
			defer l.Close()
			l.run(5*time.Second, 50*time.Millisecond)
			a.set(lost)
			l.run(outage, 200*time.Millisecond)
			a.set(nil)
			b.set(nil)
			l.run(time.Minute, 50*time.Millisecond)
			expectStates(t, r, addrB, "connecting, in use")
		})
	}
}

// Also a short time in which nobody works does not count for a new one, and not for one whose connection fails.
func TestResolverStatusNewWhileNobodyWorks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		good := &lineResolver{rtt: 50 * time.Millisecond, what: lost}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		l.openWith(t, good.udp(addrA), (&lineResolver{what: lost}).udp(addrB), Resolver{Open: func(context.Context) (net.PacketConn, error) { return nil, errors.New("oops") }})
		defer l.Close()
		l.run(25*time.Second, 100*time.Millisecond)
		good.set(nil)
		for l.statusOf(addrA).State != ResolverInUse {
			l.run(100*time.Millisecond, 50*time.Millisecond)
		}
		l.run(20*time.Second, 100*time.Millisecond)
		for _, s := range l.memory.status(nil)[1:] {
			if s.State != ResolverConnecting {
				t.Errorf("the first one works for 20 seconds: %+v", s)
			}
		}
		l.run(20*time.Second, 100*time.Millisecond)
		for _, s := range l.memory.status(nil)[1:] {
			if s.State != ResolverUnusable {
				t.Errorf("the first one works for 40 seconds: %+v", s)
			}
		}
	})
}

// The reasons of one that is in use, or that asks for a pause.
func TestResolverStatusReasons(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &lineResolver{rtt: 50 * time.Millisecond, what: func(n int, _ bool) string {
			if n%4 == 0 {
				return "refused"
			}
			return ""
		}}, &lineResolver{rtt: 55 * time.Millisecond}
		l, _ := newStatusLine(t, a, b)
		defer l.Close()
		l.run(time.Minute, 20*time.Millisecond)
		if s := l.statusOf(addrA); s.State != ResolverInUse && s.State != ResolverWaiting || !errors.Is(s.Err, ErrResolverRefused) {
			t.Errorf("one that refuses every fourth query: %+v", s)
		}
		l.manyConn.mu.Lock()
		l.ways[1].maxRate, l.ways[1].limited.until = 100, time.Now().Add(time.Minute)
		l.manyConn.mu.Unlock()
		l.run(5*time.Second, 20*time.Millisecond)
		if s := l.statusOf(addrB); s.State != ResolverInUse || !errors.Is(s.Err, ErrRateLimit) {
			t.Errorf("one that was silent after too many queries: %+v", s)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		limit := new(dohLimit) // as if this one had opened a DoH resolver, see openedResolvers
		paused := &lineResolver{rtt: 50 * time.Millisecond}
		l := &lineTunnel{memory: new(resolverMemory), log: new(lines), answers: make(map[string]int)}
		l.openWith(t, (&lineResolver{rtt: 60 * time.Millisecond}).udp(addrA), Resolver{Open: func(ctx context.Context) (net.PacketConn, error) {
			ctx.Value(connectOptionsKey{}).(connectOptions).opened.limits = map[*dohLimit]bool{limit: true}
			return paused.resolver().Open(ctx)
		}})
		defer l.Close()
		l.run(20*time.Second, 50*time.Millisecond)
		begin := time.Now()
		limit.lock.Lock()
		limit.notBefore, limit.asked = begin.Add(90*time.Second), true
		limit.lock.Unlock()
		l.run(80*time.Second, 50*time.Millisecond)
		if s := l.statusOf(""); s.State != ResolverResting || !errors.Is(s.Err, ErrResolverRefused) || s.SilentSince.Before(begin) || s.SilentSince.Sub(begin) > time.Second {
			t.Errorf("one that has asked for a pause at %v: %+v", begin, s)
		}
		l.run(20*time.Second, 50*time.Millisecond)
		if s := l.statusOf(""); s.State != ResolverInUse || s.Err != nil || !s.SilentSince.IsZero() {
			t.Errorf("after the pause: %+v", s)
		}
	})
}

// In an idle tunnel, the server holds every query until it has something to say. That is not the round trip of the resolver.
func TestResolverStatusIdleRoundTrip(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		held := func(int, bool) string { return "late" } // 800 ms
		l, _ := newStatusLine(t, &lineResolver{rtt: 50 * time.Millisecond, what: held}, &lineResolver{rtt: 50 * time.Millisecond, what: held})
		defer l.Close()
		for range 60 {
			l.askWith(true, false)
			time.Sleep(10 * time.Second)
		}
		for _, s := range l.memory.status(nil) {
			if s.LastAnswer.IsZero() || s.RoundTrip != 0 || s.SlowRoundTrip != 0 {
				t.Errorf("%+v", s)
			}
		}
	})
}

// One that SetResolvers has taken out does not get another state, also before the session has the new list.
func TestResolverStatusTakenOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &lineResolver{rtt: 50 * time.Millisecond}, &lineResolver{rtt: 60 * time.Millisecond}
		l, r := newStatusLine(t, a, b)
		defer l.Close()
		l.run(20*time.Second, 50*time.Millisecond)
		l.memory.set([]Resolver{b.udp(addrB)})
		a.set(lost)
		l.run(30*time.Second, 50*time.Millisecond)
		expectStates(t, r, addrA, "connecting, in use")
	})
}

// One can rest although it has answered in the meantime, because of a pause for example. Then it is silent since that answer.
func TestResolverConditionAnswered(t *testing.T) {
	now := time.Now()
	c := &resolverCondition{state: ResolverResting, since: now, answered: now.Add(time.Minute)}
	if since := c.silentAfter(time.Time{}); !since.Equal(c.answered) {
		t.Errorf("silent since %v", since.Sub(now))
	}
	if since := c.silentAfter(now.Add(time.Hour)); !since.Equal(now.Add(time.Hour)) {
		t.Errorf("after an outage, silent since %v", since.Sub(now))
	}
}

// The numbers go on after more queries than 32 bits can count, and the times are sorted.
func TestResolverConditionNumbers(t *testing.T) {
	c := new(resolverCondition)
	c.counted, c.timed = math.MaxInt32-1, math.MaxInt32-1
	for i := range 200 {
		c.answer(0, time.Now(), time.Duration(200-i)*time.Millisecond)
	}
	if s := c.status(time.Time{}); s.Answered != 1 || s.RoundTrip != 65*time.Millisecond || s.SlowRoundTrip != 116*time.Millisecond {
		t.Errorf("%v answered, %v and %v", s.Answered, s.RoundTrip, s.SlowRoundTrip)
	}
}
