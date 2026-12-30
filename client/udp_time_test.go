package client

import (
	"context"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

// fakeSocket answers every query after delay, and counts as one port. With forged, the
// answers are NXDOMAIN.
type fakeSocket struct {
	net.PacketConn // not used
	delay          time.Duration
	forged         bool
	queries        atomic.Int32
	answers        chan []byte
	closed         chan struct{}
	close          sync.Once
	expired        chan struct{} // closed at the read deadline
}

func (s *fakeSocket) WriteTo(p []byte, _ net.Addr) (int, error) {
	s.queries.Add(1)
	answer := txtAnswer(p)
	if s.forged {
		answer[3] = dns.RcodeNameError
	}
	time.AfterFunc(s.delay, func() { s.answers <- answer })
	return len(p), nil
}

func (s *fakeSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case answer := <-s.answers:
		return copy(p, answer), nil, nil
	case <-s.expired:
		return 0, nil, os.ErrDeadlineExceeded
	case <-s.closed:
		return 0, nil, net.ErrClosed
	}
}

func (s *fakeSocket) SetReadDeadline(t time.Time) error {
	time.AfterFunc(time.Until(t), func() { close(s.expired) })
	return nil
}

func (s *fakeSocket) Close() error {
	s.close.Do(func() { close(s.closed) })
	return nil
}

// Up to timedQueries, a worker also leaves a port after keptTime, idle or not. With a larger number, only the number counts.
func TestPortTime(t *testing.T) {
	for _, test := range []struct {
		perSocket int
		ports     []int // of each query
		open      int32 // sockets when the worker has had nothing to send for long
	}{
		{DefaultUDPQueriesPerSocket, []int{1, 1, 1, 1, 2, 3, 3, 3, 3, 3, 4, 4}, 0},
		{timedQueries, []int{1, 1, 1, 1, 2, 3, 3, 3, 3, 3, 3, 3}, 0},
		{timedQueries + 1, []int{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2}, 1},
		{keepSocket, []int{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1}, 1},
	} {
		synctest.Test(t, func(t *testing.T) {
			var mu sync.Mutex
			var opened []*fakeSocket
			open := func(context.Context) (net.PacketConn, error) {
				mu.Lock()
				defer mu.Unlock()
				s := &fakeSocket{delay: 50 * time.Millisecond, answers: make(chan []byte, 10), closed: make(chan struct{}), expired: make(chan struct{})}
				opened = append(opened, s)
				return s, nil
			}
			c := newUDPPacketConn(context.Background(), turbotunnel.DummyAddr{}, open, false, 1, 500*time.Millisecond, true, connectOptions{queueSize: 100})
			defer c.Close()
			c.perSocket = test.perSocket
			var ports []int
			// Four queries within keptTime, then one that finds the port too old although the
			// worker never waited for long, and after a pause some more.
			for id, at := range []int{0, 400, 800, 1200, 1700, 4000, 4100, 4200, 4300, 4400, 4500, 4600} {
				time.Sleep(time.Until(time.Unix(946684800, 0).Add(time.Duration(at) * time.Millisecond)))
				c.WriteTo(testQuery(t, uint16(id), dns.RRTypeTXT), turbotunnel.DummyAddr{})
				time.Sleep(60 * time.Millisecond)
				mu.Lock()
				ports = append(ports, len(opened))
				mu.Unlock()
			}
			if !slices.Equal(ports, test.ports) {
				t.Errorf("%d per socket: ports %v, expected %v", test.perSocket, ports, test.ports)
			}
			time.Sleep(time.Minute)
			if n := c.sockets.Load(); n != test.open {
				t.Errorf("%d per socket: %d sockets are open while idle, expected %d", test.perSocket, n, test.open)
			}
		})
	}
}

// A worker that always has something to send leaves a port in time as well.
func TestPortTimeBusy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		var opened []*fakeSocket
		open := func(context.Context) (net.PacketConn, error) {
			mu.Lock()
			defer mu.Unlock()
			s := &fakeSocket{delay: 400 * time.Millisecond, answers: make(chan []byte, 10), closed: make(chan struct{}), expired: make(chan struct{})}
			opened = append(opened, s)
			return s, nil
		}
		c := newUDPPacketConn(context.Background(), turbotunnel.DummyAddr{}, open, false, 1, 500*time.Millisecond, true, connectOptions{queueSize: 100})
		defer c.Close()
		c.perSocket = DefaultUDPQueriesPerSocket
		for id := range uint16(40) {
			c.WriteTo(testQuery(t, id, dns.RRTypeTXT), turbotunnel.DummyAddr{})
		}
		time.Sleep(time.Minute)
		var queries []int
		mu.Lock()
		defer mu.Unlock()
		for _, s := range opened {
			queries = append(queries, int(s.queries.Load()))
		}
		// The fourth query of a port ends after 1.6 s.
		if expected := slices.Repeat([]int{4}, 10); !slices.Equal(queries, expected) {
			t.Errorf("queries per port: %v, expected %v", queries, expected)
		}
	})
}

// A forged answer that comes after the worker has stopped waiting does not use up one of
// the times that a worker may go on early.
func TestKeptSocketLateForged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		open := func(context.Context) (net.PacketConn, error) {
			return &fakeSocket{delay: time.Second, forged: true, answers: make(chan []byte, 10), closed: make(chan struct{}), expired: make(chan struct{})}, nil
		}
		c := newUDPPacketConn(context.Background(), turbotunnel.DummyAddr{}, open, false, 1, 500*time.Millisecond, true, connectOptions{queueSize: 100})
		defer c.Close()
		c.perSocket = DefaultUDPQueriesPerSocket
		c.WriteTo(testQuery(t, 1, dns.RRTypeTXT), turbotunnel.DummyAddr{})
		time.Sleep(time.Minute)
		if n := c.credit.Load(); n != c.maxCredit() {
			t.Errorf("credit %d, expected %d", n, c.maxCredit())
		}
	})
}

// silentSocket is a socket to which nothing answers.
type silentSocket struct {
	net.PacketConn // not used
	query          func()
	deadline       atomic.Pointer[time.Time]
	closed         chan struct{}
	close          sync.Once
}

func (s *silentSocket) WriteTo(p []byte, _ net.Addr) (int, error) {
	s.query()
	return len(p), nil
}

func (s *silentSocket) ReadFrom([]byte) (int, net.Addr, error) {
	select {
	case <-time.After(time.Until(*s.deadline.Load())):
		return 0, nil, os.ErrDeadlineExceeded
	case <-s.closed:
		return 0, nil, net.ErrClosed
	}
}

func (s *silentSocket) SetReadDeadline(t time.Time) error {
	s.deadline.Store(&t)
	return nil
}

func (s *silentSocket) Close() error {
	s.close.Do(func() { close(s.closed) })
	return nil
}

// In an outage, all workers fail at the same moment. They must not send together from then on: the outage could end in a pause of
// seconds, and the server ends sessions of which it hears nothing. Nor may there be more queries than with equal pauses.
func TestWorkersInOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			workers   = 100
			timeout   = 500 * time.Millisecond
			begin     = 15 * time.Second // the pauses have their full length
			end       = 75 * time.Second
			fullPause = 5 * time.Second
		)
		var lock sync.Mutex
		var queries int
		var longest time.Duration
		start, last := time.Now(), time.Now()
		query := func() {
			lock.Lock()
			defer lock.Unlock()
			if time.Since(start) > begin {
				queries++
				longest = max(longest, time.Since(last))
			}
			last = time.Now()
		}
		open := func(context.Context) (net.PacketConn, error) {
			return &silentSocket{query: query, closed: make(chan struct{})}, nil
		}
		c := newUDPPacketConn(context.Background(), turbotunnel.DummyAddr{}, open, false, workers, timeout, true, connectOptions{queueSize: 2 * workers})
		for time.Since(start) < end {
			for range workers {
				c.WriteTo(testQuery(t, 1, dns.RRTypeTXT), turbotunnel.DummyAddr{})
			}
			time.Sleep(50 * time.Millisecond)
		}
		c.Close()
		time.Sleep(time.Minute) // for the sockets
		lock.Lock()
		defer lock.Unlock()
		if longest > 2*time.Second {
			t.Errorf("no query for %v", longest)
		}
		if most := int(workers * (end - begin) / (timeout + fullPause)); queries > most*11/10 || queries < most*9/10 {
			t.Errorf("%d queries, expected about %d", queries, most)
		}
	})
}
