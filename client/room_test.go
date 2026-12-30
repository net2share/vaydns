package client

import (
	"net"
	"net/http"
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

// At most one message waits in a transport that cannot send, so that data does not wait behind polls.
func TestTransportHoldsBack(t *testing.T) {
	const messages = 20
	var open atomic.Bool // whether the resolver answers
	var queries atomic.Int32

	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	go func() {
		for {
			p := make([]byte, 4096)
			n, addr, err := udp.ReadFrom(p)
			if err != nil {
				return
			}
			queries.Add(1)
			if open.Load() {
				udp.WriteTo(txtAnswer(p[:n]), addr)
			}
		}
	}()
	release := make(chan struct{})
	releaseAll := sync.OnceFunc(func() { close(release) })
	doh := newDoHServer(t, "http", func(w http.ResponseWriter, r *http.Request) {
		queries.Add(1)
		<-release
		answer(w)
	})
	t.Cleanup(releaseAll) // before the server ends, also if the test fails

	for name, test := range map[string]func() (transport net.PacketConn, addr net.Addr, queue <-chan []byte, answer func()){
		"UDP": func() (net.PacketConn, net.Addr, <-chan []byte, func()) {
			c, _, err := NewUDPPacketConn(udp.LocalAddr(), nil, 1, 2*time.Second, true, 100, turbotunnel.QueueOverflowDrop)
			if err != nil {
				t.Fatal(err)
			}
			return c, udp.LocalAddr(), c.OutgoingQueue(udp.LocalAddr()), func() { open.Store(true) }
		},
		"DoH": func() (net.PacketConn, net.Addr, <-chan []byte, func()) {
			c, err := NewHTTPPacketConn(http.DefaultTransport, doh.URL, 1, 100, turbotunnel.QueueOverflowDrop)
			if err != nil {
				t.Fatal(err)
			}
			return c, turbotunnel.DummyAddr{}, c.OutgoingQueue(turbotunnel.DummyAddr{}), releaseAll
		},
	} {
		t.Run(name, func(t *testing.T) {
			queries.Store(0)
			transport, addr, queue, answer := test()
			defer transport.Close()
			domain, err := dns.ParseName("t.example.com")
			if err != nil {
				t.Fatal(err)
			}
			conn := NewDNSPacketConn(transport, addr, domain, nil, 101, 0, (&TunnelServer{ClientIDSize: 4}).wireConfig(domain), &ForgedStats{}, dns.RRTypeTXT, 100, turbotunnel.QueueOverflowDrop)
			defer conn.Close()
			for range messages {
				conn.WriteTo([]byte(strings.Repeat("x", 20)), addr)
			}
			eventually(t, "no message waits", func() bool { return queries.Load() > 0 && len(queue) >= 1 })
			// Without holding back, the others would follow within 20 ms.
			var most []int
			for range 20 {
				time.Sleep(5 * time.Millisecond)
				most = append(most, len(queue))
			}
			if n := slices.Max(most); n > 1 {
				t.Errorf("%d messages wait in the transport", n)
			}
			answer()
			eventually(t, "some messages were never sent", func() bool { return queries.Load() >= messages })
		})
	}
}

// The workers must go on when nobody waits for room.
func TestNoteTakenDoesNotBlock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		taken := make(chan struct{}, 1)
		var returned atomic.Bool
		go func() {
			noteTaken(taken)
			noteTaken(taken)
			returned.Store(true)
		}()
		synctest.Wait()
		if !returned.Load() {
			t.Error("noteTaken blocks")
			<-taken // so that the goroutine ends
		}
	})
}

func TestWaitUntilTaken(t *testing.T) {
	var queue chan []byte
	var taken, closed, replaced, done chan struct{}
	take := func() {
		<-queue
		noteTaken(taken)
	}
	for _, test := range []struct {
		name     string
		messages int // in the queue
		event    func()
		expected bool // whether it returns after event
	}{
		{"the last one is taken", 1, take, true},
		{"another one waits", 2, take, false},
		{"both are taken", 2, func() { take(); take() }, true},
		{"the session ends", 1, func() { close(closed) }, true},
		{"another transport", 1, func() { close(replaced) }, true},
		{"the transport is closed", 1, func() { close(done) }, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				queue, taken = make(chan []byte, 2), make(chan struct{}, 1)
				closed, replaced, done = make(chan struct{}), make(chan struct{}), make(chan struct{})
				for range test.messages {
					queue <- nil
				}
				var returned atomic.Bool
				go func() {
					waitUntilTaken(queue, taken, closed, replaced, done)
					returned.Store(true)
				}()
				synctest.Wait()
				if returned.Load() {
					t.Fatal("does not wait")
				}
				test.event()
				synctest.Wait()
				if returned.Load() != test.expected {
					t.Errorf("returned: %v, expected %v", returned.Load(), test.expected)
				}
				for len(queue) > 0 { // so that the goroutine ends
					take()
				}
			})
		})
	}
}
