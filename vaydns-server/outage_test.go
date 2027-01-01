package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
	"github.com/xtaci/kcp-go/v5"
)

// segmentAt is kcpSegment with a time of KCP, and with room for more in the window.
func segmentAt(conv uint32, cmd byte, ts, sn, una uint32, size int) []byte {
	p := kcpSegment(conv, cmd, sn, una, size)
	binary.LittleEndian.PutUint16(p[6:], 32)
	binary.LittleEndian.PutUint32(p[8:], ts)
	return p
}

// KCP does not measure the round trip with what it has sent before the end of the client's last
// outage. Nothing else changes for it.
func TestSkipOutage(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	const conv, push, ack = 1, kcp.IKCP_CMD_PUSH, kcp.IKCP_CMD_ACK
	start := time.Unix(1e9, 0)
	for _, test := range []struct {
		name      string
		questions []time.Duration // when they come
		after     time.Duration   // when the acknowledgement comes, from the last question on
		skips     bool            // whether KCP does not measure with something old
	}{
		{"no question", nil, 0, false},
		{"first question", []time.Duration{0}, 0, false},
		{"no silence", []time.Duration{0, clientOutage, 2 * clientOutage}, 0, false},
		{"silence", []time.Duration{0, clientOutage + 1}, 0, true},
		{"arrives later", []time.Duration{0, clientOutage + 1, 2 * clientOutage, 3 * clientOutage}, clientOutage, true},
		{"silence long ago", []time.Duration{0, clientOutage + 1}, oldTime + 1, false},
	} {
		var last time.Duration
		if n := len(test.questions); n > 0 {
			last = test.questions[n-1]
		}
		newPaths := func() *clientPaths {
			paths := newClientPaths(nil)
			for _, at := range test.questions {
				paths.query(id, 100, start.Add(at))
			}
			return paths
		}
		type sample struct {
			what string
			p    []byte
			skip bool
		}
		samples := func(end uint32) []sample {
			return []sample{
				{"old one", segmentAt(conv, ack, end-20000, 7, 5, 0), true},
				{"old one behind data", append(segmentAt(conv, push, end-20000, 9, 5, 50), segmentAt(conv, ack, end-20000, 7, 5, 0)...), true},
				{"old one behind a new one", append(segmentAt(conv, ack, end+5, 8, 5, 0), segmentAt(conv, ack, end-20000, 7, 5, 0)...), true},
				{"new one", segmentAt(conv, ack, end+5, 7, 5, 0), false},
				{"new one behind an old one", append(segmentAt(conv, ack, end-20000, 8, 5, 0), segmentAt(conv, ack, end+5, 7, 5, 0)...), false},
				{"only data", segmentAt(conv, push, end-20000, 9, 5, 50), false},
				{"bytes behind the packet", append(segmentAt(conv, ack, end-20000, 7, 5, 0), 0), false},
			}
		}
		for i := range samples(0) {
			paths := newPaths()
			packet := samples(kcpClock.Check())[i] // the end of the silence, or a little later
			given := bytes.Clone(packet.p)
			got := paths.skipOutage(id, given[:len(given):len(given)], start.Add(last+test.after))
			if !bytes.Equal(given, packet.p) || !bytes.HasPrefix(got, packet.p) {
				t.Fatalf("%s, %s: the packet has changed", test.name, packet.what)
			}
			if skips := len(got) > len(given); skips != (test.skips && packet.skip) {
				t.Errorf("%s, %s: skips is %v", test.name, packet.what, skips)
			}
			for n := range len(given) { // nothing that is cut off does any harm
				newPaths().skipOutage(id, given[:n:n], start.Add(last+test.after))
			}
		}
	}

	// The real KCP takes the packet as it should: an old acknowledgement counts for its segment and
	// for no other one, but not for the time after which KCP repeats a new one.
	var sent []uint32 // when it has sent the last segment
	k := kcp.NewKCP(conv, func(p []byte, n int) {
		for seg := p[:n]; len(seg) > 0; seg = seg[kcp.IKCP_OVERHEAD+int(binary.LittleEndian.Uint32(seg[20:])):] {
			if binary.LittleEndian.Uint32(seg[12:]) == 3 {
				sent = append(sent, binary.LittleEndian.Uint32(seg[8:]))
			}
		}
	})
	k.NoDelay(0, 10, 0, 1)
	for range 3 {
		k.Send([]byte("x"))
	}
	k.Update()
	begun := kcpClock.Check()
	paths := newClientPaths(nil)
	paths.query(id, 100, start)
	time.Sleep(400 * time.Millisecond)
	now := start.Add(2 * clientOutage)
	paths.query(id, 100, now)
	k.Input(paths.skipOutage(id, segmentAt(conv, ack, begun, 1, 0, 0), now), kcp.IKCP_PACKET_REGULAR, false)
	k.Input(paths.skipOutage(id, segmentAt(conv, ack, begun, 0, 1, 0), now), kcp.IKCP_PACKET_REGULAR, false)
	if n := k.WaitSnd(); n != 2 { // segment 1 counts until una is behind it
		t.Errorf("KCP waits for %d segments, expected 2", n)
	}
	k.Send([]byte("y"))
	for range 200 {
		k.Update()
		if len(sent) == 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(sent) < 2 || sent[1]-sent[0] > 400 {
		t.Errorf("KCP has sent a new segment at %v, expected about 200 ms between", sent)
	}
}

// If only the answers get lost, questions come all the time, but nothing that waits for an acknowledgement gets one. It says nothing when
// there is no acknowledgement because nothing waits, as in an upload.
func TestSkipOutageOfAnswers(t *testing.T) {
	const id = turbotunnel.ClientID("ab")
	paths, now := newClientPaths(nil), time.Unix(1e9, 0)
	send := func(sn uint32) {
		p := segmentAt(1, kcp.IKCP_CMD_PUSH, 0, sn, 0, 50)
		paths.sent(id, append(binary.BigEndian.AppendUint16(nil, uint16(len(p))), p...), now)
	}
	pass := func(d time.Duration) {
		for ; d > 0; d -= time.Second {
			now = now.Add(time.Second)
			paths.query(id, 100, now)
		}
	}
	// expect gives KCP the acknowledgement of a segment that has left long ago.
	old := kcpClock.Check() - 20000
	expect := func(what string, sn uint32, skips bool) {
		t.Helper()
		p := segmentAt(1, kcp.IKCP_CMD_ACK, old+sn, sn, sn+1, 0)
		paths.received(id, p, now)
		if got := len(paths.skipOutage(id, p[:len(p):len(p)], now)) > len(p); got != skips {
			t.Errorf("%s: skips is %v", what, got)
		}
	}
	for sn := range uint32(4) {
		send(sn)
	}
	for sn := range uint32(4) { // the path is slow, but some acknowledgement always comes
		pass(4 * time.Second)
		expect("slow path", sn, false)
	}
	pass(time.Minute)
	send(4)
	pass(time.Second)
	expect("after an upload", 4, false)
	send(5)
	pass(4 * time.Second)
	send(6)
	pass(4 * time.Second)
	expect("the answers got lost", 5, true)
	pass(time.Second)
	expect("arrives later", 6, true)

	paths = newClientPaths(nil)
	send(0)
	send(1)
	pass(time.Second)
	expect("before an outage", 0, false)
	pass(4 * time.Second)
	expect("the resolver repeats an old query", 0, true)
	pass(4 * time.Second)
	expect("the first new one after the outage", 1, true)
	paths.get(id, func(path *clientPath) {
		if path.back != now {
			t.Errorf("the outage ends %v too early", now.Sub(path.back))
		}
	})

	paths, old = newClientPaths(nil), kcpClock.Check()-10
	send(0)
	send(1)
	expect("a moment ago", 1, false)
	expect("an earlier one, over a slower way", 0, false)
}

// After an outage during a download, KCP in the server still repeats what gets lost as soon as before, and does not wait for as long as
// the outage was. The resolver goes on asking meanwhile, which is no sign of the client.
func TestRepeatTimeAfterOutage(t *testing.T) {
	t.Parallel()
	const outage = clientOutage + 2*time.Second
	upstream, upstreamAddr := listenUpstream(t)
	go func() {
		if c, err := upstream.Accept(); err == nil {
			defer c.Close()
			c.Write(make([]byte, 20_000_000))
			io.Copy(io.Discard, c)
		}
	}()
	privkey, err := noise.GeneratePrivkey()
	if err != nil {
		t.Fatal(err)
	}
	domain, err := dns.ParseName("t.example.com") // that of newClient
	if err != nil {
		t.Fatal(err)
	}
	dnsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	table := make(chan *sessionTable, 1)
	goRun(t, dnsConn, func() {
		run(privkey, oneDomain(domain), upstreamAddr, dnsConn, nil, nil, 10*time.Second, 2*time.Second, 512, 256, "", turbotunnel.WireConfig{}, func(s *sessionTable) { table <- s })
	})
	sessions := <-table
	var isOutage atomic.Bool
	var last atomic.Pointer[[]byte] // the last query before the outage
	fromClient := func(p []byte) []byte {
		if isOutage.Load() {
			return nil
		}
		query := bytes.Clone(p)
		last.Store(&query)
		return p
	}
	fromServer := func(p []byte) []byte {
		if isOutage.Load() {
			return nil
		}
		return p
	}
	server := dnsConn.LocalAddr().String()
	tunnel := newClient(t, newRelayBothWays(t, func() string { return server }, fromClient, fromServer), hex.EncodeToString(noise.PubkeyFromPrivkey(privkey)))
	defer tunnel.Close()
	conn := mustDial(t, tunnel)
	conn.SetDeadline(time.Now().Add(time.Minute))
	conn.Write([]byte("x"))
	read := func(n int) {
		t.Helper()
		if _, err := io.ReadFull(conn, make([]byte, n)); err != nil {
			t.Fatal(err)
		}
	}
	read(200_000)
	var session *kcp.UDPSession
	sessions.mu.Lock()
	for _, session = range sessions.established {
	}
	sessions.mu.Unlock()
	resolver, err := net.Dial("udp", server)
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	isOutage.Store(true)
	for start := time.Now(); time.Since(start) < outage; time.Sleep(200 * time.Millisecond) {
		resolver.Write(*last.Load())
	}
	isOutage.Store(false)
	var highest uint32
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			highest = max(highest, session.GetRTO())
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	read(1_000_000)
	close(stop)
	<-done
	t.Logf("after the outage, KCP repeats after at most %d ms", highest)
	if highest > uint32(outage.Milliseconds())/2 {
		t.Error("KCP takes the outage for the round trip")
	}
}
