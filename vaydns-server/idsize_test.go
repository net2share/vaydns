package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/smux"
	"github.com/net2share/vaydns/noise"
	"github.com/net2share/vaydns/turbotunnel"
)

// dataPayload is the payload of a query with a KCP packet, as clients send it.
func dataPayload(id string, packet []byte) []byte {
	return append(append([]byte(id), byte(len(packet))), packet...)
}

// kcpPackets returns packets that two KCP conversations send, with at most mtu bytes each.
func kcpPackets(rng *rand.Rand, mtu int) (packets [][]byte) {
	var toA, toB [][]byte
	conv := rng.Uint32()
	a := kcp.NewKCP(conv, func(p []byte, n int) { toB = append(toB, bytes.Clone(p[:n])) })
	b := kcp.NewKCP(conv, func(p []byte, n int) { toA = append(toA, bytes.Clone(p[:n])) })
	for _, k := range []*kcp.KCP{a, b} {
		if k.SetMtu(mtu) != 0 {
			panic(mtu)
		}
		k.NoDelay(0, 0, 0, 1)
		k.WndSize(256, 256)
	}
	buf := make([]byte, 2000)
	for range 20 {
		rng.Read(buf)
		a.Send(buf[:1+rng.Intn(1500)])
		b.Send(buf[:1+rng.Intn(300)])
		a.Update()
		b.Update()
		packets = append(append(packets, toA...), toB...)
		for _, p := range toA {
			a.Input(p, kcp.IKCP_PACKET_REGULAR, false)
		}
		for _, p := range toB {
			b.Input(p, kcp.IKCP_PACKET_REGULAR, false)
		}
		toA, toB = nil, nil
		for a.Recv(buf) > 0 {
		}
		for b.Recv(buf) > 0 {
		}
	}
	return packets
}

// The server finds the size of random ClientIDs with everything that clients send.
func TestIDSizeOf(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	id := make([]byte, turbotunnel.DefaultClientIDSize)
	n := 0
	for mtu := 25; mtu <= 150; mtu++ {
		for _, p := range kcpPackets(rng, mtu) {
			for _, size := range []int{2, 4} {
				rng.Read(id)
				for _, filler := range []string{"", "\x00"} {
					if got := idSizeOf(dataPayload(string(id[:size])+filler, p)); got != size {
						t.Fatalf("%d instead of %d bytes, ID %x, filler %x, packet %x", got, size, id[:size], filler, p)
					}
				}
				poll := make([]byte, size+4)
				rng.Read(poll)
				if got := idSizeOf(poll); got != size {
					t.Fatalf("%d instead of %d bytes in poll %x", got, size, poll)
				}
				n++
			}
		}
	}
	if n < 2000 {
		t.Errorf("only %d packets", n)
	}
}

// Some IDs and numbers make a query look like one of the other size.
func TestIDSizeOfFitsBoth(t *testing.T) {
	// An acknowledgement of a client with 4 bytes. Read with 2 bytes, it has a segment with
	// 2 bytes of data.
	ack := make([]byte, kcp.IKCP_OVERHEAD)
	ack[2] = kcp.IKCP_CMD_PUSH // in the conversation number
	ack[4] = kcp.IKCP_CMD_ACK
	binary.LittleEndian.PutUint32(ack[16:], 2<<16) // una
	payload := dataPayload(string([]byte{'a', 'b', byte(len(ack) + 2), 'd'}), ack)
	if !fitsIDSize(payload, 2) {
		t.Errorf("%x does not fit 2 bytes", payload)
	}
	if got := idSizeOf(payload); got != 4 {
		t.Errorf("%d instead of 4 bytes in %x", got, payload)
	}

	// Data of a client with 2 bytes. Read with 4 bytes, it has a segment without data, and
	// then 24 bytes that KCP would not send.
	data := make([]byte, kcp.IKCP_OVERHEAD+26-1)
	data[1] = byte(len(data) - 2) // in the conversation number
	data[4] = kcp.IKCP_CMD_PUSH
	data[6] = kcp.IKCP_CMD_ACK // the free window
	data[20] = byte(len(data) - kcp.IKCP_OVERHEAD)
	payload = dataPayload("ab", data)
	if got := idSizeOf(payload); got != 2 {
		t.Errorf("%d instead of 2 bytes in %x", got, payload)
	}

	// With two bytes of data, only the length before the packet tells the difference.
	data = data[:kcp.IKCP_OVERHEAD+2]
	data[1], data[20] = 0, 2
	payload = dataPayload("ab", data)
	if got := idSizeOf(payload); got != 2 {
		t.Errorf("%d instead of 2 bytes in %x", got, payload)
	}
}

// Clients with IDs of both sizes use the same server. Those whose IDs begin with the same
// bytes stay different clients. With -clientid-size, there is only that size, and the log
// tells when a client uses another one.
func TestRecvLoopIDSizes(t *testing.T) {
	packet := firstPacket(7)
	poll := func(id string) []byte { return []byte(id + "\x01\x02\x03\x04") }
	hook := recordLog(t, log.InfoLevel)
	for _, test := range []struct {
		idSize   int // -clientid-size, or 8 for -dnstt-compat
		payload  []byte
		clientID turbotunnel.ClientID
		isData   bool // whether KCP gets the packet
		warnings int
	}{
		{0, dataPayload("abcd", packet), "abcd", true, 0},
		{0, dataPayload("ab", packet), "ab", true, 0},
		{0, poll("abcd"), "abcd", false, 0},
		{0, poll("ab"), "ab", false, 0},
		{0, dataPayload("abc", packet), "abc\x19", false, 1},
		{0, poll("abcdefgh"), "abcd", false, 0},
		{0, []byte("abc"), "", false, 0},
		{4, dataPayload("abcd", packet), "abcd", true, 0},
		{4, dataPayload("ab", packet), "ab\x19\x07", false, 1},
		{2, dataPayload("abcd", packet), "ab", false, 1},
		{2, dataPayload("ab", packet), "ab", true, 0},
		{3, dataPayload("abc", packet), "abc", true, 0},
		{8, dataPayload("abcdefgh\xe3xyz", packet), "abcdefgh", true, 0},
	} {
		hook.Reset()
		idSizeWarning.reset()
		otherDefaultInfo.reset()
		server, client := udpPair(t)
		ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 8, "")
		ch := make(chan *record, 8)
		done := make(chan struct{})
		go func() {
			defer close(done)
			recvLoop(oneDomain(testDomain), server, ttConn, newRecentAnswers(), newClientPaths(nil), newShortNames(), ch, nil, &ServerStats{},
				turbotunnel.WireConfig{ClientIDSize: test.idSize, Compat: test.idSize == 8})
		}()
		if _, err := client.Write(queryWith(t, test.payload)); err != nil {
			t.Fatal(err)
		}
		select {
		case rec := <-ch:
			if rec.ClientID != test.clientID || (rec.Answer != nil) != (test.clientID != "") {
				t.Errorf("size %d, %x: the response is for %q, answer %v", test.idSize, test.payload, string(rec.ClientID), rec.Answer)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("no response")
		}
		server.Close()
		<-done // everything is queued and logged
		if n := logged(hook, "cannot connect"); n != test.warnings {
			t.Errorf("size %d, %x: %d warnings, expected %d", test.idSize, test.payload, n, test.warnings)
		}
		ttConn.QueueIncoming(nil, turbotunnel.DummyAddr{})
		p := make([]byte, 100)
		n, addr, err := ttConn.ReadFrom(p)
		var expected net.Addr = turbotunnel.DummyAddr{}
		if test.isData {
			expected = sessionAddr{test.clientID, 7}
		}
		if err != nil || addr != expected || test.isData && !bytes.Equal(p[:n], packet) {
			t.Errorf("size %d, %x: KCP gets %x from %v, %v; expected it from %v", test.idSize, test.payload, p[:n], addr, err, expected)
		}
		ttConn.Close()
	}
}

// Clients of both kinds work at the same time.
func TestBothIDSizes(t *testing.T) {
	resolverAddr, pubkey := newEchoServer(t)
	resolver, err := client.NewResolver(client.ResolverTypeUDP, resolverAddr)
	if err != nil {
		t.Fatal(err)
	}
	connect := func(size int) error {
		server, err := client.NewTunnelServer("t.example.com", pubkey)
		if err != nil {
			return err
		}
		server.ClientIDSize = size
		tunnel, err := client.NewTunnel(resolver, server)
		if err != nil {
			return err
		}
		defer tunnel.Close()
		for _, step := range []func() error{
			tunnel.InitiateResolverConnection,
			func() error { return tunnel.InitiateDNSPacketConn(server.Addr) },
			func() error { return tunnel.InitiateKCPConn(0) },
			tunnel.InitiateNoiseChannel,
			tunnel.InitiateSmuxSession,
		} {
			if err := step(); err != nil {
				return err
			}
		}
		stream, err := tunnel.OpenStream()
		if err != nil {
			return err
		}
		stream.SetDeadline(time.Now().Add(30 * time.Second))
		sent, received := make([]byte, 20000), make([]byte, 20000)
		rand.Read(sent)
		go stream.Write(sent)
		if _, err := io.ReadFull(stream, received); err != nil {
			return err
		}
		if !bytes.Equal(received, sent) {
			return errors.New("the data has changed")
		}
		return nil
	}
	sizes := []int{0, 2, 4, 2}
	results := make(chan error, len(sizes))
	for _, size := range sizes {
		go func() {
			err := connect(size)
			if err != nil {
				err = fmt.Errorf("size %d: %w", size, err)
			}
			results <- err
		}()
	}
	for range sizes {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
}

// The log says why clients with another size cannot connect. That is only information if they
// can find the right one by themselves.
func TestIDSizeWarning(t *testing.T) {
	hook := recordLog(t, log.DebugLevel)
	// Servers of earlier tests may still log something else.
	messages := func() (own []*log.Entry) {
		for _, entry := range hook.AllEntries() {
			if strings.HasPrefix(entry.Message, "a client") || strings.HasPrefix(entry.Message, "a dnstt client") {
				own = append(own, entry)
			}
		}
		return own
	}
	packet := firstPacket(7)
	check := func(idSize int, payload []byte) {
		size := idSize
		if size == 0 {
			size = idSizeOf(payload)
		}
		checkIDSize(payload, size, turbotunnel.WireConfig{ClientIDSize: idSize})
	}
	for _, test := range []struct {
		idSize  int
		payload []byte
		text    string
	}{
		{4, dataPayload("ab", packet), "a client uses client IDs of 2 bytes, but the server accepts only 4 (see -clientid-size); clients since v0.3.0 find"},
		{2, dataPayload("abcd", packet), "a client uses client IDs of 4 bytes, but the server accepts only 2 (see -clientid-size); clients since v0.3.0 find"},
	} {
		expectOne(t, hook, &otherDefaultInfo, test.text, func() { check(test.idSize, test.payload) })
		for _, entry := range messages() {
			if entry.Level < log.InfoLevel {
				t.Errorf("a warning about something normal: %s", entry.Message)
			}
		}
		// Not again as soon as a warning.
		hook.Reset()
		otherDefaultInfo.reset()
		check(test.idSize, test.payload)
		otherDefaultInfo.mu.Lock()
		otherDefaultInfo.last = otherDefaultInfo.last.Add(-2 * warnInterval)
		otherDefaultInfo.mu.Unlock()
		check(test.idSize, test.payload)
		if entries := messages(); len(entries) != 2 || entries[1].Level != log.DebugLevel {
			t.Errorf("logged again after %v: %v", 2*warnInterval, entries)
		}
		// It does not hold back the warnings.
		hook.Reset()
		idSizeWarning.reset()
		check(test.idSize, dataPayload("abcdefgh\xe3xyz", packet))
		if entries := messages(); len(entries) != 1 || entries[0].Level != log.WarnLevel {
			t.Errorf("no warning after that: %v", entries)
		}
		hook.Reset()
	}
	for _, test := range []struct {
		idSize  int
		payload []byte
		text    string
	}{
		{0, dataPayload("abc", packet), "client IDs of 3 bytes cannot connect: the server accepts 4 or 2 bytes"},
		{0, dataPayload("abcdefgh", packet), "client IDs of 8 bytes cannot connect: the server accepts 4 or 2 bytes"},
		{4, dataPayload("abc", packet), "client IDs of 3 bytes cannot connect: the server accepts 4 bytes"},
		{3, dataPayload("abcd", packet), "client IDs of 4 bytes cannot connect: the server accepts 3 bytes"},
		{0, dataPayload("abcdefgh\xe3xyz", packet), "a dnstt client cannot connect: use the original dnstt-server for it, or -dnstt-compat (deprecated)"},
		{0, dataPayload("abcdefgh\xe2xy", packet), "a dnstt client cannot connect: use the original dnstt-server for it, or -dnstt-compat (deprecated)"},
	} {
		expectOne(t, hook, &idSizeWarning, test.text, func() { check(test.idSize, test.payload) })
		hook.Reset()
	}
	// None for clients that can connect, and for queries that say nothing about the size.
	for _, payload := range [][]byte{
		dataPayload("ab", packet), dataPayload("abcd", packet), []byte("abcdef"), []byte("abcdefgh"),
		dataPayload("ab\x00", packet), dataPayload("abcd\x00", packet), // with a filler
		[]byte("abc1234"), dataPayload("abcd", packet)[:20], bytes.Repeat([]byte{0xff}, 151), bytes.Repeat([]byte{0}, 151),
	} {
		check(0, payload)
	}
	if n := len(messages()); n > 0 {
		t.Errorf("%d warnings for other queries", n)
	}
}

// queryConn carries the KCP packets of a client with a certain ClientID in DNS queries.
type queryConn struct {
	net.PacketConn // only its other methods
	udp            net.Conn
	t              *testing.T
	id             string
	qtype          uint16   // not recordType, because KCP still sends when the next test sets that
	packets        [][]byte // received
}

func (c *queryConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.udp.Write(queryOfType(c.t, dataPayload(c.id, p), c.qtype))
}

func (c *queryConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for len(c.packets) == 0 {
		c.udp.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		buf := make([]byte, 4096)
		n, err := c.udp.Read(buf)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			nonce := binary.NativeEndian.AppendUint32(nil, rand.Uint32())
			_, err = c.udp.Write(queryOfType(c.t, append([]byte(c.id), nonce...), c.qtype))
		}
		if err != nil {
			return 0, nil, err
		}
		if resp, err := dns.MessageFromWireFormat(buf[:n]); err == nil && len(resp.Answer) == 1 {
			payload, _ := dns.DecodeRDataTXT(resp.Answer[0].Data)
			for len(payload) > 0 {
				n := 2 + int(binary.BigEndian.Uint16(payload))
				c.packets = append(c.packets, payload[2:n])
				payload = payload[n:]
			}
		}
	}
	n := copy(p, c.packets[0])
	c.packets = c.packets[1:]
	return n, turbotunnel.DummyAddr{}, nil
}

// A client never takes the place of one whose ClientID has another size, also when the
// first bytes and the KCP conversation are the same. One with the same ClientID does.
func TestIDSizesStayApart(t *testing.T) {
	srv := newTestServer(t, 10*time.Second)
	server, _ := udpPair(t)
	ch := make(chan *record, 100)
	paths := newClientPaths(nil)
	go sendLoops(server, paths, srv.ttConn, srv.sessions, ch)
	done := make(chan struct{})
	go func() {
		defer close(done)
		recvLoop(oneDomain(testDomain), server, srv.ttConn, newRecentAnswers(), paths, newShortNames(), ch, nil, &ServerStats{}, turbotunnel.WireConfig{})
	}()
	t.Cleanup(func() { server.Close(); <-done; close(ch) })

	connect := func(id string, conv uint32) *smux.Stream {
		t.Helper()
		udp, err := net.Dial("udp", server.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { udp.Close() })
		conn, err := kcp.NewConn3(conv, turbotunnel.DummyAddr{}, nil, 0, 0, &queryConn{udp: udp, t: t, id: id, qtype: recordType})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		conn.SetStreamMode(true)
		conn.SetNoDelay(0, 0, 0, 1)
		conn.SetMtu(50)
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		rw, err := noise.NewClient(conn, srv.pubkey)
		if err != nil {
			t.Fatalf("%q: %v", id, err)
		}
		conn.SetDeadline(time.Time{})
		return mustEcho(t, session(t, rw))
	}
	streams := make(map[string]*smux.Stream)
	for _, id := range []string{"ab", "abcd", "abce", "cdef", "cd"} {
		streams[id] = connect(id, 7)
	}
	newer := connect("ab", 8)
	if err := echoes(streams["ab"], time.Second); err == nil {
		t.Error("the session of the older client with the same ClientID is still open")
	}
	streams["ab"] = newer
	for id, stream := range streams {
		if err := echoes(stream, 20*time.Second); err != nil {
			t.Errorf("client %q: %v", id, err)
		}
	}
}

// When two clients have the same short ClientID, the log tells it. It must not do so when one
// client has started over, or when the older one has ended.
func TestSameIDWarning(t *testing.T) {
	const text = "two clients have the same client ID"
	for _, test := range []struct {
		name     string
		id       string
		older    string // what the older client does before the newer one connects
		warnings int
	}{
		{"both in use", "ab", "", 1},
		{"four bytes", "abcd", "", 0},
		{"started over", "ab", "closes", 0},
		{"ended", "ab", "ends", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			srv := newTestServer(t, 10*time.Second)
			hook := recordLog(t, log.WarnLevel)
			older := newClientConn(t, srv, test.id)
			older.clock = time.Hour // since the start of its program
			older.asked = make(chan []byte, maxAsked)
			oldSession := mustConnect(t, older)
			stream := mustEcho(t, oldSession)
			srv.sessions.mu.Lock()
			addr := srv.sessions.established[older.id].RemoteAddr().(sessionAddr)
			srv.sessions.mu.Unlock()
			newer := older // uses the same connection
			switch test.older {
			case "closes":
				oldSession.Close()
			case "ends":
				older.gone.Store(true)
				fallthrough
			default:
				newer = newClientConn(t, srv, test.id)
				newer.older = older
			}
			newStream := mustEcho(t, mustConnect(t, newer))

			// The newer client goes on while late packets of the older session arrive.
			for range 5 {
				queueKCP(srv.ttConn, question(addr.conv, 0), addr.clientID)
				queueKCP(srv.ttConn, firstPacket(addr.conv), addr.clientID)
				if test.older == "" {
					stream.Write([]byte("x"))
				}
				if err := echoes(newStream, 20*time.Second); err != nil {
					t.Fatalf("the newer client: %v", err)
				}
			}
			if test.warnings > 0 {
				// KCP goes on sending what the older client has written.
				waitFor(t, "the warning", func() bool { return logged(hook, text) > 0 })
			}
			srv.sessions.mu.Lock()
			if test.id == "ab" && srv.sessions.open[addr] != nil {
				t.Error("late packets have opened the older session again")
			}
			srv.sessions.mu.Unlock()
			if n := logged(hook, text); n != test.warnings {
				t.Errorf("%d warnings, expected %d", n, test.warnings)
			}

			// A third client with this ClientID can connect, and its packets are no answer.
			third := mustEcho(t, mustConnect(t, newClientConn(t, srv, test.id)))
			if err := echoes(third, 20*time.Second); err != nil {
				t.Errorf("a third client: %v", err)
			}
		})
	}
}

// takeover is a table where the session newer has replaced older, which has the same
// ClientID. The times in it are those that the test sets.
type takeover struct {
	sessionPacketConn
	older, newer sessionAddr
	hook         *logtest.Hook
}

func newTakeover(t *testing.T, id string) *takeover {
	ttConn := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 64, "")
	t.Cleanup(func() { ttConn.Close() })
	r := &takeover{sessionPacketConn{ttConn, newSessionTable(time.Hour)},
		sessionAddr{turbotunnel.ClientID(id), 1}, sessionAddr{turbotunnel.ClientID(id), 2}, recordLog(t, log.WarnLevel)}
	r.pass(time.Hour) // so that nothing is 0
	for _, addr := range []sessionAddr{r.older, r.newer} {
		conn := newTestSession(t, addr)
		r.sessions.add(conn)
		if err := r.sessions.accept(conn); err != nil {
			t.Fatal(err)
		}
		r.sessions.establish(conn)
	}
	return r
}

// pass makes it as if time has passed.
func (r *takeover) pass(d time.Duration) {
	r.sessions.mu.Lock()
	defer r.sessions.mu.Unlock()
	r.sessions.start = r.sessions.start.Add(-d)
	if timer := r.sessions.timers[r.sessions.established[r.newer.clientID]]; timer != nil && timer.replaced != nil {
		timer.replaced.lastAsked = timer.replaced.lastAsked.Add(-d)
	}
}

// receive passes a packet through ReadFrom, and returns the question that the server asks
// then, or nil.
func (r *takeover) receive(t *testing.T, p []byte, addr sessionAddr) []byte {
	t.Helper()
	queueKCP(r.QueuePacketConn, p, addr.clientID)
	r.QueueIncoming(nil, turbotunnel.DummyAddr{}) // passes always
	for from := net.Addr(addr); from != net.Addr(turbotunnel.DummyAddr{}); {
		var err error
		if _, from, err = r.ReadFrom(make([]byte, 100)); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case q := <-r.OutgoingQueue(addr.clientID):
		return q
	default:
		return nil
	}
}

// dataAfter returns a packet with data that a program sends when it has run for so long.
func dataAfter(addr sessionAddr, uptime time.Duration) []byte {
	p := firstPacket(addr.conv)
	binary.LittleEndian.PutUint32(p[8:], uint32(uptime.Milliseconds()))
	binary.LittleEndian.PutUint32(p[kcp.IKCP_SN_OFFSET:], 2*maxFirstSN)
	return p
}

// answerTo returns what KCP answers to a question.
func answerTo(q []byte) []byte {
	p := question(binary.LittleEndian.Uint32(q), binary.LittleEndian.Uint32(q[8:]))
	p[4] = kcp.IKCP_CMD_ACK
	return p
}

// The server asks the client of a replaced session a few times, not all at once, and with a
// segment that does no harm. Only the answer counts, and only once for a pair of clients.
func TestAskOlderClient(t *testing.T) {
	const text = "two clients have the same client ID"
	r := newTakeover(t, "ab")
	r.receive(t, dataAfter(r.newer, time.Hour), r.newer)
	var questions [][]byte
	for i := range 2 * maxAsked {
		q := r.receive(t, dataAfter(r.older, 2*time.Hour), r.older)
		if (q != nil) != (i < maxAsked) {
			t.Fatalf("question %d: %x", i+1, q)
		}
		if again := r.receive(t, dataAfter(r.older, 2*time.Hour), r.older); again != nil {
			t.Errorf("asks again at once: %x", again)
		}
		if q != nil {
			questions = append(questions, q)
		}
		r.pass(askAgain)
	}
	q := questions[0]
	if conv, sn := binary.LittleEndian.Uint32(q), binary.LittleEndian.Uint32(q[kcp.IKCP_SN_OFFSET:]); conv != r.older.conv || sn != 0 || q[4] != kcp.IKCP_CMD_PUSH || len(q) != kcp.IKCP_OVERHEAD {
		t.Errorf("not the first segment without data: %x", q)
	}
	if binary.LittleEndian.Uint16(q[6:]) == 0 {
		t.Error("the window is 0, which would stop the client")
	}

	// These are no answers.
	other, later, push := answerTo(q), answerTo(q), answerTo(q)
	other[8]++
	later[kcp.IKCP_SN_OFFSET]++
	push[4] = kcp.IKCP_CMD_PUSH
	for _, p := range [][]byte{other, later, push} {
		r.receive(t, p, r.older)
	}
	if n := logged(r.hook, text); n != 0 {
		t.Fatalf("%d warnings without an answer", n)
	}
	r.receive(t, append(dataAfter(r.older, 2*time.Hour), answerTo(questions[1])...), r.older)
	if n := logged(r.hook, text); n != 1 {
		t.Fatalf("%d warnings after the answer, expected 1", n)
	}
	r.sessions.sameIDWarning.passTime()
	r.receive(t, answerTo(q), r.older)
	if n := logged(r.hook, text); n != 1 {
		t.Errorf("%d warnings for one pair of clients", n)
	}

	r = newTakeover(t, "ab")
	another := r.receive(t, dataAfter(r.older, time.Hour), r.older)
	if n := binary.LittleEndian.Uint32(another[8:]); n == binary.LittleEndian.Uint32(q[8:]) {
		t.Errorf("the number is always %d, so an answer could be a guess or an old one", n)
	}
	r.receive(t, answerTo(another), r.older)
	r.pass(askAgain)
	if q := r.receive(t, dataAfter(r.older, time.Hour), r.older); q != nil {
		t.Errorf("asks again after the answer: %x", q)
	}

	// A full queue must not hold up the server, also not with -queue-overflow block.
	const size = 8
	r.QueuePacketConn = turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, size, turbotunnel.QueueOverflowBlock)
	defer r.QueuePacketConn.Close()
	for range size {
		r.QueuePacketConn.WriteTo([]byte("full"), r.older.clientID)
	}
	r.sessions.timers[r.sessions.established[r.newer.clientID]].replaced = &replacedSession{addr: r.older}
	done := make(chan bool)
	go func() { r.isReplaced(r.older, dataAfter(r.older, time.Hour)); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the question waits for room in the queue")
	}
	// It has not counted as asked.
	for range size {
		<-r.OutgoingQueue(r.older.clientID)
	}
	if q := r.receive(t, dataAfter(r.older, time.Hour), r.older); q == nil {
		t.Error("does not ask when there is room again")
	}
}

// The older client is told that its session is lost, but only after the last question, which it
// takes for a sign that the server still has the session.
func TestAskBeforeSayLost(t *testing.T) {
	r := newTakeover(t, "ab")
	p := dataAfter(r.older, 2*time.Hour)
	p[kcp.IKCP_SN_OFFSET+4] = 1 // has confirmed data
	for i := range 2 * maxAsked {
		length := kcp.IKCP_OVERHEAD // of a question
		if i >= maxAsked {
			length = 4
		}
		if got := r.receive(t, p, r.older); len(got) != length {
			t.Errorf("packet %d: %x", i+1, got)
		}
		if n := len(r.OutgoingQueue(r.older.clientID)); n > 0 {
			t.Errorf("packet %d: %d more answers", i+1, n)
		}
		r.pass(askAgain)
	}
}

// The next pair of clients gets a warning of its own, but not within warnInterval.
func TestSameIDWarningLimit(t *testing.T) {
	r := newTakeover(t, "ab")
	expectOne(t, r.hook, &r.sessions.sameIDWarning, "two clients have the same client ID", func() {
		timer := r.sessions.timers[r.sessions.established[r.newer.clientID]]
		timer.replaced = &replacedSession{addr: r.older, number: rand.Uint32()}
		r.receive(t, dataAfter(r.newer, time.Hour), r.newer)
		r.receive(t, answerTo(r.receive(t, dataAfter(r.older, 2*time.Hour), r.older)), r.older)
	})
}

// The program of the newer session can still have the older one, too. Then there is no
// warning, whatever the network and the clocks do.
func TestSameProgram(t *testing.T) {
	type event struct {
		after  time.Duration // since the last one
		from   string        // "older" or "newer" for data, or "answer"
		uptime time.Duration // of the program, by its clock
	}
	const wrap = 1 << 32 * time.Millisecond
	for _, test := range []struct {
		name     string
		events   []event
		warnings int
	}{
		{"one program", []event{{0, "newer", time.Hour}, {0, "older", time.Hour}, {0, "answer", 0}}, 0},
		{"older program was started first", []event{{0, "newer", time.Hour}, {0, "older", time.Hour + sameClock + time.Second}, {0, "answer", 0}}, 1},
		{"newer program was started first", []event{{0, "newer", time.Hour + sameClock + time.Second}, {0, "older", time.Hour}, {0, "answer", 0}}, 1},
		{"started at about the same time", []event{{0, "newer", time.Hour}, {0, "older", time.Hour + sameClock - time.Second}, {0, "answer", 0}}, 0},
		{"packets of the newer session wait", []event{{0, "older", time.Hour}, {0, "newer", time.Hour - defaultHandshakeTimeout}, {0, "answer", 0}}, 0},
		{"some packets of the older session wait long", []event{{0, "newer", time.Hour}, {0, "older", time.Hour}, {0, "older", time.Hour - time.Minute}, {0, "answer", 0}}, 0},
		{"clock starts again", []event{{0, "older", wrap - time.Second}, {2 * time.Second, "newer", wrap + time.Second}, {0, "answer", 0}}, 0},
		{"clock starts again, two programs", []event{{0, "older", wrap - time.Second}, {2 * time.Second, "newer", time.Minute}, {0, "answer", 0}}, 1},
		// The clock of a program stands still while a phone sleeps.
		{"long sleep before the answer", []event{{0, "older", time.Hour}, {time.Hour, "newer", time.Hour}, {0, "answer", 0}}, 0},
		{"long sleep, then packets of both", []event{{0, "older", time.Hour}, {time.Hour, "newer", time.Hour}, {0, "answer", 0}, {0, "older", time.Hour}}, 0},
		{"short sleep", []event{{0, "older", time.Hour}, {clockTime, "newer", time.Hour}, {0, "answer", 0}}, 0},
		// The answer can come before the clocks are known.
		{"no data of the newer client yet", []event{{0, "older", 2 * time.Hour}, {0, "answer", 0}}, 0},
		{"data of the newer client after the answer", []event{{0, "older", 2 * time.Hour}, {0, "answer", 0}, {0, "newer", time.Hour}, {0, "older", 2 * time.Hour}}, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := newTakeover(t, "ab")
			q := r.receive(t, answerTo(question(r.older.conv, 0)), r.older) // says nothing about the clock
			for _, e := range test.events {
				r.pass(e.after)
				switch e.from {
				case "older":
					r.receive(t, dataAfter(r.older, e.uptime), r.older)
				case "newer":
					r.receive(t, dataAfter(r.newer, e.uptime), r.newer)
				case "answer":
					r.receive(t, answerTo(q), r.older)
				}
			}
			if n := logged(r.hook, "two clients have the same client ID"); n != test.warnings {
				t.Errorf("%d warnings, expected %d", n, test.warnings)
			}
		})
	}
}
