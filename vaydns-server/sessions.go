package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/net2share/vaydns/internal/kcpcheck"
	"github.com/net2share/vaydns/internal/line"
	"github.com/net2share/vaydns/turbotunnel"
	log "github.com/sirupsen/logrus"
	"github.com/xtaci/kcp-go/v5"
)

const (
	// maxPendingSessions is how many sessions may wait for their handshake at
	// once, and maxAcceptedSessions how many for the client's first data after
	// it, which an idle client sends only with its first keepalive. Each holds
	// up to about a megabyte. Past the limit, the oldest makes room, see accept.
	maxPendingSessions  = 256
	maxAcceptedSessions = 512

	// maxStreams is how many streams a session can have open. No one should meet it
	// in normal use: it limits how much of the memory and of the connections to the
	// upstream, which all share, a program with a mistake can take. An idle stream
	// takes about 65 kB, and one whose data nobody takes about 250 kB, so one session
	// at the limit can take about 120 MB idle and 500 MB at worst. More streams are
	// refused, and those that are there stay.
	maxStreams = 2048
	// maxClosing is how many refused streams of a session are being closed at once.
	maxClosing = 256

	// maxRepeats and repeatTime bound the packets that a handover repeats.
	maxRepeats = 4
	repeatTime = defaultHandshakeTimeout

	// maxStall is for how many times maxSilence the packets of a session
	// keep it although nothing new arrives, or for its patience if that is longer: when only the
	// answers get lost, a transfer stands still, but packets arrive. See goesOn.
	maxStall = 5

	// firstDataTime is how long a session may take in all until the first data of its client is complete, unless its patience is more. That
	// is only a few bytes, but clients repeat a lost packet only behind all others that wait, which can take more than a minute on a slow
	// path, and the repeated one can get lost as well.
	firstDataTime = 10 * time.Minute

	// maxPatience is the most that a session with open streams waits for its client while no packet arrives, unless maxSilence is
	// more. The network or a resolver can fail for that long, and then transfers go on. The client waits as long, see patience there.
	maxPatience = 2 * time.Minute
	// recentUse is for how long a session counts like one with an open stream after its last one has closed. While somebody browses, none is
	// open at times, and the next one can be on its way when the network fails.
	recentUse = time.Minute
	// maxKept is up to how many sessions the server keeps the queues of silent clients. There is room for the queues of 4096 clients. With more,
	// a new one takes the place of another, so they could push out that of a client that is there.
	maxKept = 3000
	// What a session holds (measured): mostly KCP's own tables, the buffers of a stream, and each packet that waits for the client, once in
	// KCP and once or twice in the queue.
	sessionMemory = 420 << 10
	streamMemory  = 50 << 10
	packetMemory  = 1800

	// stalledSilence is the least that maxStalledSilence is. A client whose
	// streams are all stalled may send only window probes, up to two minutes
	// apart.
	stalledSilence = 5 * time.Minute
	// sessionEndTimeout is how long an upstream connection may still be used
	// after its session has ended.
	sessionEndTimeout = time.Minute
	// finishedTimeout is how long the upstream has to close the connection once
	// the client has closed the stream and all of its data is written. If it is
	// still sending, it has as long to take that data, also if the session has
	// ended.
	finishedTimeout = time.Minute

	// maxFirstSN limits the sequence numbers of the packets that may open a
	// session. A new client starts at 0, and its first packets may arrive in
	// another order. Higher ones are left over from a session that is over.
	maxFirstSN = 16

	// How often to ask whether the client of a replaced session still uses it, and how
	// long to wait before asking again.
	maxAsked = 3
	askAgain = time.Second

	// Two sessions whose programClocks differ by less than sameClock may be of one program.
	// The packets of a new session can wait behind those of an old one, but not longer than
	// a handshake may take. And the clock of a phone stands still while it sleeps, so only
	// packets of the last clockTime count.
	clockTime = defaultHandshakeTimeout
	sameClock = 2 * defaultHandshakeTimeout
)

// errTooManyPending ends a session that made room for a newer one.
var errTooManyPending = errors.New("closed to make room for newer sessions")

// sessionAddr is the address of a KCP session: a ClientID and a KCP
// conversation number. A client that reconnects, or another one that drew the
// same ClientID, uses a new number and so gets a session of its own.
type sessionAddr struct {
	clientID turbotunnel.ClientID
	conv     uint32
}

func (a sessionAddr) Network() string { return a.clientID.Network() }

func (a sessionAddr) String() string {
	var conv [4]byte
	binary.BigEndian.PutUint32(conv[:], a.conv)
	return a.clientID.String() + "-" + hex.EncodeToString(conv[:])
}

// queueKCP queues a KCP packet from clientID for the session it belongs to.
func queueKCP(ttConn *turbotunnel.QueuePacketConn, p []byte, clientID turbotunnel.ClientID) {
	// The other packet types of kcp-go have the number elsewhere.
	if !kcpcheck.Valid(p) {
		return
	}
	ttConn.QueueIncoming(p, sessionAddr{clientID, binary.LittleEndian.Uint32(p)})
}

// sessionPacketConn is what KCP reads from and writes to. Answers go by
// ClientID, whatever the session.
type sessionPacketConn struct {
	*turbotunnel.QueuePacketConn
	sessions *sessionTable
}

func (c sessionPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.QueuePacketConn.ReadFrom(p)
		if a, ok := addr.(sessionAddr); ok {
			if a.clientID.Len() < turbotunnel.DefaultClientIDSize {
				c.sessions.updateClock(a, p[:n])
			}
			if c.sessions.seen(a) {
				if l := c.sessions.line(a); l != nil {
					l.Received(p[:n], time.Now())
				}
				if c.sessions.skipOutage != nil { // after Received, which turns the times back
					if q := c.sessions.skipOutage(a.clientID, p[:n:n], time.Now()); len(q) <= len(p) {
						n = copy(p, q)
					}
				}
				return n, addr, err
			}
			// First, because a client takes the question for a sign that we have its session.
			isReplaced := c.isReplaced(a, p[:n])
			if wasOpen(p[:n]) {
				c.sayLost(a)
				continue
			}
			// kcp-go opens a session for any packet of one that it does not
			// have.
			if isReplaced || !opensSession(p[:n]) {
				continue
			}
		}
		return n, addr, err
	}
}

// wasOpen returns whether p, a packet of a session that is not open, shows that it was:
// before the server was started again, or until the server ended it. The client has
// already confirmed data from the server, which one that begins a session has not.
func wasOpen(p []byte) bool {
	return binary.LittleEndian.Uint32(p[kcp.IKCP_SN_OFFSET+4:]) != 0
}

// sayLost tells a client that the server does not have its session. Otherwise, it finds
// out only after 15 seconds without data. The packet has only the conversation number.
// Clients up to v0.2.9 ignore it, because it is too short for KCP. Anyone can cause such
// an answer, so it must not be larger than others.
func (c sessionPacketConn) sayLost(addr sessionAddr) {
	// What waits for the client may belong to a newer session.
	if len(c.OutgoingQueue(addr.clientID)) == 0 {
		log.Debugf("session %08x is not open, but its client is there", addr.conv)
		c.QueuePacketConn.WriteTo(binary.LittleEndian.AppendUint32(nil, addr.conv), addr.clientID)
	}
}

// opensSession returns whether p, a packet that queueKCP has let through, can
// be one of the first of a session.
func opensSession(p []byte) bool {
	return p[4] == kcp.IKCP_CMD_PUSH &&
		binary.LittleEndian.Uint32(p[kcp.IKCP_SN_OFFSET:]) < maxFirstSN
}

// maxLostPackets is how many packets of a client can go before others: as many as the usual window of KCP has segments. If there are
// more, the rest waits behind the others.
const maxLostPackets = 256

// WriteTo passes on what KCP sends. But KCP repeats much that is not lost: its timeout does not know how long packets wait here, and
// confirmations at the resolver, and with several resolvers, segments overtake each other. See line.Line.
func (c sessionPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	a, ok := addr.(sessionAddr)
	if !ok {
		return c.QueuePacketConn.WriteTo(p, addr)
	}
	l := c.sessions.line(a)
	isValid := l != nil && kcpcheck.Valid(p)
	if isValid {
		l.Stamp(p, time.Now())
		if l.arrived.Note(p) {
			c.sessions.goesOn(l.conn)
		}
	}
	c.sessions.keep(p, a)
	if isValid {
		return len(p), c.write(p, a, l, time.Time{})
	}
	return c.QueuePacketConn.WriteTo(p, a.clientID)
}

// write is for a packet that KCP sends now, or for one that was held back until a time, which may be a little later than now.
func (c sessionPacketConn) write(p []byte, addr sessionAddr, l *sessionLine, heldUntil time.Time) error {
	// Both kinds come at the same time, and the room must still be there after Check.
	l.writing.Lock()
	defer l.writing.Unlock()
	for seg := range kcpcheck.Segments(p) {
		window, una := seg[6:8], seg[kcp.IKCP_SN_OFFSET+4:kcp.IKCP_SN_OFFSET+8]
		if !heldUntil.IsZero() { // else the client could stop, because there was no room for its data at that time
			copy(window, l.window[:])
			copy(una, l.una[:])
		} else {
			copy(l.window[:], window)
			copy(l.una[:], una)
		}
	}
	// This also keeps the queue, as long as KCP sends something: the client can be away for minutes. But on a slow path, KCP can make a longer
	// pause, or there are too many clients. Then this is a new queue, with a new stash, and the packet in the old one goes on to wait there:
	// it can be the one that the client needs next. The old queue is not remembered, because it would stay in memory.
	queue := c.OutgoingQueue(addr.clientID)
	if stash := c.Unstash(addr.clientID); stash != l.stash {
		select {
		case p := <-l.stash:
			c.Stash(p, addr.clientID)
		default:
		}
		l.stash = stash
		l.QueueIsGone()
	}
	if acks := leadingAcks(p); acks > 0 && len(queue) > 0 {
		// They do not wait behind a download: the client repeats what it has lost only when it hears of later data.
		select {
		case l.lost <- bytes.Clone(p[:acks]):
			if p = p[acks:]; len(p) == 0 {
				return nil
			}
		default:
		}
	}
	if !l.Repeats(p) {
		return c.writePart(p, addr, l, heldUntil, queue)
	}
	// KCP puts small segments together, also one that was lost with others that still wait or are new. It must not wait with them.
	for seg := range kcpcheck.Segments(p) {
		if err := c.writePart(seg, addr, l, heldUntil, queue); err != nil {
			return err
		}
	}
	return nil
}

// writePart is for write, which has locked l.writing.
func (c sessionPacketConn) writePart(p []byte, addr sessionAddr, l *sessionLine, heldUntil time.Time, queue <-chan []byte) error {
	if len(queue) == cap(queue) && c.Drops() {
		return nil // it would be lost there, and KCP sends it again
	}
	now, timeout := time.Now(), l.timeout()
	if heldUntil.After(now) {
		now = heldUntil // before that, Check would take it for a second copy
	}
	wait, useless := l.Check(p, now, timeout, len(queue)+len(l.lost) == 0)
	switch {
	case useless:
	case wait > 0:
		c.writeLater(p, addr, l, now.Add(wait))
	case len(l.lost) < cap(l.lost) && l.ToFront(p):
		select {
		case l.lost <- bytes.Clone(p):
		default: // another session of the client was faster, so it is lost like one that finds the queue full
		}
		// The next one can get lost as well, and KCP notices only the first time early that something was lost.
		if wait := l.Next(p, timeout); wait > 0 {
			c.writeLater(p, addr, l, now.Add(wait))
		}
	default:
		_, err := c.QueuePacketConn.WriteTo(p, addr.clientID)
		return err
	}
	return nil
}

// leadingAcks returns how many bytes of p are acknowledgements. KCP puts them before the data.
func leadingAcks(p []byte) (n int) {
	for seg := range kcpcheck.Segments(p) {
		if seg[4] != kcp.IKCP_CMD_ACK {
			break
		}
		n += len(seg)
	}
	return n
}

// left is for a packet that has left the queue, to go out in a response to resolver.
func (c sessionPacketConn) left(p []byte, clientID turbotunnel.ClientID, resolver net.Addr) {
	if l, addr := c.sessions.leaves(p, clientID, resolver); l != nil {
		if wait, ok := l.Look(p); ok {
			c.writeLater(p, addr, l, time.Now().Add(wait))
		}
	}
}

// heldPacket is a packet that was held back at a time, until about another one.
type heldPacket struct {
	p         []byte
	at, until time.Time
}

// writeLater calls write at that time or a little sooner, if the session is still there. In a download, many packets are held back all the
// time, also when the client is silent, and a timer for each would cost more than all the rest. So those whose time is nearly over go together.
//
// Only the data goes again. The acknowledgements in p have got a place already, and with them, Check would let each copy pass: while a
// client is silent, hundreds would come together, and it would get nothing else for a while when it is back.
func (c sessionPacketConn) writeLater(p []byte, addr sessionAddr, l *sessionLine, until time.Time) {
	h := heldPacket{at: time.Now(), until: until}
	for seg := range kcpcheck.Segments(p) {
		if seg[4] == kcp.IKCP_CMD_PUSH {
			h.p = append(h.p, seg...)
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.held = append(l.held, h)
	c.setTimer(addr, l, h.until)
}

// setTimer is for a packet in l.held. The caller has locked l.mu.
func (c sessionPacketConn) setTimer(addr sessionAddr, l *sessionLine, at time.Time) {
	if !l.next.IsZero() && !at.Before(l.next) {
		return
	}
	l.next = at
	if l.timer == nil {
		l.timer = time.AfterFunc(time.Until(at), func() { c.writeHeld(addr, l) })
	} else {
		l.timer.Reset(time.Until(at))
	}
}

func (c sessionPacketConn) writeHeld(addr sessionAddr, l *sessionLine) {
	isOpen, now := c.sessions.line(addr) == l, time.Now()
	l.mu.Lock()
	held := l.held
	l.held, l.next = nil, time.Time{}
	if !isOpen {
		held = nil
	}
	n := 0
	for _, h := range held {
		if now.Add(h.until.Sub(h.at) / 8).Before(h.until) {
			l.held = append(l.held, h)
			c.setTimer(addr, l, h.until)
		} else {
			held[n] = h
			n++
		}
	}
	l.mu.Unlock()
	for _, h := range held[:n] {
		c.write(line.Later(h.p, now.Sub(h.at)), addr, l, h.until)
	}
}

// sessionLine knows what waits in the queue for the client of a session, and what is on its way to it. Packets that were lost on the way
// go before the others, because the client cannot use the later ones without them.
type sessionLine struct {
	*line.Line
	conn *kcp.UDPSession
	lost chan []byte // what goes before the queue, the same for all sessions of a client

	writing sync.Mutex    // from the look for room in the queue until the packet is there
	stash   <-chan []byte // the one that belongs to the queue of the last packet
	window  [2]byte       // in the newest packet of KCP: how much room it has for data of the client
	una     [4]byte       // and which data it has

	mu    sync.Mutex
	held  []heldPacket
	timer *time.Timer // calls writeHeld at next
	next  time.Time   // or zero

	ways    map[netip.Prefix]int // the number of each network that queries come from
	last    netip.Prefix         // nearly always the same one
	lastWay int

	arrived kcpcheck.Arrived // the data of the client, also what is not complete yet
}

func (l *sessionLine) timeout() time.Duration {
	return time.Duration(l.conn.GetRTO()) * time.Millisecond
}

// maxWays is for how many networks we know the time that a packet takes. A large resolver asks from many, which are alike.
const maxWays = 32

func (l *sessionLine) way(addr net.Addr) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	network := networkOf(addr)
	if network == l.last {
		return l.lastWay
	}
	way, ok := l.ways[network]
	if !ok && len(l.ways) < maxWays {
		if l.ways == nil {
			l.ways = make(map[netip.Prefix]int)
		}
		way = len(l.ways)
		l.ways[network] = way
	}
	l.last, l.lastWay = network, way
	return way
}

// line returns the sessionLine of an open session, or nil.
func (t *sessionTable) line(addr sessionAddr) *sessionLine {
	l, _ := t.lines.Load(addr)
	line, _ := l.(*sessionLine)
	return line
}

// stamp is Line.Stamp for a packet that does not come from KCP now. Without an open session, it does nothing.
func (t *sessionTable) stamp(p []byte, clientID turbotunnel.ClientID) {
	if l := t.line(sessionAddr{clientID, binary.LittleEndian.Uint32(p)}); l != nil {
		l.Stamp(p, time.Now())
	}
}

// lostOnes returns the queue of the packets for a client that go before others. It is nil if it has no session.
func (t *sessionTable) lostOnes(clientID turbotunnel.ClientID) chan []byte {
	l, _ := t.lost.Load(clientID)
	lost, _ := l.(chan []byte)
	return lost
}

// maxAgain is how often leavesAgain counts a response.
const maxAgain = 3

// goesAlone returns whether p goes out without other packets, because it was lost often. Something on the way may drop every response with
// it, for example a filter, and the others would be lost with it each time.
func (t *sessionTable) goesAlone(p []byte, clientID turbotunnel.ClientID) bool {
	if !kcpcheck.Valid(p) {
		return false
	}
	l := t.line(sessionAddr{clientID, binary.LittleEndian.Uint32(p)})
	return l != nil && l.IsLostOften(p)
}

// leavesAgain is for a response that goes out once more, because its question has come again, perhaps through another resolver.
// Only the first few times count: whoever sees the question can repeat it, and copies of lost segments would wait as long as that goes on.
func (t *sessionTable) leavesAgain(rec *record) {
	if rec.Answer.again++; rec.Answer.again > maxAgain {
		return
	}
	for payload := rec.Answer.payload; len(payload) >= 2; {
		n := 2 + int(binary.BigEndian.Uint16(payload))
		t.leaves(payload[2:n], rec.ClientID, rec.Addr)
		payload = payload[n:]
	}
}

// leaves is for a packet that goes out in a response to resolver. It returns the line of its session, or nil.
func (t *sessionTable) leaves(p []byte, clientID turbotunnel.ClientID, resolver net.Addr) (*sessionLine, sessionAddr) {
	if !kcpcheck.Valid(p) {
		return nil, sessionAddr{}
	}
	addr := sessionAddr{clientID, binary.LittleEndian.Uint32(p)}
	l := t.line(addr)
	if l != nil {
		l.LeavesBy(p, time.Now(), l.way(resolver))
	}
	return l, addr
}

// isReplaced returns whether a newer session with the same short ClientID has replaced the
// one that the packet p belongs to. If that is of another client, it logs a warning.
//
// The packet alone does not tell this. It can be a late one of a client that has ended, or of
// one that has started over with its old ClientID, as those before v0.2.5 do. So this asks the
// client: it sends a segment again that the client has, and only a program that still has the
// session acknowledges it, with the number that we have put into the place of the time. This
// can still be the program of the newer session: up to v0.2.9, the library keeps the old one
// when a program connects again without closing it. Then both have the same clock.
func (c sessionPacketConn) isReplaced(addr sessionAddr, p []byte) bool {
	t := c.sessions
	t.mu.Lock()
	timer := t.timers[t.established[addr.clientID]]
	if timer == nil || timer.replaced == nil || timer.replaced.addr != addr {
		t.mu.Unlock()
		return false
	}
	r, now := timer.replaced, time.Since(t.start)
	r.clock.update(p, now)
	r.isUsed = r.isUsed || r.asked > 0 && acknowledges(p, r.number)
	isOther := false
	if r.isUsed && !r.isDecided && r.clock.isKnown(now) && timer.clock.isKnown(now) {
		r.isDecided, isOther = true, r.clock.differsFrom(timer.clock)
	}
	queue := c.OutgoingQueue(addr.clientID) // with room in it, WriteTo does not block
	ask := !r.isUsed && r.asked < maxAsked && time.Since(r.lastAsked) >= askAgain && len(queue) <= cap(queue)/2
	if ask {
		r.asked++
		r.lastAsked = time.Now()
	}
	t.mu.Unlock()
	if isOther {
		t.sameIDWarning.log(log.Warnf, "two clients have the same client ID of %d bytes, so the older one has to reconnect; if you have many clients, set -clientid-size %d, but then clients before v0.3.0 can only connect if they set it too",
			addr.clientID.Len(), turbotunnel.DefaultClientIDSize)
	}
	if ask {
		c.QueuePacketConn.WriteTo(question(addr.conv, r.number), addr.clientID)
	}
	return true
}

// programClock is the clock of a client. kcp-go writes the milliseconds since the start of
// its program into every segment with data, so all sessions of a program have the same.
type programClock struct {
	behind  uint32        // our clock minus that of the client, for the packet with the shortest delay
	arrived time.Duration // when that packet arrived, by our clock, or 0
}

// update is for a packet that has arrived now.
func (c *programClock) update(p []byte, now time.Duration) {
	for len(p) >= kcp.IKCP_OVERHEAD {
		if p[4] == kcp.IKCP_CMD_PUSH { // an acknowledgement has the time of our packet
			behind := uint32(now.Milliseconds()) - binary.LittleEndian.Uint32(p[8:])
			if !c.isKnown(now) || int32(behind-c.behind) < 0 {
				c.behind, c.arrived = behind, now
			}
			return
		}
		p = p[kcp.IKCP_OVERHEAD+int(binary.LittleEndian.Uint32(p[20:])):]
	}
}

// updateClock is for a packet of a session, if that is open.
func (t *sessionTable) updateClock(addr sessionAddr, p []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if timer := t.timers[t.open[addr]]; timer != nil {
		timer.clock.update(p, time.Since(t.start))
	}
}

func (c programClock) isKnown(now time.Duration) bool {
	return c.arrived != 0 && now-c.arrived <= clockTime
}

func (c programClock) differsFrom(d programClock) bool {
	difference := time.Duration(int32(c.behind-d.behind)) * time.Millisecond
	return difference.Abs() >= sameClock
}

// question returns a KCP segment that every client has had already, the first one, but
// without data and with number as the time.
func question(conv, number uint32) []byte {
	p := make([]byte, kcp.IKCP_OVERHEAD)
	binary.LittleEndian.PutUint32(p, conv)
	p[4] = kcp.IKCP_CMD_PUSH
	binary.LittleEndian.PutUint16(p[6:], 32) // the window; 0 would stop the client
	binary.LittleEndian.PutUint32(p[8:], number)
	return p
}

// acknowledges returns whether p, a packet that queueKCP has let through, has the answer to
// the question with number.
func acknowledges(p []byte, number uint32) bool {
	for len(p) >= kcp.IKCP_OVERHEAD {
		if p[4] == kcp.IKCP_CMD_ACK && binary.LittleEndian.Uint32(p[8:]) == number &&
			binary.LittleEndian.Uint32(p[kcp.IKCP_SN_OFFSET:]) == 0 {
			return true
		}
		p = p[kcp.IKCP_OVERHEAD+int(binary.LittleEndian.Uint32(p[20:])):]
	}
	return false
}

// sessionTable tracks the sessions of a server. A session is pending until the
// client's handshake message has checked out, then accepted until the client
// has sent data, and established after that. Only then does it replace the one
// its ClientID had before.
//
// A session ends when smux has waited for data for maxSilence while
// no packet of the session arrived, or for stallTime although some did, but nothing new, see goesOn.
// With open streams, or one that has closed within recentUse, it waits for a packet for patience, unless all that do hold more
// than maxSilentMemory. With 0, none does.
// While smux does not wait for data, it ends when no packet has arrived for
// maxStalledSilence. An accepted one also ends when it has not been established after firstDataTime.
type sessionTable struct {
	start             time.Time // of our clock for programClock
	maxSilence        time.Duration
	patience          time.Duration // at least maxSilence
	maxStalledSilence time.Duration
	mu                sync.Mutex
	open              map[sessionAddr]*kcp.UDPSession // all that have not ended
	lines             sync.Map                        // a *sessionLine for each sessionAddr of the same ones; every packet needs it, so without mu
	lost              sync.Map                        // for each ClientID of these, a chan []byte for packets that go before others, see sessionLine
	numbers           map[turbotunnel.ClientID]int    // how many of these sessions each client has, nearly always one
	pending           []*kcp.UDPSession               // oldest first
	accepted          []*kcp.UDPSession               // oldest first
	established       map[turbotunnel.ClientID]*kcp.UDPSession
	handovers         map[turbotunnel.ClientID]*handover
	timers            map[*kcp.UDPSession]*readTimer // of accepted and established ones
	silent            []*kcp.UDPSession              // those that wait for longer than maxSilence, the most silent one first
	silentMemory      int64                          // what they hold

	handshakeWarning limitedWarning // for sessions without a Noise handshake
	sameIDWarning    limitedWarning // for clients with the same short ClientID
	streamsWarning   limitedWarning // for streams above maxStreams
	silentWarning    limitedWarning // for sessions above maxSilentMemory
	memoryWarning    limitedWarning // for silent sessions that end because the machine has little memory left

	// mtu returns the size of KCP packets that fit into the responses to all queries
	// of a client, or 0 to leave it as it is, and a number for what this is based on: with
	// another one than before, packets can also get larger. namesAreKnown is whether the client
	// has sent a name of its full length. If mtu is nil, sessions keep the size that they start with.
	mtu func(id turbotunnel.ClientID, namesAreKnown bool) (mtu, basis int)

	// window is that of KCP, in packets, see -kcp-window-size.
	window int

	// skipOutage, if it is not nil, is clientPaths.skipOutage.
	skipOutage func(id turbotunnel.ClientID, packet []byte, now time.Time) []byte

	// ended, if it is not nil, is called at the end of each session.
	ended func(addr sessionAddr)

	// The constants of the same names, which tests shorten.
	sessionEndTimeout, finishedTimeout time.Duration
	maxStreams                         int

	// maxSilentMemory is how much memory all sessions together can hold, in bytes, that wait for longer than maxSilence, see -max-silent-memory.
	// Most of the clients that are silent for so long do not come back. Above it, the one that has been silent the longest ends. It is a rough
	// sum of what is in use, and the process has up to twice as much, until the next garbage collection.
	maxSilentMemory int64

	// queued, if it is not nil, returns how many packets wait for a client, and dropQueued drops them after its last session. They would
	// only take memory, and hold up sayLost.
	queued     func(id turbotunnel.ClientID) int
	dropQueued func(id turbotunnel.ClientID)
}

// readTimer ends a session whose data does not arrive, or whose client is gone
// while smux does not read.
type readTimer struct {
	*time.Timer
	waiting bool      // smux waits for data
	since   time.Time // when it began to, or when something new arrived last; the time of a long silence is added
	until   time.Time // when it ends in any case, or zero if it is established
	closer  io.Closer // the smux session, or the KCP one until there is one
	packet  time.Time // when the last packet arrived
	used    time.Time // when the last stream closed, or zero
	silent  time.Time // since when it is in sessionTable.silent, or zero
	renewed int       // how often it had run out when it was set again, but timeOver was not called yet
	memory  int64     // what it has held since then, a part of sessionTable.silentMemory

	// Only for short ClientIDs.
	clock    programClock
	replaced *replacedSession // by this session
}

// replacedSession is a session that a newer one with the same ClientID has ended.
type replacedSession struct {
	addr      sessionAddr
	number    uint32 // of the question whether its client still uses it
	asked     int    // how often
	lastAsked time.Time
	isUsed    bool // the answer
	clock     programClock
	isDecided bool // whether that is another client
}

// handover is under way while a ClientID has an accepted session and an older
// one. If these are two clients, the older may poll far more
// often and would collect the answers to the newer one's handshake. So those
// are repeated until the newer session is established.
type handover struct {
	conn    *kcp.UDPSession
	addr    sessionAddr
	packets [][]byte // the latest, oldest first
	until   time.Time
	skip    bool // leave the next response to the older session
}

// patience returns for how long a session with open streams waits for its client. The client calculates it in the same way.
func patience(idleTimeout time.Duration) time.Duration {
	return max(2*idleTimeout, min(12*idleTimeout, maxPatience))
}

func newSessionTable(idleTimeout time.Duration) *sessionTable {
	return &sessionTable{
		start: time.Now(),
		// Clients up to v0.2.9 give up a session after one to two idle timeouts. They
		// cannot tell when the server has, so it must not do so earlier.
		maxSilence:        2 * idleTimeout,
		patience:          patience(idleTimeout),
		maxStalledSilence: max(stalledSilence, 2*idleTimeout),
		open:              make(map[sessionAddr]*kcp.UDPSession),
		numbers:           make(map[turbotunnel.ClientID]int),
		established:       make(map[turbotunnel.ClientID]*kcp.UDPSession),
		handovers:         make(map[turbotunnel.ClientID]*handover),
		timers:            make(map[*kcp.UDPSession]*readTimer),

		sessionEndTimeout: sessionEndTimeout,
		finishedTimeout:   finishedTimeout,
		maxStreams:        maxStreams,
		maxSilentMemory:   defaultSilentMemory,
		window:            256,
	}
}

// push appends conn to list, and returns the oldest one if it is one too many.
func push(list *[]*kcp.UDPSession, conn *kcp.UDPSession, limit int) (oldest *kcp.UDPSession) {
	if len(*list) >= limit {
		oldest = (*list)[0]
		*list = slices.Delete(*list, 0, 1)
	}
	*list = append(*list, conn)
	return oldest
}

// take removes conn from list and reports whether it was there.
func take(list *[]*kcp.UDPSession, conn *kcp.UDPSession) bool {
	i := slices.Index(*list, conn)
	if i < 0 {
		return false
	}
	*list = slices.Delete(*list, i, i+1)
	return true
}

// withClientID returns the sessions in list with this ClientID.
func withClientID(list []*kcp.UDPSession, clientID turbotunnel.ClientID) (conns []*kcp.UDPSession) {
	for _, conn := range list {
		if a, ok := conn.RemoteAddr().(sessionAddr); ok && a.clientID == clientID {
			conns = append(conns, conn)
		}
	}
	return conns
}

// add records a new session.
func (t *sessionTable) add(conn *kcp.UDPSession) {
	t.mu.Lock()
	if addr, ok := conn.RemoteAddr().(sessionAddr); ok {
		if t.open[addr] == nil {
			t.numbers[addr.clientID]++
		}
		t.open[addr] = conn
		lost, _ := t.lost.LoadOrStore(addr.clientID, make(chan []byte, maxLostPackets))
		t.lines.Store(addr, &sessionLine{Line: line.ForServer(t.window), conn: conn, lost: lost.(chan []byte)})
	}
	oldest := push(&t.pending, conn, maxPendingSessions)
	t.forget(oldest)
	t.mu.Unlock()
	if oldest != nil {
		oldest.Close()
	}
}

// accept records that the handshake message of a pending session has checked
// out. It returns an error if the session has made room for a newer one.
func (t *sessionTable) accept(conn *kcp.UDPSession) error {
	t.mu.Lock()
	if !take(&t.pending, conn) {
		t.mu.Unlock()
		return errTooManyPending
	}
	if addr, ok := conn.RemoteAddr().(sessionAddr); ok &&
		(t.established[addr.clientID] != nil || len(withClientID(t.accepted, addr.clientID)) > 0) {
		t.handovers[addr.clientID] = &handover{conn: conn, addr: addr, until: time.Now().Add(repeatTime)}
	}
	// The oldest makes room, or the one that has waited for something new the longest. But that is not one that came a moment ago: its
	// client has only just got the answer.
	limit := max(firstDataTime, t.patience)
	var makesRoom *kcp.UDPSession
	if len(t.accepted) >= maxAcceptedSessions {
		makesRoom = t.accepted[0]
		for _, other := range t.accepted {
			if timer := t.timers[other]; time.Until(timer.until) < limit-t.maxSilence && timer.since.Before(t.timers[makesRoom].since) {
				makesRoom = other
			}
		}
		take(&t.accepted, makesRoom)
		t.forget(makesRoom)
	}
	t.accepted = append(t.accepted, conn)
	now := time.Now()
	t.timers[conn] = &readTimer{Timer: time.AfterFunc(t.maxSilence, func() { t.timeOver(conn) }), closer: conn, waiting: true, since: now, until: now.Add(limit)}
	t.mu.Unlock()
	if makesRoom != nil {
		makesRoom.Close()
	}
	return nil
}

// serve records the smux session of conn, to be closed when the session ends.
func (t *sessionTable) serve(conn *kcp.UDPSession, sess io.Closer) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if timer := t.timers[conn]; timer != nil {
		timer.closer = sess
	}
}

// closer returns what ends the session of conn. smux does not notice that its
// connection is closed while it does not read, so it has to be closed itself,
// which closes the connection too. t.mu must be held.
func (t *sessionTable) closer(conn *kcp.UDPSession) io.Closer {
	if timer := t.timers[conn]; timer != nil {
		return timer.closer
	}
	return conn
}

// timeOver is called when the timer of a session has run out. If no packets arrive any more, one that is in use waits for longer, once.
// Meanwhile, it keeps the queue of its client if that has not got all data. On a slow path, KCP soon makes longer pauses than an unused
// queue stays, and a client that comes back in one would get nothing until its end.
func (t *sessionTable) timeOver(conn *kcp.UDPSession) {
	ends := []*kcp.UDPSession{conn}
	t.mu.Lock()
	timer := t.timers[conn]
	if timer != nil && timer.renewed > 0 { // the client came back in this moment
		timer.renewed--
		t.mu.Unlock()
		return
	}
	if timer != nil && !timer.silent.IsZero() {
		if rest := t.patience - t.maxSilence - time.Since(timer.silent); rest > 0 {
			if addr, ok := conn.RemoteAddr().(sessionAddr); ok && t.queued != nil {
				if l := t.line(addr); l != nil && l.HasData() && len(t.open) <= maxKept {
					t.queued(addr.clientID) // to ask is enough
				}
			}
			timer.Reset(min(rest, t.maxSilence/2))
			t.mu.Unlock()
			return
		}
	}
	// The timer runs out earlier than maxSilence after the last packet only when nothing new has arrived for stallTime.
	if timer != nil && timer.waiting && timer.silent.IsZero() && t.patience > t.maxSilence && time.Since(timer.packet) >= t.maxSilence {
		if sess, ok := timer.closer.(muxSession); ok && (sess.NumStreams() > 0 || !timer.used.IsZero() && timer.packet.Sub(timer.used) < recentUse) {
			ends = nil
			timer.silent, timer.memory = time.Now(), t.memoryOf(conn, sess)
			timer.Reset(min(t.patience-t.maxSilence, t.maxSilence/2))
			t.silent = append(t.silent, conn)
			t.silentMemory += timer.memory
			ends = t.longestSilent(t.silentMemory - t.maxSilentMemory)
		}
	}
	t.mu.Unlock()
	for _, silent := range ends {
		if silent != conn {
			t.silentWarning.log(log.Warnf, "session %08x ends: too many clients do not answer, and their sessions hold more than %d MB; this one has been silent the longest", silent.GetConv(), t.maxSilentMemory>>20)
		}
		t.end(silent)
	}
}

// longestSilent takes sessions that hold about n bytes from the silent ones, and returns them to be ended. t.mu must be held.
func (t *sessionTable) longestSilent(n int64) (conns []*kcp.UDPSession) {
	for n > 0 && len(t.silent) > 0 {
		conn := t.silent[0]
		n -= t.timers[conn].memory
		t.isBack(conn, t.timers[conn])
		conns = append(conns, conn)
	}
	return conns
}

// anySilent returns whether any session waits for longer than maxSilence.
func (t *sessionTable) anySilent() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.silent) > 0
}

// makeRoom ends the sessions that have been silent the longest, until n bytes are free or none is left.
func (t *sessionTable) makeRoom(n int64) {
	t.mu.Lock()
	ends := t.longestSilent(n)
	t.mu.Unlock()
	for _, conn := range ends {
		t.memoryWarning.log(log.Warnf, "session %08x ends, because little memory is left: many clients do not answer, and this one has been silent the longest", conn.GetConv())
		t.end(conn)
	}
}

// streamClosed records that a stream of a session has closed.
func (t *sessionTable) streamClosed(conn *kcp.UDPSession) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if timer := t.timers[conn]; timer != nil {
		timer.used = time.Now()
	}
}

// muxSession is what the table needs of an smux session.
type muxSession interface {
	NumStreams() int
	Unread() int
}

// memoryOf returns about how much memory a session holds that gets no packets. t.mu must be held.
func (t *sessionTable) memoryOf(conn *kcp.UDPSession, sess muxSession) int64 {
	memory := sessionMemory + sess.NumStreams()*streamMemory + sess.Unread()
	if addr, ok := conn.RemoteAddr().(sessionAddr); ok && t.queued != nil {
		memory += t.queued(addr.clientID) * packetMemory
	}
	return int64(memory)
}

func (t *sessionTable) end(conn *kcp.UDPSession) {
	t.mu.Lock()
	c := t.closer(conn)
	t.forget(conn)
	t.mu.Unlock()
	c.Close()
}

// isBack makes a session one that is not silent any more. t.mu must be held.
func (t *sessionTable) isBack(conn *kcp.UDPSession, timer *readTimer) {
	if take(&t.silent, conn) {
		t.silentMemory -= timer.memory
		timer.silent, timer.memory = time.Time{}, 0
	}
}

// establish makes an accepted session that has received data the session of its
// ClientID, and closes those before it. That includes accepted ones, whose first
// data would otherwise end this session later.
func (t *sessionTable) establish(conn *kcp.UDPSession) {
	addr, ok := conn.RemoteAddr().(sessionAddr)
	if !ok {
		return
	}
	t.mu.Lock()
	var older []*kcp.UDPSession
	if i := slices.Index(t.accepted, conn); i >= 0 { // it may have ended meanwhile
		older = withClientID(t.accepted[:i], addr.clientID)
		for _, c := range older {
			take(&t.accepted, c)
		}
		take(&t.accepted, conn)
		if previous := t.established[addr.clientID]; previous != nil {
			older = append(older, previous)
			if a, ok := previous.RemoteAddr().(sessionAddr); ok && a.clientID.Len() < turbotunnel.DefaultClientIDSize {
				t.timers[conn].replaced = &replacedSession{addr: a, number: rand.Uint32()}
			}
		}
		t.established[addr.clientID] = conn
		t.timers[conn].until = time.Time{}
		t.endHandover(addr.clientID, conn)
	}
	var closers []io.Closer
	for _, c := range older {
		closers = append(closers, t.closer(c))
		t.forget(c)
	}
	t.mu.Unlock()
	for _, c := range closers {
		c.Close()
	}
}

// wait records that smux begins to wait for data of a session, or stops to. It
// does not read when streams do not take their data. Then the client may have
// little to send for a long time.
func (t *sessionTable) wait(conn *kcp.UDPSession, waiting bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if timer := t.timers[conn]; timer != nil {
		t.isBack(conn, timer)
		timer.waiting = waiting
		if waiting {
			timer.since = time.Now()
			timer.renew(t.maxSilence)
		} else {
			timer.renew(t.maxStalledSilence)
		}
	}
}

// renew sets the timer again. sessionTable.mu must be held.
func (r *readTimer) renew(d time.Duration) {
	if !r.until.IsZero() {
		d = min(d, time.Until(r.until))
	}
	if !r.Stop() {
		r.renewed++
	}
	r.Reset(d)
}

// stallTime returns for how long the packets of an established session keep it although nothing new arrives. Before that, it is patience.
func (t *sessionTable) stallTime() time.Duration { return max(maxStall*t.maxSilence, t.patience) }

// seen records that a packet of a session has arrived, and reports whether the
// session is open. But only data is proof that the client is there, so while
// smux waits for it, packets without anything new count only for some time, see goesOn.
func (t *sessionTable) seen(addr sessionAddr) (open bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if timer := t.timers[t.open[addr]]; timer != nil { // also before the first record, which can be as slow as others
		conn := t.open[addr]
		if !timer.silent.IsZero() { // no data could arrive since the last packet, so that time does not count below
			timer.since = timer.since.Add(min(time.Since(timer.packet), time.Since(timer.since)))
			t.isBack(conn, timer)
		}
		timer.packet = time.Now()
		d := t.maxStalledSilence
		if timer.waiting {
			stallTime := t.stallTime()
			if !timer.until.IsZero() {
				stallTime = t.patience
			}
			d = min(t.maxSilence, stallTime-time.Since(timer.since))
		}
		if d > 0 {
			timer.renew(d)
		}
	}
	return t.open[addr] != nil
}

// goesOn records that data of the client has arrived that was not there before. smux hears of it only when a whole record of up to 2 kB is
// there, which can take longer than stallTime, see kcpcheck.Arrived.
func (t *sessionTable) goesOn(conn *kcp.UDPSession) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if timer := t.timers[conn]; timer != nil && timer.waiting {
		timer.since = time.Now()
		timer.renew(t.maxSilence)
	}
}

// forget makes conn, which may be nil, no longer count as open. It is called
// before the server closes conn, so that the packets that are read from then on
// do not open it again. One that is being read at that moment still can. t.mu
// must be held.
func (t *sessionTable) forget(conn *kcp.UDPSession) {
	if conn == nil {
		return
	}
	// A newer session may have the same address.
	if addr, ok := conn.RemoteAddr().(sessionAddr); ok && t.open[addr] == conn {
		delete(t.open, addr)
		t.lines.Delete(addr)
		if t.numbers[addr.clientID]--; t.numbers[addr.clientID] <= 0 {
			delete(t.numbers, addr.clientID)
			t.lost.Delete(addr.clientID)
		}
	}
}

// remove forgets a session that ended. It reports whether the table still had
// it, rather than having closed it for a newer one.
func (t *sessionTable) remove(conn *kcp.UDPSession) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	known := take(&t.pending, conn) || take(&t.accepted, conn)
	t.forget(conn)
	if timer := t.timers[conn]; timer != nil {
		timer.Stop()
		t.isBack(conn, timer)
		delete(t.timers, conn)
	}
	if addr, ok := conn.RemoteAddr().(sessionAddr); ok {
		if t.established[addr.clientID] == conn {
			delete(t.established, addr.clientID)
			known = true
		}
		t.endHandover(addr.clientID, conn)
		if t.ended != nil {
			t.ended(addr)
		}
		if t.dropQueued != nil && t.established[addr.clientID] == nil && len(withClientID(t.accepted, addr.clientID))+len(withClientID(t.pending, addr.clientID)) == 0 {
			t.dropQueued(addr.clientID)
		}
	}
	return known
}

func (t *sessionTable) endHandover(clientID turbotunnel.ClientID, conn *kcp.UDPSession) {
	if h := t.handovers[clientID]; h != nil && h.conn == conn {
		delete(t.handovers, clientID)
	}
}

// keep stores a copy of p for repeats if addr is the newer session of a
// handover.
func (t *sessionTable) keep(p []byte, addr sessionAddr) {
	t.mu.Lock()
	defer t.mu.Unlock()
	h := t.handovers[addr.clientID]
	if h == nil || h.addr != addr {
		return
	}
	if len(h.packets) >= maxRepeats {
		h.packets = slices.Delete(h.packets, 0, 1)
	}
	h.packets = append(h.packets, bytes.Clone(p))
}

// repeats returns the packets to repeat in a response to clientID that has room
// for limit bytes, length prefixes included. Every other response has none, so
// that the older session goes on.
func (t *sessionTable) repeats(clientID turbotunnel.ClientID, limit int) [][]byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	h := t.handovers[clientID]
	if h == nil {
		return nil
	}
	if time.Now().After(h.until) {
		delete(t.handovers, clientID)
		return nil
	}
	h.skip = !h.skip
	if !h.skip {
		return nil
	}
	first := len(h.packets)
	for first > 0 && limit >= 2+len(h.packets[first-1]) {
		first--
		limit -= 2 + len(h.packets[first])
	}
	return slices.Clone(h.packets[first:])
}

// sessionConn is the KCP connection of a session, for the Noise channel. The first
// write shows that the handshake message of the client has checked out.
type sessionConn struct {
	*kcp.UDPSession
	sessions  *sessionTable
	writeOnce sync.Once
	writeErr  error

	// Whether the client has sent a full packet. Its queries have hardly longer
	// names than the one with that packet: a filler can add two letters.
	fullPacket atomic.Bool
	mtu, basis int // what Write has set, or 0, and what it was based on
}

// Read finds out whether the client has sent a full packet. The Noise channel reads
// exactly the rest of a message, and KCP returns at most one segment. If that is less,
// the client has cut the message there, which it does only when a packet is full. With
// the default settings, already its handshake message needs two packets.
func (c *sessionConn) Read(p []byte) (int, error) {
	n, err := c.UDPSession.Read(p)
	if 0 < n && n < len(p) {
		c.fullPacket.Store(true)
	}
	return n, err
}

// Write makes the packets for p as large as the names of the client and its record type allow. They
// get smaller if one of its queries has a longer name after all, or another type with less room, and
// with the types that have the data in a name also when a longer domain is added. They get larger only
// when the names become known, or when the client uses other types than before. Packets that are too large by then wait for a query with a
// shorter name, such as a poll.
func (c *sessionConn) Write(p []byte) (int, error) {
	c.writeOnce.Do(func() { c.writeErr = c.sessions.accept(c.UDPSession) })
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	if addr, ok := c.RemoteAddr().(sessionAddr); ok && c.sessions.mtu != nil {
		mtu, basis := c.sessions.mtu(addr.clientID, c.fullPacket.Load())
		if mtu > 0 && (c.mtu == 0 || mtu < c.mtu || basis != c.basis) {
			if mtu != c.mtu {
				c.SetMtu(mtu)
				log.Debugf("session %08x: MTU %d", addr.conv, mtu)
			}
			c.mtu, c.basis = mtu, basis
		}
		if l := c.sessions.line(addr); l != nil {
			l.SetSegment(c.mtu - kcp.IKCP_OVERHEAD)
			l.Taken(len(p)) // before KCP has it, because the first packet can leave during the Write
		}
	}
	return c.UDPSession.Write(p)
}

// smuxConn is the Noise channel of a session, for smux.
type smuxConn struct {
	io.ReadWriteCloser
	conn      *kcp.UDPSession
	sessions  *sessionTable
	establish sync.Once
}

// WaitForRoom is called by smux before it chooses the next frame, so that a small answer does not have to wait behind downloads. smux sends the
// beginning of each stream first, but only from what KCP does not have yet, and with 10 queries per second, a full window of KCP takes 25 s.
func (c *smuxConn) WaitForRoom(closed <-chan struct{}) {
	if addr, ok := c.conn.RemoteAddr().(sessionAddr); ok {
		if l := c.sessions.line(addr); l != nil {
			l.Wait(closed)
		}
	}
}

func (c *smuxConn) Read(p []byte) (int, error) {
	c.sessions.wait(c.conn, true)
	defer c.sessions.wait(c.conn, false)
	n, err := c.ReadWriteCloser.Read(p)
	if n > 0 {
		// The first data is proof that the client is there: only it can
		// encrypt for this session.
		c.establish.Do(func() { c.sessions.establish(c.conn) })
	}
	return n, err
}
