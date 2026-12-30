package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/net2share/vaydns/internal/kcpcheck"
	"github.com/net2share/vaydns/turbotunnel"
	log "github.com/sirupsen/logrus"
	"github.com/xtaci/kcp-go/v5"
)

const (
	// maxPendingSessions is how many sessions may wait for their handshake at
	// once, and maxAcceptedSessions how many for the client's first data after
	// it, which an idle client sends only with its first keepalive. Each holds
	// up to about a megabyte. Past the limit, the oldest makes room.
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
	// keep it although no data gets complete.
	maxStall = 5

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

func (c sessionPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if a, ok := addr.(sessionAddr); ok {
		c.sessions.keep(p, a)
		addr = a.clientID
	}
	return c.QueuePacketConn.WriteTo(p, addr)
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
// An established session ends when smux has waited for data for maxSilence while
// no packet of the session arrived, or for maxStall times as long in any case.
// While smux does not wait for data, it ends when no packet has arrived for
// maxStalledSilence. An accepted one ends when it has not been established after
// maxSilence.
type sessionTable struct {
	start             time.Time // of our clock for programClock
	maxSilence        time.Duration
	maxStalledSilence time.Duration
	mu                sync.Mutex
	open              map[sessionAddr]*kcp.UDPSession // all that have not ended
	pending           []*kcp.UDPSession               // oldest first
	accepted          []*kcp.UDPSession               // oldest first
	established       map[turbotunnel.ClientID]*kcp.UDPSession
	handovers         map[turbotunnel.ClientID]*handover
	timers            map[*kcp.UDPSession]*readTimer // of accepted and established ones

	handshakeWarning limitedWarning // for sessions without a Noise handshake
	sameIDWarning    limitedWarning // for clients with the same short ClientID
	streamsWarning   limitedWarning // for streams above maxStreams

	// mtu returns the size of KCP packets that fit into the responses to all queries
	// of a client, or 0 to leave it as it is, and a number for what this is based on: with
	// another one than before, packets can also get larger. namesAreKnown is whether the client
	// has sent a name of its full length. If mtu is nil, sessions keep the size that they start with.
	mtu func(id turbotunnel.ClientID, namesAreKnown bool) (mtu, basis int)

	// ended, if it is not nil, is called at the end of each session.
	ended func(addr sessionAddr)

	// The constants of the same names, which tests shorten.
	sessionEndTimeout, finishedTimeout time.Duration
	maxStreams                         int
}

// readTimer ends a session whose data does not arrive, or whose client is gone
// while smux does not read.
type readTimer struct {
	*time.Timer
	waiting bool      // smux waits for data
	since   time.Time // when it began to
	closer  io.Closer // the smux session, or the KCP one until there is one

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

func newSessionTable(idleTimeout time.Duration) *sessionTable {
	return &sessionTable{
		start: time.Now(),
		// Clients up to v0.2.9 give up a session after one to two idle timeouts. They
		// cannot tell when the server has, so it must not do so earlier.
		maxSilence:        2 * idleTimeout,
		maxStalledSilence: max(stalledSilence, 2*idleTimeout),
		open:              make(map[sessionAddr]*kcp.UDPSession),
		established:       make(map[turbotunnel.ClientID]*kcp.UDPSession),
		handovers:         make(map[turbotunnel.ClientID]*handover),
		timers:            make(map[*kcp.UDPSession]*readTimer),

		sessionEndTimeout: sessionEndTimeout,
		finishedTimeout:   finishedTimeout,
		maxStreams:        maxStreams,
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
		t.open[addr] = conn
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
	oldest := push(&t.accepted, conn, maxAcceptedSessions)
	t.forget(oldest)
	t.timers[conn] = &readTimer{Timer: time.AfterFunc(t.maxSilence, func() { t.end(conn) }), closer: conn}
	t.mu.Unlock()
	if oldest != nil {
		oldest.Close()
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

func (t *sessionTable) end(conn *kcp.UDPSession) {
	t.mu.Lock()
	c := t.closer(conn)
	t.forget(conn)
	t.mu.Unlock()
	c.Close()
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
		timer.Stop()
		timer.waiting = waiting
		if waiting {
			timer.since = time.Now()
			timer.Reset(t.maxSilence)
		} else {
			timer.Reset(t.maxStalledSilence)
		}
	}
}

// seen records that a packet of a session has arrived, and reports whether the
// session is open. The packet may complete no data yet: on a slow or lossy path,
// that can take long. But only data is proof that the client is there, so while
// smux waits for it, packets count only for some time.
func (t *sessionTable) seen(addr sessionAddr) (open bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if conn := t.established[addr.clientID]; conn != nil && conn.RemoteAddr() == net.Addr(addr) {
		timer := t.timers[conn]
		d := t.maxStalledSilence
		if timer.waiting {
			d = min(t.maxSilence, maxStall*t.maxSilence-time.Since(timer.since))
		}
		if d > 0 && timer.Stop() { // it has not run out
			timer.Reset(d)
		}
	}
	return t.open[addr] != nil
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
