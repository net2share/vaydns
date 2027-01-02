package client

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"iter"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/net2share/vaydns/internal/kcpcheck"
	"github.com/net2share/vaydns/internal/line"
	"github.com/net2share/vaydns/internal/smux"
	"github.com/xtaci/kcp-go/v5"
)

const (
	// maxStall is for how many times maxSilence a session goes on while data arrives
	// but no message gets complete. On very slow and lossy paths, that can take almost
	// a minute. But when only small answers get through, a lost large one never
	// arrives. Servers before v0.4.2 have the same limit, later ones go on as long as
	// something new arrives.
	maxStall = 5
	// resumeTime is how long to wait for data after the whole program was stopped for
	// some time, for example by the system of a phone.
	resumeTime = 3 * time.Second
	// How often KCP runs, in ms: while the tunnel is in use, and when programs have
	// neither sent nor got anything for idleAfter. Each run wakes the processor several
	// times. But some acknowledgements wait for the next run, and the server needs the
	// queries that carry them, or data arrives later. kcp-go would take 0 as 10, not as
	// its default. Since v5.7.11 it stops its timer in a quiet session: with such a
	// version, the idle interval is not needed any more.
	kcpInterval     = 10
	kcpIdleInterval = 50
	idleAfter       = 10 * time.Second
	// smuxHeader is the length of a frame without data, such as a keepalive. As a Noise
	// message, it has 2 bytes more for the length and 16 for the tag.
	smuxHeader      = 8
	keepaliveLength = 2 + smuxHeader + 16
	// lostTime is how long to wait for other packets of a session after a server has
	// said that it does not have it. When a tunnel moves to another server, both may get
	// queries for a while, and only one of them has the session. If it is quiet, nothing
	// arrives until the next keepalive, so the wait is at least KeepAlive.
	lostTime = 3 * time.Second
	// lostAfterOutage is the same after an outage. Then no other server has answered for a
	// long time, so there is most likely none.
	lostAfterOutage = time.Second
	// outageAfter is for how long after the next keepalive the server may be quiet before that
	// counts as an outage. See answered.
	outageAfter = 3 * time.Second
	// maxPatience is the most that a session waits for the first answer after an outage, unless
	// IdleTimeout is more than half of it. See Tunnel.patience.
	maxPatience = 2 * time.Minute
	// maxReturns is how often answers can come back after a silence without anything new in one of the directions. After that, the session
	// waits no longer than usual. Otherwise, one that cannot go on would wait for ever, for example if a filter does not like a packet, and
	// lets nothing at all through for a while each time that it comes.
	maxReturns = 2
	// silentTime is after how long without a packet the network may have failed, in
	// addition to the time that the path needs. See skipLateTime.
	silentTime = time.Second
	// Up to usualTime, or twice the median of the last ages, the age of an acknowledged
	// packet is not unusual. See skipLateTime.
	usualTime = 300 * time.Millisecond
	lastAges  = 32
)

// liveness tells whether the server still sends data in a session. On a slow or
// lossy path, it can take long until an smux frame is complete or lost data has
// arrived again, so this looks at the single packets. It also makes KCP run less often
// while the tunnel is idle.
type liveness struct {
	log   logger        // nil means that of logrus
	conv  atomic.Uint32 // KCP conversation
	start time.Time
	data  atomic.Int64 // when data arrived last; since start
	wait  atomic.Int64 // when smux began to wait for data, or 0 if it does not; since start
	used  atomic.Int64 // when a program sent or got data last; since start

	setInterval func(ms int)         // sets how often KCP runs
	timeout     func() time.Duration // of KCP, after which it repeats a segment

	reached atomic.Bool                   // whether any packet of the conversation has arrived
	next    atomic.Pointer[chan struct{}] // see nextPacket
	grace   atomic.Int64                  // see giveTime; since start

	// See answered. The times are since start.
	quiet    time.Duration // without any answer, after which there is an outage
	patience time.Duration // without any answer, after which the session ends, if that is longer than usual; set before watch
	answer   atomic.Int64  // when the server has answered a query last, or 0
	outage   atomic.Pointer[outage]
	returns  returns
	held     atomic.Pointer[chan struct{}] // in a long silence, closed at the next answer; see holdBack
	waiting  chan struct{}                 // gets a value when a program wants something meanwhile, see isWanted
	kept     atomic.Int64                  // when the last keepalive went to KCP; since start
	back     atomic.Int64                  // when an answer has ended the last such silence, or 0; since start
	part     answeredPart

	ended atomic.Pointer[error] // see reason

	sentLock sync.Mutex
	sent     sentPacket   // the last data that KCP has sent, see again
	until    uint32       // the number after all data that KCP has sent
	fresh    []sentPacket // in a silence, the packets that had new data, see question

	stuck stuck

	line *line.Line // the data that waits for a query, and what is on its way
	// writing is held from the check for room in the queue until the packet is in it, because KCP and the timers of held copies
	// write at the same time. A packet that is lost there after line has counted it would be waited for.
	writing sync.Mutex
	acks    ackList

	datagrams atomic.Bool // whether queries are sent over UDP, for skipLateTime

	// Only for skipLateTime: when the last packet arrived, and the first one after the last
	// silence, whether KCP has measured the path since then, and the last ages.
	last, resumed time.Time
	measured      bool
	ages          []time.Duration
	median        time.Duration // of ages

	sess     atomic.Pointer[smux.Session] // nil during the handshake
	lost     atomic.Int64                 // when a server said that it does not have the session, or 0; since start
	lostTime time.Duration                // the constant or KeepAlive; set before sess
}

func newLiveness() *liveness {
	// A moment ago, because the clock of Windows can stand still for 16 ms, and now must
	// not return 0, which has another meaning for wait and lost.
	return &liveness{start: time.Now().Add(-1), line: line.New(0), waiting: make(chan struct{}, 1), setInterval: func(int) {}, timeout: func() time.Duration { return 0 }, stuck: stuck{queries: new(queryCount), last: new(atomic.Pointer[time.Time])}}
}

func (l *liveness) now() int64 { return int64(time.Since(l.start)) }

// use notes that a program sends or gets data.
func (l *liveness) use() {
	l.used.Store(l.now())
	l.setInterval(kcpInterval)
}

func (l *liveness) logger() logger {
	if l.log == nil {
		return logrusLogger
	}
	return l.log
}

// silence returns for how long smux has been waiting for data from the server without any.
func (l *liveness) silence() time.Duration {
	wait := l.wait.Load()
	if wait == 0 {
		return 0
	}
	return time.Duration(l.now() - max(wait, l.data.Load()))
}

// unanswered returns for how long the server has not answered any query.
func (l *liveness) unanswered() time.Duration {
	if answer := l.answer.Load(); answer != 0 {
		return time.Duration(l.now() - answer)
	}
	return 0
}

// waitsFor returns for how much longer the session waits for an answer in a silence. While no program takes its data, smux does not wait for
// any, and that time does not count.
func (l *liveness) waitsFor() time.Duration {
	wait := l.wait.Load()
	if wait == 0 {
		return l.patience
	}
	silent := max(wait, l.data.Load())
	if o := l.outage.Load(); o != nil {
		silent = o.silent
	}
	return max(l.waitTime()-time.Duration(l.now()-silent), 0)
}

// nextPacket returns a channel that is closed when the next packet of the server arrives. An
// acknowledgement is enough.
func (l *liveness) nextPacket() <-chan struct{} {
	l.isWanted()
	for {
		if next := l.next.Load(); next != nil {
			return *next
		}
		next := make(chan struct{})
		if l.next.CompareAndSwap(nil, &next) {
			return next
		}
	}
}

// holdBack is for a long silence. All data that waits for a confirmation would be repeated again and again, and each keepalive is some more.
// When the server is away, all its clients do that at the same time, and a resolver that gets too many queries for a domain can go silent
// for much longer. So until the next answer, only the questions of resetting.ask leave, and only one keepalive each heldKeepalive goes to
// KCP, and with the questions to the server. limit is how long the silence has to be.
func (l *liveness) holdBack(limit time.Duration) {
	heard := make(chan struct{})
	if l.held.CompareAndSwap(nil, &heard) && l.unanswered() < limit { // the answer has come in this moment
		l.release()
	}
}

// isNewServer returns whether the server is v0.3.0 or later for sure. If only the answers get lost, older ones end a session after 10 to 20
// seconds without a complete message, and rare queries are not enough for that. They buffer 1 MiB for a stream, and dnstt 1 MiB or 64 KiB.
// Before the first stream, nobody knows, and then the server counts as an old one.
func (l *liveness) isNewServer() bool {
	sess := l.sess.Load()
	return sess != nil && sess.PeerBuffer() >= 256<<10 && sess.PeerBuffer() < 1<<20
}

// heldKeepalive is rare, but if only the answers get lost, a server ends a session after at least 10 times its
// -idle-timeout without a complete message.
const heldKeepalive = 4 * time.Second

// isWanted is for when a program opens a connection or sends something. In a long silence, the next question then goes at once, because
// somebody waits for the end of it.
func (l *liveness) isWanted() {
	if l.held.Load() != nil {
		select {
		case l.waiting <- struct{}{}:
		default:
		}
	}
}

// release is for an answer of the server, for a new session, and for when there are no questions. It returns whether queries were held back.
func (l *liveness) release() bool {
	heard := l.held.Swap(nil)
	if heard != nil {
		close(*heard)
	}
	return heard != nil
}

// After a silence in which queries were held back, a query leaves at least each fetchPause for fetchTime while a program has a connection.
// Data comes only with answers, and nearly all queries leave because of one. So on a path that loses many, a download can run dry, and
// then it takes seconds until the server can repeat what is missing. Without holdBack, KCP still repeats what it has sent in the silence,
// and each of these packets is a query, too.
const (
	fetchPause = 100 * time.Millisecond
	fetchTime  = 5 * time.Second
)

func (l *liveness) isFetching() bool {
	back, sess := l.back.Load(), l.sess.Load()
	return back != 0 && l.now()-back < int64(fetchTime) && sess != nil && sess.NumStreams() > 0
}

// answeredPart measures which part of the queries has an answer. It looks only at the moments of answers: there are about as many queries
// under way at each of them, and what was sent in a silence does not count.
type answeredPart struct {
	mu            sync.Mutex
	begin, middle queriesAt
	part          float64 // or 0 if it is not known
}

type queriesAt struct {
	time           time.Time
	sent, answered int64
}

// partTime and partQueries are the least that answeredPart looks at, and it is up to twice as much.
const (
	partTime    = 10 * time.Second
	partQueries = 30
)

// note is for an answer. isFirst is whether it is the first one, or the first one after a silence.
func (a *answeredPart) note(now time.Time, sent, answered int64, isFirst bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	here := queriesAt{now, sent, answered}
	isEnough := func(since queriesAt) bool { return now.Sub(since.time) >= partTime && sent-since.sent >= partQueries }
	if isFirst {
		a.begin, a.middle = here, here
		return
	}
	if isEnough(a.begin) {
		a.part = min(float64(answered-a.begin.answered)/float64(sent-a.begin.sent), 1)
	}
	if isEnough(a.middle) {
		a.begin, a.middle = a.middle, here
	}
}

// heldPause returns how long to wait between two questions of a silence, so that about one each 0.2 s gets through in both directions when
// the silence is over. A good path, which most clients have, needs few questions for that, and one that loses many up to twice as many. If
// it is not known how many get lost, the pause is the shortest one.
func (l *liveness) heldPause() time.Duration {
	l.part.mu.Lock()
	defer l.part.mu.Unlock()
	return max(time.Duration(l.part.part*float64(mostHeldPause)), leastHeldPause)
}

// giveTime makes sure that the session does not end for lack of data within d from now on,
// but not again and again.
func (l *liveness) giveTime(d time.Duration) { l.grace.Store(l.now() + int64(d)) }

// outage is a time without any answer, after which nothing has shown yet that the server still
// has the session.
type outage struct {
	silent int64 // since when there was no data before it
	begin  int64 // the last answer before it
	over   int64 // the first answer after it, or after another pause of resumeTime
}

// returns counts how often the server has answered again after a silence since both directions got something new. See maxReturns.
type returns struct {
	mu    sync.Mutex
	times int
	since progress
}

// isOver is whether something new has got through in both directions. With keepalives, that is so soon after each outage.
func (r *returns) isOver(p progress) bool { return p.sent != r.since.sent && p.got != r.since.got }

func (r *returns) add(p progress) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.times == 0 || r.isOver(p):
		r.times, r.since = 0, p
	case p.isLate: // during a download, the acknowledgement for our data can still wait at the server behind hundreds of packets
		return
	}
	r.times++
}

func (r *returns) tooMany(p progress) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.times >= maxReturns && !r.isOver(p)
}

// waitTime returns patience, or 0 if it makes no sense to wait again.
func (l *liveness) waitTime() time.Duration {
	if l.returns.tooMany(l.stuck.progress()) {
		return 0
	}
	return l.patience
}

// answered is called for every answer of the server, also if it has nothing for this session.
func (l *liveness) answered() {
	now := l.now()
	last := l.answer.Swap(now)
	if l.release() {
		l.back.Store(now)
	}
	pause := time.Duration(now - last)
	l.part.note(time.Now(), l.stuck.queries.sent.Load(), l.stuck.queries.answered.Load(), last == 0 || pause > l.quiet)
	if last != 0 && pause > l.quiet {
		l.returns.add(l.stuck.progress())
	}
	if o := l.outage.Load(); o != nil {
		if pause > resumeTime {
			l.outage.CompareAndSwap(o, &outage{o.silent, o.begin, now})
		}
	} else if last != 0 && pause > l.quiet {
		silent := now
		if wait := l.wait.Load(); wait != 0 {
			silent = max(wait, l.data.Load())
		}
		l.outage.Store(&outage{silent, last, now})
	}
}

// survived ends the outage if p, a packet of the conversation, shows that the server still has
// the session: it acknowledges something that KCP has sent during the outage, or data goes on
// arriving. The first packets can be from before: a server that has given up the session still
// sends what is in its queue. One that was started again may acknowledge data as well, but it
// does not have all before it.
func (l *liveness) survived(p []byte) {
	o := l.outage.Load()
	if o == nil {
		return
	}
	now, ack := l.now(), lastSegment(p, kcp.IKCP_CMD_ACK)
	if ack != nil && binary.LittleEndian.Uint32(ack[16:]) > 0 && int64(l.sentTime(ack).Sub(l.start)) > o.begin+int64(time.Second) ||
		time.Duration(now-o.over) > resumeTime && lastSegment(p, kcp.IKCP_CMD_PUSH) != nil {
		l.data.Store(now)
		// The time for the rest of a message begins again as well: nothing could arrive in the outage.
		if wait := l.wait.Load(); wait != 0 {
			l.wait.CompareAndSwap(wait, now)
		}
		l.outage.CompareAndSwap(o, nil)
	}
}

// afterOutage returns for how much longer to wait for data because of an outage. As long as
// the server does not answer any query, nothing says that it has lost the session, so the client
// waits for patience. When it has answered again for resumeTime without
// data, it does not have it any more. One answer says little: a resolver may send queries from
// before on at once, while the client pauses.
func (l *liveness) afterOutage(maxSilence, silent time.Duration) time.Duration {
	now, answer, o := l.now(), l.answer.Load(), l.outage.Load()
	isQuiet := time.Duration(now-answer) > l.quiet
	left := max(maxSilence*4/3, l.waitTime()) - silent
	switch {
	case answer == 0 || o == nil && !isQuiet:
		return 0
	case o != nil:
		since := max(o.over, l.data.Load())
		if !isQuiet && time.Duration(answer-since) >= resumeTime {
			return 0
		}
		left = max(left, time.Duration(since-now)+resumeTime)
	}
	return min(left, time.Second) // it may answer again soon
}

// received is called for every packet of the conversation.
func (l *liveness) received() {
	if !l.reached.Load() {
		l.reached.Store(true)
	}
	if l.next.Load() != nil {
		if next := l.next.Swap(nil); next != nil {
			close(*next)
		}
	}
}

// reason returns why watch has ended the session.
func (l *liveness) reason() error {
	if err := l.ended.Load(); err != nil {
		return *err
	}
	return errSessionClosed
}

// left returns how long the session may still go on if nothing changes, and otherwise
// why it ends. late is by how much the timer of watch was too late.
//
// When local connections do not take their data, smux stops reading: then it is not
// the server that is silent.
func (l *liveness) left(maxSilence, late time.Duration) (time.Duration, string) {
	wait := l.wait.Load()
	if wait == 0 {
		return maxSilence, ""
	}
	now := l.now()
	silent := time.Duration(now - max(wait, l.data.Load()))
	if o := l.outage.Load(); o != nil {
		silent = time.Duration(now - o.silent)
	}
	stalled := time.Duration(now - wait)
	left := min(maxSilence-silent, maxStall*maxSilence-stalled)
	if silent < 2*maxSilence { // after that, the server has given up as well
		left = max(left, time.Duration(l.grace.Load()-now))
	}
	if left <= 0 && silent >= maxSilence {
		left = l.afterOutage(maxSilence, silent)
	}
	switch {
	case left > 0:
		return left, ""
	case late > time.Second: // what has arrived in the meantime is not read yet
		return resumeTime, ""
	case silent >= maxSilence:
		return 0, fmt.Sprintf("no data from the server for %v", silent.Round(time.Second))
	default:
		return 0, fmt.Sprintf("no complete data from the server for %v, only parts", stalled.Round(time.Second))
	}
}

// begin is called when the handshake is over.
func (l *liveness) begin(sess *smux.Session, keepAlive time.Duration) {
	l.lostTime = max(lostTime, keepAlive)
	l.sess.Store(sess)
}

// watch closes a session when smux cannot read it any more, or when it is dead.
func (l *liveness) watch(sess *smux.Session, maxSilence time.Duration) {
	failed := make(chan error, 1)
	go func() {
		// The server opens no streams, so this waits until smux stops reading.
		var err error
		for err == nil {
			_, err = sess.AcceptStream()
		}
		failed <- err
	}()
	due := time.Now().Add(maxSilence)
	timer := time.NewTimer(maxSilence)
	defer timer.Stop()
	for {
		select {
		case <-sess.CloseChan():
			return
		case err := <-failed:
			if !sess.IsClosed() {
				if shouldLogCopyError(err) {
					l.logger().Warnf("session %08x: %v", l.conv.Load(), err)
				}
				l.ended.Store(&err)
			}
			sess.Close()
			return
		case <-timer.C:
			left, reason := l.left(maxSilence, time.Since(due))
			if left <= 0 {
				l.logger().Warnf("session %08x: %s", l.conv.Load(), reason)
				err := errors.New(reason)
				l.ended.Store(&err)
				sess.Close()
				return
			}
			due = time.Now().Add(left)
			timer.Reset(left)
		}
	}
}

// livePacketConn is what KCP reads from. It passes on only the packets that KCP
// can take.
type livePacketConn struct {
	net.PacketConn
	*liveness
}

func (c livePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	for err == nil && !kcpcheck.Valid(p[:n]) {
		if n == 4 && binary.LittleEndian.Uint32(p) == c.conv.Load() { // only the number of the conversation
			c.serverLost()
		}
		n, addr, err = c.PacketConn.ReadFrom(p)
	}
	if conv := c.conv.Load(); err == nil && conv != 0 {
		if binary.LittleEndian.Uint32(p) == conv {
			c.lost.Store(0)
		}
		length := dataLength(p[:n], conv)
		if length >= 0 {
			c.data.Store(c.now())
		}
		if length > keepaliveLength {
			c.use()
		}
		if n >= kcp.IKCP_OVERHEAD && binary.LittleEndian.Uint32(p) == conv {
			c.survived(p[:n]) // first, for waitForLife
			c.received()
			c.line.Received(p[:n], time.Now())
			if c.stuck.receive(p[:n], time.Now(), c.timeout()) {
				c.isStuck()
			}
			n = c.skipLateTime(p, n, time.Now())
		}
	}
	return n, addr, err
}

// skipLateTime is called for every packet of the conversation, with its length, and returns
// the new one. KCP takes the age of an acknowledged packet for the time that the path needs,
// and a few high ones are enough to make it wait for seconds before it repeats what gets
// lost. But some answers are late for another reason: the resolver has lost the query or the
// answer, and asked the server again. So KCP does not measure with ages that are unusual for
// this path. On a slow one, high ones are not.
//
// After an outage, resolvers answer all the queries that they could not pass on before. So
// after a silence, what KCP sent before the first packet arrived does not count either. But
// the path may also have become slow. So once there was another age, it takes the first packet
// after the next silence.
//
// This is only for UDP. On a connection to the resolver, what gets lost delays all that
// comes after it, and high ages mean that too much waits already.
func (l *liveness) skipLateTime(p []byte, n int, now time.Time) int {
	if !l.datagrams.Load() {
		return n
	}
	if !l.last.IsZero() && l.measured && now.Sub(l.last) > silentTime+l.median {
		l.resumed, l.measured = now, false
	}
	l.last = now
	ack := lastSegment(p[:n], kcp.IKCP_CMD_ACK)
	if ack == nil {
		return n
	}
	sentAt := l.sentTime(ack)
	if sentAt.After(l.resumed) {
		l.measured = true
		if l.isUsual(now.Sub(sentAt)) {
			return n
		}
	}
	if len(p) < n+kcp.IKCP_OVERHEAD || !kcpcheck.Exact(p[:n]) {
		return n
	}
	// KCP measures with the last acknowledgement in a packet, unless its time is in the
	// future. This one is for the data before una, which KCP does not have any more.
	last := p[n : n+kcp.IKCP_OVERHEAD]
	copy(last, ack[:kcp.IKCP_OVERHEAD])
	binary.LittleEndian.PutUint32(last[8:], binary.LittleEndian.Uint32(ack[8:])+1<<30)
	binary.LittleEndian.PutUint32(last[12:], binary.LittleEndian.Uint32(ack[16:])-1)
	return n + kcp.IKCP_OVERHEAD
}

// sentTime returns when KCP has sent what ack, a segment of the server, acknowledges.
func (l *liveness) sentTime(ack []byte) time.Time {
	l.sentLock.Lock()
	defer l.sentLock.Unlock()
	sent := lastSegment(l.sent.p, kcp.IKCP_CMD_PUSH)
	if sent == nil {
		return l.sent.at
	}
	// KCP's clock at sent.at
	later := int32(binary.LittleEndian.Uint32(sent[8:]) - binary.LittleEndian.Uint32(ack[8:]))
	return l.sent.at.Add(-time.Duration(later) * time.Millisecond)
}

// isUsual returns whether an age is not much higher than the last ones, and remembers it.
func (l *liveness) isUsual(age time.Duration) bool {
	if len(l.ages) == lastAges {
		l.ages = slices.Delete(l.ages, 0, 1)
	}
	l.ages = append(l.ages, age)
	l.median = slices.Sorted(slices.Values(l.ages))[(len(l.ages)-1)/2]
	return age <= max(usualTime, 2*l.median)
}

// segments returns the segments of a valid packet.
func segments(p []byte) iter.Seq[[]byte] { return kcpcheck.Segments(p) }

// lastSegment returns the last segment with this command in a valid packet, or nil.
func lastSegment(p []byte, cmd byte) (last []byte) {
	for seg := range segments(p) {
		if seg[4] == cmd {
			last = seg
		}
	}
	return last
}

// WriteTo is called by KCP, and remembers the data for again.
func (c livePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.acks.note(p)
	return c.write(p, addr)
}

// write is for packets of KCP and for copies of older ones.
func (c livePacketConn) write(p []byte, addr net.Addr) (int, error) {
	if len(p) >= kcp.IKCP_OVERHEAD {
		c.writing.Lock()
		defer c.writing.Unlock()
		isEmpty := true // without the queue
		if dns, ok := c.PacketConn.(*DNSPacketConn); ok {
			if c.acks.add(p) {
				c.stuck.send(p, time.Now())
				noteTaken(dns.acksWait)
				return len(p), nil
			}
			queue := dns.OutgoingQueue(addr)
			if len(queue) == cap(queue) && dns.drops {
				return len(p), nil // it would be lost there, and KCP sends it again
			}
			isEmpty = len(queue) == 0
		}
		if wait, useless := c.line.Check(p, time.Now(), c.timeout(), isEmpty); useless {
			return len(p), nil
		} else if wait > 0 {
			later := line.Later(p, wait)
			time.AfterFunc(wait, func() { c.write(later, addr) })
			return len(p), nil
		}
		if number, again := c.stuck.send(p, time.Now()); again {
			c.repeat(number, addr)
		}
	}
	if dataLength(p, c.conv.Load()) >= 0 {
		c.remember(p)
	}
	return c.PacketConn.WriteTo(p, addr)
}

// again returns a packet with the data that KCP has sent last. The server has to answer it
// at once, even if it has the data already, and the acknowledgement makes KCP send
// everything again that got lost before. Without it, that takes up to a few seconds, because
// KCP waits longer after each attempt.
func (l *liveness) again() []byte {
	l.sentLock.Lock()
	defer l.sentLock.Unlock()
	return l.sent.again()
}

// question is again for a long silence. If only the answers get lost, the server needs all data to get further, and a keepalive alone is
// two packets with names of the usual length. So each new packet has its turn, first the one that was sent least often.
func (l *liveness) question() []byte {
	l.sentLock.Lock()
	defer l.sentLock.Unlock()
	next := &l.sent
	for i := range l.fresh {
		if p := &l.fresh[i]; i == 0 || p.times < next.times {
			next = p
		}
	}
	next.times++
	p := next.again()
	l.line.Asked(p)
	return p
}

// remember is for a packet of KCP with data.
func (l *liveness) remember(p []byte) {
	l.sentLock.Lock()
	defer l.sentLock.Unlock()
	l.sent = sentPacket{append(l.sent.p[:0], p...), time.Now(), 0}
	if l.unanswered() < resumeTime {
		l.fresh = nil
	}
	if next := binary.LittleEndian.Uint32(lastSegment(p, kcp.IKCP_CMD_PUSH)[kcp.IKCP_SN_OFFSET:]) + 1; int32(next-l.until) > 0 {
		l.until = next
		if l.unanswered() >= resumeTime {
			l.fresh = append(l.fresh, sentPacket{bytes.Clone(p), time.Now(), 0})
		}
	}
}

// sentPacket is a packet that KCP has sent at the time at, and questions after that.
type sentPacket struct {
	p     []byte
	at    time.Time
	times int
}

func (s *sentPacket) again() []byte {
	passed := uint32(time.Since(s.at).Milliseconds())
	var again []byte
	for p := s.p; len(p) >= kcp.IKCP_OVERHEAD; {
		n := kcp.IKCP_OVERHEAD + int(binary.LittleEndian.Uint32(p[20:]))
		if n > len(p) {
			break
		}
		// Not the acknowledgements: with their old times, the server would take the path
		// for a slow one. For the same reason, the data gets the time of now.
		if p[4] == kcp.IKCP_CMD_PUSH {
			begin := len(again)
			again = append(again, p[:n]...)
			ts := again[begin+8:]
			binary.LittleEndian.PutUint32(ts, binary.LittleEndian.Uint32(ts)+passed)
		}
		p = p[n:]
	}
	return again
}

var errLost = errors.New("the server does not have it any more")

// serverLost is called when a server says that it does not have the session, for example
// because it was started again. This ends the session, unless another packet of it
// arrives within l.lostTime.
func (l *liveness) serverLost() {
	sess, now := l.sess.Load(), l.now()
	if sess == nil || !l.lost.CompareAndSwap(0, now) {
		return
	}
	wait := l.lostTime
	if l.outage.Load() != nil {
		wait = lostAfterOutage
	}
	time.AfterFunc(wait, func() {
		if l.lost.Load() != now {
			return
		}
		l.ended.CompareAndSwap(nil, &errLost) // for reason
		// smux may have stopped reading, so it would not notice the end of the connection.
		if sess.Close() == nil {
			l.logger().Warnf("session %08x: %v", l.conv.Load(), errLost)
		}
	})
}

// repeat sends our first segment again and again until the server acknowledges it, or the
// session ends.
func (c livePacketConn) repeat(number uint32, addr net.Addr) {
	time.AfterFunc(repeatDelay(), func() {
		p, isFirst := c.stuck.repeat(number, time.Now())
		if sess := c.sess.Load(); !isFirst || sess == nil || sess.IsClosed() {
			return
		}
		if p != nil {
			c.write(p, addr)
		}
		c.repeat(number, addr)
	})
}

// isStuck ends a session that cannot go on, so that a new one begins.
func (l *liveness) isStuck() {
	sess := l.sess.Load()
	if sess == nil || !l.ended.CompareAndSwap(nil, &errStuck) {
		return
	}
	now := time.Now()
	l.stuck.last.Store(&now)
	go func() { // KCP calls this
		if sess.Close() == nil {
			l.logger().Warnf("session %08x: %v", l.conv.Load(), errStuck)
		}
	}()
}

// dataLength returns the length of the longest data segment in a packet of a KCP
// conversation, or -1 if it has none. A server up to v0.2.9 that has been restarted
// only acknowledges what it gets.
func dataLength(p []byte, conv uint32) int {
	longest := -1
	for len(p) >= kcp.IKCP_OVERHEAD && binary.LittleEndian.Uint32(p) == conv {
		cmd, n := p[4], binary.LittleEndian.Uint32(p[20:])
		p = p[kcp.IKCP_OVERHEAD:]
		if uint64(n) > uint64(len(p)) {
			break
		}
		if cmd == kcp.IKCP_CMD_PUSH {
			longest = max(longest, int(n))
		}
		p = p[n:]
	}
	return longest
}

// liveChannel is what smux reads from and writes to.
type liveChannel struct {
	io.ReadWriteCloser
	*liveness
}

func (c liveChannel) Read(p []byte) (int, error) {
	c.wait.Store(c.now())
	n, err := c.ReadWriteCloser.Read(p)
	c.wait.Store(0)
	return n, err
}

// WaitForRoom is called by smux before it chooses the next frame, so that a small request does not have to wait behind uploads.
func (c liveChannel) WaitForRoom(closed <-chan struct{}) { c.line.Wait(closed) }

// Write also notices when the tunnel is idle: then smux writes only keepalives.
func (c liveChannel) Write(p []byte) (int, error) {
	if smux.IsKeepalive(p) {
		if c.held.Load() != nil && c.now()-c.kept.Load() < int64(heldKeepalive) {
			return len(p), nil
		}
		c.kept.Store(c.now())
	}
	if len(p) > smuxHeader {
		c.use()
		defer c.isWanted()
	} else if used := c.used.Load(); time.Duration(c.now()-used) > idleAfter {
		c.setInterval(kcpIdleInterval)
		if c.used.Load() != used { // use was called meanwhile
			c.setInterval(kcpInterval)
		}
	}
	return c.ReadWriteCloser.Write(p)
}

// overUDP returns whether each query to the resolver is a datagram, as far as is known.
func overUDP(conn net.PacketConn) bool {
	switch conn.(type) {
	case *TLSPacketConn, *HTTPPacketConn, *resolverConn:
		return false
	}
	return true
}
