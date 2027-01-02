package client

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

const (
	// resetInterval is the shortest time between two replacements of the connection to
	// the resolver. All calls of Reset in the meantime count as one at its end. While
	// the calls go on, it doubles up to maxResetInterval, because each replacement needs a
	// new TLS connection for DoT, and during a download up to four for DoH. On a slow
	// path, it gets longer, so that a new connection has the time to work, but the first
	// interval is always the same: a second call is often the right one, and the new
	// network can be much faster.
	resetInterval    = 1 * time.Second
	maxResetInterval = 4 * time.Second
	// maxOpenings is how many attempts to connect to the resolver may be under way. One
	// from before the last change of the network may hang, and one from after it must
	// not be given up only because Reset is called again.
	maxOpenings = 3
	// answerTime is how long to wait for an answer before the next attempt. Reset may
	// have come too early, so that the connection still uses the old network. The old
	// connection stays open for the same time, because answers may still come over it, and
	// the server keeps a query for up to a second. On a slow path, it is up to
	// maxAnswerTime, because a new connection for DoH needs three round trips, and it gets
	// longer with each connection, because the new network may be slower.
	answerTime    = 3 * time.Second
	maxAnswerTime = 10 * time.Second
	// probeInterval is how often the client asks the server whether it still has the
	// session, for probeTime, and slowProbeInterval is the same after that.
	probeInterval     = 500 * time.Millisecond
	slowProbeInterval = 2 * time.Second
	probeTime         = 3 * time.Second
	// The same while everything else is held back, see liveness.heldPause.
	leastHeldPause = time.Second / 10
	mostHeldPause  = time.Second / 5
	// wantedPause is the shortest time between two questions that go at once because a program wants something, see liveness.isWanted.
	wantedPause = time.Second
	// emptyQuestion is behind which of these questions one without data goes, every third one. If something on the path drops just these
	// data, the other question still gets an answer, and then the session notices it, see stuck. It also fetches the confirmation of the
	// data: the server answers the first one with what waits there already.
	emptyQuestion = 3
	// The server has forgotten the session if this many answers have come over the new
	// connection after the first one, but none for the session, and at least this time
	// after it. That is a bit less than three times probeInterval, so some questions or
	// answers may get lost.
	forgottenAnswers = 3
	forgottenTime    = 1400 * time.Millisecond
	// resetTime is how long a session has at least to come back after Reset.
	resetTime = 5 * time.Second
	// If the session ends within afterTime, Reset is the reason to connect again at once.
	afterTime = 10 * time.Second
	// silencePace is how often to look whether the server answers again after a silence.
	silencePace = 200 * time.Millisecond
)

// Reset tells the tunnel that the network has changed: a phone has gone from Wi-Fi to mobile
// data, a VPN is on or off, or the computer was asleep. The tunnel would notice that by
// itself, but only after some time, because old connections often die silently.
//
// Reset connects to the resolver again and keeps the session, and so all open streams, if
// the server still has it. If the server answers, but does not know the session any more, the
// tunnel makes a new one at once, even if only Dial is used. If nobody answers, it goes on
// trying until the session is lost, as it would be without Reset.
//
// Reset returns immediately. It can be called at any time, by any goroutine and also in
// OnState or OnResolverState. If the network has not changed after all, it does no harm up
// to a round trip of a second: downloads and uploads go on. The first call takes effect at
// once, and all further ones within a second count as one at the end of it. If the calls do
// not stop, that becomes up to 4 seconds, or eight round trips on a slow path.
//
//   - Without a session, Reset ends the pause after a failure, and an attempt to connect that
//     is under way begins again. If the calls go on, that happens less and less often, at last
//     every 32 seconds, so that an attempt has the time to succeed.
//   - It is for the session of Connect, Dial, Serve and ListenAndServe, and does nothing for
//     that of InitiateSmuxSession.
//   - Resolver.Open, DialContext and DialerControl are called again, while the old connection
//     may still be open for a few seconds.
//     The connections of a Resolver.RoundTripper belong to the program, so it has to
//     replace those itself before it calls Reset.
//   - If a DoH resolver has asked for a pause, that goes on for the same resolver. Reset is no
//     way around it.
func (t *Tunnel) Reset() {
	t.mu.Lock()
	l := t.link
	t.mu.Unlock()
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if s, _ := l.live(); s == nil {
		l.resetAttempt()
		return
	}
	select {
	case l.resets <- struct{}{}:
	default:
	}
}

// resetAttempt is for Reset without a session. The caller holds l.mu.
func (l *link) resetAttempt() {
	now := time.Now()
	if l.aborts.ok(now) {
		l.connectNow()
		return
	}
	if l.aborts.later {
		return
	}
	// The network may have changed only now, after the last call.
	l.aborts.later = true
	time.AfterFunc(l.aborts.last.Add(l.aborts.interval).Sub(now), func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.aborts.later && l.ctx.Err() == nil {
			l.aborts.later = false
			l.resetAttempt()
		}
	})
}

// connectNow ends the pause after a failure, or lets the attempt that is under way begin
// again. The caller holds l.mu.
func (l *link) connectNow() {
	l.aborts.later, l.aborts.changed = false, true
	switch {
	case !l.running: // until the next call of Dial
		l.delay = 0
	case l.abort != nil:
		l.abort()
		l.abort, l.aborts.pending = nil, true
	default:
		l.aborts.pending = true
		l.start()
	}
}

// setAbort is for the beginning of an attempt. If Reset was called before, it needs a new
// connection to the resolver, and is then what the call has asked for. changed is whether the
// network may have changed since the last attempt.
func (l *link) setAbort(abort func()) (changed bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.aborts.later {
		l.tries = 0
	}
	changed = l.aborts.changed
	l.abort, l.aborts.pending, l.aborts.later, l.aborts.changed = abort, false, false, false
	return changed
}

// aborted is for the end of an attempt that has failed. It returns whether connectNow is the
// reason. Then the next one does not care about earlier failures.
func (l *link) aborted() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.abort = nil
	if !l.aborts.pending || l.ctx.Err() != nil {
		return false
	}
	minDelay := l.settings.ReconnectMinDelay
	l.tries, l.transportDelay, l.sessionDelay = 0, minDelay, minDelay
	return true
}

// aborts limits how often Reset has an effect without a session.
type aborts struct {
	pending  bool // whether run has to begin the next attempt at once
	later    bool // whether Reset was called too early for that, since the last attempt began
	changed  bool // whether the next attempt has to forget the limits of the resolver
	last     time.Time
	interval time.Duration
}

// maxAbortInterval is longer than an attempt with the default settings.
const maxAbortInterval = 32 * time.Second

func (a *aborts) ok(now time.Time) bool {
	since := now.Sub(a.last)
	if since < a.interval {
		return false
	}
	a.interval = nextInterval(a.interval, since, maxAbortInterval)
	a.last = now
	return true
}

// connected is for the beginning of a session. The next Reset without one takes effect at
// once, but if every session breaks soon, not more than once a second.
func (a *aborts) connected() {
	a.pending, a.later, a.interval = false, false, min(a.interval, resetInterval)
}

// afterReset is whether a session has ended after Reset.
type afterReset int

const (
	noReset       afterReset = iota
	noAnswer                 // or the session has ended for another reason
	serverAnswers            // but does not know the session
	answersAgain             // the same after a silence without a call of Reset
)

// resetting is what Reset, or a silence of the server, has set off during a session. Only link.run uses it.
type resetting struct {
	link     *link
	s        *session
	began    time.Time        // the last replacement
	called   time.Time        // the same, but only for calls of Reset
	interval time.Duration    // between this call and the next one
	due      <-chan time.Time // for the next one, or nil
	opened   chan *opening    // the attempts that have ended
	done     chan struct{}    // closed at the end of the session

	openings []*opening       // under way, the oldest first
	retry    <-chan time.Time // for another attempt, or nil if the server has answered
	delay    time.Duration    // before the next one after a failure
	retired  []retired

	wait    time.Duration // for an answer over the next connection
	known   *knownSession // by an answer over a connection since the last call
	settled bool          // whether the first probeInterval after that is over

	// Since the last replacement.
	probe    <-chan time.Time // for the next question to the server, or nil if it has answered
	replaced time.Time
	first    int64     // l.answers() when there was the first one
	firstAt  time.Time // when that was
	seen     int64     // l.answers() when retry was set
	asked    int       // how many questions there were while data was held back
	wantedAt time.Time // when one of them went at once because a program waits
	isWanted bool      // whether the next one does

	// See checkSilence.
	look      <-chan time.Time
	lookAt    time.Time // when look is due
	bySilence bool      // whether a silence was the reason to connect to the resolver again, and not Reset
	reported  time.Time // when a program has learned of the silence last, or zero if there is none
}

// retired is an old connection. A timer closes it at the time until, or end does.
type retired struct {
	until time.Time
	close func()
}

// opening is an attempt to connect to the resolver.
type opening struct {
	tr     transport // without a dnsPacketConn
	err    error
	cancel context.CancelFunc
}

// stay waits until the session s or the link has ended, and returns the reason. In the
// meantime, it does what Reset asks for.
func (l *link) stay(s *session) (afterReset, error) {
	r := &resetting{link: l, s: s, opened: make(chan *opening), done: make(chan struct{})}
	defer r.end()
	log := l.settings.logger()
	r.lookAfter(l.settings.silentTime())
	for {
		select {
		case <-l.ctx.Done():
			return noReset, context.Cause(l.ctx)
		case <-s.CloseChan():
			reason := s.live.reason()
			return r.state(reason), reason
		case err := <-s.broken:
			if r.retry != nil { // the next connection may work
				// The answers over this one do not count any more, not for the next one either.
				r.probe, r.known = nil, &knownSession{conv: r.known.conv}
				r.retryLater()
				continue
			}
			log.Warnf("session %08x transport error: %v", s.conn.GetConv(), err)
			return r.state(err), fmt.Errorf("the connection to the resolver has failed: %w", err)
		case <-l.resets:
			if l.outgrown() {
				return noAnswer, errLongerDomain
			}
			if wait := time.Until(r.called.Add(r.interval)); wait <= 0 || r.leaves() {
				r.begin(false)
			} else if r.due == nil {
				r.due = time.After(wait)
			}
		case <-r.due:
			r.begin(false)
		case <-r.look:
			r.lookAfter(r.checkSilence())
		case <-r.retry:
			if answers := l.answers(); r.probe != nil && answers > r.seen {
				r.seen, r.retry = answers, time.After(r.wait) // the connection works
			} else {
				r.open()
			}
		case o := <-r.opened:
			r.use(o)
		case <-s.live.waiting:
			r.wanted()
		case <-r.probe:
			if r.forgotten() {
				return serverAnswers, errLost
			}
			if r.retry != nil { // the server has not answered for the session yet
				r.ask()
			}
		}
	}
}

// state returns noAnswer if the server has not answered since Reset, or if the session ends
// for this reason soon after that. Then the last answers came from a server that was started
// again in the meantime. If the server says that it has lost the session, and the new
// connection works, it returns serverAnswers.
func (r *resetting) state(reason error) afterReset {
	switch {
	case r.retry == nil && time.Since(r.began) >= afterTime:
		return noReset
	case errors.Is(reason, errLost) && !r.replaced.Before(r.began) && r.link.answers() > 0:
		if r.bySilence {
			return answersAgain
		}
		return serverAnswers
	case r.bySilence:
		return noReset
	}
	return noAnswer
}

func (r *resetting) lookAfter(d time.Duration) { r.look, r.lookAt = time.After(d), time.Now().Add(d) }

// checkSilence finds out whether the server still answers, and returns when to look again. After silentTime without any answer, the
// network or the resolver has probably failed for longer. The session waits for the end of that, see liveness.patience, but a program
// has to learn of it: it may have another resolver, or tell somebody. So OnState gets an error now, and again after each HandshakeTimeout,
// as if attempts to connect failed. Meanwhile, the client connects to the resolver again and again, as after Reset. With Resolver.Open,
// that can be another one, and then the session goes on there.
func (r *resetting) checkSilence() time.Duration {
	t, live, now := r.link.settings, r.s.live, time.Now()
	limit, silent, path := t.silentTime(), live.unanswered(), r.link.tr.forgedStats.pathStats()
	if path == nil {
		path = new(pathStats)
	}
	switch {
	case silent < limit && r.reported.IsZero():
		path.reset() // for the error if the next silence begins now
		return limit - silent
	case silent < limit && live.outage.Load() == nil: // it still has the session
		r.link.states.add(&r.link.source, StateConnected, nil)
		t.logger().Infof("session %08x goes on: the server answers again", r.s.conn.GetConv())
		r.reported = time.Time{}
		return limit - silent
	case silent < limit: // saves needless work: holdBack would begin and end at once
		return silencePace
	case now.Sub(r.lookAt) > time.Second: // the computer was asleep, and what has arrived is not read yet
		return resumeTime
	case r.reported.IsZero() && live.waitsFor() == 0: // it ends now, see waitTime
	case r.reported.IsZero():
		t.logger().Warnf("session %08x: no answer for %v; the session goes on if one comes within %v", r.s.conn.GetConv(), silent.Round(time.Second), live.waitsFor().Round(time.Second))
		r.begin(true)
		fallthrough
	case now.Sub(r.reported) >= t.HandshakeTimeout:
		r.link.states.add(&r.link.source, StateDisconnected, t.silentError(path, live))
		path.reset()
		r.reported = now
	case r.retry == nil && live.isNewServer(): // one answer has ended the questions, but not the silence
		r.begin(true)
	}
	if r.probe != nil && live.isNewServer() {
		live.holdBack(limit)
	} else { // also if nobody asks: the new connection to the resolver is not open yet, or does not open at all
		live.release()
	}
	return silencePace
}

// pace returns how long to wait for an answer over a new connection, and the longest interval
// between two of them, on a path with this round trip.
func pace(roundTrip time.Duration) (wait, longest time.Duration) {
	slow := min(4*roundTrip, maxAnswerTime) // what a new connection needs
	return max(answerTime, slow), max(maxResetInterval, 2*slow)
}

// nextInterval returns the interval between this call of Reset and the next one. While the
// calls go on, it doubles up to longest. last is the one before, and since how long ago that
// began.
func nextInterval(last, since, longest time.Duration) time.Duration {
	if since >= 2*longest {
		return resetInterval
	}
	return min(max(2*last, resetInterval), longest)
}

func (r *resetting) begin(bySilence bool) {
	roundTrip := time.Duration(r.s.conn.GetSRTT()) * time.Millisecond
	var longest time.Duration
	r.wait, longest = pace(roundTrip)
	if !bySilence {
		r.interval = nextInterval(r.interval, time.Since(r.called), longest)
		r.called, r.due = time.Now(), nil
	}
	r.began, r.delay = time.Now(), minRedialDelay
	r.probe = nil // an answer to the last question says nothing about the network of now
	// While a call of Reset may still wait for its answer, what it has promised stays.
	if !bySilence || r.retry == nil {
		r.bySilence = bySilence
	}
	r.known, r.settled = &knownSession{conv: r.s.conn.GetConv()}, false
	why := "there are no answers"
	if !bySilence {
		why = "the network has changed"
		r.link.settings.forgetLimits()
		r.s.live.giveTime(resetTime + r.wait - answerTime)
	}
	r.link.settings.logger().Debugf("session %08x: connecting to the resolver again, because %s", r.s.conn.GetConv(), why)
	r.open()
}

// leaves returns whether the tunnel has had one resolver so far, but has a list now. See changed.
func (r *resetting) leaves() bool {
	_, isMany := r.link.tr.resolverConn.(*manyConn)
	return !isMany && r.link.settings.ownMemory().isSet()
}

// open begins to connect to the resolver.
func (r *resetting) open() {
	r.retry = time.After(r.wait)
	l := r.link
	ctx, cancel := context.WithCancel(l.ctx)
	o := &opening{cancel: cancel, tr: transport{forgedStats: l.tr.forgedStats, isAnswer: l.tr.isAnswer, atOnce: r.leaves(), from: l.tr.dnsPacketConn.domain}}
	if len(r.openings) == maxOpenings {
		r.openings[0].cancel()
		r.openings = r.openings[1:]
	}
	r.openings = append(r.openings, o)
	l.runs.Go(func() {
		o.err = l.settings.openResolver(ctx, &o.tr)
		o.tr.cancel = cancel
		select {
		case r.opened <- o:
		case <-r.done:
			o.tr.close()
		}
	})
}

// use replaces the connection to the resolver by that of o.
func (r *resetting) use(o *opening) {
	l := r.link
	i := slices.Index(r.openings, o)
	_, isMany := o.tr.resolverConn.(*manyConn)
	leaves := r.leaves()
	if i < 0 || o.err != nil || leaves && !isMany {
		l.runs.Go(o.tr.close) // it can take long
		if i < 0 {            // there is a newer one
			return
		}
		r.openings = slices.Delete(r.openings, i, i+1)
		if len(r.openings) == 0 {
			l.settings.logger().Debugf("connecting to the resolver again failed: %v; retrying in %v", o.err, r.delay)
			r.retryLater()
		}
		return
	}
	for _, older := range r.openings[:i] {
		older.cancel()
	}
	r.openings = slices.Delete(r.openings, 0, i+1)

	if o.tr.isAnswer != l.tr.isAnswer { // Open has made a UDPPacketConn
		o.tr.isAnswer.Store(l.tr.isAnswer.Load())
	}
	old, tr := l.tr, l.tr
	// Not remoteAddr: for KCP, that is the name of the queue in dnsPacketConn.
	tr.resolverConn, tr.isAnswer, tr.cancel = o.tr.resolverConn, o.tr.isAnswer, o.tr.cancel
	l.mu.Lock()
	l.tr = tr
	l.mu.Unlock()
	r.s.live.datagrams.Store(overUDP(o.tr.resolverConn)) // Open may return another type each time
	if leaves {
		// The limit of the field Resolver goes with it.
		tr.dnsPacketConn.rateLimiter.Store(l.settings.rateLimiter())
	}
	tr.dnsPacketConn.replace(o.tr.resolverConn, o.tr.remoteAddr, r.known)
	old = transport{resolverConn: old.resolverConn, cancel: old.cancel}
	if leaves { // no query that is still in its queue may be sent
		l.runs.Go(old.close)
	} else {
		r.retire(old)
	}

	r.retry = time.After(r.wait)
	r.wait = min(r.wait*3/2, maxAnswerTime)
	r.replaced, r.first, r.seen = time.Now(), 0, 0
	r.ask()
}

// retryLater is for a connection that has failed.
func (r *resetting) retryLater() {
	r.retry = time.After(r.delay)
	r.delay = nextRedialDelay(r.delay)
}

// answers returns how many answers of the tunnel server have arrived over the current
// connection. Late ones over an old connection say nothing about this one.
func (l *link) answers() int64 {
	tr, _ := l.tr.dnsPacketConn.currentTransport()
	return tr.answers.Load()
}

// retire closes the connection of tr when no answers can come any more, or at the end of the
// session.
func (r *resetting) retire(tr transport) {
	conn := tr.resolverConn
	if wrapped, ok := conn.(*resolverConn); ok {
		conn = wrapped.PacketConn
	}
	if conn, ok := conn.(interface{ retire() }); ok {
		conn.retire()
	}
	now, closeOld := time.Now(), sync.OnceFunc(tr.close)
	time.AfterFunc(r.wait, closeOld)
	r.retired = slices.DeleteFunc(r.retired, func(old retired) bool { return now.Sub(old.until) > time.Second })
	r.retired = append(r.retired, retired{now.Add(r.wait), closeOld})
}

// ask sends something that the server has to answer if it still has the session.
func (r *resetting) ask() {
	interval, withEmpty := probeInterval, false
	p := r.s.live.again()
	if r.s.live.held.Load() != nil { // nothing but these questions can end the silence
		interval = r.s.live.heldPause()
		r.asked++
		p = r.s.live.question()
		withEmpty = r.asked%emptyQuestion == 0 || r.isWanted
	} else if time.Since(r.replaced) >= probeTime {
		interval = slowProbeInterval
	}
	r.probe = time.After(interval)
	if p != nil {
		r.link.tr.dnsPacketConn.sendFirst(p)
	}
	if r.isWanted = false; withEmpty {
		r.link.tr.dnsPacketConn.sendFirst([]byte{})
	}
}

// wanted lets the next question go at once if data is held back, because a program waits. That happens at most once each wantedPause.
// Otherwise, many programs that try to connect would bring back the queries that holdBack saves.
func (r *resetting) wanted() {
	if r.probe != nil && r.s.live.held.Load() != nil && time.Since(r.wantedAt) >= wantedPause {
		r.wantedAt, r.isWanted, r.probe = time.Now(), true, time.After(0)
	}
}

// forgotten returns whether the server has forgotten the session. If the server has
// answered for it, that is the end of what Reset has set off. Answers over the connection
// from before do not count: the server may have sent them before it was restarted. An early
// answer does not count either: the old network may go only a moment after the call.
func (r *resetting) forgotten() bool {
	if !r.settled {
		r.settled = true
		r.seen = r.link.answers()
		r.known.yes.Store(false)
	}
	if r.known.yes.Load() {
		r.probe, r.retry = nil, nil
		return false
	}
	answers := r.link.answers()
	if r.first == 0 { // before that, the question may still be on its way
		r.first, r.firstAt = answers, time.Now()
	}
	// After a silence, the server says it, or liveness finds it out. That is slower, but the path may be bad then, and transfers wait.
	return !r.bySilence && answers-r.first >= forgottenAnswers && time.Since(r.firstAt) >= forgottenTime
}

// end closes everything except for the current connection. It does not wait for a Close that
// takes long, but the end of the link does.
func (r *resetting) end() {
	close(r.done)
	for _, o := range r.openings {
		o.cancel()
	}
	for _, old := range r.retired {
		r.link.runs.Go(old.close)
	}
}
