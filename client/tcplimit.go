package client

import (
	"fmt"
	"sync"
	"time"
)

// A tcpLimit decides how many connections there may be to a TCP or DoT resolver, and what may
// be sent on each. A Tunnel keeps it for the next connection to the same resolver.
//
// Normally, there is one connection without any limit. Some resolvers, and devices on the way,
// allow only little on each connection. Nobody says so, but the client can see it. In some
// networks, there are also forged answers, or none for some time, and connections end for other
// reasons. So a single event says nothing: each of these needs a proof.
//
//   - Life: The resolver ends each connection after a number of messages. Google does that
//     after 64 over TCP, OpenDNS after 200. When two connections, one after the other, have ended
//     within 3 seconds and after about as many answers, and no other one has had many more, none
//     gets more messages than that. The next one is opened a bit before, so nothing gets lost.
//   - Messages at the same time: A connection gives no more answers while another one does, and
//     not even when it gets the same questions as that one. Some home routers do that with TCP port
//     53 when more than two messages are under way. Then each connection has a window of 2, or 1 if
//     that is not enough.
//   - Messages per second: The resolver answers some, but refuses more than 60 % on the same
//     connection, for two seconds in a row. Cloudflare, for example, answers about 13 at once and
//     then 20 per second on each connection, but not everywhere. Then each connection gets a
//     rate: 90 % of what had an answer. Who forges answers refuses a part, however many there are.
//
// The last two may be wrong or may change, so the oldest connection tries more after some
// seconds: 64 messages at the same time, or four times the rate. There is no window any more only
// after more than 512 answers, because not each connection with too many messages stops at once.
// If it does not work, the next try is after twice the time.
//
// With a window or a rate, the client uses 4 connections. It uses more, 16 for TCP and 8 for
// DoT, only after a trial, because the limit may as well be for the client: they stay if there
// are 2.5 times as many answers per second on all connections together, or 1.5 times for DoT.
//
// Without such a limit, one connection may still be too few, because some resolvers work only
// on a few messages of each at the same time, such as BIND on 23, or limit its answers.
// Cloudflare over TLS, for example, gives about 130 per second after the first 150, while the
// other messages wait. If most answers take longer than the fastest one, and there is much to do
// for two seconds with about as many answers, there is a trial with a second connection. If no
// message waits, as when answers only get lost, there is none. It has to bring 20 % more
// answers, and goes back and forth once, to be sure that this is the reason. The number of
// answers is different each second, so a trial fails only after more than one with too few,
// although there was enough to do for all connections. If it helps, there are 4, and more
// after another trial. Then each gets at most 64 messages at the same time, or as many as it
// answers in half a second, because more would only wait at the resolver. On a slow line, two
// connections mix up the packets of a download, and KCP repeats many of them, so there is no
// trial for a download if many answers are under way.
//
// When a trial fails, the number goes back. If there is no window and no rate, the next trial may
// begin after some seconds, but later each time, because a single second says little. If there is
// one, or three connections in a row end as if the resolver allows no more, there are no more for some
// minutes. But with a window, there are at least 4. OpenDNS also ends new connections by chance, so
// fewer than three say nothing.
//
// When nothing has shown for 10 minutes that a limit is still there, it is forgotten.
type tcpLimit struct {
	mu        sync.Mutex
	maxConns  int
	windows   bool // whether there may be a window; nobody on the way can count messages below TLS
	noRepeats bool // whether KCP alone sends messages again, not the TLSPacketConn

	conns   int       // how many connections to use
	until   time.Time // when to begin with one again
	changed time.Time // when conns became smaller
	hold    backOff   // when the next trial may begin

	// a trial
	before  int       // how many connections there were, or 0 if there is no trial
	total   float64   // the most answers in a second without the others
	ready   bool      // whether all connections were open at the last second
	first   float64   // the answers in the first second with them, or 0
	misses  int       // how many seconds had too few
	without bool      // whether the current second is to show again how it is without them
	giveUp  time.Time // when it ends without a result
	upload  bool      // whether it is for an upload
	earlier float64   // the answers in the second before, if there was much to do, or 0
	each    float64   // the answers of each connection in the last second with much to do

	// the limits for each connection, or 0
	life         int
	lifeUntil    time.Time
	lastEnd      int       // after how many answers a connection has ended
	lastEnded    time.Time // and when
	longest      int       // the most answers that a connection has had
	longestUntil time.Time
	lastStop     time.Time // when a connection has stopped without a window
	lastMixedUp  time.Time // see mixedUp
	window       int
	tryWindow    time.Time
	windowWait   time.Duration // the last time before tryWindow
	proofs       int           // how many answers there were in this try, with more messages at the same time
	rate         float64       // per second
	tryRate      time.Time
	rateWait     time.Duration // the last time before tryRate
	rateRaised   bool          // whether the oldest connection has tried more since the last refusal
	limited      int           // in how many seconds in a row the resolver has refused what was above a limit

	perSecond, perMinute, replaced bucket  // for new connections beside others
	noNext                         backOff // no replacements before that time

	refusals int       // how many connections in a row have ended as if there may not be more
	refused  time.Time // when the last one of them did

	fastest time.Duration // the shortest time to an answer on the current connections, or 0
	dialed  time.Duration // how long it took to connect
}

const (
	maxTCPConns = 16
	maxDoTConns = 8 // each one costs a handshake
	someConns   = 4 // if more than one are of use

	// A trial has to bring so many times the answers, and to find that out within trialTime.
	// If there was too little to do for that, the next one may begin after trialRetry, and if it
	// has failed, after trialFailed, because on a slow line, each one costs about a second. If
	// the resolver may not allow more connections, that is trialPause. See pause.
	// If more connections were of use, that is true for usefulTime.
	trialGain   = 1.2
	trialLoss   = 0.9 // It is over at once if there are fewer answers than that.
	trialTime   = 10 * time.Second
	trialRetry  = 15 * time.Second // longer than a trial, else backOff would not double it
	trialFailed = 30 * time.Second
	trialPause  = 3 * time.Minute
	usefulTime  = 10 * time.Minute

	// With so many messages under way, there is much to do.
	muchToDo = 16

	// After more answers than that, the number of messages is not the reason for an end.
	maxLife = 512

	// If it takes longer, there is so little to do that an end hardly matters, and the resolver may
	// as well end connections after a time.
	lifeTime = 3 * time.Second

	// After fewer, there is another reason as well. OpenDNS also ends connections early when there
	// are too many new ones, and with a short life, there would be even more of them. Of the 64
	// answers of Google, more than 40 arrive.
	minLife = 40

	// Two connections have ended after about as many answers if the lower number is at least
	// this part of the other one. With a reset, the last answers get lost.
	sameLife = 0.6

	maxWindow   = 16 // for a connection that has not shown yet that it works
	fewMessages = 2
	enoughEnds  = 3 // see byChance
	windowRetry = 5 * time.Second
	noWindow    = 64  // If so many work, there is no limit.
	steadyPart  = 0.7 // Two seconds had about as many answers if this is the lower part.

	waitFactor = 1.5 // A message has waited if its answer took so many times as long as the fastest.

	// If so few answers of a download are under way, the resolver may limit the bytes.
	fewDownloads = 8.0
	tryFactor    = 4 // for the rate
	minRate      = 5.0
	limitShare   = 0.6    // If more are refused, there is a limit.
	knownShare   = 0.25   // If more are refused of a higher rate, the known one is right.
	noRate       = 1000.0 // If so many per second work, there is no limit.
	maxBurst     = 12.0
	minRateWait  = 1 * time.Second
	maxRateWait  = 1 * time.Minute
)

// How many new connections there may be beside others: at once, and then per second. So there
// are at most about 30 in a minute, and 5 in a second. When one that is to compare hangs, the other
// attempts beside it do not count, see dialFunc.to.
const (
	minuteBurst, minuteRate = 20.0, 12.0 / 60
	secondBurst, secondRate = 3.0, 2.0 // see nextRefused

	// So many of a minute are kept for the case that no connection gives answers.
	keptToCompare = 4.0

	// Those that replace one at the end of its life are enough for so many messages per second.
	// With a shorter life than that of Google, there are not more of them.
	nextRate    = 800.0
	minNextLife = 64

	// After a refused one, there are none for so long, and then for twice the time.
	nextRetry = 10 * time.Second

	// See dialPause.
	minDialPause = 2 * time.Second
)

// purpose is why there should be a new connection beside others.
type purpose int

const (
	asAnother purpose = iota // to have more of them
	asNext                   // for one that is at the end of its life
	toCompare                // because no one gives answers, to see whether they are broken
)

func newTCPLimit(maxConns int, windows bool) *tcpLimit {
	return &tcpLimit{maxConns: maxConns, windows: windows, conns: 1, noRepeats: maxConns == 1}
}

// forget returns a new tcpLimit to use instead of l. It takes over only how many new connections
// there may be, so that frequent calls of Tunnel.Reset cannot flood a resolver.
func (l *tcpLimit) forget() *tcpLimit {
	l.mu.Lock()
	defer l.mu.Unlock()
	next := newTCPLimit(l.maxConns, l.windows)
	next.noRepeats = l.noRepeats
	next.perSecond, next.perMinute, next.replaced = l.perSecond, l.perMinute, l.replaced
	return next
}

// setNoRepeats is for a tunnel with a limited rate, which counts each message only once.
func (l *tcpLimit) setNoRepeats(noRepeats bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.noRepeats = noRepeats
}

func (l *tcpLimit) repeats() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return !l.noRepeats
}

// newPath notes that there is a connection again, maybe in another network, and how long it
// took to open it.
func (l *tcpLimit) newPath(took time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.fastest, l.dialed = 0, took
}

// dialPause returns after which time another attempt to connect may be better than the last one. A
// single packet that gets lost takes a second.
func (l *tcpLimit) dialPause() time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return max(3*l.dialed, minDialPause)
}

// silence returns after which time without an answer a connection with so many messages under
// way is most likely broken. The server may hold back the last query for a second. Before the
// first answer, the resolver may have to find the server.
func (l *tcpLimit) silence(underWay int) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.fastest > 0:
		return 2*l.fastest + time.Second
	case underWay > 1:
		return 3*l.dialed + 700*time.Millisecond
	}
	return 3*l.dialed + 1200*time.Millisecond
}

// most returns how many messages there may be at the same time on a connection because of a
// trial, or 0 for any number. number is 1 for the oldest one.
func (l *tcpLimit) most(number int) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.before == 0 && l.conns > 1 && l.window == 0 && l.rate == 0:
		// A trial has shown that the resolver works on fewer. The others would only wait there,
		// and Cloudflare answers with an error after 4 seconds.
		return max(noWindow, int(l.each/2))
	case l.before == 0:
		return 0
	}
	enough := int(2 * l.total / float64(l.before) * l.fastest.Seconds()) // to be as busy as before
	switch {
	case number <= l.before:
		// If the older ones got any number, they would get nearly all at times, and then the
		// new ones would have nothing to do and could not show whether they help.
		return max(enough, noWindow)
	case l.upload:
		return max(enough, maxWindow)
	default:
		// More would mix up a download on a slow line.
		return min(max(enough, maxWindow/4), maxWindow)
	}
}

// fastestAnswer returns the shortest time to an answer of the tunnel server, or took if there was
// none.
func (l *tcpLimit) fastestAnswer(took time.Duration) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fastest > 0 {
		return l.fastest
	}
	return took
}

// answered notes an answer that took so long, to a message that was the nth under way on its
// connection, and how many the connection has had. data is whether it can only be from the tunnel
// server: some resolvers and networks forge a part of the answers, and those come sooner. It
// returns whether the message has most likely waited behind others.
func (l *tcpLimit) answered(now time.Time, took time.Duration, n, answers int, data bool) (waited bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if answers >= l.longest || !now.Before(l.longestUntil) {
		l.longest, l.longestUntil = answers, now.Add(usefulTime)
	}
	took = max(took, time.Millisecond) // The clock may stand still for some time.
	if data && (l.fastest == 0 || took < l.fastest) {
		l.fastest = took
	}
	waited = l.fastest > 0 && float64(took) > waitFactor*float64(l.fastest)
	if l.window == 0 || n <= l.window {
		return waited
	}
	// The oldest connection tries more messages at the same time. If that was too much, it may
	// still give many answers before it stops.
	if l.proofs++; l.proofs > maxLife {
		l.window, l.until = 0, now // so it was wrong, or the network has changed
	}
	return waited
}

// useConns returns how many connections to have, how many of them to use now, and whether that
// is a trial, so that all of them have to be opened.
func (l *tcpLimit) useConns(now time.Time) (conns, use int, trial bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.before > 0:
		if !now.Before(l.giveUp) {
			// There was too little to do, so this says nothing, and the next one may be soon.
			l.conns, l.before, l.changed = l.before, 0, now
			l.pause(now, trialRetry)
		}
	case !now.Before(l.until): // Nothing has shown for some time that this is still true.
		l.conns, l.window, l.rate, l.rateRaised = 1, 0, 0, false
	}
	if l.before > 0 && l.without {
		return l.conns, l.before, true
	}
	return l.conns, l.conns, l.before > 0
}

// onEach returns the window and the rate of a connection, or 0. oldest is whether it is the
// one that tries more, and others whether others work as well. Without them, a tunnel would have
// to wait when that is too much.
func (l *tcpLimit) onEach(now time.Time, oldest, others bool) (window int, rate float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	window, rate = l.window, l.rate
	if oldest && others && window > 0 && !now.Before(l.tryWindow) {
		window = noWindow
	}
	if oldest && l.rate > 0 && !now.Before(l.tryRate) {
		rate *= tryFactor
		l.rateRaised = true
	}
	return window, rate
}

// nextRefused notes that a connection could not be opened, or has given no answer, that was to
// replace one at the end of its life. As there were as many before, the number is not the reason,
// if the resolver allows two at the same time. OpenDNS refuses some when there are more than about
// 5 new ones in a second. For some time, there are no more of them.
func (l *tcpLimit) nextRefused(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.replaced.tokens = -1
	l.noNext.start(now, nextRetry)
}

// lifeOfConns returns how many messages there may be on a connection until its end, or 0.
func (l *tcpLimit) lifeOfConns(now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.life > 0 && !now.Before(l.lifeUntil) {
		l.life = 0
	}
	if now.Before(l.noNext.until) {
		return 0 // Then each one is used until it ends.
	}
	return l.life
}

// mayOpen returns whether a connection may be opened beside others, or instead of one at the
// end of its life.
func (l *tcpLimit) mayOpen(now time.Time, why purpose) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if why == asNext {
		if n := nextRate / float64(max(l.life, minNextLife)); l.replaced.fill(now, n, n) < 1 {
			return false
		}
		l.replaced.tokens--
		return true
	}
	least := 1.0
	if why == asAnother {
		least += keptToCompare
	}
	if l.perSecond.fill(now, secondRate, secondBurst) < 1 || l.perMinute.fill(now, minuteRate, minuteBurst) < least {
		return false
	}
	l.perSecond.tokens--
	l.perMinute.tokens--
	return true
}

// begin begins a trial with more connections. The caller holds mu.
func (l *tcpLimit) begin(now time.Time, total float64, upload bool) {
	if l.before > 0 || l.conns >= l.maxConns || now.Before(l.hold.until) {
		return
	}
	l.before, l.conns, l.upload = l.conns, l.maxConns, upload
	if l.before == 1 {
		l.conns = 2 // More would delay downloads on a slow line, as they mix up the packets.
	}
	l.total, l.ready, l.first, l.misses, l.without, l.giveUp = total, false, 0, 0, false, now.Add(trialTime)
}

// miss notes a second of a trial with too few answers. After so many of them, the trial has
// failed. The caller holds mu.
func (l *tcpLimit) miss(now time.Time, most int) {
	if l.misses++; l.misses >= most {
		if l.window > 0 || l.rate > 0 { // The limit may be for the client.
			l.back(now, trialPause)
		} else {
			l.back(now, trialFailed)
		}
	}
}

// back goes back to fewer connections, and there is no trial for some time, see pause. The
// caller holds mu.
func (l *tcpLimit) back(now time.Time, shortest time.Duration) {
	switch {
	case l.before > 0:
		l.conns, l.before = l.before, 0
	case l.conns > someConns:
		l.conns = someConns
	default:
		l.conns = 1
	}
	l.changed = now
	l.pause(now, shortest)
}

// pause lets some time pass before the next trial, at least shortest, and each time more. Some
// seconds have many more answers than others, so a trial may fail although more connections would
// help. Therefore only a pause of at least trialPause can become longer. The caller holds mu.
func (l *tcpLimit) pause(now time.Time, shortest time.Duration) {
	l.hold.start(now, shortest)
	l.hold.duration = max(l.hold.duration, shortest)
	if shortest < trialPause {
		l.hold.duration = min(l.hold.duration, trialPause)
	}
	l.hold.until = now.Add(l.hold.duration)
}

// more begins to use so many connections for good, and returns their number and the reason for
// the log. The caller holds mu.
func (l *tcpLimit) more(now time.Time, n int) (conns int, reason string) {
	l.conns, l.before, l.until = n, 0, now.Add(usefulTime)
	switch {
	case l.window > 0:
		reason = fmt.Sprintf("one stops with more than %d queries at a time", l.window)
	case l.rate > 0:
		reason = fmt.Sprintf("it answers only about %.0f queries per second on each", l.rate/0.9)
	default:
		reason = "it answers more queries then"
	}
	return n, reason
}

// byChance notes that a connection has ended or stopped as if there may not be so many, and returns
// whether that may be by chance. OpenDNS ends connections after any number of answers, one of 13 before
// the first one, however many there are. So only a few in a row say something. After that, each one
// does, until accepted is called. The caller holds mu.
func (l *tcpLimit) byChance(now time.Time) bool {
	l.refusals++
	l.refused = now
	return l.refusals < enoughEnds
}

// accepted notes that a connection beside others has given provenAnswers answers. After the first one,
// it would be too early: a resolver may allow only one connection and end the older one. begun is when
// the attempt to open it began. If that was before the last refusal, the resolver may have made room
// for it.
func (l *tcpLimit) accepted(begun time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if begun.After(l.refused) {
		l.refusals = 0
	}
}

// connRefused notes that a connection beside others could not be opened, or has ended or stopped
// without any answer. begun is when the attempt to open it began, and working how many others
// have given answers.
func (l *tcpLimit) connRefused(now, begun time.Time, working int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case !l.changed.IsZero() && !begun.After(l.changed):
		// It does not say more than the last one.
	case l.byChance(now):
	case l.window > 0 && l.window <= fewMessages:
		// With one or two messages on a single connection, a tunnel is hardly of use.
		l.conns, l.before, l.changed = max(min(working, l.conns), someConns), 0, now
		l.pause(now, trialPause)
	default:
		l.back(now, trialPause)
	}
}

// ended notes that a connection has ended after so many answers, but not to all messages. begun
// is when the attempt to open it began, and tried whether it has tried more messages at the same
// time than others may have.
func (l *tcpLimit) ended(now, begun time.Time, answers int, tried bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.replace(answers)
	last := l.lastEnd
	switch {
	case l.before == 1:
		// It has worked with many messages until the trial began, so the resolver may not
		// allow a second connection.
		l.lastEnd = 0
		if !l.byChance(now) {
			l.back(now, trialPause)
		}
	case tried:
		l.tryFailed(now)
	case answers < minLife || now.Sub(begun) > lifeTime:
	case l.maxConns == 1: // There can be no next one beside it.
	case last > 0 && begun.Before(l.lastEnded):
		// They were open at the same time, so they may have ended for the same other reason,
		// and have had about as many answers because of that.
	default:
		l.lastEnd, l.lastEnded = answers, now
		if life := max(answers, last, l.longest); life <= maxLife && float64(min(answers, last)) >= sameLife*float64(life) {
			l.life, l.lifeUntil = life, now.Add(usefulTime)
		}
	}
}

// replace allows one more connection in this minute if one has gone that has given many answers, or a
// part of one after fewer. The caller holds mu.
func (l *tcpLimit) replace(answers int) {
	l.perMinute.tokens += min(float64(answers)/minLife, 1)
}

// suspected notes that a connection gives no answers for some time. If it has tried more
// messages at the same time, the next one must not do that at once.
func (l *tcpLimit) suspected(now time.Time, tried bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if next := now.Add(windowRetry); tried && l.tryWindow.Before(next) {
		l.proofs, l.tryWindow = 0, next
	}
}

// tryFailed notes that a connection has stopped or ended that has tried more messages at the same
// time, while others have worked. The caller holds mu.
func (l *tcpLimit) tryFailed(now time.Time) {
	// Before useful time is over, there has to be another try, else the window would be forgotten.
	l.windowWait = min(2*l.windowWait, usefulTime/2)
	l.proofs, l.tryWindow, l.until = 0, now.Add(l.windowWait), now.Add(usefulTime)
}

// stopped notes that a connection gives no more answers, after so many, while another one does,
// and with how many messages under way that has begun. It returns what second does.
func (l *tcpLimit) stopped(now time.Time, answers, underWay int, tried bool) (conns int, reason string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.replace(answers)
	switch {
	case l.before == 1: // as in ended
		if !l.byChance(now) {
			l.back(now, trialPause)
		}
	case tried:
		l.tryFailed(now)
	case l.window > 0 && underWay > l.window: // It got them before there was a window.
	case l.window > 0 && underWay > 1:
		return l.fewer(now)
	case answers <= maxLife && underWay > fewMessages:
		// The devices that do that hardly wait for so many answers. A connection also stops when
		// the network changes, but not two of them in a short time.
		last := l.lastStop
		l.lastStop = now
		if answers < minLife || now.Sub(last) < time.Minute {
			return l.fewer(now)
		}
	}
	return 0, "" // There must be another reason.
}

// fewer notes that there were too many messages at the same time. The caller holds mu.
func (l *tcpLimit) fewer(now time.Time) (conns int, reason string) {
	if !l.windows || l.maxConns == 1 {
		return 0, ""
	}
	if l.window == 0 {
		l.window, l.tryWindow, l.windowWait = fewMessages, now.Add(windowRetry), windowRetry
	} else {
		window := max(min(l.window/2, fewMessages), 1)
		l.total *= float64(window) / float64(l.window) // So many would there be without the trial.
		l.window = window
	}
	l.proofs, l.until = 0, now.Add(usefulTime)
	if l.conns == 1 {
		return l.more(now, someConns)
	}
	return 0, ""
}

// mixedUp notes that a connection has got something else than an answer. BIND 9.11 mixes up the
// messages of a connection when there are more than 23 at the same time. A single time, or on TLS,
// there must be another reason. tried is as for ended.
func (l *tcpLimit) mixedUp(now time.Time, tried bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	last := l.lastMixedUp
	l.lastMixedUp = now
	switch {
	case tried:
		l.tryFailed(now)
	case l.windows && l.window == 0 && now.Sub(last) < time.Minute:
		l.window, l.tryWindow, l.windowWait = maxWindow, now.Add(windowRetry), windowRetry
		l.proofs, l.until = 0, now.Add(usefulTime)
	}
}

// aSecond is what has happened in a second.
type aSecond struct {
	answers float64 // those without an error, per second
	refused float64 // the share of refused messages on the connections where there were some
	most    float64 // the most answers without an error of one of these
	much    bool    // whether there was much to do, or messages had to wait
	waited  bool    // whether most messages have waited behind others at the resolver
	full    bool    // whether there was even more to do than the connections could take
	upload  bool    // whether the messages had more data than the answers
	open    int     // how many connections have had an answer
}

// second is called after each second in which there were answers. If there are more connections
// for good, it returns their number and the reason.
func (l *tcpLimit) second(now time.Time, s aSecond) (conns int, reason string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	// Some resolvers and networks refuse a part of all messages, however many there are, or all for
	// some time. With a limit, they answer some, but refuse nearly all others.
	if l.limited++; s.most < minRate || s.refused <= limitShare || l.rateRaised {
		l.limited = 0
	}
	switch {
	case l.limited >= 2:
		first := l.rate == 0
		l.rate, l.rateWait, l.limited = max(0.9*s.most, minRate), minRateWait, 0
		l.tryRate, l.until = now.Add(l.rateWait), now.Add(usefulTime)
		if first && l.conns == 1 && l.maxConns > 1 && !now.Before(l.hold.until) {
			return l.more(now, someConns)
		}
	case !l.rateRaised:
	case s.refused > knownShare:
		if s.most > 2*l.rate {
			l.rate = 0.9 * s.most
		}
		l.rateWait, l.rateRaised = min(2*l.rateWait, maxRateWait), false
		l.tryRate, l.until = now.Add(l.rateWait), now.Add(usefulTime)
	case s.much && now.Sub(l.tryRate) >= time.Second:
		if l.rate *= tryFactor; l.rate >= noRate {
			l.rate, l.rateRaised = 0, false
		}
	}

	earlier := l.earlier
	l.earlier = 0
	if !s.much {
		return 0, ""
	}
	l.earlier, l.each = s.answers, s.answers/float64(max(s.open, 1))
	known, enough := l.window > 0 || l.rate > 0, trialGain*l.total
	if known && l.before > 0 && !l.ready && s.open > l.before && l.giveUp.Sub(now) <= trialTime/2 {
		l.conns = s.open // Go on with those. After many broken ones, it may take long to open more.
	}
	if known {
		// The answers should grow like the connections, so ask for at least half of that.
		enough = l.total * (1 + float64(l.conns)/float64(max(l.before, 1))) / 2
	}
	switch {
	case l.before == 0:
		atOnce := s.answers * l.fastest.Seconds() // so many messages are being worked on
		// New connections, and the first messages after a pause, may get more answers for a
		// moment, for example with a rate, see maxBurst. A trial cannot beat that.
		steady := min(s.answers, earlier) >= steadyPart*max(s.answers, earlier)
		if l.window > 0 || steady && (l.rate > 0 && s.full ||
			l.rate == 0 && s.waited && (atOnce < fewDownloads || s.upload && atOnce < noWindow)) {
			if !known {
				s.answers = max(s.answers, earlier)
			}
			l.begin(now, s.answers, s.upload || known)
		}
	case !known && !l.upload && !l.without && s.full && s.answers < trialLoss*l.total:
		// On a slow line, the packets get mixed up, and more have to be repeated.
		l.back(now, trialFailed)
	case !l.ready && known && s.refused > knownShare && s.open > l.before && s.answers < trialGain*l.total:
		// The limit may be for the client.
		l.miss(now, 3)
	case !l.ready && (!known || s.answers < enough):
		l.ready = s.open >= l.conns
	case l.without:
		l.total, l.without = max(l.total, s.answers), false
		if l.first < trialGain*l.total {
			l.back(now, trialFailed)
		}
	case s.answers < enough && !s.full:
		// There may have been only so much to do.
	case s.answers < enough && known:
		l.miss(now, 3)
	case s.answers < enough:
		l.miss(now, 2)
	case l.first == 0 && !known:
		// This may have another reason, for example an upload after a download.
		l.first, l.without, l.misses = s.answers, true, 0
	default:
		return l.more(now, max(l.conns, someConns))
	}
	return 0, ""
}

// bucket holds tokens for things that may be done.
type bucket struct {
	tokens float64
	filled time.Time
}

// fill adds perSecond tokens for each second since the last call, up to most, and returns how
// many there are. At first, it is full.
func (b *bucket) fill(now time.Time, perSecond, most float64) float64 {
	b.tokens = min(b.tokens+now.Sub(b.filled).Seconds()*perSecond, most)
	b.filled = now
	return b.tokens
}
