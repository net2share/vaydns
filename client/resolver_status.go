package client

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/net2share/vaydns/dns"
)

// ResolverState says what a tunnel does with one of its Resolvers. Later versions may have more states.
type ResolverState int

const (
	// ResolverConnecting is for one that has not answered yet: since it is in the list, since Reset, or with
	// this domain.
	ResolverConnecting ResolverState = iota
	// ResolverInUse is for one that works and gets queries, or would get some if there were more to do.
	ResolverInUse
	// ResolverWaiting is for one that works, but others are so much better that it gets a query only now and
	// then, to see whether that has changed.
	ResolverWaiting
	// ResolverResting is for one that has worked, but does not answer at the moment. It gets fewer and fewer
	// queries until it answers again. When none works, it is most likely the network.
	ResolverResting
	// ResolverUnusable is for one that is no use for this tunnel here, although others work: it has not
	// answered at all for 30 seconds, it loses all long queries or all large answers, or it has not
	// answered for 10 minutes. If it does work later, the state changes again. But do not wait for
	// that if you have another one.
	ResolverUnusable
)

func (s ResolverState) String() string {
	switch s {
	case ResolverConnecting:
		return "connecting"
	case ResolverInUse:
		return "in use"
	case ResolverWaiting:
		return "waiting"
	case ResolverResting:
		return "resting"
	case ResolverUnusable:
		return "unusable"
	}
	return fmt.Sprintf("state %d", int(s))
}

// The reasons in ResolverStatus.Err. Compare them with errors.Is, because the text can say more. Any other
// error is from the connection to the resolver: from the network, TLS, DialContext or Open, for example.
var (
	// ErrNoAnswer means that nothing comes back.
	ErrNoAnswer = errors.New("no answer")
	// ErrResolverRefused means that the resolver answers with an error at once. It may not work for this client or this
	// domain, or it has a limit for queries.
	ErrResolverRefused = errors.New("the resolver refuses queries")
	// ErrNoServer means that the resolver works, but gets no answer from the tunnel server, or none that it can use.
	ErrNoServer = errors.New("the resolver gets no answer from the tunnel server")
	// ErrForged means that the answers are not from the tunnel server.
	ErrForged = errors.New("the answers are forged")
	// ErrSizeLimit means that only short queries or small answers get through.
	ErrSizeLimit = errors.New("a limit for the size of messages")
	// ErrRateLimit means that the resolver was silent after too many queries, so it gets fewer for some time.
	ErrRateLimit = errors.New("a limit after too many queries")
)

// ResolverStatus says how one of Tunnel.Resolvers is doing. The numbers are about the last 128 queries and answers.
type ResolverStatus struct {
	Resolver Resolver // as the program gave it
	Domain   dns.Name // the tunnel domain
	State    ResolverState
	Since    time.Time // when State began, or zero if the tunnel has not used the resolver yet

	// Err is why the resolver is not in use, or why it gets fewer queries than it could. nil means that
	// nothing is wrong, or that nothing is known yet.
	Err error

	LastAnswer time.Time // when it brought the last answer of the tunnel server, or zero

	// SilentSince is when it got the first query that is overdue, if no answer of the tunnel server has come since then, or
	// zero. An error of the resolver is no answer. While it is in use, SilentSince is there at least 5 seconds before State
	// changes. It stays the same over all rests, until an answer comes. An outage in which no resolver has answered for more
	// than 30 seconds does not count: after it, SilentSince is the end of the outage. An idle tunnel asks rarely, so an old
	// LastAnswer alone does not mean that something is wrong.
	//
	// With ResolverResting, it is never zero. So a program can replace a resolver if it is resting, time.Since(SilentSince)
	// is long enough, and another one is in use.
	SilentSince time.Time

	// Answered is the share of queries with an answer of the tunnel server, from 0 to 1, or 0 if there were none. One
	// without an answer counts as soon as it is overdue, until the answer comes after all, and not at all if no other
	// resolver answers either: then it is most likely the network.
	Answered float64

	// RoundTrip is the median of how long the answers take, and one of ten takes SlowRoundTrip or longer. The time that
	// the server waits until it has something to say is not in it. Both are 0 as long as they are not known: as long as
	// the tunnel is idle, for example.
	RoundTrip, SlowRoundTrip time.Duration
}

const (
	// changeTime is how long a resolver that works must look different before that is a new state: a short silence is normal.
	// All other changes count at once. With heavy losses, one that works would else count as resting for minutes, because it
	// is silent again and again.
	changeTime = 5 * time.Second
	// After as many changes as resolverCondition.changes has within manyChangesTime, it takes slowChangeTime, so
	// that a program does not hear all the time from one that goes back and forth.
	manyChangesTime = 10 * time.Minute
	slowChangeTime  = 1 * time.Minute
	// noAnswerTime is after how long without any answer a resolver is unusable, if others answer.
	noAnswerTime = 30 * time.Second
	// unusableTime is the same for one that has answered before. The time before the end of an outage of all does not count.
	unusableTime = 10 * time.Minute
	// When a query is overdue, and nobody has answered since it was sent, that can be the network. It is not if an answer
	// comes within unsureTime after all. At most maxUnsure of them wait for that.
	unsureTime = 2 * time.Second
	maxUnsure  = 128
	// statesPause is the shortest time between two looks at the states: there can be thousands of queries per second.
	statesPause = 100 * time.Millisecond
)

// miss is what has come instead of an answer of the server.
type miss int

const (
	missNothing miss = iota
	missRefused
	missNoServer
	missForged
)

// resolverCondition is what ResolverStatus tells about one entry of the list. It stays the same when the tunnel
// connects again, but not after Reset. The mutex of resolverMemory protects it.
type resolverCondition struct {
	resolver Resolver
	left     bool // whether it is out of the list, or from before Reset. Then it does not change any more.

	state     ResolverState
	since     time.Time
	err       error
	next      ResolverState // what it looks like, if that is not state
	nextSince time.Time
	changes   [3]time.Time // the latest ones, the oldest first

	answered    time.Time
	silentSince time.Time // see ResolverStatus
	brokenSince time.Time // when its connection has failed first while others worked, or zero
	misses      [4]int    // of each kind, since the last answer

	times   [128]time.Duration
	timed   int64     // how many there were
	results [128]bool // whether a query has an answer
	counted int64     // how many there were
}

// begin is for the first use. It returns whether this is new.
func (r *resolverCondition) begin(now time.Time) bool {
	if !r.since.IsZero() {
		return false
	}
	r.since = now
	return true
}

// count notes whether a query has an answer. It returns the number of the query for answer.
func (r *resolverCondition) count(ok bool) int64 {
	r.counted++
	r.results[r.counted%int64(len(r.results))] = ok
	return r.counted
}

// answer notes an answer of the server. number is that of the query if it was overdue, else 0. took is 0 if the server may have
// held the query.
func (r *resolverCondition) answer(number int64, now time.Time, took time.Duration) {
	r.answered, r.misses, r.silentSince, r.brokenSince = now, [4]int{}, time.Time{}, time.Time{}
	if took > 0 {
		r.times[r.timed%int64(len(r.times))] = took
		r.timed++
	}
	if number == 0 {
		r.count(true)
	} else if r.counted-number < int64(len(r.results)) {
		r.results[number%int64(len(r.results))] = true
	}
}

// see is for what the resolver looks like now. It returns whether that is a new state, and otherwise when it will be one if
// nothing changes, or zero.
func (r *resolverCondition) see(state ResolverState, err error, now time.Time) (changed bool, due time.Time) {
	if state == r.state {
		r.next, r.err = state, err
		return false, time.Time{}
	}
	if state != r.next {
		r.next, r.nextSince = state, now
	}
	wait := time.Duration(0)
	if r.state == ResolverInUse || r.state == ResolverWaiting {
		wait = changeTime
		if first := r.changes[0]; !first.IsZero() && now.Sub(first) < manyChangesTime {
			wait = slowChangeTime
		}
	}
	if due := r.nextSince.Add(wait); due.After(now) {
		return false, due
	}
	r.state, r.since, r.err = state, r.nextSince, err
	copy(r.changes[:], r.changes[1:])
	r.changes[len(r.changes)-1] = now
	return true, time.Time{}
}

// silentAfter returns silentSince without the time before the end of the last outage of all, or zero if it is not silent. One
// that rests always is: a DoH resolver, for example, can ask for a pause although it answers.
func (r *resolverCondition) silentAfter(backSince time.Time) time.Time {
	since := r.silentSince
	if since.IsZero() && r.state == ResolverResting {
		if since = r.since; r.answered.After(since) {
			since = r.answered
		}
	}
	if !since.IsZero() && backSince.After(since) {
		return backSince
	}
	return since
}

// share returns the share of queries with an answer, or 0 if there were none.
func (r *resolverCondition) share() float64 {
	n, answered := min(r.counted, int64(len(r.results))), 0
	for i := range n {
		if r.results[(r.counted-i)%int64(len(r.results))] {
			answered++
		}
	}
	return float64(answered) / float64(max(n, 1))
}

func (r *resolverCondition) status(domain dns.Name, backSince time.Time) ResolverStatus {
	s := ResolverStatus{Resolver: r.resolver, Domain: domain, State: r.state, Since: r.since, Err: r.err, LastAnswer: r.answered, SilentSince: r.silentAfter(backSince)}
	s.Answered = r.share()
	if n := min(r.timed, int64(len(r.times))); n > 0 {
		times := slices.Clone(r.times[:n])
		slices.Sort(times)
		s.RoundTrip, s.SlowRoundTrip = times[n/2], times[n*9/10]
	}
	return s
}

// reason returns why there is no answer: what has happened most since the last one, or nil.
func (r *resolverCondition) reason() error {
	most := missNothing
	for kind, n := range r.misses {
		if n > r.misses[most] {
			most = miss(kind)
		}
	}
	if r.misses[most] == 0 {
		return nil
	}
	return [...]error{ErrNoAnswer, ErrResolverRefused, ErrNoServer, ErrForged}[most]
}

// ResolverStatus says how the Resolvers are doing. The field Resolver says which one an entry is about: compare its
// ResolverType and ResolverAddr, and do not count places. One that is in the list twice counts once.
//
// The result is empty until the tunnel begins to connect or SetResolvers was called, and always if the tunnel uses the
// field Resolver: for a single resolver, use Resolvers with one entry. It can be called at any time. After Close, it
// says how they were doing at the end.
//
// The entries come in the order of the list. Only a program that has several resolvers with Open needs that: they have
// no type and no address, and functions cannot be compared.
func (t *Tunnel) ResolverStatus() []ResolverStatus {
	t.mu.Lock()
	domain := t.TunnelServer.Addr
	t.mu.Unlock()
	return t.ownMemory().status(domain)
}

// status is for ResolverStatus. domain is for a tunnel that has not been in use yet: then, it is the one that comes.
func (m *resolverMemory) status(domain dns.Name) (list []ResolverStatus) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.domain != nil {
		domain = m.domain
	}
	for _, r := range m.conditions {
		if r != nil {
			list = append(list, r.status(domain, m.backSince))
		}
	}
	return list
}

// setConditions makes the conditions fit a new list. stays returns the place in the last list of one that goes on, or -1. The
// caller holds mu, and has not changed the list yet.
func (m *resolverMemory) setConditions(list []Resolver, stays func(Resolver) int) {
	var conditions []*resolverCondition
	for i, r := range list {
		if r.Open == nil && slices.ContainsFunc(list[:i], func(other Resolver) bool { return other.Open == nil && other.key("") == r.key("") }) {
			conditions = append(conditions, nil) // it is there twice
			continue
		}
		c := new(resolverCondition)
		if old := stays(r); old >= 0 && m.conditions[old] != nil {
			c = m.conditions[old]
			m.conditions[old] = nil
		}
		c.resolver = r
		conditions = append(conditions, c)
	}
	for _, c := range m.conditions {
		if c != nil {
			c.left = true
		}
	}
	m.conditions = conditions
}

// forgetConditions is for another network or domain. The caller holds mu.
func (m *resolverMemory) forgetConditions() {
	for i, c := range m.conditions {
		if c != nil {
			c.left = true
			m.conditions[i] = &resolverCondition{resolver: c.resolver}
		}
	}
}

// reportTo is for a new link: the changes go to its OnResolverState, not to that of the last one any more.
func (m *resolverMemory) reportTo(states *stateQueue, source *stateSource, domain dns.Name) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.domain.String() != domain.String() { // how good a resolver is depends on the domain
		m.forgetConditions()
	}
	m.domain = domain
	m.report = func(r *resolverCondition) { states.addResolver(source, r, r.status(domain, m.backSince)) }
}

func (c *manyConn) reportState(r *resolverCondition) {
	if c.memory.report != nil {
		c.memory.report(r)
	}
}

// lookAtStates looks which state each resolver has. It returns when to look again even if nothing happens until then,
// or zero. The caller holds mu.
func (c *manyConn) lookAtStates(now time.Time) (due time.Time) {
	if c.retired || c.ctx.Err() != nil {
		return time.Time{}
	}
	if now.Sub(c.lookedAt) < statesPause {
		return c.lookAgain
	}
	c.lookedAt = now
	working := 0
	for _, w := range c.ways {
		if w.works(now) && c.memory.outage.IsZero() { // else its connection may be new, and has not brought an answer yet
			working++
		}
	}
	cheapest := [2]float64{c.cheapest(0, now), c.cheapest(1, now)}
	for _, w := range c.ways {
		others := working > 1 || working == 1 && !w.works(now)
		if w.conn == nil && others && w.condition.brokenSince.IsZero() { // it can also hang without an error
			w.condition.brokenSince = now
		}
		state, err := w.looksLike(others, cheapest, now)
		if w.condition.left {
			continue
		}
		changed, next := w.condition.see(state, err, now)
		if changed {
			c.reportState(w.condition)
		}
		if !next.IsZero() && (due.IsZero() || next.Before(due)) {
			due = next
		}
	}
	c.lookAgain = due
	return due
}

// leastLoss returns the share of queries that the best resolver loses at the moment, but at least usualLoss.
func (c *manyConn) leastLoss(now time.Time) float64 {
	loss := mostLoss
	for _, w := range c.ways {
		if w.works(now) {
			loss = min(loss, 1-w.condition.share())
		}
	}
	return max(loss, usualLoss)
}

// looksLike returns the state that fits what is known about the resolver at the moment, and the reason for it. others is
// whether another one works.
func (w *way) looksLike(others bool, cheapest [2]float64, now time.Time) (ResolverState, error) {
	r, backSince := w.condition, w.many.memory.backSince
	isBroken := w.conn == nil && (w.err != nil || !w.resting) // startRest closes the connection as well
	reason := r.reason()
	if isBroken && w.err != nil {
		reason = w.err
	} else if isBroken && reason == nil && !r.brokenSince.IsZero() && now.Sub(r.brokenSince) >= changeTime {
		reason = ErrNoAnswer // it hangs
	}
	silentSince := r.silentAfter(backSince)
	isLongSilent := (w.resting || isBroken) && (r.state == ResolverUnusable || others && !silentSince.IsZero() && now.Sub(silentSince) >= unusableTime)
	switch {
	case w.rtt == 0 && r.answered.IsZero():
		// Only the time counts in which others have answered. Else it is the network. If that loses much, it takes longer.
		since := w.proof
		if isBroken {
			since = r.brokenSince
		}
		if !since.IsZero() && backSince.After(since) {
			since = backSince
		}
		isUnusable := others && (isBroken || w.isSilent(now) && math.Pow(w.many.leastLoss(now), float64(w.silent)) < byChance) && !since.IsZero() && now.Sub(since) >= noAnswerTime
		if isUnusable || isLongSilent || r.state == ResolverUnusable { // an outage of all does not make it better
			return ResolverUnusable, reason
		}
		return ResolverConnecting, reason
	case w.rtt == 0 && !isBroken && !w.isSilent(now) && !w.resting:
		return r.state, r.err // it is from Open, about which a new session knows nothing yet
	case w.onlyShort:
		return ResolverUnusable, fmt.Errorf("%w: it answers only short queries", ErrSizeLimit)
	case w.tooLarge >= manyTooLarge && w.saidTooLarge:
		return ResolverUnusable, fmt.Errorf("%w: it loses all answers with more than %d bytes of data", ErrSizeLimit, w.largest)
	case isLongSilent:
		return ResolverUnusable, reason
	case w.isPaused():
		return ResolverResting, fmt.Errorf("%w: %w", ErrResolverRefused, errPaused)
	case w.resting, isBroken, w.isSilent(now):
		return ResolverResting, reason
	}
	var limit error
	if now.Before(w.limited.until) {
		limit = fmt.Errorf("%w: it gets at most %.0f per second", ErrRateLimit, w.maxRate)
	} else if w.refused >= fewRefused {
		limit = fmt.Errorf("%w: %.0f %% of them", ErrResolverRefused, 100*w.refused)
	}
	if w.conn != nil && w.cost(0, now) > alike*cheapest[0] && w.cost(1, now) > alike*cheapest[1] {
		return ResolverWaiting, limit
	}
	return ResolverInUse, limit
}
