package client

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/datagram"
	"github.com/net2share/vaydns/turbotunnel"
)

const (
	// lossCost is what a query costs that gets no answer, as a time, for each further try that is needed,
	// besides the time for an answer, which has to pass before anybody notices it. refusalCost is all that
	// one costs that the resolver refuses: that is known soon.
	lossCost    = 200 * time.Millisecond
	refusalCost = 50 * time.Millisecond
	// Some refused queries do no harm to a small request, but a transfer needs all answers. There is one
	// when so many answers in a row were large, because the server has more data than it gets queries, or
	// when there have been queries for transferTime without a pause of transferPause. Then a resolver that
	// refuses more than fewRefused of the queries gets only as many as it answers, and aboveAnswered times
	// that, to see whether it takes more now. The others get the rest. The rate is measured over about
	// answerRateTime. One that refuses more than mostRefused is not enough for a small request either.
	// leastPace per second are always allowed, so that it is noticed soon when it takes more again.
	manyFull       = 8
	transferTime   = 2 * time.Second
	transferPause  = 100 * time.Millisecond
	fewRefused     = 0.1
	mostRefused    = 0.5
	leastPace      = 20
	aboveAnswered  = 1.2
	answerRateTime = 1 * time.Second
	// goneCost is the same for one that gives no answers any more. That happens about once in
	// goneTime, so after a short time without an answer, it needs many lost queries to be likely. Without
	// this, all would wait for the best one after it has lost its connection with only a query or two.
	goneCost = 2 * time.Second
	goneTime = 100 * time.Second
	// againCost is what it costs to ask the same resolver again: what the first query has lost may
	// not have been an accident. That is only done if somebody has forged the answer, or if more than manyLost
	// of the queries get lost on the way to the resolver or back, measured over about manyUnit of them. These
	// are the ones without any reaction for noReactionTime after their answer was overdue. When a loss is between the
	// resolver and the server, the resolver repeats the query by itself, BIND after 0.8 s, and answers late.
	// If its repeats get lost, too, it answers with an error. In both cases, another copy brings nothing: BIND
	// adds it to the first one, and gets much slower.
	againCost = 200 * time.Millisecond // see asksAgain, too
	// With so many times its usual round trip, queries wait in a line at the resolver. The usual one is the lowest
	// average, and gets longer over about usualFade: a longer way to the resolver is no line.
	lineTimes      = 2
	usualFade      = 5 * time.Minute
	manyLost       = 0.10
	manyUnit       = 64
	noReactionTime = 1500 * time.Millisecond
	// With so many queries under way, a resolver counts as twice as slow, with twice as many
	// as three times as slow, and so on. So equal ones share the work, and a slower one gets
	// some only if there is much to do.
	loadUnit = 16
	// alike is up to how many times the cost of the best one another one is about as good. One that costs
	// more gets no new queries: all that comes after its answers has to wait for them, and KCP waits
	// longer before it repeats anything.
	alike = 2
	// shareUnit is over how many queries the share of answers is measured, and rareUnit is the same
	// for answers that come rarely, at least rarePause after the one before: a resolver that is used
	// only to look at it must not need so many to show that it is better now.
	shareUnit, rareUnit = 16, 4
	rarePause           = time.Second
	// domainUnit is over how many queries the domains of one resolver are compared, see shareFor.
	domainUnit = 128
	// refusedUnit is the same for the share of refused queries. It is more, because a small request can
	// be over the limit of a resolver for a moment without any harm.
	refusedUnit = 64
	// The server holds the last query of a client until it has something to say, for serverHold
	// at most. After so many later queries, it has most likely got one of them, and answers.
	serverHold = time.Second
	laterOnes  = 3
	// jitter is how much later than usual an answer may come at least.
	jitter = 50 * time.Millisecond
	// checkPause is the shortest time between two looks for overdue answers.
	checkPause = 5 * time.Millisecond
	// shortMessage is the length of a query with a name of 60 characters. Some resolvers
	// drop longer ones.
	shortMessage = 88

	// Some resolvers, or firewalls before them, drop answers above a size. This is so when another one has
	// brought so many answers to queries that a resolver has lost, and all of them were clearly larger than
	// any that it has ever brought (full ones differ by a few bytes). Then each query costs goneCost more, so
	// that it is used only if the others fail. It would be good for uploads, but the server puts its large
	// answers into any query that waits.
	manyTooLarge = 5
	// At the start, a few answers that are only late look the same, and with heavy losses, so many large ones can get lost by
	// accident. So the log and ResolverStatus say it only if it is still so after this time, and less likely than byChance.
	largeLogTime = 10 * time.Second

	// A resolver rests when it has not answered anything for silentTimeout while others have, and
	// when it is less likely than byChance that so many queries in a row got lost with its usual
	// share of losses, but at least with usualLoss and at most with mostLoss.
	silentTimeout = time.Second
	byChance      = 0.001
	usualLoss     = 0.1
	mostLoss      = 0.9
	// A rest is one restPart of the time in which it has not answered while others did, but at least the first time and at most
	// the second one. After it, there is a try, and if that fails, the next rest. So after an answer, all is as before: in a network
	// where losses come in bursts, each one is silent for a moment again and again, and must not rest for minutes because of that.
	// One that has never answered rests for as long as it has been silent. But no rest is more than twice as long as the last one:
	// without a connection to it, there may have been no try in all that time.
	restPart         = 8
	minRest, maxRest = 1 * time.Second, 10 * time.Minute
	// When nobody has answered for so long, it was the network or the server, and that time does not count for a rest.
	outageTime = 30 * time.Second
	// It is only goodRest while no other one is about as good as it was.
	goodRest = 1 * time.Minute
	// Some resolvers give no more answers after too many queries. Google, for example, adds up all
	// queries for a registered domain, whoever sends them, and to whichever of its addresses. With 1000
	// or more per second, it was silent after less than a minute, for about 15 minutes. With 950, it
	// was not. A restart, or a network that fails, takes less than longSilence, and an outage of all
	// resolvers less than allSilence. So only after a longer one, and with at least fastRate queries per
	// second before it, those that went silent within sameTime get together at most safeRate of these,
	// and at most mostRate for each domain, for limitTime. If it happens again soon after that, it is twice the
	// time, see backOff. The rate is measured over about rateTime.
	longSilence, allSilence = 1 * time.Minute, 10 * time.Minute
	sameTime                = 5 * time.Second
	fastRate, mostRate      = 300, 600
	safeRate                = 0.6
	limitTime               = 10 * time.Minute
	rateTime                = 30 * time.Second
	// If no other one works, a resting one is asked after this part of its rest, within these
	// limits.
	partOfRest            = 10
	leastPause, mostPause = 2 * time.Second, 10 * time.Second
	// One that works, but is not good enough to be used, gets a copy of a query after so many
	// queries and such a time, to see whether it is better now. If its cost falls below lookGain of what
	// it was, the next one does not wait for that time.
	lookAfter = 32
	lookPause = 2 * time.Second
	// questionCopies is how many more resolvers get a question of a silence.
	questionCopies = 3
	lookGain       = 0.98
	// logPause is how often the log says that a resolver has gone silent, if that is over soon each time.
	logPause = 10 * time.Minute

	// Each answer allows so many copies of overdue queries, up to maxSpare of them. When nobody answers,
	// more queries do not help. With fewer, a transfer over a resolver that loses most of them dies down.
	copyShare = 1.0
	maxSpare  = 32
)

// manyConn is a connection to several resolvers. It gives each query to the one that will
// most likely answer it first, and asks another one when the answer is overdue. The server gives
// the same answer again for some seconds, so that also brings back answers that got lost.
//
// How good a resolver is, it only knows from the answers: how long they take, and how many come.
type manyConn struct {
	o       connectOptions
	ctx     context.Context // ends with Close
	cancel  context.CancelFunc
	answers chan []byte
	changed chan struct{} // gets a value when there may be room again

	domains []*suffix // those of memory, see update
	from    *suffix   // the one that the queries for writeQuery have; no other one may be longer
	sameServer
	memory    *resolverMemory
	mu        *sync.Mutex // that of memory
	entries   []*entry
	ways      []*way // of all entries, see arrange
	lookFrom  int    // the first of ways that may look at the next query
	inSilence bool   // whether the last query was a question of a silence, see waysToAsk
	number    int64  // of the next query
	times     [1024]time.Time
	busySince time.Time // the first query after the last transferPause
	largest   int       // of all answers, in bytes of data
	full      int       // how many of the latest answers in a row were about as large
	answered  time.Time // the last answer of any resolver
	spare     float64
	limiter   *RateLimiter // for the copies, or nil
	timer     *time.Timer  // for check
	checkAt   time.Time    // when it is due, or zero
	retired   bool
	isWaiting bool      // whether waitForRoom waits
	lines     []func()  // to log, see unlock
	unsure    []*ask    // overdue, but nobody has answered since then
	lookedAt  time.Time // at the states of the resolvers
	lookAgain time.Time // when one of them will be a new one, or zero
	warning   rarely    // about errors of the network
}

// entry is one of the resolvers of a manyConn, with its connection, which all its ways use.
type entry struct {
	*resolverRecord
	many     *manyConn
	resolver Resolver
	name     string
	ways     []*way
	cancel   context.CancelFunc
	err      error // why it is not open, or nil
	renew    bool  // whether stopConn has closed its connection

	conn     *wayConn    // nil while it is not open
	filtered atomic.Bool // whether conn passes on only answers of the server
}

// way is an entry for one of the domains of the tunnel: what we know about the resolver, its state and its queries belong to both.
type way struct {
	*entry
	*judgement
	domain    *suffix
	server    whichServer
	lostSent  time.Time // when the query was sent whose answer said that the server does not have the session, or the time of leave, or zero
	saidLost  bool      // whether the server has said so since the last proof
	hadProof  bool      // for a suspectServer: whether there was a proof before it said so
	heard     time.Time // when the first query of this handshake that was answered through w was sent
	tried     time.Time // when home got its first query since then, or zero
	part      float64   // the share of w of all answers
	byOthers  float64   // how likely it is that all packets of the session since the last proof came through the others, if the server of w has it
	tries     int       // how many segments since then have needed others although w has answered, or answers to looks after leave
	packetAt  time.Time // when the first answer to a packet of the session has come, or zero
	may       bool      // whether it can get the query that this is about, see mark
	condition *resolverCondition

	asks    map[uint16]*ask // by the ID of the query, those that can still have an answer
	waiting []*ask          // not overdue yet, the oldest first
	late    []*ask          // overdue
	newest  int64           // the number of the latest query that has an answer
	skipped int             // how many queries others have got since then
	proof   time.Time       // when another one got a query after that which it has answered, or zero

	// While takesLong is false. Of the long queries that were overdue, longLost counts only those with isProof.
	longLost      int
	longChance    float64   // that this happens although the resolver takes them
	longAsked     time.Time // when it got the last one
	answersShort  bool      // whether it has answered a short one, and got no long one after that yet
	shortLoggedAt time.Time // when the log said last that it takes only short ones
}

// dnsQuery is a DNS message for the server. The same data can be in several of them, with different domains. For the server, these are
// different queries, and each has an answer of its own.
type dnsQuery struct {
	p        []byte
	domain   *suffix
	packet   packetInfo
	long     int  // 1 if it is longer than shortMessage, else 0
	hasData  bool // so the server does not hold it
	asked    []*ask
	answered bool
	size     int // of the answer
}

// ask is a query that a resolver has got.
type ask struct {
	*dnsQuery
	w         *way
	id        uint16
	number    int64
	place     int64 // among the results in the condition of w, if it was overdue
	sent      time.Time
	lost      bool // whether it is overdue, or was before its answer came
	denied    bool // whether the resolver has refused it, so that it is no use to repeat it there
	forged    bool // whether it got a forged answer first
	inVain    bool // whether the resolver has asked the server for it, but got no answer that it can use
	isFailure bool // whether that was SERVFAIL
	overdueAt time.Time
	isUnseen  bool // see noReactionTime
	isProof   bool // whether the resolver has answered a short query that it got between the last long one and this one
}

// miss returns what has come back so far.
func (a *ask) miss() miss {
	switch {
	case a.inVain, a.denied && a.isFailure && a.w.rtt == 0: // before the first answer, nobody knows how long the server takes
		return missNoServer
	case a.denied:
		return missRefused
	case a.forged:
		return missForged
	}
	return missNothing
}

// judgement is what a tunnel knows about a resolver for one of its domains.
type judgement struct {
	rtt, variation time.Duration // rtt is 0 if there was no answer yet
	usualRTT       time.Duration // see lineTimes
	share          [2]float64    // of queries with an answer in time, without the refused ones: short ones and long ones
	slowShare      float64       // the same of both over domainUnit, if the resolver has several domains
	unseen         float64       // the share of queries without any reaction, see noReactionTime
	refused        float64       // the share of refused queries
	counted        time.Time     // when share changed last
	takesLong      bool          // whether it has answered a long one
	onlyShort      bool          // whether it has answered only short ones for so long that this is no accident
	largest        int           // of its answers, in bytes of data
	tooLarge       int           // how many larger ones got lost, see manyTooLarge
	lostSize       int           // the size of the smallest of these; when it passes, tooLarge begins anew
	tooLargeSince  time.Time     // when tooLarge has begun
	largeChance    float64       // that so many got lost by accident; those of one bad moment count once
	largeSent      time.Time     // when the last one that counts in it was sent
	answeredSince  bool          // whether it has answered a later query since then
	saidTooLarge   bool          // whether the log has said it since tooLargeSince

	filling    filling   // when its queries are as long as they may be
	reactions  int64     // answers and refusals, for filling: a limit that refuses is no reason for it
	asked      time.Time // when it got a query last
	answered   time.Time // the last answer
	rate       float64   // of the queries that it gets, per second
	rateAt     time.Time
	answerRate float64 // of its answers, per second
	pace       bucket  // of queries, see aboveAnswered
	better     bool    // whether that has shown that it is better than we thought, see lookGain

	// Since the last answer.
	since        time.Time  // when it got the first query, or zero
	rateThen     float64    // rate at that time
	silent       int        // how many overdue queries there were
	chance       float64    // that this happens although the resolver works
	isThere      float64    // the same without the refused ones, which show that the resolver is there
	before       [2]float64 // answers() at that answer
	usual        [2]float64 // and share
	usualSlow    float64    // and slowShare
	usualRefused float64    // and refused

	resting   bool
	rest      time.Duration // the present one, or the last one
	isLeftOut bool          // whether it rests because its domain has led to another server, see leave
	loggedAt  time.Time     // when the log said last that it does not answer
	isLogged  bool          // whether that is the last thing in the log about it

	quietSince time.Time // since and rateThen of the last long silence
	quietRate  float64
	limited    backOff // when it gets at most maxRate, see safeRate
	maxRate    float64
	allowance  bucket // of queries, for maxRate
}

// resolverRecord is what a tunnel knows about a resolver whatever the domain is.
type resolverRecord struct {
	share   [2]float64   // as in judgement, of the queries for all domains, if there are several
	failed  bool         // whether its connection has failed since the last answer
	limiter *RateLimiter // for Resolver.RPS, or nil
	rps     float64      // that it is for
}

// limit makes the resolver get at most rps queries per second.
func (r *resolverRecord) limit(rps float64) {
	if rps != r.rps {
		r.limiter, r.rps = NewRateLimiter(rps), rps
	}
}

// resolverMemory is what the connections of a tunnel to its Resolvers share. There can be two of
// them after Reset.
type resolverMemory struct {
	mu         sync.Mutex
	list       []Resolver
	conns      []*manyConn
	judgements map[resolverKey]*judgement
	records    map[resolverKey]*resolverRecord // without a domain in the key
	domains    []dns.Name                      // of the tunnel
	accepted   atomic.Pointer[[]dns.Name]      // these, and before them those that an answer can still be about
	inVain     map[string]int                  // how often a handshake through a domain got no further although another one works, by the key of the domain
	isUsed     bool                            // whether domains are those that a session has, or had
	conditions [][]*resolverCondition          // for each of list and each of domains, or nil if the resolver is there twice
	report     func(*resolverCondition)        // for OnResolverState, or nil

	// An outage can last longer than a connection.
	outage    time.Time // when the first query was overdue after which nobody has answered, or zero
	backSince time.Time // the first answer after the last outage
}

// resolverKey stands for a resolver and a domain. How good a resolver is depends on both: some
// networks and resolvers block single domains.
type resolverKey struct {
	resolverType ResolverType
	addr, domain string
}

func (r Resolver) key(domain string) resolverKey {
	return resolverKey{r.ResolverType, r.ResolverAddr, domain}
}

// judgement returns what is known about r. The caller holds mu.
func (m *resolverMemory) judgement(r Resolver, domain string) *judgement {
	if r.Open != nil { // all of these have the same key
		return newJudgement()
	}
	key := r.key(domain)
	if m.judgements == nil {
		m.judgements = make(map[resolverKey]*judgement)
	}
	if m.judgements[key] == nil {
		m.judgements[key] = newJudgement()
	}
	return m.judgements[key]
}

// record returns what is known about r for all domains. The caller holds mu.
func (m *resolverMemory) record(r Resolver) *resolverRecord {
	if r.Open != nil {
		return newRecord()
	}
	key := r.key("")
	if m.records == nil {
		m.records = make(map[resolverKey]*resolverRecord)
	}
	if m.records[key] == nil {
		m.records[key] = newRecord()
	}
	return m.records[key]
}

func newRecord() *resolverRecord { return &resolverRecord{share: [2]float64{1, 1}} }

// forget is for another network: all resolvers may be better or worse there.
func (m *resolverMemory) forget() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for key := range m.judgements {
		m.forgetJudgement(key)
	}
	for key := range m.records {
		m.forgetRecord(key)
	}
	m.outage, m.backSince, m.inVain = time.Time{}, time.Time{}, nil
	m.forgetConditions()
}

// forgetJudgement forgets one of them. Only the limit of one that went silent after too many queries stays
// for some time: that is not for a network, but for the domain. The caller holds mu.
func (m *resolverMemory) forgetJudgement(key resolverKey) {
	old := m.judgements[key]
	delete(m.judgements, key)
	if time.Since(old.limited.until) < old.limited.duration {
		j := newJudgement()
		j.limited, j.maxRate = old.limited, old.maxRate
		m.judgements[key] = j
	}
}

// forgetRecord forgets one of them, except for a limit that still counts: the resolver remembers the last second as well. The
// caller holds mu.
func (m *resolverMemory) forgetRecord(key resolverKey) {
	old := m.records[key]
	delete(m.records, key)
	if old.limiter.isInUse(time.Now()) {
		m.records[key] = newRecord()
		m.records[key].limiter, m.records[key].rps = old.limiter, old.rps
	}
}

// set changes the list, and returns the connections that need an update, and whether there was a
// list before. It forgets the judgements about resolvers that are not in the list or have other
// settings now.
func (m *resolverMemory) set(list []Resolver) (conns []*manyConn, wasSet bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	find := func(list []Resolver, key resolverKey) int {
		return slices.IndexFunc(list, func(r Resolver) bool { return r.Open == nil && r.key(key.domain) == key })
	}
	goesOn := func(key resolverKey) bool {
		i, old := find(list, key), find(m.list, key)
		return i >= 0 && old >= 0 && sameSettings(list[i], m.list[old])
	}
	for key := range m.judgements {
		if !goesOn(key) {
			m.forgetJudgement(key)
		}
	}
	for key := range m.records {
		if !goesOn(key) {
			m.forgetRecord(key)
		}
	}
	m.setConditions(list, m.domains, func(_ int, r Resolver) int {
		if old := find(m.list, r.key("")); r.Open == nil && old >= 0 && sameSettings(r, m.list[old]) {
			return old
		}
		return -1
	})
	wasSet = len(m.list) > 0
	m.list = slices.Clone(list)
	return slices.Clone(m.conns), wasSet
}

// sameSettings returns whether a connection to a is good for b as well. Functions cannot be compared,
// so it only looks whether they are set.
func sameSettings(a, b Resolver) bool {
	x, y := reflect.ValueOf(a), reflect.ValueOf(b)
	for i := range x.NumField() {
		if x.Type().Field(i).Name == "RPS" { // see resolverRecord.limit
			continue
		}
		switch f, g := x.Field(i), y.Field(i); f.Kind() {
		case reflect.Func, reflect.Interface:
			if f.IsNil() != g.IsNil() {
				return false
			}
		default:
			if !reflect.DeepEqual(f.Interface(), g.Interface()) {
				return false
			}
		}
	}
	return true
}

// ownMemory returns the memory of the tunnel, also for a copy of it.
func (t *Tunnel) ownMemory() *resolverMemory { return &cmp.Or(t.original, t).memory }

func (m *resolverMemory) isSet() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.list) > 0
}

// SetResolvers changes the list of resolvers while the tunnel is in use. The session and its
// streams go on. New resolvers are used as soon as they answer. One that is not in the list any
// more gets nothing from now on, and what was under way through it goes through the others.
//
// A resolver with the same ResolverType and ResolverAddr as before goes on as it is, unless another
// field has changed. The tunnel cannot compare functions: to change DialContext, for example, take the
// resolver out with one call and put it in again with the next. One with Open is always opened again.
//
// If no resolver of the last list is in the new one, everything waits until one of the new ones
// answers. If none does, the session is lost after some time, as in any outage. That is also so if the
// tunnel has used the field Resolver so far. Without a session, the pause before the next attempt
// is at most ReconnectMinDelay long now.
//
// SetResolvers returns at once and does not wait for the new resolvers. An error means that the
// list is empty or that a setting in it can never work; then nothing has changed. It can be called at
// any time, also before the tunnel connects, and by any goroutine. It also sets the field Resolvers
// and empties Resolver, so do not use these two fields at the same time. It is for Connect, Dial, Serve
// and ListenAndServe. For the old steps, it changes only what InitiateResolverConnection has opened
// with Resolvers.
func (t *Tunnel) SetResolvers(resolvers []Resolver) error {
	if len(resolvers) == 0 {
		return errors.New("there must be at least one resolver")
	}
	if err := checkResolvers(resolvers); err != nil {
		return err
	}
	t.mu.Lock()
	t.Resolver, t.Resolvers = Resolver{}, slices.Clone(resolvers)
	conns, wasSet := t.memory.set(resolvers)
	l := t.link
	var warnings []string
	if l != nil { // else they follow
		warnings = t.newWarnings(t.warnings(false))
	}
	t.mu.Unlock() // a log hook of the program may use t
	if l != nil {
		l.changed(!wasSet)
	}
	for _, w := range warnings {
		l.settings.log.Warnf("%s", w)
	}
	for _, c := range conns {
		c.update()
	}
	return nil
}

// changed is for a new list of resolvers or domains. first is whether the tunnel has used the field Resolver without such a list so
// far. The connection to that must not get anything from now on, also if none of the others can be reached:
// everybody on the way may see the domain in its queries.
func (l *link) changed(first bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if first && l.tr.dnsPacketConn != nil {
		l.tr.dnsPacketConn.leave()
	}
	s, _ := l.live()
	first = first || l.outgrown()
	switch {
	case first && s != nil:
		select {
		case l.resets <- struct{}{}: // see leaves and outgrown
		default:
		}
	case first:
		l.connectNow()
	case s == nil:
		// As for a new call of Serve. If an attempt is under way, it goes on with the new list.
		l.newServe = true
		l.delay = min(l.delay, l.settings.ReconnectMinDelay)
		l.start()
	}
}

func newJudgement() *judgement {
	all := [2]float64{1, 1}
	return &judgement{share: all, slowShare: 1, before: all, usual: all, usualSlow: 1}
}

// longSize is for a query that is long with every domain, see isLong.
const longSize = shortMessage + 1

// isLong returns 1 if a query with this size, which does not count the domain, is longer than shortMessage below the domain of w, else 0.
func (w *way) isLong(size int) int {
	if size+len(w.domain.wire) > shortMessage {
		return 1
	}
	return 0
}

// isKnown returns whether the resolver has answered a query of this kind.
func (w *way) isKnown(long int) bool { return w.rtt > 0 && (long == 0 || w.takesLong) }

// cost returns how long a query of this kind takes on average, if nothing else is under way.
func (w *way) cost(long int, now time.Time) float64 {
	rtt := w.rtt
	if !w.isKnown(long) {
		rtt = max(rtt, serverHold)
	}
	cost := averageTime(rtt, w.shareFor(long, now)) + moreTries(1-w.refused)*float64(refusalCost)
	if w.tooLarge >= manyTooLarge {
		cost += float64(goneCost)
	}
	if w.silent > 0 && w.isThere < 1 {
		last := w.answered
		if last.IsZero() {
			last = w.since
		}
		gone := min(now.Sub(last).Seconds()/goneTime.Seconds(), 1)
		cost += gone / (gone + w.isThere) * float64(goneCost)
	}
	return cost
}

// shareFor returns the share of answers that counts for the cost. Each share goes up and down with every few losses. If that decided between the
// domains of one resolver, most queries would go to one of them, then to another, and if each has a limit, that loses more than it has to. So
// there, the share of the resolver counts, and how much better or worse the domain has been over a longer time.
func (w *way) shareFor(long int, now time.Time) float64 {
	if !w.hasSteady(now) {
		return w.share[long]
	}
	sum, n := 0.0, 0
	for _, other := range w.ways {
		if other.hasSteady(now) {
			sum += other.slowShare
			n++
		}
	}
	return min(w.resolverRecord.share[long]*w.slowShare/max(sum/float64(n), 0.01), 1)
}

// hasSteady returns whether w is one of several domains of a resolver, and answers come all the time.
func (w *way) hasSteady(now time.Time) bool {
	return len(w.ways) > 1 && w.rtt > 0 && now.Sub(w.answered) <= w.patience()
}

// averageTime returns how long a query takes with this round trip and share of answers.
func averageTime(rtt time.Duration, share float64) float64 {
	return float64(rtt) + moreTries(share)*float64(rtt+lossCost)
}

// moreTries returns how many tries it takes on average after the first one, if this share of them works.
func moreTries(share float64) float64 { return 1/max(share, 0.01) - 1 }

// answers returns the share of queries with an answer in time.
func (j *judgement) answers() [2]float64 {
	return [2]float64{j.share[0] * (1 - j.refused), j.share[1] * (1 - j.refused)}
}

// isOpen returns whether the resolver can get any query.
func (w *way) isOpen() bool { return w.conn != nil && !w.resting && !w.isPaused() }

// isPaused returns whether a DoH resolver has asked for a pause. Then, its connection drops all
// queries.
func (e *entry) isPaused() bool {
	left, _ := e.pauseLeft()
	return left > 0
}

func (e *entry) pauseLeft() (left time.Duration, asked bool) {
	if e.conn == nil {
		return 0, false
	}
	if conn, ok := e.conn.PacketConn.(interface{ pause() (time.Duration, bool) }); ok {
		return conn.pause()
	}
	return 0, false
}

// patience returns after which time an answer is overdue if the server does not hold it.
func (w *way) patience() time.Duration {
	if w.rtt == 0 {
		return serverHold
	}
	return w.rtt + 4*w.variation + jitter
}

// works returns whether the resolver gives answers at the moment.
func (w *way) works(now time.Time) bool {
	return w.isOpen() && w.rtt > 0 && !w.isSilent(now) && w.isTrusted()
}

// isSilent returns whether the resolver most likely gives no answers any more.
func (w *way) isSilent(now time.Time) bool {
	return w.silent > 0 && w.chance < byChance && now.Sub(w.since) > silentTimeout+w.patience()
}

// isAllowed returns whether the resolver may get another query now. After a silence, only the one that
// was silent has a limit. If the others got one as well, to be safe, a tunnel would be much slower
// whenever one of its resolvers fails.
func (w *way) isAllowed(now time.Time) bool {
	if w.limiter.leftNow(now) > 0 || now.Before(w.limited.until) && w.allowance.fill(now, w.maxRate, w.maxRate/4) < 1 {
		return false
	}
	if w.refused < fewRefused || w.refused < mostRefused && !w.many.isTransfer(now) || !w.many.othersWork(w, now) {
		return true
	}
	perSecond := max(aboveAnswered*w.answerRate*fading(now.Sub(w.answered), answerRateTime), leastPace)
	return w.pace.fill(now, perSecond, max(perSecond/20, 1)) >= 1
}

// isTransfer returns whether all answers are needed, see manyFull and transferTime.
func (c *manyConn) isTransfer(now time.Time) bool {
	return c.full >= manyFull || now.Sub(c.busySince) >= transferTime
}

// fading returns the factor for a rate after some time without an event, if it is measured over about unit.
func fading(d, unit time.Duration) float64 { return math.Exp(-d.Seconds() / unit.Seconds()) }

// countQuery notes that the resolver gets a query.
func (j *judgement) countQuery(now time.Time) {
	j.rate = j.rate*fading(now.Sub(j.rateAt), rateTime) + 1/rateTime.Seconds()
	j.rateAt = now
	j.allowance.tokens--
	j.pace.tokens = max(j.pace.tokens, 0) - 1 // it is not always in use
}

func (c *manyConn) othersWork(w *way, now time.Time) bool {
	return slices.ContainsFunc(c.ways, func(other *way) bool { return other != w && other.works(now) })
}

// otherResolversWork is the same without the other domains of the resolver.
func (c *manyConn) otherResolversWork(w *way, now time.Time) bool {
	return slices.ContainsFunc(c.ways, func(other *way) bool { return other.entry != w.entry && other.works(now) })
}

// hasRoom returns whether w may get another query of this kind. None must wait there until it can be sent:
// another one could have got it, and after an outage, all of them would go out at once. The workers of a
// UDPPacketConn can be busy without an answer that is still to come: they wait some time for a lost
// one, and pause after several. And they are free again while a late answer is still to come. If there is
// another one about as good for a query of this size, and not at its limit, each gets less than it would get alone.
// All domains of a resolver share its room.
func (c *manyConn) hasRoom(w *way, size int, now time.Time) bool {
	share := 1.0
	if slices.ContainsFunc(c.ways, func(other *way) bool {
		return other.entry != w.entry && other.works(now) && other.limiter.leftNow(now) == 0 && other.refused < fewRefused && other.cost(other.isLong(size), now) < alike*w.cost(w.isLong(size), now)
	}) {
		share = 0.75
	}
	most := 2 * c.o.window // for the packets of KCP, and for as many queries without data
	switch conn := w.conn.PacketConn.(type) {
	case *UDPPacketConn:
		if len(w.conn.queries)+conn.busy() >= max(int(share*float64(conn.numWorkers)), 1) {
			return false
		}
	case *TLSPacketConn:
		if len(w.conn.queries) > 0 || conn.hasUnsent() {
			return false
		}
	case *HTTPPacketConn:
		most = min(most, conn.most())
	}
	waiting := 0
	for _, w := range w.ways {
		waiting += len(w.waiting)
	}
	return waiting < max(int(share*float64(most)), 1)
}

// cheapest returns the lowest cost of a query of this size among those with may.
func (c *manyConn) cheapest(size int, now time.Time) float64 {
	cost := math.Inf(1)
	for _, w := range c.ways {
		if w.may && w.isOpen() && w.isAllowed(now) {
			cost = min(cost, w.cost(w.isLong(size), now))
		}
	}
	return cost
}

// load returns how many queries are under way at the resolver if all of its domains that are about as good have as many as w. So a
// resolver does not get more because it has more domains that work.
func (w *way) load(cost float64, size int, now time.Time) float64 {
	n := 1
	for _, other := range w.ways {
		if other != w && other.works(now) && other.isAllowed(now) && other.cost(other.isLong(size), now) <= alike*cost {
			n++
		}
	}
	return float64(n * len(w.waiting))
}

// choose returns the way for a new query, or nil if there is none, and whether it has room. If the
// best one has enough to do, one about as good gets the query. If there is none, it is better to
// wait for the best one.
func (c *manyConn) choose(size int, packet packetInfo, now time.Time) (w *way, hasRoom bool) {
	var best, free, limited *way
	var least, leastFree float64
	c.mark(packet)
	cheapest := c.cheapest(size, now)
	for _, w := range c.ways {
		if !w.may || !w.isOpen() {
			continue
		}
		if !w.isAllowed(now) {
			limited = w
			continue
		}
		cost := w.cost(w.isLong(size), now)
		if cost > alike*cheapest {
			continue
		}
		load := cost * (1 + w.load(cost, size, now)/loadUnit)
		if best == nil || load < least || load == least && w.asked.Before(best.asked) {
			best, least = w, load
		}
		if (free == nil || load < leastFree || load == leastFree && w.asked.Before(free.asked)) && c.hasRoom(w, size, now) {
			free, leastFree = w, load
		}
	}
	if best == nil {
		return limited, false
	}
	if free == nil {
		return best, false
	}
	return free, true
}

// chooseAgain returns the way for a query that has no answer in time, or nil if there is none that is
// about as good as the best one. That can be one that has got it already, see asksAgain. It is always one for the same domain: only for
// that does the server give the same answer again.
func (c *manyConn) chooseAgain(q *dnsQuery, now time.Time) (best *way) {
	size := len(q.p) - len(q.domain.wire)
	c.mark(q.packet)
	least, cheapest := math.Inf(1), c.cheapest(size, now)
	for _, w := range c.ways {
		if w.domain != q.domain || !w.may || !w.isOpen() || !w.isAllowed(now) {
			continue
		}
		cost := w.cost(q.long, now)
		if cost > alike*cheapest || c.limiter != nil && !c.hasRoom(w, size, now) { // it counts now, not when it is sent
			continue
		}
		for _, a := range q.asked {
			if a.w == w && c.asksAgain(a, now) {
				cost += float64(againCost)
			} else if a.w == w {
				cost = math.Inf(1)
			}
		}
		if cost < least {
			best, least = w, cost
		}
	}
	return best
}

// asksAgain returns whether the resolver of a may get its query again. Only over UDP: over a connection, the
// answer is not lost, but late. Not if it has refused the query: it may have a limit.
//
// While no other resolver works, the tunnel must not be worse than one with only this resolver, where KCP alone repeats what is
// lost. One that loses many and is late as well is overloaded: with more queries, it gets so slow that small requests fail.
// One that only loses queries is quick, and gets those without data again, whose answers have some. Data in a query is
// repeated by KCP, and another copy takes the place of new data. A forged answer is certain, so that query always goes again.
func (c *manyConn) asksAgain(a *ask, now time.Time) bool {
	if a.w.resolver.ResolverType != ResolverTypeUDP || a.denied || a.inVain {
		return false
	}
	losesMany := a.w.unseen > manyLost
	if c.otherResolversWork(a.w, now) {
		return a.forged || losesMany
	}
	if losesMany && a.w.isLate() {
		return false
	}
	return a.forged || losesMany && !a.hasData
}

// isLate returns whether the answers come late, always or because queries wait in a line there.
func (w *way) isLate() bool { return w.patience() > serverHold || w.rtt > lineTimes*w.usualRTT }

// mayLook returns whether w gets a copy of a query that another one has got, to see what it does
// with it. shows is whether the answer will show whether it is from the server of the session.
func (c *manyConn) mayLook(w *way, long int, shows bool, now time.Time) bool {
	switch {
	case w.conn == nil, w.isPaused():
		return false
	case w.server == otherServer && !shows:
		return false
	case w.resting:
		return len(w.waiting) == 0 && (long == 1 || w.longLost == 0) && now.Sub(w.asked) >= c.breakOf(w, now)
	case w.rtt > 0 && !w.isTrusted():
		return shows && len(w.waiting) == 0
	case !w.isKnown(long):
		return len(w.waiting) == 0 || long == 1 && now.Sub(w.longAsked) > lookPause || !slices.ContainsFunc(c.ways, func(other *way) bool { return other.isKnown(long) && other.works(now) })
	}
	return w.skipped > lookAfter && (w.better || now.Sub(w.asked) > lookPause)
}

// breakOf returns for how long a resting resolver gets no query after the last one.
func (c *manyConn) breakOf(w *way, now time.Time) time.Duration {
	if c.othersWork(w, now) {
		most := alike * averageTime(w.rtt, w.before[1])
		if w.rtt > 0 && !slices.ContainsFunc(c.ways, func(other *way) bool { return other != w && other.works(now) && other.cost(1, now) < most }) {
			return min(w.rest, goodRest)
		}
		return w.rest
	}
	return min(w.rest, max(w.rest/partOfRest, leastPause), mostPause)
}

func (c *manyConn) WriteTo(p []byte, _ net.Addr) (int, error) { return c.writeQuery(p, false) }

// writeQuery sends a query to one of the resolvers, or to several, but does not wait.
func (c *manyConn) writeQuery(p []byte, hasData bool) (int, error) {
	return c.write(p, nil, packetInfo{hasData: hasData})
}

// write is writeQuery for a query with this packet. poll is the same query without it, for the domains that must not get the packet.
func (c *manyConn) write(p, poll []byte, packet packetInfo) (int, error) {
	if c.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	p = bytes.Clone(p)
	size := len(p) - len(c.from.wire)
	var queries []*dnsQuery // the same for each domain that gets it
	queryFor := func(w *way) *dnsQuery {
		if i := slices.IndexFunc(queries, func(q *dnsQuery) bool { return q.domain == w.domain }); i >= 0 {
			return queries[i]
		}
		q := c.queryFor(w, p, packet)
		if packet.isFirst() && !w.may {
			q = c.queryFor(w, poll, packetInfo{})
		}
		queries = append(queries, q)
		return q
	}
	c.mu.Lock()
	now := time.Now()
	c.follow(packet, now) // first, also if nothing can go out: a new connection has to take over what the last one knows before that one closes
	if last := c.times[(c.number-1)%int64(len(c.times))]; now.Sub(last) > transferPause {
		c.busySince = now
	}
	first, _ := c.choose(size, packet, now) // also without room: nobody else would send it
	var others []*way
	if packet.isQuestion {
		if ways := c.waysToAsk(now); len(ways) > 0 {
			first, others = ways[0], ways[1:]
		}
	}
	if first != nil {
		c.ask(first, queryFor(first), now)
	}
	// In a silence, each question goes only to a few. When it is over, all others get the next query as well, or those that are back too would
	// get nothing for up to lookPause.
	if c.inSilence && !packet.isQuestion {
		for _, w := range c.ways {
			if w != first && w.server != otherServer {
				w.asked, w.skipped = time.Time{}, lookAfter+1
			}
		}
	}
	c.inSilence = packet.isQuestion
	// With many resolvers and many domains, not all of them look at the same query.
	most, from := max(len(c.entries), len(c.domains)), c.lookFrom
	for i := range c.ways {
		w := c.ways[(from+i)%len(c.ways)]
		if w == first {
			continue
		}
		w.skipped++
		isFirst := packet.isFirst() && !w.may
		isPoll := isFirst || !w.may && packet.conv == 0 && !c.opened.IsZero()
		mayAsk := slices.Contains(others, w)
		if !mayAsk && isPoll {
			mayAsk = c.mayPoll(w, now)
		} else if !mayAsk {
			mayAsk = c.mayLook(w, w.isLong(size), packet.conv != 0 || !w.packetAt.IsZero(), now)
		}
		if most == 0 || isFirst && poll == nil || !mayAsk {
			continue
		}
		// If one pair uses up the limit of the resolver, the others must become known all the same, or a block of that one stops everything. They
		// wait for their place in the limit, each with one query.
		if w.limiter.leftNow(now) > 0 && (w.isTrusted() || len(w.waiting) > 0) {
			continue
		}
		if most--; most == 0 {
			c.lookFrom = (from + i + 1) % len(c.ways)
		}
		q := queryFor(w)
		if first == nil {
			first = w // the query itself has its place in the limit already
			c.ask(w, q, now)
			continue
		}
		c.whenAllowed(now, func(now time.Time) {
			if w.conn != nil {
				c.ask(w, q, now)
			}
		})
	}
	c.times[c.number%int64(len(c.times))] = now
	c.number++
	c.setTimer(now)
	c.unlock()
	return len(p), nil
}

// queryFor returns the query p for the domain of w.
func (c *manyConn) queryFor(w *way, p []byte, packet packetInfo) *dnsQuery {
	q := &dnsQuery{p: p, domain: w.domain, long: w.isLong(len(p) - len(c.from.wire)), hasData: packet.hasData, packet: packet}
	if w.domain != c.from {
		q.p = withSuffix(p, c.from, w.domain)
	}
	return q
}

// waysToAsk returns where a question of a silence goes: to a few resolvers, because there are few questions, and any resolver can be the one
// that comes back. Each goes through the domain that had none for the longest time, whatever the costs are: any domain can come back first, too.
// With a long list, each waits for its turn. The caller has called mark.
func (c *manyConn) waysToAsk(now time.Time) (chosen []*way) {
	ways := slices.Clone(c.ways)
	slices.SortStableFunc(ways, func(a, b *way) int { return a.asked.Compare(b.asked) })
	for _, w := range ways {
		isSame := func(other *way) bool { return other.entry == w.entry }
		if len(chosen) <= questionCopies && w.may && w.isOpen() && w.isAllowed(now) && !slices.ContainsFunc(chosen, isSame) {
			chosen = append(chosen, w)
		}
	}
	return chosen
}

// fills returns whether to make the next query as long as it may be, if it has data: only the resolver
// that it most likely goes to counts.
func (c *manyConn) fills() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	w, _ := c.choose(longSize, usualPacket, time.Now())
	return w != nil && w.filling.on && w.conn != nil && overUDP(w.conn.PacketConn)
}

// add puts a query into the queue for send. If that is full, it is lost, as with too many in the queue of a single resolver.
func (c *wayConn) add(q *dnsQuery) {
	select {
	case c.queries <- q:
	default:
	}
}

// ask sends q to w, which must have a connection. The caller holds mu.
func (c *manyConn) ask(w *way, q *dnsQuery, now time.Time) {
	a := &ask{dnsQuery: q, w: w, number: c.number, sent: now}
	if len(q.p) >= 2 {
		a.id = uint16(q.p[0])<<8 | uint16(q.p[1])
	}
	if q.long == 1 {
		a.isProof, w.answersShort, w.longAsked = w.answersShort, false, now
	}
	q.asked = append(q.asked, a)
	c.carries(w, q.packet)
	c.triesHome(w, now)
	w.asks[a.id] = a
	w.waiting = append(w.waiting, a)
	w.asked, w.skipped, w.better = now, 0, false
	w.countQuery(now)
	w.filling.sent(w.reactions)
	if w.since.IsZero() {
		w.since, w.rateThen = now, w.rate
	}
	if conn, ok := w.conn.PacketConn.(*TLSPacketConn); ok { // also if a late answer has ended the rest
		conn.wake()
	}
	// Mostly, isAllowed has looked at the limit. But some queries cannot go to another one, and have to wait here.
	if wait := w.limiter.reserve(); wait > 0 {
		a.sent = now.Add(wait)
		conn := w.conn
		time.AfterFunc(wait, func() { conn.add(q) })
		return
	}
	w.conn.add(q)
}

// due returns when the answer is overdue.
func (c *manyConn) due(a *ask) time.Time {
	if a.hasData {
		return a.sent.Add(a.w.patience())
	}
	held := a.sent.Add(serverHold)
	if last := a.number + laterOnes; c.number > last && c.number-last < int64(len(c.times)) {
		if released := c.times[last%int64(len(c.times))]; released.Before(held) {
			held = released
		}
	}
	return held.Add(a.w.patience())
}

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// setTimer makes check run when the next answer is overdue. The caller holds mu.
func (c *manyConn) setTimer(now time.Time) {
	next := c.lookAtStates(now)
	if _, due := c.handshakeDue(); !due.IsZero() && (next.IsZero() || due.Before(next)) {
		next = due
	}
	for _, w := range c.ways {
		if len(w.waiting) > 0 {
			if due := c.due(w.waiting[0]); next.IsZero() || due.Before(next) {
				next = due
			}
		} else if w.resting && w.conn != nil && !c.othersWork(w, now) {
			if due := w.asked.Add(c.breakOf(w, now)); next.IsZero() || due.Before(next) {
				next = due // for waitForRoom
			}
		}
	}
	if c.isWaiting {
		latest := now.Add(time.Second) // the pause of a DoH resolver may be over
		for _, w := range c.ways {
			if w.isOpen() && !w.isAllowed(now) {
				latest = earlier(latest, now.Add(w.limiter.leftNow(now))) // at least checkPause
			}
		}
		if next.IsZero() || latest.Before(next) {
			next = latest
		}
	}
	if next.IsZero() || c.ctx.Err() != nil {
		return
	}
	// Never later than before: with a new time for each query and answer, it would never come.
	if earliest := now.Add(checkPause); next.Before(earliest) {
		next = earliest
	}
	if c.checkAt.IsZero() || next.Before(c.checkAt) {
		c.checkAt = next
		c.timer.Reset(next.Sub(now))
	}
}

// check looks for overdue answers.
func (c *manyConn) check() {
	c.mu.Lock()
	if c.ctx.Err() != nil {
		c.mu.Unlock()
		return
	}
	now := time.Now()
	c.checkAt = time.Time{}
	c.watchHandshake(now)
	var again []*dnsQuery
	for _, w := range c.ways {
		for len(w.waiting) > 0 && !c.due(w.waiting[0]).After(now) {
			again = append(again, c.overdue(w.waiting[0], now))
		}
		for _, a := range w.late {
			if now.Sub(a.overdueAt) <= noReactionTime {
				break
			}
			if !a.isUnseen && !a.denied && !a.inVain && !a.forged && c.answered.After(a.sent) { // else it is the network
				w.unseen += (1 - w.unseen) / manyUnit
			}
			a.isUnseen = true
		}
		for len(w.late) > 0 && now.Sub(w.late[0].sent) > lateAnswerTime {
			w.forget(w.late[0])
			w.late = w.late[1:]
		}
		if c.retired {
			continue
		}
		if w.tooLarge >= manyTooLarge && !w.saidTooLarge && now.Sub(w.tooLargeSince) >= largeLogTime && w.largeChance < byChance {
			w.saidTooLarge = true
			c.say(logger.Warnf, "resolver %s loses all answers with more than %d bytes of data; using it only if the others fail (a smaller -mtu of the server may help)", w.label(), w.largest)
		}
		if w.longLost > w.silent && w.longChance < byChance && !w.resting {
			// It has answered short queries in the meantime.
			w.resting, w.rest, w.onlyShort = true, maxRest, true
			if now.Sub(w.shortLoggedAt) >= logPause { // a late answer to a short one ends the rest
				w.shortLoggedAt = now
				c.say(logger.Warnf, "resolver %s answers only short queries, which are not enough for the tunnel; not using it for %v", w.label(), w.rest)
			}
		}
		if w.isSilent(now) && !w.resting && !w.proof.IsZero() && len(w.late) > 0 && w.late[len(w.late)-1].sent.After(w.proof) {
			for len(w.waiting) > 0 {
				again = append(again, c.overdue(w.waiting[0], now))
			}
			c.startRest(w, now)
		}
	}
	c.askAgain(again, now)
	c.setTimer(now)
	c.unlock()
	c.signal()
}

// label returns what the log calls w.
func (w *way) label() string {
	if len(w.ways) > 1 {
		return w.name + " for " + w.domain.key
	}
	return w.name
}

func (w *way) forget(a *ask) {
	if w.asks[a.id] == a {
		delete(w.asks, a.id)
	}
}

// overdue notes that the first query that w has got has no answer in time.
func (c *manyConn) overdue(a *ask, now time.Time) *dnsQuery {
	w := a.w
	w.waiting = w.waiting[1:]
	w.late = append(w.late, a)
	a.lost, a.overdueAt = true, now
	if c.retired { // after Reset, the old network says nothing
		return a.dnsQuery
	}
	if a.number > w.newest { // else it was lost before the last answer, but is noticed only now
		if w.silent++; w.silent == 1 {
			w.chance, w.isThere = 1, 1
			if w.condition.silentSince.IsZero() { // else it is from the last session, and one with Open
				w.condition.silentSince = w.since
			}
		}
		loss := min(max(1-w.before[a.long], usualLoss), mostLoss)
		if w.chance *= loss; !a.denied && !a.inVain {
			w.isThere *= loss
		}
	}
	w.condition.misses[a.miss()]++
	wasThere := c.answered.After(a.sent) // the network
	if !wasThere && c.memory.outage.IsZero() {
		c.memory.outage = now
	}
	if wasThere {
		a.place = w.condition.count(false)
	} else if c.unsure = append(c.unsure, a); len(c.unsure) > maxUnsure {
		c.unsure = slices.Delete(c.unsure, 0, 1)
	}
	switch {
	case a.denied:
		w.refused += (1 - w.refused) / refusedUnit
		w.unseen -= w.unseen / manyUnit
		w.reactions++
	case a.inVain:
		w.unseen -= w.unseen / manyUnit
		w.reactions++
		w.count(a.long, 0, now)
	case wasThere:
		w.count(a.long, 0, now)
	}
	// A bad moment takes all that are under way, so it counts once. With inVain, the resolver has asked the server.
	if a.long == 1 && !w.takesLong && wasThere && !a.inVain && (a.isProof || w.longLost == 0) {
		if w.longLost++; w.longLost == 1 {
			w.longChance = 1
		}
		w.longChance *= max(1-w.answers()[0], usualLoss)
	}
	if w.resting && !a.sent.Before(w.lostSent) && c.othersWork(w, now) { // a try after a rest has failed, and that is not the network
		switch {
		case w.server != otherServer:
			c.startRest(w, now)
		case !w.saidLost: // else the same rest begins again: two answers are enough to show that it is right now
			c.looked(w, now)
		}
	}
	return a.dnsQuery
}

// startRest is for a resolver that does not answer. The caller holds mu.
func (c *manyConn) startRest(w *way, now time.Time) {
	silentSince, part := w.since, time.Duration(restPart)
	if w.answered.IsZero() { // never
		part = 1
	}
	if c.memory.backSince.After(silentSince) {
		silentSince = c.memory.backSince
	}
	w.rest = min(max(min(now.Sub(silentSince)/part, 2*w.rest), minRest), maxRest)
	if w.longLost > 0 && w.longChance < byChance { // see check
		w.rest = maxRest
	}
	w.resting, w.isLeftOut = true, false
	if !slices.ContainsFunc(w.ways, func(other *way) bool { return !other.resting }) {
		w.stopConn()
	}
	if !w.isLogged && (now.Sub(w.loggedAt) >= logPause || w.rest >= goodRest) {
		w.isLogged, w.loggedAt = true, now
		what := "does not answer, but others do"
		if w.rtt > 0 && w.longLost > 0 { // not proven yet
			what = "has answered only short queries so far, which are not enough for the tunnel"
		}
		c.say(logger.Warnf, "resolver %s %s; trying it again after %v, then less and less often", w.label(), what, w.rest.Round(time.Second))
	}
}

// stopConn is for a resolver of which all ways rest. The caller holds mu.
func (e *entry) stopConn() {
	if e.conn == nil {
		return
	}
	if conn, ok := e.conn.PacketConn.(*TLSPacketConn); ok {
		conn.rest()
	} else if e.resolver.Open != nil || e.resolver.UDPSharedSocket {
		// It may be dead without an error. Our other transports open new connections by themselves.
		e.renew = true
		go e.conn.Close()
	}
}

// slowDown gives w a limit if it answers again after a long silence that may come from too many queries,
// see longSilence. The caller holds mu.
func (c *manyConn) slowDown(w *way, now time.Time) {
	silence := now.Sub(w.since)
	if w.silent == 0 || w.chance >= byChance || silence < longSilence || !w.resting && silence < allSilence {
		return
	}
	w.quietSince, w.quietRate = w.since, w.rateThen
	total, domains := 0.0, make(map[*suffix]bool) // of all that went silent with it: they may belong together
	for _, other := range c.ways {
		since, rate := other.quietSince, other.quietRate
		if other != w && other.silent > 0 && other.chance < byChance {
			since, rate = other.since, other.rateThen
		}
		if d := since.Sub(w.since); -sameTime < d && d < sameTime {
			total += rate
			domains[other.domain] = true
		}
	}
	if total < fastRate {
		return
	}
	w.maxRate, w.allowance = min(safeRate*total, mostRate*float64(len(domains)))*w.quietRate/total, bucket{filled: now}
	w.limited.start(w.since, limitTime)
	w.limited.until = now.Add(w.limited.duration)
	c.say(logger.Infof, "resolver %s was silent after %.0f queries per second; using at most %.0f for %v", w.label(), w.quietRate, w.maxRate, w.limited.duration)
}

// count changes the shares of answers after a query with an answer (1) or without one (0).
func (w *way) count(long int, answer float64, now time.Time) {
	w.judgement.count(long, answer, now)
	if len(w.ways) > 1 {
		w.slowShare += (answer - w.slowShare) / domainUnit
		w.resolverRecord.share[long] += (answer - w.resolverRecord.share[long]) / shareUnit
	}
}

func (j *judgement) count(long int, answer float64, now time.Time) {
	unit := float64(shareUnit)
	if answer > 0 && now.Sub(j.counted) >= rarePause {
		unit = rareUnit
	}
	j.share[long] += (answer - j.share[long]) / unit
	j.refused -= j.refused / refusedUnit
	j.counted = now
}

// askAgain asks overdue queries again, but not the questions of a silence: the next one follows soon in any case. The caller holds mu.
func (c *manyConn) askAgain(queries []*dnsQuery, now time.Time) {
	for _, q := range queries {
		if q.answered || q.packet.isQuestion || c.retired || c.spare < 1 || c.chooseAgain(q, now) == nil {
			continue
		}
		c.spare--
		c.whenAllowed(now, func(now time.Time) {
			if w := c.chooseAgain(q, now); w != nil && !q.answered {
				c.ask(w, q, now)
			}
		})
	}
}

// whenAllowed calls f as soon as the rate limit allows a copy of a query. The caller holds mu, and f gets it, too.
func (c *manyConn) whenAllowed(now time.Time, f func(now time.Time)) {
	wait := c.limiter.reserve()
	if wait == 0 {
		f(now)
		return
	}
	time.AfterFunc(wait, func() {
		c.mu.Lock()
		if now := time.Now(); c.ctx.Err() == nil && !c.retired {
			f(now)
			c.setTimer(now)
		}
		c.unlock()
	})
}

// askedFor returns the ask that p answers, or nil. The caller holds mu.
func (e *entry) askedFor(p []byte) *ask {
	id := uint16(p[0])<<8 | uint16(p[1])
	for _, w := range e.ways {
		if a := w.asks[id]; a != nil && isAnswerTo(p, a.p) {
			return a
		}
	}
	return nil
}

// received handles a message from e. isGood is whether it can be an answer of the server. It returns whether to pass it on.
func (c *manyConn) received(e *entry, p []byte, isGood bool) (pass bool) {
	good, size := isGood && len(p) >= 12 && p[3]&0xf == dns.RcodeNoError && p[6]|p[7] != 0, 0
	var news serverNews
	if good {
		size, news, good = c.answerSize(p, e.filtered.Load())
	}
	if len(p) < 2 {
		return true
	}
	c.mu.Lock()
	now := time.Now()
	a := e.askedFor(p)
	if a != nil && now.Sub(a.sent) > lateAnswerTime || c.ctx.Err() != nil {
		a = nil // also after a sleep of the computer, during which nobody has forgotten it
	}
	switch {
	case a == nil && good && !c.isUseful(e, p, news):
		c.unlock()
		return false
	case a == nil:
	case good && !c.isFromServer(a, news, now):
		a.w.remove(a)
		c.setTimer(now)
		c.unlock()
		c.signal()
		return false
	case good:
		c.gotAnswer(a, size, now)
		c.watchHandshake(now)
	case a.lost && !isForged(p):
		if kind := a.miss(); kind == missNothing && !c.retired && a.w.condition.misses[kind] > 0 {
			a.w.condition.misses[kind]--
			a.w.condition.misses[missNoServer]++
		}
		a.inVain = true // it has reached the resolver, whose repeats have failed, too
	case !a.lost: // The real answer may still follow, if this one was forged.
		a.forged = isForged(p)
		// A limit for queries refuses them at once. If an error comes only after the time for asking the server,
		// that may have data that is too large for this resolver, and waits for a query through another one.
		a.isFailure = p[3]&0xf == dns.RcodeServerFailure
		a.inVain = a.isFailure && a.w.rtt > 0 && 4*now.Sub(a.sent) > 3*a.w.rtt
		a.denied = !a.forged && !a.inVain
		a.w.waiting = slices.DeleteFunc(a.w.waiting, func(other *ask) bool { return other == a })
		a.w.waiting = slices.Insert(a.w.waiting, 0, a)
		c.overdue(a, now)
		// The server has most likely not got a denied query. So without data, there is nothing to bring back.
		if !a.denied || a.hasData {
			c.askAgain([]*dnsQuery{a.dnsQuery}, now)
		}
	}
	c.setTimer(now)
	c.unlock()
	c.signal()
	return true
}

// remove takes a out of the lists of w.
func (w *way) remove(a *ask) {
	w.forget(a)
	a.answered = true
	is := func(other *ask) bool { return other == a }
	w.waiting, w.late = slices.DeleteFunc(w.waiting, is), slices.DeleteFunc(w.late, is)
}

// gotAnswer notes an answer of the server with this size. The caller holds mu.
func (c *manyConn) gotAnswer(a *ask, size int, now time.Time) {
	w, took := a.w, max(now.Sub(a.sent), time.Millisecond)
	cost := w.cost(1, now)
	w.remove(a)
	wasKnown, wasHeld := w.rtt > 0, !a.hasData && c.number-a.number <= laterOnes
	switch {
	case !wasKnown:
		w.rtt, w.variation = took, took/2
		c.say(logger.Infof, "resolver %s works (%v)", w.label(), took.Round(time.Millisecond))
	case !wasHeld:
		diff := took - w.rtt
		w.rtt += diff / 8
		w.variation += (max(diff, -diff) - w.variation) / 4
	case took < w.rtt:
		w.rtt -= (w.rtt - took) / 8
	}
	if w.usualRTT == 0 || w.rtt < w.usualRTT {
		w.usualRTT = w.rtt
	} else {
		w.usualRTT += time.Duration(float64(w.rtt-w.usualRTT) * (1 - fading(min(now.Sub(w.answered), time.Second), usualFade)))
	}
	if silence := now.Sub(c.memory.outage); !c.memory.outage.IsZero() && silence > silentTimeout {
		if silence > outageTime {
			c.memory.backSince = now
		}
		// While the server is away, a router in front of it can refuse all queries, through all resolvers. If one of them has refused
		// none, it was not that: a tunnel with little to do is often silent for so long.
		if !slices.ContainsFunc(c.ways, func(other *way) bool { return other.rtt > 0 && !other.resting && other.refused <= other.usualRefused }) {
			for _, other := range c.ways {
				other.refused = other.usualRefused
			}
		}
	}
	c.answered, c.memory.outage = now, time.Time{}
	if wasHeld {
		w.condition.answer(a.place, now, 0)
	} else {
		w.condition.answer(a.place, now, took)
	}
	if state := w.condition.state; state != ResolverInUse && state != ResolverWaiting {
		c.lookedAt = time.Time{} // so that the state changes together with SilentSince
	}
	for _, a := range c.unsure {
		if !a.answered && now.Sub(a.sent) < unsureTime { // else it was most likely the network
			a.place = a.w.condition.count(false)
		}
	}
	c.unsure = c.unsure[:0]
	w.newest = max(w.newest, a.number)
	w.reactions++
	w.answerRate = w.answerRate*fading(now.Sub(w.answered), answerRateTime) + 1/answerRateTime.Seconds()
	w.count(a.long, 1, now)
	w.unseen -= w.unseen / manyUnit
	if a.long == 1 {
		w.takesLong, w.onlyShort, w.longLost = true, false, 0
	} else if !w.takesLong {
		if i := slices.IndexFunc(w.waiting, func(other *ask) bool { return other.long == 1 && other.number > a.number }); i >= 0 {
			w.waiting[i].isProof = true
		} else {
			w.answersShort = true
		}
	}
	if a.sent.After(w.largeSent) {
		w.answeredSince = true
	}
	if w.largest = max(w.largest, size); size >= w.lostSize {
		w.tooLarge = 0
	}
	if c.largest = max(c.largest, size); 2*size > c.largest {
		c.full++
	} else {
		c.full = 0
	}
	a.size = size
	for _, other := range a.asked {
		if other.lost {
			c.compareSize(other)
		}
	}
	c.slowDown(w, now)
	if w.silent > 0 && w.chance < byChance { // it was away, and that says nothing about its losses
		w.share, w.slowShare = w.usual, w.usualSlow
		w.resolverRecord.share = w.usual
	}
	w.silent, w.answered, w.proof, w.since = 0, now, time.Time{}, time.Time{}
	if len(w.waiting) > 0 {
		w.since, w.rateThen = now, w.rate
	}
	if w.resting && w.server != otherServer {
		w.resting, w.refused = false, 0
	}
	if !w.resting {
		w.rest = 0
	}
	w.before, w.usual, w.usualSlow, w.usualRefused = w.answers(), w.share, w.slowShare, w.refused
	w.better = w.cost(1, now) < lookGain*cost
	if wasKnown && w.failed || w.isLogged {
		c.say(logger.Infof, "resolver %s answers again", w.label())
	}
	w.failed, w.isLogged = false, false
	c.spare = min(c.spare+copyShare, maxSpare)
	for _, other := range c.ways {
		if other != w && other.proof.IsZero() && !other.since.IsZero() && a.sent.After(other.since) {
			other.proof = a.sent
		}
	}
}

// compareSize is for a query that one resolver has lost, and to which another one has brought an answer. The
// caller holds mu.
func (c *manyConn) compareSize(a *ask) {
	w := a.w
	if a.denied || 10*a.size <= 11*w.largest || w.rtt == 0 {
		return
	}
	now := time.Now()
	if w.tooLarge == 0 {
		w.lostSize, w.tooLargeSince, w.saidTooLarge = a.size, now, false
		w.largeChance, w.answeredSince = 1, true
	}
	if w.answeredSince && a.sent.After(w.largeSent) {
		w.largeChance *= min(max(1-w.answers()[a.long], usualLoss), mostLoss)
		w.largeSent, w.answeredSince = a.sent, false
	}
	w.lostSize = min(w.lostSize, a.size)
	w.tooLarge++
}

// answerSize returns whether p is from the tunnel server, and how much data its records have. isKnown is
// whether we know already that it is. The length of the message does not count: some resolvers write out all
// names, so that their answers are a third longer than those of others, with the same data.
func (c *manyConn) answerSize(p []byte, isKnown bool) (size int, news serverNews, ok bool) {
	defer func() {
		if v := recover(); v != nil { // see package survive
			logAnswerPanic(c.o.forgedStats.logger(), v)
			ok = false
		}
	}()
	resp, err := dns.MessageFromWireFormat(p)
	if err != nil {
		return 0, news, false
	}
	for _, answer := range resp.Answer {
		size += len(answer.Data)
	}
	if path := c.o.forgedStats.pathStats(); path != nil && c.several.Load() {
		if f := path.news.Load(); f != nil {
			news = (*f)(&resp)
		}
	}
	isAnswer := c.o.isAnswer.Load()
	return size, news, isKnown || isAnswer == nil || (*isAnswer)(&resp)
}

func (c *manyConn) signal() {
	select {
	case c.changed <- struct{}{}:
	default:
	}
}

// waitForRoom waits until a query can be sent, or closed or replaced is closed.
func (c *manyConn) waitForRoom(closed, replaced <-chan struct{}) {
	for {
		c.mu.Lock()
		now := time.Now()
		_, room := c.choose(longSize, usualPacket, now) // Data has long names, and most queries of an upload have data.
		room = room || !slices.ContainsFunc(c.ways, (*way).isOpen) &&
			slices.ContainsFunc(c.ways, func(w *way) bool { return c.mayLook(w, 1, true, now) })
		c.isWaiting = !room
		c.setTimer(now)
		c.unlock()
		if room {
			return
		}
		if left, _ := c.pause(); left > 0 {
			c.o.forgedStats.pathStats().waiting(errPaused)
		}
		select {
		case <-closed:
			return
		case <-replaced: // the next query goes to the new connection at once, also if that cannot send it: see write
			return
		case <-c.ctx.Done():
			return
		case <-c.changed:
		}
	}
}

// ReadFrom returns the next answer.
func (c *manyConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case answer := <-c.answers:
		return copy(p, answer), turbotunnel.DummyAddr{}, nil
	case <-c.ctx.Done():
		return 0, nil, net.ErrClosed
	}
}

// openMany connects to all resolvers of memory for its domains, whose queries come with the domain from, and returns when the first one is open, or all have
// failed. With atOnce, it does not wait for that.
func openMany(ctx context.Context, memory *resolverMemory, from dns.Name, o connectOptions, atOnce bool) (*manyConn, error) {
	c := &manyConn{o: o, memory: memory, from: newSuffix(from), mu: &memory.mu, answers: make(chan []byte), changed: make(chan struct{}, 1), number: 1, spare: maxSpare / 2}
	c.ctx, c.cancel = context.WithCancel(context.WithoutCancel(ctx))
	c.timer = time.AfterFunc(time.Hour, c.check)
	c.mu.Lock()
	memory.conns = append(memory.conns, c)
	memory.isUsed = true
	c.mu.Unlock()
	c.update()
	for !atOnce {
		var errs openErrors
		c.mu.Lock()
		open := false
		for _, e := range c.entries {
			open = open || e.conn != nil
			if e.err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", e.name, e.err))
			}
		}
		failed := len(errs) == len(c.entries)
		c.mu.Unlock()
		switch {
		case open:
			return c, nil
		case failed:
			c.Close()
			return nil, errs
		}
		select {
		case <-c.changed:
		case <-ctx.Done():
			c.Close()
			return nil, context.Cause(ctx)
		}
	}
	return c, nil
}

// openErrors are the reasons why no resolver can be opened, for one line in the log.
type openErrors []error

func (e openErrors) Unwrap() []error { return e }

func (e openErrors) Error() string {
	var texts []string
	for _, err := range e {
		texts = append(texts, err.Error())
	}
	return strings.Join(texts, "; ")
}

// update opens and closes connections so that they fit the lists of memory.
func (c *manyConn) update() {
	c.mu.Lock()
	now := time.Now()
	var again []*dnsQuery
	c.updateDomains()
	keep := make(map[*resolverRecord]bool)
	var added []*entry
	for i, r := range c.memory.list {
		record := c.memory.record(r)
		if keep[record] {
			continue // it is there twice
		}
		record.limit(r.RPS)
		keep[record] = true
		if at := slices.IndexFunc(c.entries, func(e *entry) bool { return e.resolverRecord == record }); at >= 0 {
			c.updateWays(c.entries[at], i, now)
			continue
		}
		e := &entry{resolverRecord: record, many: c, resolver: r, name: r.name()}
		if !c.retired && c.ctx.Err() == nil {
			c.updateWays(e, i, now)
			added = append(added, e)
		}
	}
	c.entries = slices.DeleteFunc(c.entries, func(e *entry) bool {
		if keep[e.resolverRecord] {
			return false
		}
		for _, w := range e.ways {
			for _, a := range w.waiting {
				again = append(again, a.dnsQuery)
			}
			c.spare += float64(len(w.waiting)) // all of them go to others at once
		}
		// First the context, so that run does not take the end of the connection for a failure.
		e.cancel()
		if e.conn != nil {
			e.conn.leave()
		}
		return true
	})
	if len(c.domains) == 1 { // nothing to compare with any more
		for _, e := range c.entries {
			for _, w := range e.ways {
				if w.server == otherServer {
					w.server, w.resting, w.rest, w.isLeftOut = unknownServer, false, 0, false
				}
			}
		}
	}
	for _, e := range c.entries { // RPS may be another one now
		if e.conn != nil {
			c.share(e)
		}
	}
	for _, e := range added {
		var ctx context.Context
		ctx, e.cancel = context.WithCancel(c.ctx)
		c.entries = append(c.entries, e)
		go c.run(ctx, e)
	}
	c.arrange()
	c.askAgain(again, now)
	c.setTimer(now)
	c.unlock()
	c.signal()
}

// updateDomains takes over the domains of memory. One that is longer than from does not fit into the queries of this session: for it, there
// is a new one soon, see link.changed. The caller holds mu.
func (c *manyConn) updateDomains() {
	old := append([]*suffix{c.from}, c.domains...)
	c.domains = nil
	for _, name := range c.memory.domains {
		domain := newSuffix(name)
		if i := slices.IndexFunc(old, func(other *suffix) bool { return other.key == domain.key }); i >= 0 {
			domain = old[i]
		}
		if len(domain.wire) <= len(c.from.wire) {
			c.domains = append(c.domains, domain)
		}
	}
	if c.home != nil && !slices.Contains(c.domains, c.home) {
		c.homeIsGone()
	}
	c.several.Store(len(c.domains) > 1)
}

// updateWays makes the ways of e, the resolver at place i of the list, fit the domains. What is under way for a domain that is not among them
// any more is lost: the answer of the server to another domain would be another one. KCP repeats the data. The caller holds mu.
func (c *manyConn) updateWays(e *entry, i int, now time.Time) {
	old := e.ways
	e.ways = nil
	for _, domain := range c.domains {
		if at := slices.IndexFunc(old, func(w *way) bool { return w.domain == domain }); at >= 0 {
			w := old[at]
			if r := c.memory.condition(i, domain.key); r != nil && r != w.condition { // it was not in the list for a moment
				if w.condition = r; r.begin(now) {
					c.reportState(r)
				}
			}
			e.ways = append(e.ways, w)
			continue
		}
		w := &way{entry: e, domain: domain, byOthers: 1, judgement: c.memory.judgement(e.resolver, domain.key), condition: c.memory.condition(i, domain.key), asks: make(map[uint16]*ask)}
		if w.isLeftOut { // that was for another connection, or before it was taken out of the list: it can be right now
			w.resting, w.rest, w.isLeftOut = false, 0, false
		}
		if w.condition == nil { // the old steps and a session of Connect do not share their domains
			w.condition = &resolverCondition{left: true}
		} else if w.condition.begin(now) {
			c.reportState(w.condition)
		}
		e.ways = append(e.ways, w)
	}
}

// arrange puts the ways of all entries into an order in which those that follow each other are for different resolvers and, as far as
// possible, for different domains. So a few looks reach all of both. The caller holds mu.
func (c *manyConn) arrange() {
	c.ways = nil
	for shift := range c.domains {
		for i, e := range c.entries {
			c.ways = append(c.ways, e.ways[(i+shift)%len(e.ways)])
		}
	}
	c.lookFrom = 0
}

// say logs something when the lock is not held any more: a log hook of the program may use the tunnel.
func (c *manyConn) say(logf func(l logger, format string, args ...any), format string, args ...any) {
	c.lines = append(c.lines, func() { logf(c.o.forgedStats.logger(), format, args...) })
}

func (c *manyConn) unlock() {
	lines := c.lines
	c.lines = nil
	c.mu.Unlock()
	for _, line := range lines {
		line()
	}
}

// name returns what the log calls the resolver: without the path of a URL, which may identify the
// user, and without a password.
func (r Resolver) name() string {
	switch {
	case r.Open != nil:
		return "of the program (Open)"
	case r.ResolverType == ResolverTypeDOH:
		if u, err := url.Parse(r.ResolverAddr); err == nil {
			return "doh " + u.Host
		}
		return "doh"
	}
	return string(r.ResolverType) + " " + r.ResolverAddr
}

// run keeps the connection to a resolver open. Our transports connect again by themselves, so they
// hardly ever fail. One of the program can also fail each time just after it was opened. So the pause
// before the next attempt gets longer until there was an answer.
func (c *manyConn) run(ctx context.Context, e *entry) {
	delay := minRedialDelay
	for ctx.Err() == nil {
		// The context for Open ends when its connection is closed, not before. While there is none
		// yet, it ends with ctx.
		life, end := context.WithCancel(context.WithoutCancel(ctx))
		stop := context.AfterFunc(ctx, end)
		o := c.o
		o.unusable = func(p []byte) { c.received(e, p, false) }
		packetConn, addr, err := e.resolver.connect(life, o)
		stop()
		if err == nil {
			conn := &wayConn{PacketConn: packetConn, addr: addr, queries: make(chan *dnsQuery, positiveOr(c.o.queueSize, turbotunnel.QueueSize)), closed: make(chan struct{})}
			stop := context.AfterFunc(ctx, func() { conn.Close() })
			c.use(e, conn, nil)
			go c.send(conn)
			err = c.receive(e, conn)
			if reason := conn.failure.Load(); reason != nil {
				err = *reason
			}
			stop()
			go func() { // it can take long
				conn.Close()
				end()
			}()
		} else {
			end()
		}
		if ctx.Err() != nil {
			return
		}
		if hasAnswered := c.use(e, nil, err); hasAnswered {
			delay = minRedialDelay
		}
		select {
		case <-ctx.Done():
		case <-time.After(delay):
			delay = min(2*delay, time.Minute)
		}
	}
}

// wayConn is the connection to one of the resolvers. It is closed only once: for one of the
// program, a second Close may not be defined.
type wayConn struct {
	net.PacketConn
	addr     net.Addr
	queries  chan *dnsQuery // for send
	stopping sync.Once
	closing  sync.Once
	closed   chan struct{}
	closeErr error
	failure  atomic.Pointer[error] // of WriteTo, if that is why it was closed
}

func (c *wayConn) Close() error {
	c.stop()
	c.closing.Do(func() { c.closeErr = c.PacketConn.Close() })
	return c.closeErr
}

// stop makes send stop at once.
func (c *wayConn) stop() { c.stopping.Do(func() { close(c.closed) }) }

// leave is for a resolver that is not in the list any more: the transport stops at once as well. Close has to follow, or is under way.
func (c *wayConn) leave() {
	c.stop()
	stopSending(c.PacketConn)
}

// send writes the queries to a resolver. WriteTo may wait, for example with QueueOverflowBlock, and must
// not stop the others.
func (c *manyConn) send(conn *wayConn) {
	var passed <-chan struct{}
	if conn, ok := conn.PacketConn.(*TLSPacketConn); ok {
		passed = conn.passed
	}
	for {
		select {
		case <-conn.closed:
			return
		case <-passed:
			c.signal() // there may be room again
		case q := <-conn.queries:
			select {
			case <-conn.closed:
				return
			default:
			}
			addr := conn.addr
			if doh, ok := conn.PacketConn.(*HTTPPacketConn); ok && c.several.Load() {
				addr = domainAddr{domain: q.domain.key}
				doh.openLane(addr)
			}
			_, err := conn.WriteTo(q.p, addr)
			switch {
			case err == nil:
			case isNetworkError(err):
				c.networkError("send", err)
			default:
				conn.failure.CompareAndSwap(nil, &err)
				conn.Close() // so that receive ends
				return
			}
		}
	}
}

// networkError notes an error that may pass.
func (c *manyConn) networkError(what string, err error) {
	c.o.forgedStats.pathStats().failed(err)
	if c.warning.ok() {
		c.o.forgedStats.logger().Warnf("%s: %v", what, err)
	}
}

// use notes that the connection to a resolver is open, or why it is not. It returns whether there was an
// answer since the last failure.
func (c *manyConn) use(e *entry, conn *wayConn, err error) (hasAnswered bool) {
	c.mu.Lock()
	hasAnswered = !e.failed
	e.conn, e.err = conn, err
	e.filtered.Store(false)
	switch {
	case conn != nil:
		c.share(e)
	case e.renew: // that was us
		e.renew, e.err = false, nil
	default:
		c.o.forgedStats.pathStats().failed(err)
		if !e.failed {
			c.say(logger.Warnf, "resolver %s cannot be used: %v; trying it again and again", e.name, err)
		}
		e.failed = true
		now := time.Now()
		for _, w := range e.ways {
			if w.condition.silentSince.IsZero() {
				w.condition.silentSince = now
			}
			if works := c.othersWork(w, now); works && w.condition.brokenSince.IsZero() {
				w.condition.brokenSince = now
			} else if !works && c.memory.outage.IsZero() { // without any connection, no query can be overdue
				c.memory.outage = now
			}
		}
	}
	c.setTimer(time.Now())
	c.unlock()
	c.signal()
	return hasAnswered
}

// share gives the transport of e what it needs from the layer above: an HTTPPacketConn the rate limit for its
// copies, a TLSPacketConn whether it may make any, and a UDPPacketConn the filter with which it waits for an
// answer of the server after a forged one. One from NewUDPPacketConn does not know what these look like. The
// caller holds mu.
func (c *manyConn) share(e *entry) {
	if doh, ok := e.conn.PacketConn.(*HTTPPacketConn); ok {
		doh.limiter.Store(c.limiter)
		doh.ownLimit.Store(e.limiter)
	}
	if conn, ok := e.conn.PacketConn.(*TLSPacketConn); ok {
		conn.limit.setNoRepeats(c.limiter != nil || e.limiter != nil)
	}
	conn, ok := e.conn.PacketConn.(*UDPPacketConn)
	if !ok || !conn.ignoreErrors {
		return
	}
	if isAnswer := c.o.isAnswer.Load(); isAnswer != nil && conn.isAnswer != c.o.isAnswer {
		conn.isAnswer.Store(isAnswer)
	}
	e.filtered.Store(conn.isAnswer == c.o.isAnswer)
}

// receive reads the answers of e until its connection fails or is closed.
func (c *manyConn) receive(e *entry, conn *wayConn) error {
	size := maxAnswerSize // of our transports
	if e.resolver.Open != nil {
		size = math.MaxUint16
	}
	buf := make([]byte, size)
	for {
		n, _, err := datagram.ReadFrom(conn, buf)
		if err != nil {
			if !isNetworkError(err) {
				return err
			}
			c.networkError("receive", err)
			select {
			case <-conn.closed:
				return net.ErrClosed
			case <-time.After(10 * time.Millisecond):
			}
			continue
		}
		p := bytes.Clone(buf[:n])
		if !c.received(e, p, true) {
			continue
		}
		select {
		case c.answers <- p:
		case <-c.ctx.Done():
			return net.ErrClosed
		}
	}
}

// Close closes all connections, and returns when that is done.
func (c *manyConn) Close() error {
	c.cancel()
	c.mu.Lock()
	c.timer.Stop()
	c.memory.conns = slices.DeleteFunc(c.memory.conns, func(other *manyConn) bool { return other == c })
	var conns []*wayConn
	for _, e := range c.entries {
		if e.conn != nil {
			conns = append(conns, e.conn)
		}
	}
	c.mu.Unlock()
	for _, conn := range conns { // run closes all of them at the same time
		conn.Close()
	}
	return nil
}

// retire makes c wait for the answers that are still to come, but do nothing else.
func (c *manyConn) retire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.retired = true
	for _, e := range c.entries {
		if e.conn == nil {
			continue
		}
		if conn, ok := e.conn.PacketConn.(interface{ retire() }); ok {
			conn.retire()
		}
	}
}

// udpConns returns the connections that use a socket for each query.
func (c *manyConn) udpConns() (conns []*UDPPacketConn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.entries {
		if e.conn == nil {
			continue
		}
		if conn, ok := e.conn.PacketConn.(*UDPPacketConn); ok {
			conns = append(conns, conn)
		}
	}
	return conns
}

// pause returns the shortest pause that the resolvers have asked for, if all of them have.
func (c *manyConn) pause() (left time.Duration, asked bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.entries {
		l, a := e.pauseLeft()
		if !a || l <= 0 {
			return 0, false
		}
		if !asked || l < left {
			left, asked = l, true
		}
	}
	return left, asked
}

// useFor tells c about the layer above it: the copies of queries count for its rate limit, and it
// knows what the answers of the server look like.
func (c *manyConn) useFor(limiter *RateLimiter) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.limiter = limiter
	for _, e := range c.entries { // the others get it when they open
		if e.conn != nil {
			c.share(e)
		}
	}
}

func (c *manyConn) LocalAddr() net.Addr              { return turbotunnel.DummyAddr{} }
func (c *manyConn) SetDeadline(time.Time) error      { return os.ErrNoDeadline }
func (c *manyConn) SetReadDeadline(time.Time) error  { return os.ErrNoDeadline }
func (c *manyConn) SetWriteDeadline(time.Time) error { return os.ErrNoDeadline }
