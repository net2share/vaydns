package main

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// How long to remember the answer to a question. Resolvers repeat a query
	// after a second or so, a few times. The KCP of a client also sends the same
	// bytes again while our window is closed (IKCP_CMD_WASK). It does no harm that
	// they get an old answer: polls and keepalives bring the current window.
	recentTime = 5 * time.Second

	// How many answers to remember at most. Each needs up to about 1.5 KB, or a
	// bit more than -mtu. A server with more than 3000 queries per second
	// remembers them for a shorter time.
	maxRecent = 16384

	// How many queries with the same question may wait for the answer.
	maxRepeated = 16
)

// answer is the answer to a question. A resolver repeats its query when the answer
// gets lost or takes long, and may then accept only the answer to the last query.
// So all of them get the same packets, and KCP drops what the client gets twice.
type answer struct {
	space    *answerSpace
	question string
	time     time.Time // of the first query

	truncated atomic.Pointer[time.Time]    // when a resolver was told to use TCP
	told      atomic.Pointer[netip.Prefix] // the network that was told so, or an invalid one if there were several

	// Only the sendLoop of the client uses these.
	ready   bool
	payload []byte
	before  int // how often the data was sent before, see clientPaths.sent
	again   int // how often the answer has gone out once more
}

// tell records that the resolver at addr is told to use TCP for the answer.
func (a *answer) tell(addr net.Addr) {
	network := networkOf(addr)
	if told := a.told.Load(); told != nil && *told != network {
		network = netip.Prefix{}
	}
	a.told.Store(&network)
}

// recentAnswers finds the answers to recent questions. Each answerSpace has its own, because an answer
// may not fit into another one.
type recentAnswers struct {
	mu      sync.Mutex
	answers map[*answerSpace]map[string]*answer
	queue   []*answer // the oldest one first
}

func newRecentAnswers() *recentAnswers {
	return &recentAnswers{answers: make(map[*answerSpace]map[string]*answer)}
}

// get returns the answer to question, which is the payload of a query in space with its
// ClientID, and whether it has been asked recently.
func (r *recentAnswers) get(space *answerSpace, question []byte, now time.Time) (*answer, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(r.queue) > 0 && now.Sub(r.queue[0].time) > recentTime {
		r.removeOldest()
	}
	if a, ok := r.answers[space][string(question)]; ok {
		return a, true
	}
	if len(r.queue) >= maxRecent {
		r.removeOldest()
	}
	a := &answer{space: space, question: string(question), time: now}
	answers := r.answers[space]
	if answers == nil {
		answers = make(map[string]*answer)
		r.answers[space] = answers
	}
	answers[a.question] = a
	r.queue = append(r.queue, a)
	return a, false
}

// has returns whether get has been called for a question recently.
func (r *recentAnswers) has(space *answerSpace, question []byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.answers[space][string(question)] != nil
}

func (r *recentAnswers) removeOldest() {
	oldest := r.queue[0]
	answers := r.answers[oldest.space]
	delete(answers, oldest.question)
	if len(answers) == 0 { // its domain may not be on the list any more
		delete(r.answers, oldest.space)
	}
	r.queue[0] = nil
	r.queue = r.queue[1:]
}
