package main

import (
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
	question string
	time     time.Time // of the first query

	truncated atomic.Pointer[time.Time] // when a resolver was told to use TCP

	// Only the sendLoop of the client uses these.
	ready   bool
	payload []byte
	before  int // how often the data was sent before, see clientPaths.sent
	room    int // how much data the largest usual response to such a query has
}

// recentAnswers finds the answers to recent questions.
type recentAnswers struct {
	mu      sync.Mutex
	answers map[string]*answer
	queue   []*answer // the oldest one first
}

func newRecentAnswers() *recentAnswers {
	return &recentAnswers{answers: make(map[string]*answer)}
}

// get returns the answer to question, which is the payload of a query with its
// ClientID, and whether it has been asked recently.
func (r *recentAnswers) get(question []byte, now time.Time) (*answer, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(r.queue) > 0 && now.Sub(r.queue[0].time) > recentTime {
		r.removeOldest()
	}
	if a, ok := r.answers[string(question)]; ok {
		return a, true
	}
	if len(r.queue) >= maxRecent {
		r.removeOldest()
	}
	a := &answer{question: string(question), time: now}
	r.answers[a.question] = a
	r.queue = append(r.queue, a)
	return a, false
}

// has returns whether get has been called for a question recently.
func (r *recentAnswers) has(question []byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.answers[string(question)] != nil
}

func (r *recentAnswers) removeOldest() {
	delete(r.answers, r.queue[0].question)
	r.queue[0] = nil
	r.queue = r.queue[1:]
}
