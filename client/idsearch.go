package client

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/kcpcheck"
	"github.com/net2share/vaydns/turbotunnel"
)

const (
	// oldClientIDSize is what DefaultClientIDSize was before v0.3.0.
	oldClientIDSize = 2

	// askGap is the time between the queries with which the client asks again. Every server
	// acknowledges a packet within about 10 milliseconds, and queries with this distance hardly
	// ever overtake each other.
	askGap = 30 * time.Millisecond

	// askAgain is how long the client waits for more answers before it asks once more.
	askAgain = 100 * time.Millisecond

	// lateAnswers is how long answers to queries with the wrong size may still arrive.
	lateAnswers = 30 * time.Second

	// maxFirstPackets is how many packets are kept to be sent again with the other size. A
	// handshake has fewer.
	maxFirstPackets = 8

	// neitherAnswers is after how many empty answers for each size none of them can be the
	// right one.
	neitherAnswers = 10
)

// idSearch finds out whether the server understands ClientIDs of DefaultClientIDSize or of
// oldClientIDSize. A server answers every query, but when it takes the ID for one of another
// size, it finds no packet behind it, and the answer is empty.
//
//   - The client begins with the default, or with the other size if that has worked for the
//     last two connections.
//   - One empty answer says little: a server with other clients does not wait until it has a
//     reply. So the client asks again: it repeats its first packet, and then polls. A server
//     that understands the size has a reply for the poll, at least an acknowledgement.
//   - If the answers to both are empty, it does not. The client sends the first packets again
//     with the other size, and from then on everything with both.
//   - If the answer to the packet or to the poll is missing, it may have had the reply. When the
//     server has answered the poll or a later query, that one is lost, and the client asks once
//     more.
//   - The first answer with a packet of the session decides. The question that it repeats
//     tells the size.
//
// If a query has almost no room for data, the client begins with oldClientIDSize instead, see shortIDMTU, and its packets fill the
// names with it. So they do not fit beside a longer ID, and the client cannot try both. If the same signs show that the server does not
// understand the size, the search calls refused, and the client connects again as above. That happens once for a tunnel at most. With other
// record types than TXT, a server does not answer polls of a client that it does not know with an empty answer, so there is no sign. Then the
// attempt fails, and the next one is as above, see createSession.
//
// One in 256 longer IDs works with a server for the shorter ones, too: it takes the third
// byte, 1, for the length of a packet, and skips the fourth. Then the session is as good as
// any other.
//
// The packets are the same for both sizes, so this side has only one session. But a server
// that accepts both sizes may have got the handshake twice and have two. Packets of the other
// one would break the session, so they are dropped.
type idSearch struct {
	memory *idMemory
	log    logger
	wake   chan struct{} // tells sendLoop to call again
	// domain returns the one that an answer is about, or nil if the tunnel has only one. With several, the server behind it can also be another one.
	// It is nil for a tunnel that never has several.
	domain func(resp *dns.Message) dns.Name
	over   atomic.Bool // whether recvLoop need not call received

	mu      sync.Mutex
	conv    uint32                  // the KCP conversation
	ids     [2]turbotunnel.ClientID // the first one is tried first
	both    bool                    // whether the second one is in use, too
	found   turbotunnel.ClientID    // or empty
	foundAt time.Time
	first   [][]byte  // the packets of the conversation so far
	begin   time.Time // when the clock of KCP was 0
	asking  bool      // whether the client asks soon
	asked   bool      // whether it has
	step    int       // how many queries it has sent for that
	poll    string    // the first label of the first poll of these
	waiting []string  // the first labels of the queries since then that have no answer yet
	empty   [2]int    // answers
	short   func()    // refused of the next conversation, or nil
	refused func()    // set if the client uses only oldClientIDSize
}

// idMemory is what a tunnel remembers about its server for the next connection.
type idMemory struct {
	size   atomic.Int32 // that has worked last, or 0
	twice  atomic.Bool  // whether it has also worked the time before
	warned atomic.Bool  // that none works
	refuse atomic.Bool  // whether the server has not understood oldClientIDSize when the client has used only that
	skip   atomic.Bool  // whether the next attempt must not use only oldClientIDSize, because the last one has, and has failed
	doubt  atomic.Bool  // whether the server has answered in that one, but not to the session: it may not understand the size
}

func newIDSearch(memory *idMemory, log logger) *idSearch {
	s := &idSearch{memory: memory, log: log, wake: make(chan struct{}, 1), ids: newIDs(DefaultClientIDSize, oldClientIDSize)}
	s.start(0)
	return s
}

// newIDs returns ClientIDs of these sizes, of which none is the beginning of the other: an old server takes a longer one for that.
func newIDs(first, second int) (ids [2]turbotunnel.ClientID) {
	for {
		ids = [2]turbotunnel.ClientID{turbotunnel.NewClientID(first), turbotunnel.NewClientID(second)}
		if !strings.HasPrefix(string(ids[0]), string(ids[1])) && !strings.HasPrefix(string(ids[1]), string(ids[0])) {
			return ids
		}
	}
}

// renew takes other ClientIDs for the next KCP conversation, see leaveHandshake. It may have begun already, but has not sent anything.
func (s *idSearch) renew() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ids, s.first, s.waiting = newIDs(s.ids[0].Len(), s.ids[1].Len()), nil, nil
}

// beginShort is for the next call of start: the client uses only oldClientIDSize. refused is called when the server does not understand it.
func (s *idSearch) beginShort(refused func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.short = refused
}

// start begins a search for a new KCP conversation. The server may be another one now.
func (s *idSearch) start(conv uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refused, s.short = s.short, nil
	first := DefaultClientIDSize
	if s.refused != nil {
		first = oldClientIDSize
	} else if s.memory.twice.Load() {
		first = int(s.memory.size.Load())
	}
	if s.ids[0].Len() != first {
		s.ids[0], s.ids[1] = s.ids[1], s.ids[0]
	}
	s.conv, s.first, s.found, s.waiting = conv, nil, "", nil
	s.both, s.asking, s.asked, s.step, s.poll, s.empty = false, false, false, 0, "", [2]int{}
	s.over.Store(false)
}

// next is called by sendLoop before it sends p, or a poll. It returns the ClientID for it, and
// if it has to be sent twice, the one for the copy.
func (s *idSearch) next(p []byte) (id, other turbotunnel.ClientID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.found != "" {
		return s.found, ""
	}
	if len(p) >= kcp.IKCP_OVERHEAD && binary.LittleEndian.Uint32(p) == s.conv {
		s.begin = time.Now().Add(-time.Duration(binary.LittleEndian.Uint32(p[8:])) * time.Millisecond)
		// When KCP repeats a packet, only what is before the number is new.
		isSame := func(q []byte) bool { return bytes.Equal(q[kcp.IKCP_SN_OFFSET:], p[kcp.IKCP_SN_OFFSET:]) }
		if i := slices.IndexFunc(s.first, isSame); i >= 0 {
			s.first[i] = p
		} else if len(s.first) < maxFirstPackets {
			s.first = append(s.first, p)
		}
	}
	if s.both {
		return s.ids[0], s.ids[1]
	}
	return s.ids[0], ""
}

// sent is called with the first label of each query before it is sent, until the search is over.
func (s *idSearch) sent(id turbotunnel.ClientID, label []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.found == "" && !s.both && id == s.ids[0] {
		if s.step == 2 && s.poll == "" {
			s.poll = string(label)
		}
		s.waiting = append(s.waiting, string(label))
	}
}

// again returns what sendLoop has to send when wake tells it to, and the ClientID for it.
func (s *idSearch) again() ([][]byte, turbotunnel.ClientID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.found != "" || !s.both && !s.asked: // the wake is from before
		return nil, ""
	case s.both:
		return s.first, s.ids[1]
	}
	s.step++
	if s.step < 3 { // only now, because sendLoop may have had to wait for the rate limiter
		time.AfterFunc(askGap, s.wakeUp)
	}
	if s.step > 1 || len(s.first) == 0 {
		return [][]byte{nil}, s.ids[0] // a poll
	}
	// With the time of now, because a resolver or the server would answer the same question
	// with the same answer.
	p := bytes.Clone(s.first[0])
	binary.LittleEndian.PutUint32(p[8:], uint32(time.Since(s.begin).Milliseconds()))
	return [][]byte{p}, s.ids[0]
}

// received is called by recvLoop for each answer with its payload, until the search is over.
// It returns whether to use the packets in it.
func (s *idSearch) received(resp *dns.Message, payload []byte) (use bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, label := s.query(resp)
	if s.found != "" {
		s.over.Store(!s.both || time.Since(s.foundAt) > lateAnswers)
		return i >= 0 && s.ids[i] == s.found
	}
	if !s.hasSession(payload) {
		if len(payload) == 0 && i >= 0 {
			s.isEmpty(i, label, resp)
		}
		return true // KCP ignores the packets of others
	}
	if i < 0 {
		if s.both {
			return false // it could be the other session
		}
		i = 0
	}
	s.found, s.foundAt, s.first, s.waiting = s.ids[i], time.Now(), nil, nil
	s.over.Store(!s.both)
	if s.refused != nil { // this says nothing about the default
		s.refused = nil
		return true
	}
	size := s.found.Len()
	last := int(s.memory.size.Swap(int32(size)))
	s.memory.twice.Store(size == last)
	if size != last && s.both {
		logf := s.log.Debugf
		if size == oldClientIDSize {
			logf = s.log.Infof
		}
		logf("using client IDs of %d bytes, because the server does not answer to those of %d bytes", size, s.ids[1-i].Len())
	}
	return true
}

// isEmpty records an empty answer to the query with the ClientID i and this first label. The
// caller holds s.mu.
func (s *idSearch) isEmpty(i int, label string, resp *dns.Message) {
	if i == 0 && !s.both {
		isPoll := len(label) == base32Encoding.EncodedLen(s.ids[0].Len()+pollNonceLen)
		n := slices.Index(s.waiting, label)
		isLate := s.poll != "" && n >= slices.Index(s.waiting, s.poll) // the first poll or sent after it
		if n >= 0 {
			s.waiting = slices.Delete(s.waiting, n, n+1)
		}
		if isPoll && n == 0 && s.asked {
			if s.refused != nil {
				s.memory.refuse.Store(true)
				s.log.Infof("the server does not understand client IDs of %d bytes, which would leave more room for data: connecting again with %d", oldClientIDSize, DefaultClientIDSize)
				s.refused()
				s.refused, s.waiting = nil, nil
				return
			}
			s.both, s.waiting = true, nil
			s.wakeUp()
		} else if n >= 0 && !s.asking && (isLate || !isPoll && !s.asked) {
			s.asking = true
			conv, delay := s.conv, askGap
			if s.asked {
				delay = askAgain
			}
			time.AfterFunc(delay, func() { s.ask(conv) })
		}
	}
	s.empty[i]++
	if min(s.empty[0], s.empty[1]) < neitherAnswers || s.memory.warned.Swap(true) {
		return
	}
	if s.domain != nil {
		if domain := s.domain(resp); domain != nil {
			s.log.Warnf("the server of the domain %s answers, but not to this tunnel: the domain may lead to another server than the others; if it is the right one, it uses client IDs of another size than %d or %d bytes: set ClientIDSize, or DnsttCompat",
				domain, DefaultClientIDSize, oldClientIDSize)
			return
		}
	}
	s.log.Warnf("the server answers, but it understands client IDs neither of %d bytes nor of %d: set ClientIDSize to the size that it uses, or DnsttCompat",
		DefaultClientIDSize, oldClientIDSize)
}

// ask makes sendLoop repeat the first packet and then poll twice, because an old server waits
// for the next query before it answers one.
func (s *idSearch) ask(conv uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.found != "" || s.both || s.conv != conv {
		return
	}
	s.asking, s.asked, s.step, s.poll, s.waiting = false, true, 0, "", nil
	s.wakeUp()
}

func (s *idSearch) wakeUp() {
	select {
	case s.wake <- struct{}{}:
	default: // sendLoop has not seen the last one yet
	}
}

// query returns which of the ClientIDs the query had that resp answers, or -1, and its first
// label. Some resolvers change the case. The caller holds s.mu.
func (s *idSearch) query(resp *dns.Message) (i int, label string) {
	var name dns.Name
	if len(resp.Question) > 0 {
		name = resp.Question[0].Name
	} else if len(resp.Answer) > 0 {
		name = resp.Answer[0].Name
	}
	const enough = 8 // characters, for 5 bytes
	if len(name) == 0 || len(name[0]) < enough {
		return -1, ""
	}
	start := make([]byte, base32Encoding.DecodedLen(enough))
	if _, err := base32Encoding.Decode(start, bytes.ToUpper(name[0][:enough])); err != nil {
		return -1, ""
	}
	for i, id := range s.ids {
		if bytes.HasPrefix(start, id.Bytes()) {
			return i, strings.ToLower(string(name[0]))
		}
	}
	return -1, ""
}

// hasSession returns whether payload has a KCP packet of the session. The caller holds s.mu.
func (s *idSearch) hasSession(payload []byte) bool {
	for r := bytes.NewReader(payload); ; {
		p, err := nextPacket(r)
		if err != nil {
			return false
		}
		if kcpcheck.Valid(p) && binary.LittleEndian.Uint32(p) == s.conv {
			return true
		}
	}
}
