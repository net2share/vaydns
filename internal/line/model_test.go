package line

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/net2share/vaydns/internal/kcpcheck"
	"github.com/xtaci/kcp-go/v5"
)

// model has all that is around a Line: KCP with its timeouts, the queue, the copies that are held back, and a path with loss and an
// outage. Its clock runs in steps, and after each one, the test checks where every segment is.
type model struct {
	*Line
	rng   *rand.Rand
	now   time.Time
	begin time.Time

	room         int // of the queue
	queue        [][]byte
	held         []heldPacket
	interval     time.Duration // between two messages
	next         time.Time     // for the next one
	slower       int           // in an outage, so many times as long, because the workers wait for answers
	loss         float64
	path         time.Duration
	path2        time.Duration // of a second resolver, or 0; every other message goes there
	messages     int
	early        bool // KCP repeats a segment once as soon as a later one is confirmed
	copies       int  // how many segments have left again while new ones waited
	segmentsLeft map[uint32]int
	outage       time.Duration // since the beginning
	outageOver   time.Duration
	arrivals     []arrival

	// KCP
	total, sent, una uint32
	segments         [256]*kcpSegment // by the last bits of the number, as many as the window
	timeout          time.Duration
	// the server
	got    map[uint32]bool
	gotAll uint32 // the first one that is missing

	withoutLine bool

	// for check: in which step each segment was found last
	steps           int
	waitsAt, heldAt []int
}

type heldPacket struct {
	until time.Time
	p     []byte
}

type arrival struct {
	at     time.Time
	number uint32
	isAck  bool // or a segment at the server
	una    uint32
}

type kcpSegment struct {
	again time.Time
	rto   time.Duration
	early bool
}

func (m *model) isOutage() bool {
	d := m.now.Sub(m.begin)
	return d >= m.outage && d < m.outageOver
}

// write is what livePacketConn.WriteTo does.
func (m *model) write(p []byte) {
	if len(m.queue) == m.room {
		return
	}
	wait, useless := m.Check(p, m.now, m.timeout, len(m.queue) == 0)
	if m.withoutLine {
		wait, useless = 0, false
	}
	switch {
	case useless:
	case wait > 0:
		m.held = append(m.held, heldPacket{m.now.Add(wait), p})
	default:
		m.queue = append(m.queue, p)
	}
}

func (m *model) step(d time.Duration) {
	m.now = m.now.Add(d)
	arrivals := m.arrivals
	m.arrivals = nil
	for _, a := range arrivals {
		switch {
		case a.at.After(m.now):
			m.arrivals = append(m.arrivals, a)
		case a.isAck:
			m.Received(packet(kcp.IKCP_CMD_ACK, a.una, a.number), m.now)
			if a.number >= m.una {
				m.segments[a.number%256] = nil
			}
			for ; m.una < a.una; m.una++ {
				m.segments[m.una%256] = nil
			}
			for number := m.una; m.early && number < min(a.number, m.sent); number++ {
				if s := m.segments[number%256]; s != nil && !s.early {
					s.early, s.rto, s.again = true, m.timeout, m.now.Add(m.timeout)
					m.write(data(number))
				}
			}
		default:
			m.got[a.number] = true
			for m.got[m.gotAll] {
				m.gotAll++
			}
			if !m.isOutage() && m.rng.Float64() >= m.loss {
				m.arrivals = append(m.arrivals, arrival{m.now.Add(m.delay(m.rng.IntN(2))), a.number, true, m.gotAll})
			}
		}
	}
	held := m.held
	m.held = nil
	for _, h := range held {
		if h.until.After(m.now) {
			m.held = append(m.held, h)
		} else {
			m.write(h.p)
		}
	}
	for number := m.una; number < m.sent; number++ { // the timeouts of KCP
		if s := m.segments[number%256]; s != nil && !s.again.After(m.now) {
			s.rto += m.timeout
			s.again = m.now.Add(s.rto)
			m.write(data(number))
		}
	}
	for m.sent < m.total && m.sent-m.una < 256 && !m.isFull() {
		m.Taken(full)
		m.segments[m.sent%256] = &kcpSegment{m.now.Add(m.timeout), m.timeout, false}
		m.write(data(m.sent))
		m.sent++
	}
	interval := m.interval
	if m.isOutage() {
		interval *= time.Duration(m.slower)
	}
	for ; len(m.queue) > 0 && !m.next.After(m.now); m.next = m.next.Add(interval) {
		p := m.queue[0]
		m.queue = m.queue[1:]
		by := 0
		if m.messages++; m.path2 > 0 {
			by = m.messages % 2
		}
		for seg := range kcpcheck.Segments(p) {
			number := binary.LittleEndian.Uint32(seg[12:])
			if m.segmentsLeft[number]++; m.segmentsLeft[number] > 1 && slices.ContainsFunc(m.queue, m.isNew) { // else it takes nobody's place
				m.copies++
			}
		}
		m.LeavesBy(p, m.now, by)
		if !m.isOutage() && m.rng.Float64() >= m.loss {
			for seg := range kcpcheck.Segments(p) {
				m.arrivals = append(m.arrivals, arrival{m.now.Add(m.delay(by)), binary.LittleEndian.Uint32(seg[12:]), false, 0})
			}
		}
	}
	if m.next.Before(m.now) {
		m.next = m.now
	}
}

// isNew returns whether p has a segment that has never left.
func (m *model) isNew(p []byte) bool {
	return m.segmentsLeft[binary.LittleEndian.Uint32(p[kcp.IKCP_SN_OFFSET:])] == 0
}

// delay is how long a message or its answer takes with one of the resolvers.
func (m *model) delay(by int) time.Duration {
	path := m.path
	if by == 1 && m.path2 > 0 {
		path = m.path2
	}
	return path/2 + time.Duration(m.rng.Int64N(int64(path/8)))
}

// check returns what is wrong: each segment that KCP still wants waits at most once, and is held back at most once. If it does neither,
// it has left, or there was no room for it.
func (m *model) check() error {
	m.steps++
	if m.waitsAt == nil {
		m.waitsAt, m.heldAt = make([]int, m.total), make([]int, m.total)
	}
	for _, p := range m.queue {
		number := binary.LittleEndian.Uint32(p[12:])
		if m.waitsAt[number] == m.steps {
			return fmt.Errorf("segment %d waits more than once", number)
		}
		m.waitsAt[number] = m.steps
	}
	for _, h := range m.held {
		number := binary.LittleEndian.Uint32(h.p[12:])
		if m.heldAt[number] == m.steps {
			return fmt.Errorf("segment %d is held back more than once", number)
		}
		m.heldAt[number] = m.steps
	}
	return nil
}

// newModel returns a random one, and what it is. Without line, every packet of KCP goes at once.
func newModel(seed uint64, isServer, withoutLine bool) (m *model, name string) {
	rng := rand.New(rand.NewPCG(seed, 1))
	m = &model{Line: New(full), rng: rng, withoutLine: withoutLine, got: map[uint32]bool{}, segmentsLeft: map[uint32]int{}}
	m.begin = time.Now()
	m.now, m.next = m.begin, m.begin
	m.total = []uint32{40, 300, 1200}[rng.IntN(3)]
	m.room = []int{32, 64, 512}[rng.IntN(3)]
	m.interval = time.Second / time.Duration([]int{100, 200, 700}[rng.IntN(3)])
	if isServer { // there, the window of KCP limits what waits
		m.Line, m.room = ForServer(usualWindow), 512
	}
	m.slower = 1 + rng.IntN(5)
	m.loss = []float64{0, 0.002, 0.05}[rng.IntN(3)]
	m.path = time.Duration([]int{30, 100, 300}[rng.IntN(3)]) * time.Millisecond
	m.timeout = 2*m.path + 100*time.Millisecond
	m.outage = time.Duration(rng.IntN(6000)) * time.Millisecond
	length := time.Duration([]int{0, 2, 5, 12, 20, 60}[rng.IntN(6)]) * time.Second
	m.outageOver = m.outage + length
	if rng.IntN(2) == 0 { // the outage is near the end, so nothing new comes after what gets lost in it
		m.total = uint32(m.outage/m.interval) + 20 + rng.Uint32N(200)
	}
	return m, fmt.Sprintf("seed %d, server %v: %d segments, room for %d, one each %v, loss %v, path %v, outage of %v after %v", seed, isServer, m.total, m.room, m.interval, m.loss, m.path, length, m.outage)
}

// In an outage, KCP repeats everything again and again. That must not fill the queue with copies, and afterwards, all that is missing
// has to go as soon as KCP wants it. Then a transfer takes about as long as if nothing was held back.
func TestOutages(t *testing.T) {
	for i := range uint64(120) {
		seed, isServer := i/2+i/60*70, i%2 > 0 // 0 to 29, and 100 to 129
		var took [2]time.Duration
		for j, withoutLine := range []bool{true, false} {
			m, name := newModel(seed, isServer, withoutLine)
			for m.una < m.total {
				m.step(5 * time.Millisecond)
				if err := m.check(); err != nil && !withoutLine {
					t.Fatalf("%s: after %v, %v", name, m.now.Sub(m.begin), err)
				}
				if m.now.Sub(m.begin) > 10*time.Minute {
					t.Fatalf("%s: only %d confirmed, %d wait, %d held back", name, m.una, len(m.queue), len(m.held))
				}
			}
			if m.waiting != 0 && !withoutLine && !isServer {
				t.Errorf("%s: %d bytes wait at the end", name, m.waiting)
			}
			if took[j] = m.now.Sub(m.begin); j == 1 && took[1] > took[0]+10*time.Second+(m.outageOver-m.outage)/4 { // KCP waits longer after each attempt
				t.Errorf("%s: it took %v, and %v if nothing is held back", name, took[1], took[0])
			}
		}
	}
}

// With two resolvers, nearly every segment on the longer way is overtaken, and KCP repeats it. Those copies must not take the place of
// new data, but what is lost has to go again.
func TestTwoWays(t *testing.T) {
	for _, path2 := range []int{170, 220} {
		for _, loss := range []float64{0, 0.003, 0.05} {
			var took [2]time.Duration
			var copies [2]int
			const seeds = 5
			for j, withoutLine := range []bool{true, false} {
				for seed := range uint64(seeds) {
					m, _ := newModel(seed, true, withoutLine)
					m.total, m.room, m.interval, m.loss = 1200, 512, time.Second/200, loss
					m.path, m.path2, m.early = 100*time.Millisecond, time.Duration(path2)*time.Millisecond, true
					m.timeout, m.outage, m.outageOver = 500*time.Millisecond, 0, 0
					for m.una < m.total {
						m.step(time.Millisecond)
						if err := m.check(); err != nil && !withoutLine {
							t.Fatalf("100 and %d ms, loss %v, seed %d: %v", path2, loss, seed, err)
						}
						if m.now.Sub(m.begin) > time.Minute {
							t.Fatalf("100 and %d ms, loss %v, seed %d: only %d confirmed", path2, loss, seed, m.una)
						}
					}
					took[j] += m.now.Sub(m.begin) / seeds
					copies[j] += m.copies
				}
			}
			t.Logf("100 and %d ms, loss %v: %v and %d copies, before %v and %d", path2, loss, took[1].Round(10*time.Millisecond), copies[1]/seeds, took[0].Round(10*time.Millisecond), copies[0]/seeds)
			lost := int(3 * loss * 1200)
			if copies[1]/seeds > 1200/50+lost || took[1] > took[0]*11/10 {
				t.Errorf("100 and %d ms, loss %v: %d copies in %v, and %d in %v without the line", path2, loss, copies[1]/seeds, took[1], copies[0]/seeds, took[0])
			}
		}
	}
}
