package line

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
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

	room       int // of the queue
	queue      [][]byte
	held       []heldPacket
	interval   time.Duration // between two messages
	next       time.Time     // for the next one
	slower     int           // in an outage, so many times as long, because the workers wait for answers
	loss       float64
	path       time.Duration
	outage     time.Duration // since the beginning
	outageOver time.Duration
	arrivals   []arrival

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
		default:
			m.got[a.number] = true
			for m.got[m.gotAll] {
				m.gotAll++
			}
			if !m.isOutage() && m.rng.Float64() >= m.loss {
				m.arrivals = append(m.arrivals, arrival{m.now.Add(m.delay()), a.number, true, m.gotAll})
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
		m.segments[m.sent%256] = &kcpSegment{m.now.Add(m.timeout), m.timeout}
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
		m.Leaves(p, m.now)
		if !m.isOutage() && m.rng.Float64() >= m.loss {
			for seg := range kcpcheck.Segments(p) {
				m.arrivals = append(m.arrivals, arrival{m.now.Add(m.delay()), binary.LittleEndian.Uint32(seg[12:]), false, 0})
			}
		}
	}
	if m.next.Before(m.now) {
		m.next = m.now
	}
}

func (m *model) delay() time.Duration {
	return m.path/2 + time.Duration(m.rng.Int64N(int64(m.path/8)))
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
func newModel(seed uint64, withoutLine bool) (m *model, name string) {
	rng := rand.New(rand.NewPCG(seed, 1))
	m = &model{Line: New(full), rng: rng, withoutLine: withoutLine, got: map[uint32]bool{}}
	m.begin = time.Now()
	m.now, m.next = m.begin, m.begin
	m.total = []uint32{40, 300, 1200}[rng.IntN(3)]
	m.room = []int{32, 64, 512}[rng.IntN(3)]
	m.interval = time.Second / time.Duration([]int{100, 200, 700}[rng.IntN(3)])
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
	return m, fmt.Sprintf("seed %d: %d segments, room for %d, one each %v, loss %v, path %v, outage of %v after %v", seed, m.total, m.room, m.interval, m.loss, m.path, length, m.outage)
}

// In an outage, KCP repeats everything again and again. That must not fill the queue with copies, and afterwards, all that is missing
// has to go as soon as KCP wants it. Then a transfer takes about as long as if nothing was held back.
func TestOutages(t *testing.T) {
	for i := range uint64(60) {
		seed := i + i/30*70 // 0 to 29, and 100 to 129
		var took [2]time.Duration
		for j, withoutLine := range []bool{true, false} {
			m, name := newModel(seed, withoutLine)
			for m.una < m.total {
				m.step(5 * time.Millisecond)
				if err := m.check(); err != nil && !withoutLine {
					t.Fatalf("%s: after %v, %v", name, m.now.Sub(m.begin), err)
				}
				if m.now.Sub(m.begin) > 10*time.Minute {
					t.Fatalf("%s: only %d confirmed, %d wait, %d held back", name, m.una, len(m.queue), len(m.held))
				}
			}
			if m.waiting != 0 && !withoutLine {
				t.Errorf("%s: %d bytes wait at the end", name, m.waiting)
			}
			if took[j] = m.now.Sub(m.begin); j == 1 && took[1] > took[0]+10*time.Second+(m.outageOver-m.outage)/4 { // KCP waits longer after each attempt
				t.Errorf("%s: it took %v, and %v if nothing is held back", name, took[1], took[0])
			}
		}
	}
}
