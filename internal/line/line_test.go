package line

import (
	"encoding/binary"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtaci/kcp-go/v5"
)

const (
	full    = 50                     // bytes in a full segment
	timeout = 300 * time.Millisecond // of KCP
)

// packet returns a packet with segments that have these numbers and full data. The server has confirmed all before una.
func packet(cmd byte, una uint32, numbers ...uint32) (p []byte) {
	for _, number := range numbers {
		seg := make([]byte, kcp.IKCP_OVERHEAD)
		seg[4] = cmd
		if cmd == kcp.IKCP_CMD_PUSH {
			seg = append(seg, make([]byte, full)...)
			binary.LittleEndian.PutUint32(seg[20:], full)
		}
		binary.LittleEndian.PutUint32(seg[12:], number)
		binary.LittleEndian.PutUint32(seg[16:], una)
		p = append(p, seg...)
	}
	return p
}

func data(numbers ...uint32) []byte            { return packet(kcp.IKCP_CMD_PUSH, 0, numbers...) }
func ack(una uint32, numbers ...uint32) []byte { return packet(kcp.IKCP_CMD_ACK, una, numbers...) }
func allBefore(una uint32) []byte              { return packet(kcp.IKCP_CMD_WINS, una, 0) }

// testLine is a line with a queue.
type testLine struct {
	*Line
	t     *testing.T
	queue [][]byte
}

func newTestLine(t *testing.T) *testLine { return &testLine{New(full), t, nil} }

// pass passes a packet on, as KCP does, and says what becomes of it.
func (l *testLine) pass(p []byte, expectedWait time.Duration, expectedUseless bool, when string) {
	l.t.Helper()
	wait, useless := l.Check(p, time.Now(), timeout, len(l.queue) == 0)
	if wait != expectedWait || useless != expectedUseless {
		l.t.Errorf("%s: wait %v, useless %v; expected %v, %v", when, wait, useless, expectedWait, expectedUseless)
	}
	if wait == 0 && !useless {
		l.queue = append(l.queue, p)
	}
}

// send passes new segments on, and lets them leave.
func (l *testLine) send(first uint32, count int) {
	l.t.Helper()
	for i := range uint32(count) {
		l.Taken(full)
		l.pass(data(first+i), 0, false, "a new segment")
	}
	l.leave(count)
}

func (l *testLine) leave(count int) {
	for range count {
		l.Leaves(l.queue[0], time.Now())
		l.queue = l.queue[1:]
	}
}

// What still waits must not wait twice, and what has just left can still be confirmed. KCP does not know either.
func TestRepeats(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLine(t)
		l.send(0, 1)
		time.Sleep(100 * time.Millisecond)
		l.Received(ack(1, 0), time.Now()) // the path takes 100 ms, and up to 200 ms more
		l.Taken(3 * full)
		for i := range uint32(3) {
			l.pass(data(1+i), 0, false, "a new segment")
		}
		time.Sleep(blink)
		l.pass(data(1), 0, true, "a segment that waits")
		l.pass(data(2, 3), 0, true, "two segments that wait")
		time.Sleep(time.Second)
		l.pass(data(1), 0, true, "a segment that has waited for long")
		l.leave(1)
		time.Sleep(50 * time.Millisecond)
		l.pass(data(1), 250*time.Millisecond, false, "a segment that has left a moment ago")
		l.pass(data(1), 0, true, "another copy, while the first one is held back")
		l.pass(data(1, 2), 0, true, "the same with one that waits")
		time.Sleep(250 * time.Millisecond)
		l.pass(data(1), 0, false, "a segment that nobody has confirmed for long")
		l.pass(data(1), 0, true, "another copy, while the first one waits")
		l.Taken(full)
		l.pass(data(4), 0, false, "a new segment")
		l.leave(3) // 2, 3 and 1 again
		l.pass(data(1), timeout, false, "a segment that has left again")
		l.Received(ack(1, 2), time.Now())
		l.pass(data(2), 0, true, "a segment that is confirmed, although one before is missing")
		l.pass(data(3), timeout, false, "the one after it")
		l.Received(allBefore(4), time.Now())
		l.Received(allBefore(2), time.Now()) // an older one that comes later
		l.pass(data(3), 0, true, "a segment before the first one that is missing")
	})
}

// While nothing waits, a copy takes nobody's place: it repairs a loss as soon as possible, and the message with it can bring an answer.
// So small requests stay as fast as they are, and uploads that only the window of KCP limits. KCP passes on many packets at once, so
// it says nothing when some of them are still there a moment later. A confirmed segment never goes again.
func TestNothingWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLine(t)
		l.send(0, 5)
		time.Sleep(time.Second)
		l.pass(data(3), 0, false, "a copy while nothing waits")
		l.pass(data(4), 0, false, "another one behind it")
		l.leave(2)
		l.Received(ack(0, 2), time.Now())
		l.Taken(2 * full)
		time.Sleep(time.Second)
		l.pass(data(2), 0, true, "a confirmed segment while nothing waits")
		l.pass(data(3), 0, false, "a copy while KCP has more, but does not pass it on")
		l.pass(data(5), 0, false, "a new segment")
		time.Sleep(blink - 1)
		l.pass(data(4), 0, false, "another copy a moment later")
		l.pass(data(4), 0, true, "the same once more, while it waits")
		time.Sleep(1)
		l.leave(3)
		l.pass(data(6), 0, false, "a new segment when all have left")
		time.Sleep(blink - 1)
		l.pass(data(1), 0, false, "a copy a moment after that")
	})
}

// A segment is lost if one that has left clearly later is confirmed. Then it does not have to wait for the time that the path may need
// at most. If they have left at about the same time, they may only have overtaken each other.
func TestOvertaken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLine(t)
		const last = 20 // before it, all are confirmed, each after 100 ms
		for number := range uint32(last) {
			l.send(number, 1)
			time.Sleep(100 * time.Millisecond)
			l.Received(ack(number+1, number), time.Now())
		}
		l.Taken(9 * full)
		for i := range uint32(9) {
			l.pass(data(last+i), 0, false, "a new segment")
		}
		for range 4 { // the first ones leave one after the other
			l.leave(1)
			time.Sleep(20 * time.Millisecond)
		}
		time.Sleep(20 * time.Millisecond)
		left := time.Now().Add(-100 * time.Millisecond)
		l.Received(ack(last, last+1), time.Now())
		l.pass(data(last), l.patience(0, timeout)-time.Since(left), false, "a segment that one from 20 ms later has overtaken")
		l.Received(ack(last, last+2), time.Now())
		l.pass(data(last), 0, false, "a segment that one from 40 ms later has overtaken")
		l.queue = append(l.queue[len(l.queue)-1:], l.queue[:len(l.queue)-1]...)
		l.leave(1) // it goes again
		again := time.Now()
		l.Received(ack(last, last+3), time.Now())
		l.pass(data(last), 0, true, "another copy, while the first one is still held back")
		time.Sleep(time.Until(l.segments[last].held))
		l.Received(ack(last, 1<<20), time.Now()) // nobody knows it
		l.Received(allBefore(last), time.Now())
		l.pass(data(last), l.patience(0, timeout)-time.Since(again), false, "the copy that was held back, after the other one has left")
		time.Sleep(100 * time.Millisecond)
		l.leave(1) // last+4, clearly after the copy
		time.Sleep(70 * time.Millisecond)
		l.Received(ack(last, last+4), time.Now())
		l.pass(data(last), 0, false, "a copy that one from much later has overtaken")
	})
}

// A path becomes long for good, because confirmations wait at the client. Then a lost segment goes again soon after one from later is
// confirmed, and does not wait for another quarter of the path.
func TestOvertakenOnLongPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const long = 4 * time.Second
		l := &testLine{ForServer(), t, nil}
		for number := range uint32(100) {
			l.send(number, 1)
			time.Sleep(50 * time.Millisecond)
			if number >= 20 {
				time.Sleep(long)
			}
			l.Received(ack(number+1, number), time.Now())
		}
		left := time.Now()
		l.send(100, 1) // this one gets lost
		for number := range uint32(100) {
			time.Sleep(10 * time.Millisecond)
			l.send(101+number, 1)
		}
		l.pass(data(201), 0, false, "a new segment, which waits")
		go func() {
			for number := range uint32(100) {
				time.Sleep(time.Until(left.Add(long + time.Duration(number+1)*10*time.Millisecond)))
				l.Received(ack(100, 101+number), time.Now())
			}
		}()
		time.Sleep(time.Until(left.Add(long + 15*time.Millisecond)))
		wait, useless := l.Check(data(100), time.Now(), time.Minute, false) // KCP passes a copy on when the first later one is confirmed
		if useless || wait == 0 {
			t.Errorf("a segment that one from 10 ms later has overtaken: wait %v, useless %v", wait, useless)
		}
		for wait > 0 {
			time.Sleep(wait)
			wait, _ = l.Check(data(100), time.Now(), time.Minute, false)
		}
		if after := time.Since(left); after > long+long/5 {
			t.Errorf("the copy goes %v after the first one, although the path takes %v", after, long)
		}
		time.Sleep(time.Second) // for the last confirmation
	})
}

// If a segment has left twice, nobody knows which one was confirmed. So that says nothing about the path, nor about others.
func TestConfirmationOfCopies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLine(t)
		l.send(0, 3) // 0, 1 and 2 leave together
		time.Sleep(100 * time.Millisecond)
		l.Received(ack(1, 0), time.Now())
		path := l.ways[0].path
		l.pass(data(2), 0, false, "a copy while nothing waits")
		l.leave(1)
		l.Taken(full)
		l.pass(data(3), 0, false, "a new segment")
		time.Sleep(50 * time.Millisecond)
		l.Received(ack(1, 2), time.Now())
		if l.ways[0].path != path {
			t.Errorf("the path takes %v after the confirmation of a copy, and %v before", l.ways[0].path, path)
		}
		l.pass(data(1), l.patience(0, timeout)-150*time.Millisecond, false, "a segment that only a copy has overtaken")
	})
}

// Acknowledgements and new data never wait, also not in a packet with a copy.
func TestOtherSegments(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLine(t)
		l.Taken(4 * full)
		l.pass(data(0), 0, false, "new data")
		time.Sleep(blink)
		l.pass(data(0, 1), 0, false, "a copy and new data")
		l.pass(append(ack(0, 7), data(0)...), 0, false, "an acknowledgement and a copy")
		l.pass(append(data(0), ack(0, 7)...), 0, false, "a copy and an acknowledgement")
		l.pass(data(0, 1), 0, true, "only copies")
	})
}

// Without a limit, this could be for ever: KCP repeats it, but it would never leave.
func TestLostInQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLine(t)
		l.Taken(5 * full)
		for i := range uint32(4) {
			l.pass(data(i), 0, false, "a new segment")
		}
		l.queue = [][]byte{l.queue[0], l.queue[2], l.queue[3]} // there was no room for the second one
		l.leave(2)
		time.Sleep(blink)
		l.pass(data(1), 0, false, "a segment that was lost in the queue")
		l.leave(2)
		l.pass(data(4), 0, false, "a new segment")
		l.queue = nil // no room again, and nothing comes after it
		time.Sleep(blink)
		l.pass(data(3), 0, false, "a copy of one that has just left, when the queue is empty")
		l.leave(1)
		time.Sleep(time.Second)
		l.pass(data(4), 0, false, "the last one, when the queue is empty")
	})
}

// The first packets can leave while KCP still gets the data, so it has to be counted before. What is not taken does not count.
func TestCountIsExact(t *testing.T) {
	l := newTestLine(t)
	for i := range uint32(1000) {
		l.Taken(full + 10)
		l.pass(data(i), 0, false, "a new segment")
		l.leave(1)
		l.Taken(-10)
	}
	if l.waiting != 0 {
		t.Errorf("%d bytes wait", l.waiting)
	}
	if len(l.segments) != 1000 {
		t.Errorf("%d segments are on their way", len(l.segments))
	}
	l.Received(allBefore(1000), time.Now())
	if len(l.segments) != 0 {
		t.Errorf("%d segments are on their way after the confirmation", len(l.segments))
	}
}

// Wait returns as soon as there is room, and when the session ends.
func TestWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLine(t)
		closed := make(chan struct{})
		l.Wait(closed)
		l.Taken((maxWaiting + 1) * full)
		for i := range uint32(maxWaiting + 1) {
			l.pass(data(i), 0, false, "a new segment")
		}
		returned := make(chan struct{}, 1)
		wait := func() { l.Wait(closed); returned <- struct{}{} }
		go wait()
		for i := range 2 {
			synctest.Wait()
			if len(returned) != 0 {
				t.Fatalf("Wait returned after %d segments", i)
			}
			l.leave(1)
		}
		<-returned
		l.Taken(full)
		go wait()
		synctest.Wait()
		if len(returned) != 0 {
			t.Error("Wait returned without room")
		}
		close(closed)
		<-returned
		none := New(0)
		none.Taken(1 << 30)
		none.Wait(nil)
	})
}

// What the other side says can be wrong. It must not make us forget what has not left, nor cost time.
func TestWrongConfirmations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLine(t)
		l.send(0, 3)
		l.Taken(2 * full)
		l.Received(ack(1<<31, 1<<30), time.Now())
		l.Received(ack(1<<30, 4), time.Now())
		l.pass(data(3), 0, false, "a new segment")
		l.pass(data(4), 0, false, "another one")
		time.Sleep(blink)
		l.pass(data(1), timeout-blink, false, "a segment that nobody has confirmed")
		l.pass(data(4), 0, true, "a segment that waits")
		if l.first != 0 || len(l.segments) != 5 {
			t.Errorf("first %d, %d segments known", l.first, len(l.segments))
		}
	})
}

// The numbers begin again after 1<<32 segments.
func TestNumbersBeginAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLine(t)
		const begin = 1<<32 - 3
		l.passed, l.left, l.first = begin, begin, begin
		l.send(begin, 3)
		l.send(0, 3)
		if l.waiting != 0 {
			t.Errorf("%d bytes wait", l.waiting)
		}
		l.Received(allBefore(2), time.Now())
		if len(l.segments) != 1 {
			t.Errorf("%d segments are on their way", len(l.segments))
		}
		if !l.IsConfirmed(data(begin, 1)) || l.IsConfirmed(data(1, 2)) {
			t.Error("those before 2 are confirmed, and 2 is not")
		}
		l.Taken(full)
		l.pass(data(3), 0, false, "a new segment")
		time.Sleep(blink)
		l.pass(data(begin+1), 0, true, "a segment that is confirmed")
		l.pass(data(3), 0, true, "a segment that waits")
	})
}

// The other side sends the times back, and KCP measures with them.
func TestLater(t *testing.T) {
	p := data(1, 2)
	later := Later(p, 1500*time.Millisecond)
	for i := range 2 {
		at := i*(kcp.IKCP_OVERHEAD+full) + 8
		if d := binary.LittleEndian.Uint32(later[at:]) - binary.LittleEndian.Uint32(p[at:]); d != 1500 {
			t.Errorf("segment %d is %d ms later", i, d)
		}
	}
}

// A packet that something on the way drops every time goes again less and less often, but not as rarely as KCP would send it.
func TestNext(t *testing.T) {
	l := New(0)
	now := time.Unix(1e9, 0)
	l.Taken(2 * full)
	p, other := data(0), data(1)
	l.Check(p, now, time.Second, false)
	l.Check(other, now, time.Second, false)
	if wait := l.Next(p, time.Second); wait != 0 {
		t.Errorf("a copy after %v of a packet that has never left", wait)
	}
	for i, expected := range []time.Duration{100, 200, 300, 400, 500, 600, 700, 800, 800, 800} {
		l.Leaves(p, now)
		if i == 0 {
			l.Leaves(other, now)
			l.Received(packet(kcp.IKCP_CMD_ACK, 0, 1), now.Add(10*time.Millisecond)) // a short way
		}
		if wait := l.Next(p, time.Second); wait != expected*time.Millisecond {
			t.Errorf("the next copy after %v when it has left %d times, expected %v", wait, i+1, expected*time.Millisecond)
		}
		now = now.Add(time.Second)
	}
}

func TestIsLostOften(t *testing.T) {
	l := ForServer()
	now := time.Unix(1e9, 0)
	p := data(0)
	l.Check(p, now, time.Second, true)
	for i := range often + 1 {
		if l.IsLostOften(p) != (i >= often) {
			t.Errorf("when it has left %d times: %v", i, i < often)
		}
		l.Leaves(p, now)
	}
	ack := packet(kcp.IKCP_CMD_ACK, 0, 0)
	if l.IsLostOften(ack) {
		t.Error("an acknowledgement with the same number is not lost data")
	}
	l.Received(ack, now)
	if l.IsLostOften(p) {
		t.Error("it is confirmed, so it is not lost")
	}
}

// KCP can put a segment that waits already into a packet with another one that has to go. The first copy still has the same place: when
// it leaves, those behind it have not left.
func TestWaitsTwice(t *testing.T) {
	l := New(0)
	now := time.Unix(1e9, 0)
	l.Taken(5 * full)
	for number := range uint32(4) {
		l.Check(data(number), now, time.Second, false)
	}
	now = now.Add(time.Second)
	if _, useless := l.Check(append(data(0), data(4)...), now, time.Second, false); useless {
		t.Fatal("a new segment is useless")
	}
	l.Leaves(data(0), now)
	for number := uint32(1); number < 4; number++ {
		if wait, useless := l.Check(data(number), now, time.Second, false); !useless {
			t.Errorf("segment %d waits, and a copy of it may go after %v", number, wait)
		}
	}
}

// At the server, a few copies go at once if nothing waits, but only while some confirmations come nearly as soon as ever, and never when
// the data is confirmed. That most are late says nothing: a resolver can be late at random.
func TestForServer(t *testing.T) {
	const ms = time.Millisecond
	for _, test := range []struct {
		name  string
		first time.Duration
		path  func(i int) time.Duration // the later ones
		goes  int                       // how many copies
	}{
		{"always the same", 100 * ms, func(int) time.Duration { return 100 * ms }, fewWaiting},
		{"a bit longer", 100 * ms, func(int) time.Duration { return 190 * ms }, fewWaiting},
		{"most of them late", 100 * ms, func(i int) time.Duration { return time.Duration(100+i%20*50) * ms }, fewWaiting},
		{"all of them late", 100 * ms, func(i int) time.Duration { return time.Duration(400+i%20*50) * ms }, 0},
		{"the first one very soon", ms, func(int) time.Duration { return 50 * ms }, fewWaiting},
		{"the first one very soon, the others late", ms, func(int) time.Duration { return 300 * ms }, 0},
	} {
		synctest.Test(t, func(t *testing.T) {
			l := &testLine{ForServer(), t, nil}
			const before, segments = 3 * recent, 100
			for number := range uint32(before) {
				l.send(number, 1)
				if number == 0 {
					time.Sleep(test.first)
				} else {
					time.Sleep(test.path(int(number)))
				}
				l.Received(ack(number+1, number), time.Now())
			}
			l.pass(data(5), 0, true, "a confirmed segment")
			l.send(before, segments)
			time.Sleep(test.path(1))
			l.Received(ack(before, before+1), time.Now())
			l.pass(data(before+1), 0, true, "one behind the first that is missing")
			goes := 0
			for number := range uint32(segments) {
				p := data(before + number)
				if wait, useless := l.Check(p, time.Now(), time.Minute, len(l.queue) == 0); wait == 0 && !useless {
					l.queue = append(l.queue, p)
					goes++
				}
			}
			if goes != test.goes {
				t.Errorf("%s: %d copies go at once, expected %d", test.name, goes, test.goes)
			}
			if l.isFull() {
				t.Error("no room")
			}
		})
	}
}

// A confirmation that has waited for the end of an outage says nothing about the path.
func TestMeasureAfterSilence(t *testing.T) {
	for _, outage := range []time.Duration{silence - time.Second, time.Minute} {
		synctest.Test(t, func(t *testing.T) {
			l := newTestLine(t)
			for number := range uint32(20) {
				l.send(number, 1)
				time.Sleep(100 * time.Millisecond)
				l.Received(ack(number+1, number), time.Now())
			}
			path, spread := l.ways[0].path, l.ways[0].spread
			l.send(20, 2)
			time.Sleep(outage)
			l.Received(ack(20, 20), time.Now())
			l.Received(ack(22, 21), time.Now())
			if changed := l.ways[0].path != path || l.ways[0].spread != spread; changed != (outage < silence) {
				t.Errorf("an outage of %v: the path takes %v and varies by %v, before %v and %v", outage, l.ways[0].path, l.ways[0].spread, path, spread)
			}
			l.send(22, 1)
			time.Sleep(200 * time.Millisecond)
			l.Received(ack(23, 22), time.Now())
			if outage > silence && l.ways[0].path <= path {
				t.Error("no measurement after the outage")
			}
		})
	}
}

// Between two keepalives of an idle session, nothing comes for a long time. We still notice that the path takes longer than before.
func TestMeasureIdleSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLine(t)
		for number := range uint32(40) {
			took := 60 * time.Millisecond
			if number >= 10 {
				took *= 10
			}
			l.send(number, 1)
			time.Sleep(took)
			l.Received(ack(number+1, number), time.Now())
			time.Sleep(4 * silence)
		}
		if path := l.ways[0].path; path < 550*time.Millisecond || path > 600*time.Millisecond {
			t.Errorf("the path takes %v, expected nearly 600 ms", path)
		}
	})
}

// If a resolver is late at random, later segments overtake others all the time. At the server, none is lost for that reason.
func TestLateAtRandom(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &testLine{ForServer(), t, nil}
		for number := range uint32(20) {
			l.send(number, 1)
			time.Sleep(time.Duration(300+number%7*100) * time.Millisecond)
			l.Received(ack(number+1, number), time.Now())
		}
		l.send(20, 1)
		time.Sleep(250 * time.Millisecond) // more than a quarter of the average
		l.send(21, 20)
		l.pass(data(41), 0, false, "a new segment, which waits")
		time.Sleep(300 * time.Millisecond)
		l.Received(ack(20, 25), time.Now())
		begin := time.Now()
		for { // the held copy comes to Check again and again
			wait, useless := l.Check(data(20), time.Now(), time.Minute, false)
			if useless {
				t.Fatal("the copy is useless")
			}
			if wait == 0 {
				break
			}
			time.Sleep(wait)
		}
		if waited := time.Since(begin); waited < 300*time.Millisecond {
			t.Errorf("a copy goes after %v", waited)
		}
	})
}

// A copy that is held back at the server, because new data waits, goes as soon as the line is empty. KCP would pass it on again only after
// its timeout.
func TestHeldCopyWhenLineIsEmpty(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &testLine{ForServer(), t, nil}
		for number := range uint32(20) {
			l.send(number, 1)
			time.Sleep(time.Duration(100+number%5*200) * time.Millisecond) // so the wait for a confirmation is long
			l.Received(ack(number+1, number), time.Now())
		}
		l.send(20, 1)
		for number := range uint32(20) {
			l.pass(data(21+number), 0, false, "a new segment, which waits")
		}
		time.Sleep(20 * time.Millisecond)
		wait, useless := l.Check(data(20), time.Now(), time.Minute, false)
		if useless || wait == 0 || wait > 100*time.Millisecond {
			t.Fatalf("a copy while new data waits: after %v, useless %v", wait, useless)
		}
		l.leave(20)
		time.Sleep(wait)
		l.pass(data(20), 0, false, "the same copy when nothing waits")
	})
}

// If KCP has passed on a copy while the first one waited, that copy was dropped. Then we have to look ourselves whether the first one has
// arrived, once each time that it leaves.
func TestLook(t *testing.T) {
	for _, new := range []func() *Line{ForServer, func() *Line { return New(full) }} {
		synctest.Test(t, func(t *testing.T) {
			l := &testLine{new(), t, nil}
			look := func(number uint32, expectedWait time.Duration, expected bool, when string) {
				t.Helper()
				if wait, ok := l.Look(data(number)); wait != expectedWait || ok != expected {
					t.Errorf("%s: look: %v, after %v; expected %v, %v", when, ok, wait, expected, expectedWait)
				}
			}
			for number := range uint32(3) {
				l.pass(data(number), 0, false, "a new segment")
			}
			time.Sleep(20 * time.Millisecond)
			l.pass(data(1), 0, true, "a copy while it waits")
			l.leave(2)
			look(0, 0, false, "nothing was dropped")
			look(1, 0, true, "a dropped copy, and the path is not known")
			look(1, 0, false, "the same once more")
			time.Sleep(100 * time.Millisecond)
			l.Received(ack(0, 0), time.Now())
			l.pass(data(2), 0, true, "a copy while it waits")
			l.leave(1)
			look(2, 100*time.Millisecond, true, "a dropped copy")
		})
	}
}

// The server measures the time of a copy, too, and with the right one: the confirmation has the time that was written into it. The client
// measures only what has left once.
func TestMeasureCopies(t *testing.T) {
	for name, new := range map[string]func() *Line{"server": ForServer, "client": func() *Line { return New(full) }} {
		synctest.Test(t, func(t *testing.T) {
			l := &testLine{new(), t, nil}
			at := func(p []byte, written uint32) []byte { binary.LittleEndian.PutUint32(p[8:], written); return p }
			for number := range uint32(20) {
				l.send(number, 1)
				time.Sleep(100 * time.Millisecond)
				l.Received(ack(number+1, number), time.Now())
			}
			before := l.ways[0].path
			l.pass(at(data(20), 1), 0, false, "a new segment")
			l.leave(1)
			time.Sleep(time.Second)
			l.pass(at(data(20), 2), 0, false, "a copy")
			l.leave(1)
			time.Sleep(100 * time.Millisecond)
			l.Received(at(ack(21, 20), 1), time.Now()) // for the first one, after 1.1 s
			if longer := l.ways[0].path > before+100*time.Millisecond; longer != (name == "server") {
				t.Errorf("%s: the path takes %v after a late confirmation, and %v before", name, l.ways[0].path, before)
			}
		})
	}
}

// Beside an upload, confirmations can wait at the client for seconds. By the time that one comes, many copies have left if the path was
// short before, and still it must be measured. Otherwise, all segments get many copies from then on.
func TestMeasureSlowConfirmations(t *testing.T) {
	const slow = 3 * time.Second
	l := ForServer()
	start := time.Unix(1e9, 0)
	written := func(p []byte, at time.Duration) []byte {
		binary.LittleEndian.PutUint32(p[8:], uint32(at.Milliseconds()))
		return p
	}
	type copy struct {
		number uint32
		at     time.Duration
	}
	first, times := map[uint32]time.Duration{}, map[uint32]int{}
	copies := []copy{}
	next := uint32(0)
	for at := time.Duration(0); at < time.Minute; at += 10 * time.Millisecond {
		now := start.Add(at)
		takes := 80 * time.Millisecond
		if at > 2*time.Second {
			takes = slow
		}
		for number, left := range first { // the first copy is never lost
			if at-left >= takes {
				l.Received(written(ack(number, number), left), now)
				delete(first, number)
			}
		}
		if at%(50*time.Millisecond) == 0 {
			l.Check(data(next), now, slow, false)
			first[next], copies = at, append(copies, copy{next, at})
			next++
		}
		later := copies[:0:0]
		for _, c := range copies {
			if _, open := first[c.number]; c.at > at && open {
				later = append(later, c)
			} else if open {
				p := written(data(c.number), at)
				l.Leaves(p, now)
				times[c.number]++
				later = append(later, copy{c.number, at + l.Next(p, time.Minute)})
			}
		}
		copies = later
	}
	if most := times[next-100]; most > 2 {
		t.Errorf("a segment leaves %d times although nothing is lost; the path takes %v, measured %v", most, slow, l.ways[0].path)
	}
}

// The server measures the first three copies and the last one, each on its own way.
func TestMeasureFirstAndLastCopies(t *testing.T) {
	for confirmed := uint32(1); confirmed <= 8; confirmed++ {
		l, start := ForServer(), time.Unix(1e9, 0)
		at := func(p []byte, written uint32) []byte { binary.LittleEndian.PutUint32(p[8:], written); return p }
		for way := range 2 { // both take 100 ms at first
			l.LeavesBy(at(data(uint32(way)), 1), start, way)
			l.Received(at(ack(0, uint32(way)), 1), start.Add(100*time.Millisecond))
		}
		for n := range uint32(8) {
			l.LeavesBy(at(data(2), n+1), start.Add(time.Duration(n+1)*500*time.Millisecond), int(n%2))
		}
		l.Received(at(ack(0, 2), confirmed), start.Add(4500*time.Millisecond))
		for way := range 2 {
			took := time.Duration(9-confirmed) * 500 * time.Millisecond
			expected := 100 * time.Millisecond
			if isOwn := int(confirmed-1)%2 == way; isOwn && (confirmed <= 3 || confirmed == 8) {
				expected += (took - expected) / 8
			}
			if path := l.ways[way].path; path != expected {
				t.Errorf("copy %d of 8 is confirmed: way %d takes %v, expected %v", confirmed, way, path, expected)
			}
		}
	}
}

// Packets without data do not count as waiting: when one leaves, nobody says it.
func TestWithoutData(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &testLine{ForServer(), t, nil}
		l.send(0, 1)
		for range 2 * fewWaiting {
			l.pass(allBefore(0), 0, false, "a packet without data")
		}
		l.pass(data(0), 0, false, "a copy behind packets without data")
	})
}

// When confirmations have always taken the same time, a segment is lost soon after that time. The timeout of KCP is much longer.
func TestPatience(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLine(t)
		for number := range uint32(20) {
			l.send(number, 1)
			time.Sleep(100 * time.Millisecond)
			l.Received(ack(number+1, number), time.Now())
		}
		l.send(20, 1)
		l.Taken(full)
		l.pass(data(21), 0, false, "a new segment, which waits")
		time.Sleep(20 * time.Millisecond)
		l.pass(data(20), 105*time.Millisecond, false, "a copy 20 ms after the first one has left, with a path of 100 ms")
	})
}

// When other packets fill the queue, more data may wait. Otherwise, only a few packets of it would get through in the time in which the
// whole queue leaves.
func TestRoomInLongQueue(t *testing.T) {
	l := New(full)
	l.Taken(maxWaiting * full)
	for _, test := range []struct {
		queued int
		isFull bool
	}{{0, true}, {maxWaiting, true}, {share * maxWaiting, true}, {share * (maxWaiting + 1), false}, {1000, false}, {20, true}} {
		if l.Queued(test.queued); l.isFull() != test.isFull {
			t.Errorf("with %d packets in the queue, 16 of them with data: full is %v", test.queued, !test.isFull)
		}
	}
	l.Queued(share * 100)
	if l.Taken(83 * full); l.isFull() {
		t.Error("no room for the 100th packet")
	}
	if l.Taken(full); !l.isFull() {
		t.Error("room for more than 100 packets")
	}
}

// Only a packet that has nothing for the other side is confirmed.
func TestIsConfirmed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLine(t)
		l.send(0, 5)
		l.Received(ack(1, 3), time.Now()) // 0 and 3
		for _, test := range []struct {
			p        []byte
			expected bool
			what     string
		}{
			{data(0), true, "one before all that are missing"},
			{data(3), true, "one after a missing one"},
			{data(0, 3), true, "two of them"},
			{data(1), false, "a missing one"},
			{data(0, 1), false, "a missing one after another one"},
			{data(1, 3), false, "a missing one before another one"},
			{data(5), false, "a new one"},
			{ack(0, 0), false, "an acknowledgement"},
			{append(ack(0, 0), data(0)...), false, "an acknowledgement before data"},
			{allBefore(0), false, "a packet without data"},
		} {
			if l.IsConfirmed(test.p) != test.expected {
				t.Errorf("%s: confirmed %v, expected %v", test.what, !test.expected, test.expected)
			}
		}
	})
}
