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
		binary.LittleEndian.PutUint32(seg[8:], uint32(time.Now().UnixMilli()))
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
// it says nothing when some of them are still there a moment later.
func TestNothingWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLine(t)
		l.send(0, 5)
		time.Sleep(time.Second)
		l.pass(data(3), 0, false, "a copy while nothing waits")
		l.pass(data(4), 0, false, "another one behind it")
		l.leave(2)
		l.Received(ack(0, 2, 3, 4), time.Now())
		l.Taken(2 * full)
		time.Sleep(time.Second)
		l.pass(data(3), 0, false, "a copy while KCP has more, but does not pass it on")
		l.pass(data(5), 0, false, "a new segment")
		time.Sleep(blink - 1)
		l.pass(data(4), 0, false, "another copy a moment later")
		l.pass(data(4), 0, true, "the same once more, while it waits")
		time.Sleep(1)
		l.pass(data(2), 0, true, "a copy when it takes longer")
		l.leave(3)
		l.pass(data(6), 0, false, "a new segment when all have left")
		time.Sleep(blink - 1)
		l.pass(data(2), 0, false, "a copy a moment after that")
	})
}

// A segment is lost if one that has left clearly later is confirmed. Then it does not have to wait for the time that the path may need
// at most. If they have left at about the same time, they may only have overtaken each other.
func TestOvertaken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLine(t)
		l.send(0, 1)
		time.Sleep(100 * time.Millisecond)
		l.Received(ack(1, 0), time.Now()) // the path takes 100 ms, and up to 200 ms more
		l.Taken(9 * full)
		for i := range uint32(9) {
			l.pass(data(1+i), 0, false, "a new segment")
		}
		for range 4 { // 1, 2, 3 and 4 leave one after the other
			l.leave(1)
			time.Sleep(20 * time.Millisecond)
		}
		time.Sleep(20 * time.Millisecond)
		l.Received(ack(1, 2), time.Now())
		l.pass(data(1), l.patience(timeout)-100*time.Millisecond, false, "a segment that one from 20 ms later has overtaken")
		l.Received(ack(1, 3), time.Now())
		l.pass(data(1), 0, false, "a segment that one from 40 ms later has overtaken")
		l.queue = append(l.queue[len(l.queue)-1:], l.queue[:len(l.queue)-1]...)
		l.leave(1) // it goes again
		l.Received(ack(1, 4), time.Now())
		l.pass(data(1), 0, true, "another copy, while the first one is still held back")
		again := time.Now()
		time.Sleep(time.Until(l.segments[1].held))
		l.Received(ack(1, 1<<20), time.Now()) // nobody knows it
		l.Received(allBefore(1), time.Now())
		l.pass(data(1), l.patience(timeout)-time.Since(again), false, "the copy that was held back, after the other one has left")
		l.leave(1) // 5
		l.Received(ack(1, 5), time.Now())
		l.pass(data(1), 0, false, "a copy that one from much later has overtaken")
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

// If a segment has left twice, nobody knows which one was confirmed. So that says nothing about the path, nor about others.
func TestConfirmationOfCopies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLine(t)
		l.send(0, 3) // 0, 1 and 2 leave together
		time.Sleep(100 * time.Millisecond)
		l.Received(ack(1, 0), time.Now())
		path := l.path
		l.pass(data(2), 0, false, "a copy while nothing waits")
		l.leave(1)
		l.Taken(full)
		l.pass(data(3), 0, false, "a new segment")
		time.Sleep(50 * time.Millisecond)
		l.Received(ack(1, 2), time.Now())
		if l.path != path {
			t.Errorf("the path takes %v after the confirmation of a copy, and %v before", l.path, path)
		}
		l.pass(data(1), l.patience(timeout)-150*time.Millisecond, false, "a segment that only a copy has overtaken")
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
