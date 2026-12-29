package client

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// limitTest calls the methods of a tcpLimit at times of its own.
type limitTest struct {
	*tcpLimit
	t   *testing.T
	now time.Time
}

func newLimitTest(t *testing.T, maxConns int) *limitTest {
	return &limitTest{newTCPLimit(maxConns, true), t, time.Now()}
}

func (l *limitTest) answered(took time.Duration, n int) { l.tcpLimit.answered(l.now, took, n, 0, true) }

// learnRate makes the resolver refuse so many messages that there is a rate of 18 per second.
func learnRate(l *limitTest) {
	l.refusing(20, 20)
	l.refusing(20, 20)
}

func (l *limitTest) after(d time.Duration) { l.now = l.now.Add(d) }

// refuse lets enough new connections in a row end without an answer.
func (l *limitTest) refuse(working int) {
	for range enoughEnds {
		l.connRefused(l.now, l.now, working)
	}
}

// expectConns checks how many connections there may be, and how many of them are for messages.
func (l *limitTest) expectConns(conns, use int) {
	l.t.Helper()
	if n, m, _ := l.useConns(l.now); n != conns || m != use {
		l.t.Fatalf("%d connections, %d of them in use, expected %d and %d", n, m, conns, use)
	}
}

func (l *limitTest) expectWindow(oldest, others int) {
	l.t.Helper()
	a, _ := l.onEach(l.now, true, true)
	if b, _ := l.onEach(l.now, false, true); a != oldest || b != others {
		l.t.Fatalf("%d messages on the oldest connection and %d on others, expected %d and %d", a, b, oldest, others)
	}
}

func (l *limitTest) expectRate(oldest, others float64) {
	l.t.Helper()
	_, a := l.onEach(l.now, true, true)
	if _, b := l.onEach(l.now, false, true); a < oldest*0.99 || a > oldest*1.01 || b < others*0.99 || b > others*1.01 {
		l.t.Fatalf("%.1f per second on the oldest connection and %.1f on others, expected %.1f and %.1f", a, b, oldest, others)
	}
}

// busy is a second of an upload with so many answers and much to do, and all connections open.
func (l *limitTest) busy(answers float64) (conns int, reason string) {
	l.after(time.Second)
	n, _, _ := l.useConns(l.now)
	return l.second(l.now, aSecond{answers: answers, much: true, full: true, waited: true, upload: true, open: n})
}

// refusing is like busy, but the resolver has refused nearly all messages above a limit, and has
// answered at most so many on a connection.
func (l *limitTest) refusing(answers, most float64) (conns int, reason string) {
	l.after(time.Second)
	n, _, _ := l.useConns(l.now)
	return l.second(l.now, aSecond{answers: answers, much: true, full: true, waited: true, open: n, refused: 0.7, most: most})
}

// Without a reason, there is one connection without a limit.
func TestTCPLimitNormal(t *testing.T) {
	l := newLimitTest(t, maxTCPConns)
	for range 100 {
		l.after(time.Second)
		l.second(l.now, aSecond{answers: 100, open: 1}) // not much to do
		l.answered(50*time.Millisecond, 100)
		l.expectConns(1, 1)
		l.expectWindow(0, 0)
		l.expectRate(0, 0)
		if n := l.most(1); n != 0 {
			t.Fatalf("only %d messages at the same time", n)
		}
	}
	l.busy(100)
	l.after(time.Second)
	l.second(l.now, aSecond{answers: 100, open: 1})
	l.busy(100)
	l.expectConns(1, 1) // only one second in a row
}

// More connections stay only if there are more answers with them, twice.
func TestTCPLimitTrial(t *testing.T) {
	for _, test := range []struct {
		name    string
		upload  bool
		answers []float64 // before: two seconds; then while they are opened, with, without, with them
		uses    []int     // after each of these
	}{
		{"helps", true, []float64{100, 90, 110, 130, 100, 130}, []int{2, 1, 2, 4}},
		{"helps a download", false, []float64{100, 90, 90, 130, 100, 130}, []int{2, 1, 2, 4}},
		{"fewer", false, []float64{100, 90, 89, 0, 0, 0}, []int{1}},
		{"fewer at first", true, []float64{100, 90, 50, 130, 100, 130}, []int{2, 1, 2, 4}},
		{"helps after a second", false, []float64{100, 90, 110, 119, 130, 100, 119, 130}, []int{2, 2, 1, 2, 2, 4}},
		{"no gain", true, []float64{100, 90, 110, 119, 119}, []int{2, 2, 1}},
		{"clearly fewer", false, []float64{100, 90, 110, 89}, []int{2, 1}},
		{"more without them", true, []float64{100, 90, 110, 130, 110}, []int{2, 1, 1}},
		{"only once", true, []float64{100, 90, 110, 130, 100, 119, 119}, []int{2, 1, 2, 2, 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			l := newLimitTest(t, maxTCPConns)
			helps := strings.HasPrefix(test.name, "helps") || test.name == "fewer at first"
			for i, answers := range test.answers {
				l.after(time.Second)
				n, _, _ := l.useConns(l.now)
				conns, reason := l.second(l.now, aSecond{answers: answers, much: true, full: true, waited: true, upload: test.upload, open: n})
				if i < 2 {
					continue
				}
				if i-2 == len(test.uses) {
					break
				}
				if _, use, _ := l.useConns(l.now); use != test.uses[i-2] {
					t.Fatalf("%d connections in use after second %d, expected %d", use, i, test.uses[i-2])
				}
				if last := i == len(test.answers)-1 && helps; (conns == 4) != last || (reason != "") != last {
					t.Errorf("logs %d, %q after second %d", conns, reason, i)
				}
			}
			if helps {
				l.expectConns(4, 4)
				if n := l.most(1); n != noWindow {
					t.Errorf("%d messages at the same time after the trial, expected %d", n, noWindow)
				}
				l.after(usefulTime)
				l.expectConns(1, 1)
				return
			}
			l.expectConns(1, 1)
			// The next trial comes after some seconds, and then after twice the time.
			for _, pause := range []time.Duration{trialFailed, 2 * trialFailed, 4 * trialFailed, trialPause, trialPause} {
				for l.busy(100); l.now.Before(l.hold.until); l.busy(100) {
					l.expectConns(1, 1)
				}
				if pause != l.hold.duration {
					t.Fatalf("a pause of %v, expected %v", l.hold.duration, pause)
				}
				for range 3 {
					l.expectConns(2, 2)
					l.busy(100)
				}
				l.expectConns(1, 1)
			}
		})
	}
}

// A trial begins only when the answers are steady. New connections and the first messages after
// a pause may get more of them for a moment, and a trial would have to beat that. These are
// the answers of Cloudflare to an upload over TLS, and to one with four connections when it
// allows each only a rate.
func TestTCPLimitSteady(t *testing.T) {
	l := newLimitTest(t, maxDoTConns)
	for _, answers := range []float64{259, 128, 88} {
		l.busy(answers)
		l.expectConns(1, 1)
	}
	l.busy(91)
	l.expectConns(2, 2)
	l.busy(150)
	l.busy(190)
	l.busy(95)
	l.busy(190)
	l.expectConns(4, 4)

	l = newLimitTest(t, maxTCPConns)
	learnRate(l)
	for _, answers := range []float64{30, 130} {
		l.refusing(answers, 25)
		l.expectConns(4, 4)
	}
	l.refusing(80, 20)
	l.expectConns(4, 4)
	l.refusing(75, 20)
	l.expectConns(16, 16)
}

// There is no trial if the resolver works on many messages at the same time, or, for a download,
// if more than a few answers are under way.
func TestTCPLimitNoTrial(t *testing.T) {
	for _, test := range []struct {
		upload bool
		limit  float64 // answers per second
	}{{true, 10 * noWindow}, {false, 10 * fewDownloads}} {
		l := newLimitTest(t, maxTCPConns)
		l.answered(100*time.Millisecond, 1)
		s := aSecond{answers: test.limit, much: true, full: true, waited: true, upload: test.upload, open: 1}
		for range 10 {
			l.after(time.Second)
			l.second(l.now, s)
			l.expectConns(1, 1)
		}
		s.answers--
		l.after(time.Second)
		l.second(l.now, s)
		l.expectConns(2, 2)
		// Both have enough to do, but the old one does not get all.
		expected := [2]int{noWindow, maxWindow}
		if test.upload {
			expected = [2]int{2 * noWindow, 2 * noWindow}
		}
		if n := [2]int{l.most(1), l.most(2)}; n != expected {
			t.Errorf("%v messages at the same time in the trial, expected %v", n, expected)
		}
	}
}

// A trial goes on only with all connections, and ends without them after some time.
func TestTCPLimitTrialWithoutResult(t *testing.T) {
	for _, test := range []struct {
		name string
		s    aSecond
	}{{"little to do", aSecond{answers: 1000, open: 2}}, {"not all open", aSecond{answers: 1000, open: 1, much: true, full: true, waited: true}},
		{"little to do for one", aSecond{answers: 100, open: 2, much: true}},
		{"clearly fewer", aSecond{answers: 50, open: 2, much: true}}} {
		t.Run(test.name, func(t *testing.T) {
			l := newLimitTest(t, maxTCPConns)
			l.busy(100)
			l.busy(100)
			l.upload = false
			for start := l.now; l.now.Sub(start) < trialTime-time.Second; {
				l.after(time.Second)
				l.second(l.now, test.s)
				l.expectConns(2, 2)
			}
			l.after(time.Second)
			l.expectConns(1, 1)
			// It says nothing, so there may soon be another one, but later each time.
			for i := range 3 {
				if d := l.hold.until.Sub(l.now); d != trialRetry<<i {
					t.Errorf("the next one after %v", d)
				}
				for l.now.Before(l.hold.until) {
					l.expectConns(1, 1)
					l.busy(100)
				}
				l.expectConns(2, 2)
				l.after(trialTime)
				l.expectConns(1, 1)
			}
		})
	}
}

// If the resolver ends two connections in a row after about as many answers, others get no more
// messages than that.
func TestTCPLimitLife(t *testing.T) {
	for _, test := range []struct {
		answers []int
		life    int
	}{
		{[]int{64}, 0}, {[]int{64, 64}, 64}, {[]int{41, 64}, 64}, {[]int{64, 41}, 64}, {[]int{30, 64}, 0},
		{[]int{30, 64, 50}, 64}, {[]int{200, 64, 200}, 0}, {[]int{minLife, minLife}, minLife},
		{[]int{minLife - 1, minLife - 1}, 0}, {[]int{1, 1}, 0}, {[]int{0, 0}, 0},
		{[]int{maxLife, maxLife}, maxLife}, {[]int{maxLife + 1, maxLife + 1}, 0}, {[]int{64, 5000, 64}, 0},
		{[]int{64, 0, 0, 0, 64}, 64},
	} {
		l := newLimitTest(t, maxTCPConns)
		for _, answers := range test.answers {
			l.ended(l.now, l.now, answers, false)
			l.after(time.Hour)
		}
		l.after(-time.Hour)
		if got := l.lifeOfConns(l.now); got != test.life {
			t.Errorf("%v: life %d, expected %d", test.answers, got, test.life)
		}
		l.expectConns(1, 1) // That is no reason for more, or for a pause.
		l.expectWindow(0, 0)
		if l.now.Before(l.hold.until) {
			t.Errorf("%v: a pause", test.answers)
		}
		l.after(usefulTime)
		if got := l.lifeOfConns(l.now); got != 0 {
			t.Errorf("%v: life %d after some time", test.answers, got)
		}
	}
}

// Connections that were open at the same time may have ended for another reason. Then they have
// had about as many answers because they were opened at about the same time.
func TestTCPLimitLifeOfSeveral(t *testing.T) {
	l := newLimitTest(t, maxTCPConns)
	begun := l.now
	end := func(begun time.Time, answers, life int) {
		t.Helper()
		l.after(100 * time.Millisecond)
		l.ended(l.now, begun, answers, false)
		if n := l.lifeOfConns(l.now); n != life {
			t.Fatalf("a life of %d messages, expected %d", n, life)
		}
	}
	for answers := range 5 {
		end(begun, 60+answers, 0)
	}
	// These are one after the other. The clock of Windows may stand still in between.
	end(l.now, 150, 0) // but this is another number
	end(l.now, 140, 150)
}

// The resolver may as well end connections after a time. With little to do, they have had about as
// many answers then.
func TestTCPLimitLifeInSeconds(t *testing.T) {
	for _, test := range []struct {
		first, second time.Duration
		life          int
	}{{lifeTime, lifeTime, 60}, {lifeTime + 1, time.Second, 0}, {time.Second, lifeTime + 1, 0}, {5 * time.Second, 5 * time.Second, 0}} {
		l := newLimitTest(t, maxTCPConns)
		for _, took := range []time.Duration{test.first, test.second} {
			begun := l.now
			l.after(took)
			l.ended(l.now, begun, 60, false)
		}
		if n := l.lifeOfConns(l.now); n != test.life {
			t.Errorf("%v and %v: a life of %d messages, expected %d", test.first, test.second, n, test.life)
		}
	}
}

// If a connection has had many more answers, there is another reason for the end of others.
func TestTCPLimitLongerLife(t *testing.T) {
	for longest, life := range map[int]int{64: 64, 80: 80, 107: 0, 5000: 0} {
		l := newLimitTest(t, maxTCPConns)
		l.tcpLimit.answered(l.now, time.Second, 1, longest, true)
		l.tcpLimit.answered(l.now, time.Second, 1, 10, true)
		for range 2 {
			l.after(time.Second)
			l.ended(l.now, l.now, 64, false)
		}
		if n := l.lifeOfConns(l.now); n != life {
			t.Errorf("a life of %d messages, expected %d after one of %d", n, life, longest)
		}
	}
}

// A connection that gives no more answers while another one does shows how many messages there
// may be at the same time.
func TestTCPLimitWindow(t *testing.T) {
	for _, test := range []struct {
		answers, underWay, window int
	}{{0, 3, 2}, {minLife - 1, 20, 2}, {minLife, 20, 0}, {0, 2, 0}, {50, 1, 0}} {
		l := newLimitTest(t, maxTCPConns)
		conns, reason := l.stopped(l.now, test.answers, test.underWay, false)
		learned := test.window > 0
		if window, _ := l.onEach(l.now, false, true); window != test.window {
			t.Errorf("%+v: a window of %d messages", test, window)
		}
		if (conns == 4) != learned || strings.Contains(reason, "more than 2 queries") != learned {
			t.Errorf("%+v: logs %d, %q", test, conns, reason)
		}
		if learned { // One connection with a small window would be too slow.
			l.expectConns(4, 4)
		} else {
			l.expectConns(1, 1)
		}
	}

	// After more answers, there may be another reason, but not for two in a short time.
	for _, test := range []struct {
		answers, window int
		after           time.Duration
	}{{minLife, 2, time.Minute - 1}, {maxLife, 2, time.Second}, {minLife, 0, time.Minute}, {maxLife + 1, 0, time.Second}} {
		l := newLimitTest(t, maxTCPConns)
		l.stopped(l.now, test.answers, 3, false)
		l.after(test.after)
		l.stopped(l.now, test.answers, 3, false)
		if window, _ := l.onEach(l.now, false, true); window != test.window {
			t.Errorf("%+v: a window of %d messages", test, window)
		}
	}

	// In a trial, the second connection is the reason.
	l := newLimitTest(t, maxTCPConns)
	l.busy(100)
	l.busy(100)
	for range enoughEnds {
		l.expectConns(2, 2)
		l.stopped(l.now, 100, 20, false)
		l.expectWindow(0, 0)
	}
	l.expectConns(1, 1)

	// The oldest one tries many after some time, because the window may be wrong. If that has
	// failed, this says nothing about two.
	l = newLimitTest(t, maxTCPConns)
	l.stopped(l.now, 10, 3, false)
	for i, wait := range []time.Duration{5, 10, 20, 40, 80, 160, 300, 300} {
		start := l.now
		if l.after(l.tryWindow.Sub(l.now)); l.now.Sub(start) != wait*time.Second {
			t.Errorf("the next try after %v, expected %v", l.now.Sub(start), wait*time.Second)
		}
		l.expectWindow(noWindow, 2)
		if window, _ := l.onEach(l.now, true, false); window != 2 {
			t.Errorf("a try of %d messages on the only connection", window)
		}
		if i%2 == 0 {
			l.ended(l.now, l.now, 100, true)
			continue
		}
		l.suspected(l.now, false) // another one
		l.expectWindow(noWindow, 2)
		l.suspected(l.now, true)
		l.expectWindow(2, 2) // so no other one tries it now
		l.stopped(l.now, 100, 2, true)
		l.expectWindow(2, 2)
	}

	// It has stopped with only two.
	l = newLimitTest(t, maxTCPConns)
	l.stopped(l.now, 10, 3, false)
	l.stopped(l.now, 10000, 1, false)
	l.expectWindow(2, 2) // One message cannot have been too many.
	l.stopped(l.now, 10000, 2, false)
	l.expectWindow(1, 1)
	l.stopped(l.now, 10000, 1, false)
	l.expectWindow(1, 1)

	// If many work, there is no window, but a connection with too many may give some answers.
	l.after(windowRetry)
	for range maxLife {
		l.answered(time.Second, 1)
		l.answered(time.Second, 2)
		l.expectWindow(noWindow, 1)
	}
	l.suspected(l.now, true) // so these do not count
	l.after(windowRetry)
	for range maxLife + 1 {
		l.expectWindow(noWindow, 1)
		l.answered(time.Second, 3)
	}
	l.expectConns(1, 1)
	l.expectWindow(0, 0)

	// Below TLS, nobody on the way can count messages.
	l = &limitTest{newTCPLimit(maxDoTConns, false), t, time.Now()}
	if conns, _ := l.stopped(l.now, 0, 20, false); conns != 0 {
		t.Error("a window with TLS")
	}
	l.expectWindow(0, 0)
	l.expectConns(1, 1)
}

// BIND 9.11 mixes up the messages of a connection when there are more than 23 at the same time. When
// this happens twice, there are fewer. That is enough, so there need not be more connections.
func TestTCPLimitMixedUp(t *testing.T) {
	l := newLimitTest(t, maxTCPConns)
	l.mixedUp(l.now, false)
	l.expectWindow(0, 0)
	l.after(time.Minute)
	l.mixedUp(l.now, false)
	l.expectWindow(0, 0)
	l.after(time.Second)
	l.mixedUp(l.now, false)
	l.expectWindow(maxWindow, maxWindow)
	l.expectConns(1, 1)
	l.refuse(1)
	l.expectConns(1, 1)

	// The oldest one tries more after some time, and less often when that fails.
	l.after(windowRetry)
	l.expectWindow(noWindow, maxWindow)
	l.mixedUp(l.now, true)
	l.expectWindow(maxWindow, maxWindow)
	l.after(2*windowRetry - 1)
	l.expectWindow(maxWindow, maxWindow)
	l.after(1)
	l.expectWindow(noWindow, maxWindow)

	// If one stops with fewer, there is another limit.
	l.total = 160
	l.stopped(l.now, 100, 10, false)
	if window, _ := l.onEach(l.now, false, true); window != fewMessages || l.total != 20 {
		t.Errorf("a window of %d, a total of %v", window, l.total)
	}

	// On TLS, it has another reason.
	l = &limitTest{newTCPLimit(maxDoTConns, false), t, time.Now()}
	for range 3 {
		l.mixedUp(l.now, false)
		l.expectWindow(0, 0)
	}
}

// With a window, one second is enough for more connections.
func TestTCPLimitTrialWithWindow(t *testing.T) {
	l := newLimitTest(t, maxTCPConns)
	l.stopped(l.now, 0, 3, false)
	l.busy(40)
	l.expectConns(16, 16)
	if conns, reason := l.busy(160); conns != 16 || !strings.Contains(reason, "more than 2 queries") {
		t.Errorf("logs %d, %q", conns, reason)
	}

	// If the resolver refuses connections, there are as many as work, but at least 4.
	l.after(windowRetry)
	begun := l.now
	l.after(time.Second)
	for range enoughEnds {
		l.expectConns(16, 16)
		l.connRefused(l.now, begun, 9)
	}
	l.expectConns(9, 9)
	l.after(time.Second)
	for range 10 {
		l.connRefused(l.now, begun, 1) // begun before that
	}
	l.expectConns(9, 9)
	l.connRefused(l.now, l.now, 1) // As none has worked since then, one is enough.
	l.expectConns(4, 4)
	l.expectWindow(noWindow, 2)
	l.busy(100)
	l.expectConns(4, 4) // no trial for some time

	// That does not hold up the number of messages.
	l = newLimitTest(t, maxTCPConns)
	l.refuse(1)
	l.stopped(l.now, 0, 3, false)
	l.expectConns(4, 4)
	l.expectWindow(2, 2)
}

// What nothing has confirmed for some time is forgotten. When the oldest connection tries more, and
// that fails, this is a confirmation.
func TestTCPLimitForgets(t *testing.T) {
	for _, test := range []struct {
		name           string
		learn, confirm func(l *limitTest)
	}{
		{"window", func(l *limitTest) { l.stopped(l.now, 0, 3, false) }, func(l *limitTest) { l.stopped(l.now, 0, 20, true) }},
		{"smaller window", func(l *limitTest) { l.stopped(l.now, 0, 3, false) }, func(l *limitTest) { l.stopped(l.now, 0, 2, false) }},
		{"rate", learnRate, learnRate},
	} {
		t.Run(test.name, func(t *testing.T) {
			l := newLimitTest(t, maxTCPConns)
			knows := func() bool { l.useConns(l.now); return l.window > 0 || l.rate > 0 }
			test.learn(l)
			l.after(usefulTime - 1)
			if !knows() {
				t.Error("forgotten too soon")
			}
			l.onEach(l.now, true, true) // tries more
			test.confirm(l)
			l.after(usefulTime - 1)
			if !knows() {
				t.Error("forgotten although it was confirmed")
			}
			l.after(1)
			if knows() {
				t.Error("not forgotten")
			}
			l.expectConns(1, 1)
			l.refusing(20, 20)
			l.expectRate(0, 0) // A single second is not enough again.
		})
	}

	l := newLimitTest(t, maxTCPConns)
	l.stopped(l.now, 0, 3, false)
	for start := l.now; l.now.Sub(start) < 3*time.Hour; {
		l.after(l.tryWindow.Sub(l.now))
		l.expectConns(4, 4)
		l.expectWindow(noWindow, 2)
		l.ended(l.now, l.now, 100, true)
	}

	// It was wrong, so one connection is enough at once.
	l.after(l.tryWindow.Sub(l.now))
	for range maxLife + 1 {
		l.expectConns(4, 4)
		l.answered(time.Second, noWindow)
	}
	l.expectConns(1, 1)
	l.expectWindow(0, 0)
}

// If the resolver refuses a connection that is to replace another, there are none for some time,
// and each connection is used until it ends.
func TestTCPLimitRefusedNext(t *testing.T) {
	l := newLimitTest(t, maxTCPConns)
	l.life, l.lifeUntil = 64, l.now.Add(time.Hour)
	expect := func(life int) {
		t.Helper()
		if n := l.lifeOfConns(l.now); n != life {
			t.Fatalf("a life of %d messages, expected %d", n, life)
		}
	}
	expect(64)
	for i := range 4 {
		l.nextRefused(l.now)
		expect(0)
		l.after(nextRetry<<i - 1)
		expect(0)
		l.after(1)
		expect(64)
	}
}

// Reset makes a tunnel forget what it has learned about its resolvers, but not how many
// connections it has opened. What an old connection teaches after that does not count.
func TestForgetTCPLimits(t *testing.T) {
	r := Resolver{ResolverType: ResolverTypeTCP, ResolverAddr: "192.0.2.1:53"}
	original := new(Tunnel)
	tunnel := &Tunnel{original: original}
	l := &limitTest{tunnel.tcpLimit(r), t, time.Now()}
	learn := func() {
		l.stopped(l.now, 0, 3, false)
		learnRate(l)
		l.ended(l.now, l.now, 64, false)
		l.ended(l.now, l.now, 64, false)
		l.nextRefused(l.now)
		l.pause(l.now, trialPause)
	}
	learn()
	opened := 0
	for l.mayOpen(l.now, asAnother) {
		opened++
	}

	tunnel.forgetTCPLimits()
	next := &limitTest{tunnel.tcpLimit(r), t, l.now}
	if next.tcpLimit == l.tcpLimit || next.tcpLimit != original.tcpLimit(r) {
		t.Fatal("not a new limit for all copies of the tunnel")
	}
	learn() // over the old connection
	next.expectConns(1, 1)
	next.expectWindow(0, 0)
	next.expectRate(0, 0)
	if next.life != 0 || next.lastEnd != 0 || next.before != 0 || !next.hold.until.IsZero() || !next.noNext.until.IsZero() {
		t.Errorf("it still knows something: %+v", next.tcpLimit)
	}
	if opened == 0 || next.mayOpen(next.now, asAnother) {
		t.Errorf("%d connections before, and more at once", opened)
	}
	if other := tunnel.tcpLimit(Resolver{ResolverType: ResolverTypeDOT, ResolverAddr: r.ResolverAddr}); other.maxConns != maxDoTConns || next.maxConns != maxTCPConns {
		t.Error("a wrong maximum")
	}
}

// Without a session, the attempt that follows Reset forgets the limits, but no other one.
func TestAttemptForgetsTCPLimits(t *testing.T) {
	r := Resolver{ResolverType: ResolverTypeTCP, ResolverAddr: "192.0.2.1:53"}
	tunnel := &Tunnel{Resolver: Resolver{Open: func(context.Context) (net.PacketConn, error) { return nil, errors.New("no network") }}}
	l := newLink(tunnel)
	tunnel.link, l.running = l, true
	defer tunnel.Close()
	for i, reset := range []bool{false, true, false} {
		before := tunnel.tcpLimit(r)
		if reset {
			tunnel.Reset()
		}
		if _, _, _, err := l.tryConnect(newAttempt()); err == nil {
			t.Fatal("no error without a network")
		}
		if forgotten := tunnel.tcpLimit(r) != before; forgotten != reset {
			t.Errorf("attempt %d: Reset %v, forgotten %v", i, reset, forgotten)
		}
	}
}

// The answers have to grow by at least half as much as the connections.
func TestTCPLimitKnownGain(t *testing.T) {
	for _, test := range []struct {
		most    int
		answers float64
		conns   int
	}{{maxTCPConns, 249, 4}, {maxTCPConns, 251, 16}, {maxDoTConns, 149, 4}, {maxDoTConns, 151, 8}} {
		l := newLimitTest(t, test.most)
		l.stopped(l.now, 0, 3, false)
		l.busy(100)
		l.busy(test.answers)
		for range 2 {
			l.expectConns(test.most, test.most)
			l.busy(test.answers)
		}
		l.busy(test.answers)
		l.expectConns(test.conns, test.conns)
	}

	// If the window becomes smaller in the meantime, that is less for each.
	l := newLimitTest(t, maxTCPConns)
	l.stopped(l.now, 0, 3, false)
	l.busy(100)
	l.stopped(l.now, 10, 2, false)
	l.expectWindow(1, 1)
	l.busy(126)
	l.busy(126)
	l.expectConns(16, 16)
	if l.before != 0 {
		t.Error("the trial goes on")
	}

	// If they are not all open after some time, those that are have to be enough.
	for answers, conns := range map[float64]int{174: 4, 176: 10} {
		l := newLimitTest(t, maxTCPConns)
		l.stopped(l.now, 0, 3, false)
		l.busy(100)
		for start := l.now; l.before > 0; {
			l.after(time.Second)
			l.second(l.now, aSecond{answers: answers, much: true, full: true, waited: true, open: 10})
			if d := l.now.Sub(start); d < trialTime/2 && l.conns != maxTCPConns || d > trialTime/2+3*time.Second {
				t.Fatalf("%d connections after %v", l.conns, d)
			}
		}
		l.expectConns(conns, conns)
	}

	// If the resolver goes on refusing messages, and there are hardly more answers, the trial
	// ends before all are open.
	l = newLimitTest(t, maxTCPConns)
	learnRate(l)
	l.expectConns(4, 4)
	l.refusing(100, 25)
	l.refusing(100, 25)
	l.expectConns(maxTCPConns, maxTCPConns)
	l.after(time.Second)
	l.second(l.now, aSecond{answers: 100, much: true, full: true, waited: true, open: 4, refused: 0.7, most: 20})
	l.expectConns(maxTCPConns, maxTCPConns) // None of the new ones is open yet.
	for range 3 {
		l.expectConns(maxTCPConns, maxTCPConns)
		l.after(time.Second)
		l.second(l.now, aSecond{answers: 119, much: true, full: true, waited: true, open: 7, refused: 0.7, most: 20})
	}
	l.expectConns(4, 4)
}

// If the limit may be for the client, or the resolver refuses connections, the next trial comes
// only after some minutes, even if the last one was without a result.
func TestTCPLimitLongPause(t *testing.T) {
	for name, fail := range map[string]func(l *limitTest){
		"refused": func(l *limitTest) { l.refuse(1) },
		"ended": func(l *limitTest) {
			for range enoughEnds {
				l.ended(l.now, l.now, 100, false)
			}
		},
		"rate": func(l *limitTest) {
			l.before = 0
			learnRate(l)
			l.refusing(100, 25)
			l.refusing(100, 25)
			for l.before > 0 {
				l.refusing(100, 25)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLimitTest(t, maxTCPConns)
			for i := range 3 {
				l.busy(100)
				l.busy(100)
				l.expectConns(2, 2)
				if i < 2 {
					l.after(trialTime)
					l.expectConns(1, 1)
					l.after(l.hold.until.Sub(l.now))
				}
			}
			fail(l)
			if d := l.hold.until.Sub(l.now); d != trialPause {
				t.Errorf("a pause of %v", d)
			}
		})
	}
}

// If a connection ends in a trial, the other one is the reason, and not the messages.
func TestTCPLimitEndInTrial(t *testing.T) {
	l := newLimitTest(t, maxTCPConns)
	l.busy(100)
	l.busy(100)
	for range enoughEnds {
		l.expectConns(2, 2)
		l.ended(l.now, l.now, 100, false)
	}
	l.expectConns(1, 1)
	if !l.now.Before(l.hold.until) {
		t.Error("no pause")
	}
	l.ended(l.now, l.now, 100, false)
	if n := l.lifeOfConns(l.now); n != 0 {
		t.Errorf("a life of %d messages", n)
	}
}

// OpenDNS ends connections at any time, however many there are. So a few ends say nothing about the
// number, unless none that was opened since the last one has worked.
func TestTCPLimitEndsByChance(t *testing.T) {
	withWindow := func(l *limitTest) {
		l.stopped(l.now, 0, 3, false)
		l.busy(40)
		l.busy(160)
	}
	trial := func(l *limitTest) {
		l.busy(100)
		l.busy(100)
	}
	for _, test := range []struct {
		name        string
		begin       func(l *limitTest)
		end         func(l *limitTest)
		conns, less int
	}{
		{"new ones, with a window", withWindow, func(l *limitTest) { l.connRefused(l.now, l.now, 6) }, 16, 6},
		{"new ones in a trial", trial, func(l *limitTest) { l.connRefused(l.now, l.now, 1) }, 2, 1},
		{"old ones in a trial", trial, func(l *limitTest) { l.ended(l.now, l.now, 100, false) }, 2, 1},
		{"silent ones in a trial", trial, func(l *limitTest) { l.stopped(l.now, 100, 1, false) }, 2, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			l := newLimitTest(t, maxTCPConns)
			test.begin(l)
			for range 5 {
				var begun time.Time
				for range enoughEnds - 1 {
					l.after(time.Millisecond)
					begun = l.now
					l.after(time.Millisecond)
					test.end(l)
				}
				l.accepted(begun) // from before the last end
				if l.refusals != enoughEnds-1 {
					t.Errorf("%d ends", l.refusals)
				}
				l.after(time.Millisecond)
				l.accepted(l.now)
				l.expectConns(test.conns, test.conns)
			}
			for range enoughEnds {
				l.expectConns(test.conns, test.conns)
				test.end(l)
			}
			l.expectConns(test.less, test.less)
		})
	}
}

func TestTCPLimitRefusedConnection(t *testing.T) {
	l := newLimitTest(t, maxTCPConns)
	l.busy(100)
	l.busy(100)
	l.expectConns(2, 2)
	l.refuse(1)
	l.expectConns(1, 1)
	for range int(trialPause/time.Second) - 1 {
		l.busy(100)
		l.expectConns(1, 1)
	}
}

// The rate is what the resolver has answered on a connection.
func TestTCPLimitRate(t *testing.T) {
	l := newLimitTest(t, 1)
	l.refusing(33, 33)
	l.expectRate(0, 0) // A single second may have another reason.
	l.busy(33)
	l.refusing(33, 33)
	l.expectRate(0, 0)
	l.refusing(33, 33)
	if _, rate := l.onEach(l.now, false, true); rate < 29.6 || rate > 29.8 {
		t.Errorf("%.1f messages per second", rate)
	}
	l.refusing(20, 20)
	l.refusing(20, 20)
	l.refusing(2, 2) // This may be so for all messages.
	l.refusing(2, 2)
	if _, rate := l.onEach(l.now, false, true); rate != 18 {
		t.Errorf("%.1f messages per second, expected 18", rate)
	}

	// When it does not refuse any more, there is no rate after some seconds.
	start := l.now
	for l.rate > 0 {
		l.onEach(l.now, true, true) // is used
		if l.busy(l.rate); l.now.Sub(start) > 10*time.Second {
			t.Fatal("there is still a rate after 10 seconds without refusals")
		}
	}
	l.refusing(20, 20)
	l.expectRate(0, 0)
	l.refusing(20, 20)
	l.expectRate(18, 18)
}

// Some resolvers and networks refuse a part of all messages, or all for some time, however many
// there are. That is no limit, and does not change one that there is as well.
func TestTCPLimitForgedRefusals(t *testing.T) {
	for _, known := range []bool{false, true} {
		for name, refused := range map[string][]float64{"some": {0.05}, "half": {0.5}, "all": {1}, "bursts": {0.7, 1, 0.7, 0, 0}} {
			l := newLimitTest(t, maxTCPConns)
			rate := 0.0
			if known {
				learnRate(l)
				rate = 18
			}
			for i := range 100 {
				share := refused[i%len(refused)]
				l.after(time.Second)
				l.onEach(l.now, true, true)
				l.second(l.now, aSecond{answers: 100 * (1 - share), open: 1, refused: share, most: 20 * (1 - share)})
				if _, got := l.onEach(l.now, false, true); got != rate {
					t.Fatalf("%s: %.1f messages per second after %d seconds, expected %.1f", name, got, i, rate)
				}
			}
		}
	}
}

// The oldest connection tries more, less and less often if that is refused. The others go on.
func TestTCPLimitRateRetry(t *testing.T) {
	l := newLimitTest(t, maxTCPConns)
	learnRate(l)
	l.expectRate(18, 18)
	for _, wait := range []time.Duration{1, 2, 4, 8, 16, 32, 60, 60} {
		start := l.now
		for _, rate := l.onEach(l.now, true, true); rate < 19; _, rate = l.onEach(l.now, true, true) {
			l.after(100 * time.Millisecond)
		}
		if d := l.now.Sub(start).Round(100 * time.Millisecond); d != wait*time.Second {
			t.Fatalf("tried after %v, expected %v", d, wait*time.Second)
		}
		l.expectRate(72, 18)
		l.second(l.now, aSecond{answers: 100, much: true, full: true, waited: true, refused: 0.7, most: 30})
		l.expectRate(18, 18)
		l.second(l.now, aSecond{answers: 100, much: true, full: true, waited: true, refused: 0.7, most: 10}) // still from the try
		l.expectRate(18, 18)
	}

	// There may be a higher limit.
	l.after(maxRateWait)
	l.expectRate(72, 18)
	l.second(l.now, aSecond{answers: 100, much: true, full: true, waited: true, refused: 0.3, most: 50})
	l.expectRate(45, 45)

	// Less than a second says nothing, because the resolver answers some at once.
	l.after(maxRateWait)
	l.expectRate(180, 45)
	l.second(l.now.Add(time.Second/2), aSecond{answers: 100, much: true, full: true, waited: true})
	l.expectRate(180, 45)
	l.busy(100)
	l.expectRate(720, 180)
}

// When it refuses messages, there are more connections, but only 4 if the limit is for the client.
func TestTCPLimitRefusals(t *testing.T) {
	for _, forClient := range []bool{false, true} {
		l := newLimitTest(t, maxTCPConns)
		l.refusing(20, 20)
		l.expectConns(1, 1)
		if conns, reason := l.refusing(20, 20); conns != 4 || !strings.Contains(reason, "about 20 queries per second") {
			t.Errorf("logs %d, %q", conns, reason)
		}
		l.expectConns(4, 4)
		for range 3 { // The connections could take more, so more of them are of no use.
			l.after(time.Second)
			l.second(l.now, aSecond{answers: 70, much: true, open: 4})
			l.expectConns(4, 4)
		}
		l.refusing(80, 20)
		l.expectConns(16, 16)
		expected := 16
		if forClient {
			for range 4 { // They are open after the first one.
				l.expectConns(16, 16)
				l.busy(110)
			}
			expected = 4
		} else {
			l.busy(200)
		}
		l.expectConns(expected, expected)
	}
}

// There are at most 4 new connections in a second and about 30 in a minute.
func TestTCPLimitNewConnections(t *testing.T) {
	l := newLimitTest(t, maxTCPConns)
	start := l.now
	n, second, minute := 0, 0, 0
	for ; l.now.Sub(start) < time.Minute; l.after(10 * time.Millisecond) {
		if l.mayOpen(l.now, asAnother) {
			n++
		}
		switch d := l.now.Sub(start); {
		case d == 0:
			for l.mayOpen(l.now, asAnother) {
				n++
			}
			second = n
		case d == 5*time.Second:
			minute = n
		}
	}
	if second != int(secondBurst) || minute < 3*someConns || n > 32 {
		t.Errorf("%d at once, %d in 5 seconds, %d in a minute", second, minute, n)
	}

	// A connection that has given many answers may be replaced. After a few, it gives back only a part
	// of what it has cost.
	for answers, more := range map[int]int{0: 0, minLife/2 - 1: 0, minLife / 2: 1, minLife: 2, 1000: 2} { // after two of them
		l.after(2 * time.Second) // so there may be some in this second
		l.mayOpen(l.now, asAnother)
		l.perMinute.tokens = keptToCompare
		l.perSecond.tokens = secondBurst
		l.ended(l.now, l.now, answers, false)
		l.stopped(l.now, answers, 1, false)
		n = 0
		for l.mayOpen(l.now, asAnother) {
			n++
		}
		if n != more {
			t.Errorf("%d new connections after two with %d answers, expected %d", n, answers, more)
		}
	}

	// Some are left for the case that no connection gives answers.
	for n = 0; l.mayOpen(l.now, toCompare); n++ {
		l.after(time.Second)
	}
	if n < 4 || n > 6 {
		t.Errorf("%d more to compare", n)
	}

	// Those that replace one at the end of its life do not count for that. There are enough of
	// them for 800 messages per second.
	for life, most := range map[int]int{1: 12, 64: 12, 200: 4} {
		l.life, n = life, 0
		for start := l.now; l.now.Sub(start) < 10*time.Second; l.after(10 * time.Millisecond) {
			if l.mayOpen(l.now, asNext) {
				n++
			}
		}
		if n < 9*most || n > 12*most {
			t.Errorf("%d in 10 seconds for a life of %d, expected about %d per second", n, life, most)
		}
	}
	l.life = 200
	l.nextRefused(l.now)
	l.after(400 * time.Millisecond)
	if l.mayOpen(l.now, asNext) {
		t.Error("a new connection at once after a refused one")
	}
	l.after(200 * time.Millisecond)
	if !l.mayOpen(l.now, asNext) {
		t.Error("no new connection some time after a refused one")
	}
}

// NewTLSPacketConn uses a single connection, whatever happens.
func TestTCPLimitOneConnection(t *testing.T) {
	l := newLimitTest(t, 1)
	for range 5 {
		l.busy(100)
		l.refusing(20, 20)
		if conns, _ := l.stopped(l.now, 0, 3, false); conns != 0 {
			t.Error("logs more connections")
		}
		l.ended(l.now, l.now, 64, false)
		l.ended(l.now, l.now, 64, false)
		if n := l.lifeOfConns(l.now); n != 0 {
			t.Errorf("a life of %d messages", n)
		}
		l.expectConns(1, 1)
		l.expectWindow(0, 0)
	}
	if l.repeats() {
		t.Error("sends messages again")
	}
}

func TestTCPLimitSilence(t *testing.T) {
	l := newLimitTest(t, maxTCPConns)
	expect := func(d time.Duration) {
		t.Helper()
		if got := l.silence(2); got != d {
			t.Errorf("%v, expected %v", got, d)
		}
	}
	l.newPath(100 * time.Millisecond)
	expect(time.Second)
	if d := l.silence(1); d != 1500*time.Millisecond { // The server may hold it back.
		t.Errorf("%v with one message", d)
	}
	l.answered(300*time.Millisecond, 1)
	l.answered(200*time.Millisecond, 1)
	l.answered(500*time.Millisecond, 1)
	expect(1400 * time.Millisecond)
	l.tcpLimit.answered(l.now, time.Millisecond, 1, 0, false) // may be forged
	expect(1400 * time.Millisecond)
	l.answered(0, 1) // The clock of Windows may stand still for 16 ms.
	expect(1002 * time.Millisecond)
	l.newPath(0)
	expect(700 * time.Millisecond)
}

// After a trial, each connection gets as many messages as the resolver may work on, but not many
// more. If that was not the reason for the gain, this must not slow down the tunnel.
func TestTCPLimitMost(t *testing.T) {
	for answers, most := range map[float64]int{500: noWindow, 4000: 500} { // on 4 connections
		l := newLimitTest(t, maxTCPConns)
		l.more(l.now, 4)
		if n := l.most(1); n != noWindow {
			t.Errorf("%d messages at first", n)
		}
		for range 3 {
			l.after(time.Second)
			l.second(l.now, aSecond{answers: answers, much: true, full: true, waited: true, open: 4})
		}
		l.before = 0 // no trial
		if n := l.most(4); n != most {
			t.Errorf("%d messages with %v answers per second, expected %d", n, answers, most)
		}
	}
}

// When the answers do not take longer than the fastest one, the resolver has no limit, and there may
// only be more in one second than in another. This is so when many of them get lost.
func TestTCPLimitNothingWaits(t *testing.T) {
	l := newLimitTest(t, maxTCPConns)
	for i := range 100 {
		l.after(time.Second)
		l.second(l.now, aSecond{answers: 700 + 250*float64(i%2), much: true, full: true, upload: true, open: 1})
		l.expectConns(1, 1)
	}
	for took, waited := range map[time.Duration]bool{100: false, 149: false, 151: true, 50: false} {
		l.newPath(0)
		l.answered(100*time.Millisecond, 1)
		if got := l.tcpLimit.answered(l.now, took*time.Millisecond, 1, 1, true); got != waited {
			t.Errorf("%d ms: waited %v, expected %v", took, got, waited)
		}
	}
}

// The server holds back a single message, so the last answer may have taken much longer than others.
func TestTCPLimitFastestAnswer(t *testing.T) {
	l := newLimitTest(t, maxTCPConns)
	if d := l.fastestAnswer(time.Second); d != time.Second {
		t.Errorf("%v without an answer", d)
	}
	l.answered(80*time.Millisecond, 1)
	l.answered(1080*time.Millisecond, 1)
	if d := l.fastestAnswer(1080 * time.Millisecond); d != 80*time.Millisecond {
		t.Errorf("%v, expected 80 ms", d)
	}
}
