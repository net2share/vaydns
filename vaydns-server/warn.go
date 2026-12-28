package main

import (
	"cmp"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/net2share/vaydns/internal/survive"
)

// warnInterval limits the warnings that whoever sends packets to the server can
// cause, and those that would come with every packet.
const warnInterval = 10 * time.Second

// limitedWarning is one kind of such warnings.
type limitedWarning struct {
	interval time.Duration // 0 means warnInterval
	mu       sync.Mutex
	last     time.Time
}

// log logs a message with logf, but not more often than w.interval. The other
// messages are logged at debug level.
func (w *limitedWarning) log(logf func(string, ...interface{}), format string, args ...interface{}) {
	if w.ok() {
		logf(format, args...)
	} else {
		log.Debugf(format, args...)
	}
}

// ok returns whether to log a message now.
func (w *limitedWarning) ok() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if time.Since(w.last) < cmp.Or(w.interval, warnInterval) {
		return false
	}
	w.last = time.Now()
	return true
}

var panicWarning limitedWarning

// logPanic is for a panic that a query has caused. The tests replace it.
var logPanic = func(v any) {
	if panicWarning.ok() { // the stack takes much longer than a query
		log.Errorf("mistake in the program, please report it; a query was dropped: %s%s", survive.Reason(v), survive.Stack())
	}
}

// For responses that could not be sent.
var responseWarning, temporaryResponseWarning limitedWarning
