package main

import (
	"cmp"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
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
	w.mu.Lock()
	defer w.mu.Unlock()
	if time.Since(w.last) < cmp.Or(w.interval, warnInterval) {
		log.Debugf(format, args...)
		return
	}
	logf(format, args...)
	w.last = time.Now()
}

// For responses that could not be sent.
var responseWarning, temporaryResponseWarning limitedWarning
