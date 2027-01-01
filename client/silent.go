package client

import (
	"fmt"
	"time"
)

// SilentError is the error of OnState while the server does not answer anything, because the network or the resolver has probably
// failed. The session still waits, and so do all open streams: they go on if an answer comes before Until.
//
// errors.As also finds the *ConnectError in Err. So look for a *SilentError first, or a session that still waits looks like a
// failed attempt to connect.
type SilentError struct {
	Since time.Time // when the last answer came
	Until time.Time // when the session ends if none comes, or a moment later

	// Err is what an attempt to connect would say, a *ConnectError. It has the answers of the resolver without anything from the
	// server that have come in the last seconds. It matches os.ErrDeadlineExceeded.
	Err error
}

func (e *SilentError) Error() string {
	return fmt.Sprintf("no answer since %s, waiting until %s: %v", e.Since.Format(time.TimeOnly), e.Until.Format(time.TimeOnly), e.Err)
}

func (e *SilentError) Unwrap() error { return e.Err }

// silentError returns the error for the silence of a session.
func (t *Tunnel) silentError(path *pathStats, live *liveness) *SilentError {
	silent := live.unanswered()
	now := time.Now()
	err := newConnectError(path, live, timeoutError(fmt.Sprintf("no answer for %v", silent.Round(time.Second))), &t.TunnelServer)
	err.Acknowledged, err.Answers = false, 0 // that was before
	return &SilentError{Since: now.Add(-silent), Until: now.Add(live.waitsFor()), Err: err}
}
