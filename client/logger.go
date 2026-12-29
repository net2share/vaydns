package client

import (
	"context"
	"fmt"
	"log/slog"
	"runtime"
	"slices"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/net2share/vaydns/internal/survive"
)

// logger is where a tunnel logs to: Tunnel.Logger for Connect, Dial and Serve, and also for
// ListenAndServe if it is set. Everything else uses the standard logger of logrus.
type logger interface {
	Debugf(format string, args ...any)
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
	Errorf(format string, args ...any)
}

// logrusLogger is the logger of the package-level functions of logrus.
var logrusLogger logger = log.StandardLogger()

// slogLogger logs to an slog.Logger. The levels are those that the comment of Tunnel.Logger
// promises, so an error that the tunnel gets over by itself is only a warning.
type slogLogger struct {
	logger *slog.Logger // nil means slog.Default(), also when that changes
	tunnel string
}

func (l slogLogger) Debugf(format string, args ...any) { l.log(slog.LevelDebug, format, args) }
func (l slogLogger) Infof(format string, args ...any)  { l.log(slog.LevelInfo, format, args) }
func (l slogLogger) Warnf(format string, args ...any)  { l.log(slog.LevelWarn, format, args) }
func (l slogLogger) Errorf(format string, args ...any) { l.log(slog.LevelWarn, format, args) }

func (l slogLogger) log(level slog.Level, format string, args []any) {
	logger, ctx := l.logger, context.Background()
	if logger == nil {
		logger = slog.Default()
	}
	if !logger.Enabled(ctx, level) {
		return
	}
	var caller [1]uintptr
	runtime.Callers(3, caller[:]) // of Debugf and the others, for HandlerOptions.AddSource
	record := slog.NewRecord(time.Now(), level, fmt.Sprintf(format, args...), caller[0])
	record.AddAttrs(slog.String("tunnel", l.tunnel))
	logger.Handler().Handle(ctx, record)
}

// connectionLogf returns the function for errors of single local connections, such as a
// download that the user has cancelled. In logrus, they have always been warnings.
func connectionLogf(l logger) func(format string, args ...any) {
	if _, ok := l.(slogLogger); ok {
		return l.Debugf
	}
	return l.Warnf
}

// logPanic logs that a function of the program, or another part, has panicked with v.
func logPanic(l logger, name string, v any, stack string) {
	const format = "panic in %s: %v\n%s"
	if l, ok := l.(slogLogger); ok {
		l.log(slog.LevelError, format, []any{name, v, stack})
		return
	}
	l.Errorf(format, name, v, stack)
}

var answerPanics rarely

// logAnswerPanic is for a panic that an answer has caused. The tests replace it.
var logAnswerPanic = func(l logger, v any) {
	if answerPanics.ok() { // the stack takes much longer than an answer
		logPanic(l, "the handling of an answer, which was dropped; please report it", survive.Reason(v), survive.Stack())
	}
}

// logger returns where to log what belongs to the tunnel.
func (t *Tunnel) logger() logger {
	if t.log == nil {
		return logrusLogger
	}
	return t.log
}

// listenLogger returns the logger for ListenAndServe, which has always logged to logrus.
func (t *Tunnel) listenLogger() logger {
	if t.Logger == nil {
		return logrusLogger
	}
	return t.slogLogger()
}

// kindLimit is like rarely, for lines of several kinds: a new kind is logged soon, but
// the number of lines does not grow with the number of kinds. See maxWarnKinds.
type kindLimit struct {
	mu    sync.Mutex
	since time.Time
	kinds []int // logged since then
}

// ok returns whether to log a line of this kind at the time now.
func (l *kindLimit) ok(kind int, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.since) >= errorLogInterval {
		l.since, l.kinds = now, l.kinds[:0]
	}
	if len(l.kinds) >= maxWarnKinds || slices.Contains(l.kinds, kind) {
		return false
	}
	l.kinds = append(l.kinds, kind)
	return true
}

// rarely is for what would be logged again and again.
type rarely struct {
	mu   sync.Mutex
	last time.Time
}

// ok returns whether to log it now, which is so every 10 seconds.
func (r *rarely) ok() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Since(r.last) < networkErrorWarnInterval {
		return false
	}
	r.last = time.Now()
	return true
}
