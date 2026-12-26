package main

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
)

// A line for every connection through the tunnel is only for debugging. Those
// for sessions stay.
func TestReadyLevels(t *testing.T) {
	logger := log.StandardLogger()
	hooks := logger.ReplaceHooks(log.LevelHooks{})
	level, out := logger.GetLevel(), logger.Out
	t.Cleanup(func() {
		logger.ReplaceHooks(hooks)
		log.SetLevel(level)
		log.SetOutput(out)
	})
	log.SetOutput(io.Discard)
	recorded := test.NewGlobal()

	sessions := newSessionTable(10 * time.Second)
	srv := startServer(t, 10*time.Second, sessions, func(*net.TCPConn) {})
	log.SetLevel(log.DebugLevel) // startServer logs errors only
	open(t, fastSession(t, newClientConn(t, srv, "log")))

	levels := func(prefix string) (levels []log.Level) {
		for _, entry := range recorded.AllEntries() {
			if strings.HasPrefix(entry.Message, prefix) && strings.HasSuffix(entry.Message, " ready") {
				levels = append(levels, entry.Level)
			}
		}
		return levels
	}
	waitFor(t, "the stream", func() bool { return len(levels("stream ")) > 0 })
	if got := levels("stream "); len(got) != 1 || got[0] != log.DebugLevel {
		t.Errorf("stream logged at %v, expected debug", got)
	}
	if got := levels("session "); len(got) != 1 || got[0] != log.InfoLevel {
		t.Errorf("session logged at %v, expected info", got)
	}
}
