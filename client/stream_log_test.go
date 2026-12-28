package client

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/net2share/vaydns/internal/smux"
	log "github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/xtaci/kcp-go/v5"

	"github.com/net2share/vaydns/turbotunnel"
)

// A line for every connection through the tunnel is only for debugging.
func TestStreamReadyLevel(t *testing.T) {
	logger := log.StandardLogger()
	hooks := logger.ReplaceHooks(log.LevelHooks{})
	level, out := logger.GetLevel(), logger.Out
	t.Cleanup(func() {
		logger.ReplaceHooks(hooks)
		log.SetLevel(level)
		log.SetOutput(out)
	})
	log.SetLevel(log.DebugLevel)
	log.SetOutput(io.Discard)
	recorded := test.NewGlobal()

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	sess, err := smux.Client(a, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	server, err := smux.Server(b, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		if stream, err := server.AcceptStream(); err == nil {
			stream.Close()
		}
	}()

	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	app, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	app.Close()
	local, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	conn, err := kcp.NewConn2(turbotunnel.DummyAddr{}, nil, 0, 0, turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0, 0, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	l := &link{settings: &Tunnel{OpenStreamTimeout: time.Minute}, session: &session{Session: sess, conn: conn, live: newLiveness()}}
	f := &forwarder{link: l, log: logrusLogger, room: make(chan struct{}, 1)}
	f.room <- struct{}{}
	f.handle(t.Context(), local, false)

	var levels []log.Level
	for _, entry := range recorded.AllEntries() {
		if strings.HasSuffix(entry.Message, " ready") {
			levels = append(levels, entry.Level)
		}
	}
	if len(levels) != 1 || levels[0] != log.DebugLevel {
		t.Errorf("logged at %v, expected debug", levels)
	}
}
