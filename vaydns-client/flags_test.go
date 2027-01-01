package main

import (
	"strings"
	"testing"
)

// The tunnel gets what the flags say. None of these is a default.
func TestFlagsArePassedOn(t *testing.T) {
	flags := strings.Fields(`-record-type=cname -clientid-size=3 -max-qname-len=150 -max-num-labels=2 -rps=50 -rps-per-resolver=40
		-idle-timeout=21s -keepalive=3s -open-stream-timeout=4s -max-streams=5
		-reconnect-min=2s -reconnect-max=40s -session-check-interval=600ms
		-queue-size=600 -kcp-window-size=70 -queue-overflow=block
		-udp-workers=7 -udp-timeout=800ms -udp-queries-per-socket=3 -udp-accept-errors=true`)
	for _, others := range [][]string{nil, {"-udp", "127.0.0.2:9", "-tcp", "127.0.0.3:9"}} { // several resolvers get the same
		output, _ := runUntil(t, listening, append(others, flags...)...)
		settings := settingsOf(t, output)
		for _, flag := range flags {
			name, value, _ := strings.Cut(flag, "=")
			if got := settings[name]; got != value {
				t.Errorf("%s, others %q: the tunnel has %q", flag, others, got)
			}
		}
	}
}
