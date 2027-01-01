package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/settingstest"
	"github.com/net2share/vaydns/turbotunnel"
)

// withSettings gives a tunnel that a test has put together the settings that every way to
// connect needs.
func withSettings(tunnel *Tunnel) *Tunnel {
	tunnel.Resolver.ResolverType, tunnel.Resolver.ResolverAddr = ResolverTypeUDP, settingstest.Addr
	tunnel.TunnelServer.Addr = dns.Name{[]byte("t"), []byte("example"), []byte("com")}
	tunnel.TunnelServer.PubKey = settingstest.PubKey
	return tunnel
}

// set sets the field of the tunnel, its Resolver or its TunnelServer with this name.
func set(t *testing.T, tunnel *Tunnel, name string, value any) {
	t.Helper()
	if name == "Resolver.RPS" { // TunnelServer has one, too
		tunnel.Resolver.RPS = value.(float64)
		return
	}
	if name == "Addr" {
		domain, err := dns.ParseName(value.(string))
		if err != nil {
			t.Fatal(err)
		}
		value = domain
	}
	for _, s := range []any{&tunnel.TunnelServer, &tunnel.Resolver, tunnel} {
		if field := reflect.ValueOf(s).Elem().FieldByName(name); field.IsValid() {
			field.Set(reflect.ValueOf(value).Convert(field.Type()))
			return
		}
	}
	t.Fatalf("no field %s", name)
}

// stepOf has the number of the Initiate* step that refuses a setting.
var stepOf = map[string]int{
	"ResolverType": 1, "ResolverAddr": 1, "Fingerprints": 1, "UDPQueriesPerSocket": 1, "QueueOverflowMode": 1,
	"Addr": 2, "RecordType": 2,
	"MTU": 3, "ClientIDSize": 3, "MaxQnameLen": 3,
	"PubKey": 4, "HandshakeTimeout": 4,
	"KeepAlive": 5, "IdleTimeout": 5, "MaxSessionBuffer": 5, "MaxStreamBuffer": 5,
}

// ListenAndServe refuses what cannot work before it opens a socket or a port, and each step
// what it uses itself. Everything else is accepted.
func TestSettings(t *testing.T) {
	for _, test := range settingstest.Settings {
		t.Run(fmt.Sprint(test.Fields), func(t *testing.T) {
			var sockets atomic.Int32
			tunnel := withSettings(new(Tunnel))
			tunnel.Resolver.UDPSharedSocket = true // opened at once
			tunnel.Resolver.DialerControl = func(string, string, syscall.RawConn) error {
				sockets.Add(1)
				return nil
			}
			refusedBy := 0 // which step
			for name, value := range test.Fields {
				set(t, tunnel, name, value)
				if test.Err != "" && test.Scope == settingstest.Everywhere {
					refusedBy = max(refusedBy, stepOf[name])
				}
			}
			defer tunnel.Close()
			mustRefuse := func(what string, call func() error) {
				t.Helper()
				before := sockets.Load()
				if err := mustReturn(t, call); err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(test.Err)) {
					t.Fatalf("%s: got error %v, expected %q", what, err, test.Err)
				}
				if n := sockets.Load() - before; n != 0 {
					t.Errorf("%s: %d sockets", what, n)
				}
			}
			for i, step := range []func() error{
				tunnel.InitiateResolverConnection,
				func() error { return tunnel.InitiateDNSPacketConn(tunnel.TunnelServer.Addr) },
				func() error { return tunnel.InitiateKCPConn(tunnel.TunnelServer.MTU) },
				tunnel.InitiateNoiseChannel,
				tunnel.InitiateSmuxSession,
			} {
				if i+1 == refusedBy {
					mustRefuse(fmt.Sprintf("step %d", i+1), step)
					break
				}
				if i < 3 { // the others need a server
					if err := step(); err != nil {
						t.Fatalf("step %d: %v", i+1, err)
					}
				}
			}
			tunnel.Close()
			if test.Err == "" || test.Scope == settingstest.ProgramOnly {
				logs(t, tunnel, "") // it listens
				return
			}
			mustRefuse("ListenAndServe", func() error { return tunnel.ListenAndServe("127.0.0.1:0") })
		})
	}
}

// Programs test a resolver with the first step alone, without a tunnel server.
func TestResolverWithoutTunnelServer(t *testing.T) {
	addr, _ := helloServer(t)
	for _, resolver := range []Resolver{
		{ResolverType: ResolverTypeUDP, ResolverAddr: settingstest.Addr},
		{ResolverType: ResolverTypeTCP, ResolverAddr: addr},
		{ResolverType: ResolverTypeDOH, ResolverAddr: "https://" + addr},
		{ResolverType: ResolverTypeDOT, ResolverAddr: addr},
	} {
		tunnel, err := NewTunnel(resolver, TunnelServer{})
		if err != nil {
			t.Fatal(err)
		}
		err = tunnel.InitiateResolverConnection()
		if resolver.ResolverType == ResolverTypeDOT { // it connects, and does not trust the certificate
			if handshake := new(handshakeError); !errors.As(err, &handshake) {
				t.Errorf("%s: %v", resolver.ResolverType, err)
			}
		} else if err != nil {
			t.Errorf("%s: %v", resolver.ResolverType, err)
		}
		tunnel.Close()
	}
}

// Several calls on one tunnel may run at the same time.
func TestSettingsParallel(t *testing.T) {
	addr, _ := helloServer(t)
	for _, resolverType := range []ResolverType{ResolverTypeUDP, ResolverTypeDOT} {
		for range 10 {
			tunnel := withSettings(new(Tunnel))
			tunnel.Resolver.ResolverType, tunnel.Resolver.ResolverAddr = resolverType, addr
			listening := make(chan struct{}, 100)
			hooks := log.StandardLogger().ReplaceHooks(log.LevelHooks{})
			log.AddHook(hookFunc(func(message string) {
				if strings.Contains(message, "listening on") {
					listening <- struct{}{}
				}
			}))
			done := make(chan error, 10)
			var steps sync.WaitGroup
			for range 3 {
				go func() { done <- tunnel.ListenAndServe("127.0.0.1:0") }()
				steps.Go(func() {
					err := tunnel.InitiateResolverConnection()
					if err == nil {
						tunnel.InitiateDNSPacketConn(tunnel.TunnelServer.Addr)
						tunnel.InitiateKCPConn(0)
					}
				})
			}
			for range 3 {
				mustWait(t, listening)
			}
			tunnel.Close()
			for range 3 {
				mustEndWith(t, done, net.ErrClosed)
			}
			steps.Wait()
			tunnel.Close() // what the steps have opened after the first one
			nothingLeft(t) // it would write into the log of the next tests
			log.StandardLogger().ReplaceHooks(hooks)
		}
	}
}

func TestSettingsEmptyArguments(t *testing.T) {
	tunnel := withSettings(new(Tunnel))
	defer tunnel.Close()
	if err := mustReturn(t, func() error { return tunnel.ListenAndServe("") }); err == nil || !strings.Contains(err.Error(), "listen address") {
		t.Errorf("without a listen address: %v", err)
	}
	if err := tunnel.InitiateResolverConnection(); err != nil {
		t.Fatal(err)
	}
	if err := tunnel.InitiateDNSPacketConn(nil); err == nil || !strings.Contains(err.Error(), "domain") {
		t.Errorf("without a domain: %v", err)
	}
	for _, domain := range []string{"", "t.example.com ", "https://t.example.com"} {
		if _, err := NewTunnelServer(domain, settingstest.PubKey); err == nil {
			t.Errorf("no error for the domain %q", domain)
		}
	}
}

// All fields count as they are when the tunnel connects, not when it was made.
func TestSettingsAfterNewTunnel(t *testing.T) {
	server, err := NewTunnelServer("t.example.com", settingstest.PubKey)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := NewResolver(ResolverTypeUDP, settingstest.Addr)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		change func(*TunnelServer)
		wire   turbotunnel.WireConfig
		mtu    int
	}{
		{func(*TunnelServer) {}, turbotunnel.WireConfig{ClientIDSize: 4}, 48},
		{func(ts *TunnelServer) { ts.ClientIDSize = 2 }, turbotunnel.WireConfig{ClientIDSize: 2}, 50},
		{func(ts *TunnelServer) { ts.DnsttCompat = true }, turbotunnel.WireConfig{ClientIDSize: 8, Compat: true}, 133},
	} {
		tunnel, err := NewTunnel(resolver, server)
		if err != nil {
			t.Fatal(err)
		}
		test.change(&tunnel.TunnelServer)
		if err := tunnel.InitiateResolverConnection(); err != nil {
			t.Fatal(err)
		}
		if err := tunnel.InitiateDNSPacketConn(server.Addr); err != nil {
			t.Fatal(err)
		}
		if err := tunnel.InitiateKCPConn(0); err != nil {
			t.Fatal(err)
		}
		if wire := tunnel.dnsPacketConn.wireConfig; wire != test.wire || tunnel.TunnelServer.MTU != test.mtu {
			t.Errorf("%+v with MTU %d, expected %+v with %d", wire, tunnel.TunnelServer.MTU, test.wire, test.mtu)
		}
		tunnel.Close()
	}
}

// Negative numbers that have always been taken as the default, or as no limit, still are.
func TestSettingsNegative(t *testing.T) {
	settings := func(change func(*Tunnel)) string {
		t.Helper()
		tunnel := withSettings(new(Tunnel))
		change(tunnel)
		hook := logtest.NewGlobal()
		logs(t, tunnel, "")
		for _, entry := range hook.AllEntries() {
			if strings.HasPrefix(entry.Message, "settings: ") {
				return entry.Message
			}
		}
		t.Fatal("no settings in the log")
		return ""
	}
	expected := settings(func(*Tunnel) {})
	for name, change := range map[string]func(*Tunnel){
		"UDPWorkers":        func(t *Tunnel) { t.Resolver.UDPWorkers = -1 },
		"UDPTimeout":        func(t *Tunnel) { t.Resolver.UDPTimeout = -1 },
		"MTU":               func(t *Tunnel) { t.TunnelServer.MTU = -1 },
		"ClientIDSize":      func(t *Tunnel) { t.TunnelServer.ClientIDSize = -1 },
		"MaxQnameLen":       func(t *Tunnel) { t.TunnelServer.MaxQnameLen = -1 },
		"MaxNumLabels":      func(t *Tunnel) { t.TunnelServer.MaxNumLabels = -1 },
		"RPS":               func(t *Tunnel) { t.TunnelServer.RPS = -1 },
		"Resolver.RPS":      func(t *Tunnel) { t.Resolver.RPS = -1 },
		"RPS NaN":           func(t *Tunnel) { t.TunnelServer.RPS = math.NaN() },
		"MaxStreams":        func(t *Tunnel) { t.MaxStreams = -1 },
		"PacketQueueSize":   func(t *Tunnel) { t.PacketQueueSize = -1 },
		"KCPWindowSize":     func(t *Tunnel) { t.KCPWindowSize = -1 },
		"ReconnectMinDelay": func(t *Tunnel) { t.ReconnectMinDelay = -1 },
		"ReconnectMaxDelay": func(t *Tunnel) { t.ReconnectMaxDelay = -1 },
	} {
		if got := settings(change); got != expected {
			t.Errorf("%s:\n%s, expected\n%s", name, got, expected)
		}
	}
}

// The longest pause is at least the shortest, also when only that is set, and again when a
// closed tunnel gets another one.
func TestSettingsReconnectMaxDelay(t *testing.T) {
	tunnel := withSettings(new(Tunnel))
	for _, test := range []struct{ minDelay, maxDelay, expected time.Duration }{
		{0, 0, DefaultReconnectMaxDelay},
		{time.Minute, 0, time.Minute},
		{2 * time.Minute, 0, 2 * time.Minute},
		{time.Second, 0, DefaultReconnectMaxDelay},
		{3 * time.Second, time.Second, 3 * time.Second},
		{time.Second, 5 * time.Second, 5 * time.Second},
	} {
		tunnel.ReconnectMinDelay = test.minDelay
		if test.maxDelay > 0 {
			tunnel.ReconnectMaxDelay = test.maxDelay
		}
		if !logs(t, tunnel, "ReconnectMaxDelay="+test.expected.String()+" ") {
			t.Errorf("%+v: got another one", test)
		}
	}
}

// The defaults of the two times follow DnsttCompat, also when a closed tunnel starts again.
func TestSettingsAfterDnsttCompat(t *testing.T) {
	tunnel := withSettings(new(Tunnel))
	for _, test := range []struct {
		compat                 bool
		idleTimeout, keepAlive time.Duration
	}{
		{false, DefaultIdleTimeout, DefaultKeepAlive},
		{true, DnsttIdleTimeout, DnsttKeepAlive},
		{false, DefaultIdleTimeout, DefaultKeepAlive},
	} {
		tunnel.TunnelServer.DnsttCompat = test.compat
		if !logs(t, tunnel, fmt.Sprintf(" IdleTimeout=%v KeepAlive=%v ", test.idleTimeout, test.keepAlive)) {
			t.Errorf("%+v: others in the log", test)
		}
		if got := tunnel.smuxConfig().KeepAliveInterval; got != test.keepAlive {
			t.Errorf("%+v: a keepalive every %v", test, got)
		}
		if got := tunnel.maxSilence(); got != test.idleTimeout*3/2 {
			t.Errorf("%+v: ends after %v", test, got)
		}
	}
}

// Nothing overflows with a very long time, which would end the session at once.
func TestSettingsLongIdleTimeout(t *testing.T) {
	for _, idleTimeout := range []time.Duration{time.Hour, 1000000 * time.Hour, math.MaxInt64} {
		tunnel := &Tunnel{IdleTimeout: idleTimeout}
		l := newLiveness()
		l.wait.Store(1)
		if left, reason := l.left(tunnel.maxSilence(), 0); left < time.Hour {
			t.Errorf("%v: %v left (%s)", idleTimeout, left, reason)
		}
	}
}

// The pauses double up to the longest one, both before a new transport and before a new
// session.
func TestReconnectDelays(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	for failure, control := range map[string]func(string, string, syscall.RawConn) error{
		"transport rebuild failed": func(string, string, syscall.RawConn) error { return syscall.ECONNREFUSED },
		"session creation failed":  nil,
	} {
		for _, test := range []struct {
			minDelay, maxDelay time.Duration
			expected           string
		}{
			{8 * time.Millisecond, 20 * time.Millisecond, "8ms 16ms 20ms 20ms 20ms"},
			{15 * time.Millisecond, 5 * time.Millisecond, "15ms 15ms 15ms 15ms 15ms"},
		} {
			tunnel := sharedSocketTunnel(t, silent.LocalAddr(), control)
			tunnel.HandshakeTimeout = 5 * time.Millisecond
			tunnel.ReconnectMinDelay, tunnel.ReconnectMaxDelay = test.minDelay, test.maxDelay
			var delays []string
			hooks := log.StandardLogger().ReplaceHooks(log.LevelHooks{})
			log.AddHook(hookFunc(func(message string) {
				if _, delay, ok := strings.Cut(message, "retrying in at most "); ok && strings.Contains(message, failure) {
					if delays = append(delays, delay); len(delays) == 5 {
						go tunnel.Close()
					}
				}
			}))
			done := make(chan error, 1)
			go func() { done <- tunnel.ListenAndServe("127.0.0.1:0") }()
			mustEndWith(t, done, net.ErrClosed)
			log.StandardLogger().ReplaceHooks(hooks)
			if got := strings.Join(delays[:min(5, len(delays))], " "); got != test.expected {
				t.Errorf("%s, %v to %v: pauses %s, expected %s", failure, test.minDelay, test.maxDelay, got, test.expected)
			}
		}
	}
}

// The mode for full queues can be written in any case, as in the program.
func TestSettingsQueueOverflowMode(t *testing.T) {
	for text, expected := range map[turbotunnel.QueueOverflowMode]turbotunnel.QueueOverflowMode{
		"": turbotunnel.QueueOverflowDrop, "Drop ": turbotunnel.QueueOverflowDrop, "Block": turbotunnel.QueueOverflowBlock,
	} {
		if mode := (&Tunnel{QueueOverflowMode: text}).effectiveQueueOverflowMode(); mode != expected {
			t.Errorf("%q: got %q", text, mode)
		}
	}
}

// If the names have too little room, the error names all settings that are enough alone, or if there
// are none, those that help together.
func TestTooLittleRoom(t *testing.T) {
	const (
		domain  = "using a shorter domain"
		length  = "increasing MaxQnameLen (currently %d)"
		labels  = "increasing MaxNumLabels (currently %d)"
		size    = "decreasing ClientIDSize (currently %d)"
		message = "MTU %d is too small (minimum 25); try "
	)
	for _, test := range []struct {
		characters int // of the domain
		server     TunnelServer
		expected   string
	}{
		{55, TunnelServer{}, fmt.Sprintf(message+domain+" or "+length, 24, 101)},
		{55, TunnelServer{ClientIDSize: 2}, fmt.Sprintf(message+domain+" or "+length, 24, 101)},
		{55, TunnelServer{ClientIDSize: 4}, fmt.Sprintf(message+domain+" or "+length, 22, 101)}, // with 2, it is 24
		{53, TunnelServer{ClientIDSize: 4}, fmt.Sprintf(message+domain+" or "+length+" or "+size, 23, 101, 4)},
		{215, TunnelServer{MaxQnameLen: 253}, fmt.Sprintf(message+domain, 19)}, // also with the largest value
		{206, TunnelServer{}, fmt.Sprintf(message+domain+" or "+length, -3, 101)},
		{55, TunnelServer{MaxNumLabels: 1}, fmt.Sprintf(message+domain+" or "+length, 24, 101)}, // one label is enough for that
		{15, TunnelServer{MaxQnameLen: 61}, fmt.Sprintf(message+domain+" or "+length, 24, 61)},
		{230, TunnelServer{MaxQnameLen: 253}, fmt.Sprintf(message+domain, 10)},
		{230, TunnelServer{MaxQnameLen: 300}, fmt.Sprintf(message+domain, 10)}, // like 253
		{70, TunnelServer{DnsttCompat: true, MaxQnameLen: 101, ClientIDSize: 4}, fmt.Sprintf(message+domain+" or "+length, 5, 101)},
		{13, TunnelServer{ClientIDSize: 20, MaxNumLabels: 1}, fmt.Sprintf(message+labels+" or "+size, 18, 1, 20)},
		{13, TunnelServer{ClientIDSize: 40}, fmt.Sprintf(message+length+" or "+size, 12, 101, 40)}, // no domain is short enough
	} {
		var name dns.Name
		for left := test.characters; left > 0; left -= 1 + len(name[len(name)-1]) {
			name = append(name, bytes.Repeat([]byte("a"), min(left, 50)))
		}
		if n := len(name.String()); n != test.characters {
			t.Fatalf("%d characters instead of %d", n, test.characters)
		}
		test.server.Addr = name
		if _, err := (&Tunnel{TunnelServer: test.server}).mtu(name, 0); err == nil || err.Error() != test.expected {
			t.Errorf("%d characters, %+v:\n%v, expected\n%s", test.characters, test.server, err, test.expected)
		}
	}
}

// The MTU is an upper limit in every way to connect. The one that InitiateKCPConn has put
// into the field is not.
func TestSettingsMTU(t *testing.T) {
	tunnel := withSettings(new(Tunnel))
	tunnel.Resolver.UDPSharedSocket = true
	defer tunnel.Close()
	if err := tunnel.InitiateResolverConnection(); err != nil {
		t.Fatal(err)
	}
	if err := tunnel.InitiateDNSPacketConn(tunnel.TunnelServer.Addr); err != nil {
		t.Fatal(err)
	}
	const fits, fitsLonger = 48, 141 // with MaxQnameLen 253
	for _, test := range []struct {
		field, argument int // -1: leave the field as it is
		maxQnameLen     int
		expected        int
	}{
		{0, 0, 0, fits},
		{-1, 0, 253, fitsLonger}, // not the 48 from before
		{-1, 1000, 0, fits},
		{-1, 30, 0, 30},
		{-1, 0, 0, fits}, // the argument was for one call
		{40, 0, 0, 40},
		{-1, 30, 0, 30},
		{-1, 45, 0, 40},
		{100, 0, 0, fits},
		{-1, 0, 253, 100}, // still the limit
	} {
		if test.field >= 0 {
			tunnel.TunnelServer.MTU = test.field
		}
		tunnel.TunnelServer.MaxQnameLen = test.maxQnameLen
		if err := tunnel.InitiateKCPConn(test.argument); err != nil {
			t.Fatal(err)
		}
		if got := tunnel.TunnelServer.MTU; got != test.expected {
			t.Errorf("%+v: got %d", test, got)
		}
		if _, err := tunnel.kcpConn.Write(make([]byte, 1000)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tunnel.InitiateKCPConn(20); err == nil || !strings.Contains(err.Error(), "MTU (20)") {
		t.Errorf("got %v", err)
	}
	// What fits depends on the domain that the queries have.
	tunnel.TunnelServer.MTU, tunnel.TunnelServer.MaxQnameLen = 0, 0
	if err := tunnel.InitiateDNSPacketConn(append(dns.Name{[]byte("longer")}, tunnel.TunnelServer.Addr...)); err != nil {
		t.Fatal(err)
	}
	if err := tunnel.InitiateKCPConn(0); err != nil || tunnel.TunnelServer.MTU != 43 {
		t.Errorf("with a longer domain: MTU %d, %v", tunnel.TunnelServer.MTU, err)
	}

	for mtu, expected := range map[int]string{0: "effective MTU 48", 30: "effective MTU 30", 1000: "effective MTU 48"} {
		tunnel := withSettings(new(Tunnel))
		tunnel.TunnelServer.MTU = mtu
		if !logs(t, tunnel, expected) {
			t.Errorf("ListenAndServe with MTU %d: no %q", mtu, expected)
		}
	}
}

// logs reports whether ListenAndServe logs text before it listens.
func logs(t *testing.T, tunnel *Tunnel, text string) bool {
	t.Helper()
	hook := logtest.NewGlobal()
	listening := logged("listening on")
	done := make(chan error, 1)
	go func() { done <- tunnel.ListenAndServe("127.0.0.1:0") }()
	mustWait(t, listening)
	tunnel.Close()
	mustEndWith(t, done, net.ErrClosed)
	return logLines(hook, text) == 1
}

func TestSettingsReconnectWarning(t *testing.T) {
	for maxDelay, expected := range map[time.Duration]bool{0: false, 2 * time.Minute: false, time.Second: true} {
		tunnel := withSettings(new(Tunnel))
		tunnel.ReconnectMinDelay, tunnel.ReconnectMaxDelay = time.Minute, maxDelay
		if warned := logs(t, tunnel, "is less than ReconnectMinDelay (1m0s); using 1m0s for both"); warned != expected {
			t.Errorf("maximum %v: warned: %v", maxDelay, warned)
		}
	}
}

// Settings without effect are logged once, however often the tunnel connects.
func TestSettingsWarnings(t *testing.T) {
	for _, test := range []struct {
		fields   map[string]any
		warnings []string
	}{
		{map[string]any{}, nil},
		{map[string]any{"DnsttCompat": true, "RecordType": "TXT", "RPS": 5.0}, nil},
		{map[string]any{"DnsttCompat": true, "RecordType": "cname"}, []string{"ignoring RecordType cname"}},
		{map[string]any{"DnsttCompat": true, "RecordType": "cnmae"}, []string{"ignoring RecordType cnmae"}},
		{map[string]any{"RPS": 4.5}, []string{"RPS (4.5) is very low"}},
		{map[string]any{"Resolver.RPS": 4.5}, []string{"Resolver.RPS (4.5) is very low"}},
		{map[string]any{"KCPWindowSize": 512}, nil},
		{map[string]any{"KCPWindowSize": 513, "QueueOverflowMode": "block"}, nil}, // the packets wait
		{map[string]any{"KCPWindowSize": 513}, []string{"KCPWindowSize (513) is more than PacketQueueSize (512)"}},
		{map[string]any{"PacketQueueSize": 131072}, []string{"a KCP window of 65536 packets is more than KCP can use; using 65535"}},
		{map[string]any{"ReconnectMinDelay": 3 * time.Second, "ReconnectMaxDelay": time.Second}, nil}, // no effect on the steps
		{map[string]any{"UDPSharedSocket": true}, nil},
		{map[string]any{"UDPSharedSocket": true, "UDPQueriesPerSocket": 1}, nil},
		{map[string]any{"UDPSharedSocket": true, "UDPQueriesPerSocket": DefaultUDPQueriesPerSocket}, nil}, // as the flag passes it
		{map[string]any{"UDPSharedSocket": true, "UDPQueriesPerSocket": 10}, []string{"UDPQueriesPerSocket has no effect"}},
		{map[string]any{"UDPSharedSocket": true, "UDPQueriesPerSocket": -1}, []string{"UDPQueriesPerSocket has no effect"}},
		{map[string]any{"UDPSharedSocket": true, "UDPAcceptErrors": true}, []string{"UDPAcceptErrors has no effect"}},
		{map[string]any{"UDPAcceptErrors": true}, []string{"UDPAcceptErrors turns the filter"}},
	} {
		tunnel := withSettings(new(Tunnel))
		for name, value := range test.fields {
			set(t, tunnel, name, value)
		}
		hook := logtest.NewGlobal()
		for range 2 {
			if err := tunnel.InitiateResolverConnection(); err != nil {
				t.Fatal(err)
			}
		}
		tunnel.Close()
		if entries := hook.AllEntries(); len(entries) != len(test.warnings) {
			t.Errorf("%v: %d messages, expected %d", test.fields, len(entries), len(test.warnings))
		}
		for _, text := range test.warnings {
			if n := logLines(hook, text); n != 1 {
				t.Errorf("%v: %d messages with %q", test.fields, n, text)
			}
		}
	}
}

// dnstt knows only TXT.
func TestSettingsDnsttRecordType(t *testing.T) {
	resolver := newTestResolver(t, nil)
	tunnel := withSettings(new(Tunnel))
	tunnel.Resolver.ResolverAddr = resolver.LocalAddr().String()
	tunnel.TunnelServer.DnsttCompat, tunnel.TunnelServer.RecordType = true, "cname"
	defer tunnel.Close()
	if err := tunnel.InitiateResolverConnection(); err != nil {
		t.Fatal(err)
	}
	if err := tunnel.InitiateDNSPacketConn(tunnel.TunnelServer.Addr); err != nil {
		t.Fatal(err)
	}
	resolver.SetReadDeadline(time.Now().Add(20 * time.Second))
	buf := make([]byte, 4096)
	n, _, err := resolver.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	query, err := dns.MessageFromWireFormat(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if got := query.Question[0].Type; got != dns.RRTypeTXT {
		t.Errorf("the client asks for type %d", got)
	}
}

// A program can check what a user has typed, and cannot change our list.
func TestFingerprintNamesUsable(t *testing.T) {
	names := FingerprintNames()
	if names[0] != "none" || !slices.Contains(names, "Chrome_133") {
		t.Errorf("got %v", names)
	}
	for _, name := range names {
		if _, err := newFingerprintList(name); err != nil {
			t.Error(err)
		}
		if known := UTLSLookup(name) != nil; known != (name != "none") {
			t.Errorf("UTLSLookup(%q): known: %v", name, known)
		}
	}
	list := UTLSClientHelloIDMap()
	list[0].Label, list[0].ID = "changed", nil
	if UTLSLookup("random") == nil {
		t.Error("the internal list has changed")
	}
}

// A hello as a server sees it. The TLS of Go sends the same one each time.
func describeHello(hello *tls.ClientHelloInfo) string {
	return fmt.Sprint(hello.CipherSuites, hello.Extensions, hello.SupportedCurves, hello.SignatureSchemes, hello.SupportedVersions, hello.SupportedProtos)
}

// helloServer starts a server and returns the TLS hellos that it gets. The clients do not
// trust its certificate, so there is one hello for each connection, whatever the fingerprint.
func helloServer(t *testing.T) (addr string, hellos <-chan *tls.ClientHelloInfo) {
	t.Helper()
	ch := make(chan *tls.ClientHelloInfo, 1000)
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.Config.ErrorLog = stdlog.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		ch <- hello
		return nil, nil
	}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String(), ch
}

func nextHello(t *testing.T, hellos <-chan *tls.ClientHelloInfo) *tls.ClientHelloInfo {
	t.Helper()
	select {
	case hello := <-hellos:
		return hello
	case <-time.After(20 * time.Second):
		t.Fatal("no TLS hello")
		return nil
	}
}

// What a DoT or DoH resolver sees for every way to say which TLS fingerprint is to be used,
// and whether DoH goes through the proxy.
func TestFingerprintSettings(t *testing.T) {
	sample := func(spec string) *utls.ClientHelloID {
		id, err := SampleUTLSDistribution(spec)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	goHello := map[ResolverType]string{}
	for resolverType, tr := range map[ResolverType]*http.Transport{
		ResolverTypeDOT: {DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialTLS(ctx, directDial, network, addr) // no ALPN
		}},
		ResolverTypeDOH: {ForceAttemptHTTP2: true},
	} {
		addr, hellos := helloServer(t)
		if _, err := tr.RoundTrip(must(http.NewRequest("GET", "https://"+addr, nil))); err == nil {
			t.Fatal("no error")
		}
		goHello[resolverType] = describeHello(nextHello(t, hellos))
	}

	// A proxy that counts connections and passes them on.
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	var proxied atomic.Int32
	go http.Serve(proxy, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied.Add(1)
		http.Error(w, "", http.StatusBadGateway)
	}))
	defer func(saved http.RoundTripper) { http.DefaultTransport = saved }(http.DefaultTransport)

	const goTLS, firefox, browser, own = "Go", "Firefox", "one of the default list", "that of the RoundTripper"
	for _, test := range []struct {
		name         string
		fingerprints string
		id           *utls.ClientHelloID
		expected     string
	}{
		{"nothing", "", nil, browser},
		{"none", "none", nil, goTLS},
		{"weighted none", "3*none,0*Chrome", nil, goTLS},
		{"none instead of the old field", "none", &utls.HelloFirefox_120, goTLS},
		{"a name", "firefox_120", nil, firefox},
		{"a name instead of the old field", "Firefox_120", &utls.HelloGolang, firefox},
		{"old: a name", "", &utls.HelloFirefox_120, firefox},
		{"old: HelloGolang", "", &utls.HelloGolang, goTLS},
		{"old: a copy of HelloGolang", "", func() *utls.ClientHelloID { id := utls.HelloGolang; return &id }(), goTLS},
		{"old: SampleUTLSDistribution none", "", sample("none"), goTLS},
		{"old: SampleUTLSDistribution", "", sample("Firefox_120"), firefox},
		{"old: UTLSLookup none", "", UTLSLookup("none"), browser}, // nil, as if not set
		{"old: UTLSLookup unknown", "", UTLSLookup("Chorme"), browser},
		{"old: UTLSLookup", "", UTLSLookup("Firefox_120"), firefox},
		{"RoundTripper", "Firefox", &utls.HelloFirefox_120, own}, // for DoH
	} {
		for _, resolverType := range []ResolverType{ResolverTypeDOT, ResolverTypeDOH} {
			t.Run(string(resolverType)+" "+test.name, func(t *testing.T) {
				tunnel := withSettings(new(Tunnel))
				defer tunnel.Close()
				tunnel.Resolver = Resolver{ResolverType: resolverType, Fingerprints: test.fingerprints, UTLSClientHelloID: test.id}
				if test.expected == own {
					if resolverType == ResolverTypeDOT {
						t.Skip("only for DoH")
					}
					tunnel.Resolver.RoundTripper = &http.Transport{ForceAttemptHTTP2: true}
				}
				connect := func() <-chan *tls.ClientHelloInfo {
					t.Helper()
					addr, hellos := helloServer(t)
					tunnel.Resolver.ResolverAddr = addr
					if resolverType == ResolverTypeDOH {
						tunnel.Resolver.ResolverAddr = "https://" + addr + "/dns-query"
					}
					err := tunnel.InitiateResolverConnection() // over DoT, this fails after the hello
					if resolverType == ResolverTypeDOH {
						if err != nil {
							t.Fatal(err)
						}
						tunnel.resolverConn.WriteTo([]byte("query"), turbotunnel.DummyAddr{})
					}
					return hellos
				}
				http.DefaultTransport = &http.Transport{ForceAttemptHTTP2: true}
				hello := nextHello(t, connect())
				isGoTLS := describeHello(hello) == goHello[resolverType]
				if isGoTLS != (test.expected == goTLS || test.expected == own) || isFirefox(hello) != (test.expected == firefox) && test.expected != browser {
					t.Errorf("expected %s, got %s", test.expected, describeHello(hello))
				}
				if test.expected == own && tunnel.fingerprints != nil {
					t.Error("a fingerprint is chosen, but not used")
				}
				if f := tunnel.fingerprints[[2]string{tunnel.Resolver.ResolverAddr, DefaultFingerprints}]; test.expected == browser {
					list, err := newFingerprintList(DefaultFingerprints)
					if err != nil {
						t.Fatal(err)
					}
					if f == nil || !slices.EqualFunc(f.list, list.list, func(a, b fingerprint) bool { return a.id == b.id && a.weight == b.weight }) {
						t.Errorf("not the default list: %v", f)
					}
				}
				tunnel.Close()
				if resolverType != ResolverTypeDOH {
					return
				}

				// http.DefaultTransport has the proxy from the environment, but reads
				// it only once, so this is another one.
				http.DefaultTransport = &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: proxy.Addr().String()})}
				before := proxied.Load()
				hellos := connect()
				if test.expected == goTLS {
					eventually(t, "nothing goes through the proxy", func() bool { return proxied.Load() > before })
				} else if nextHello(t, hellos); proxied.Load() != before {
					t.Error("goes through the proxy")
				}
			})
		}
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// Another connection to the same resolver has the same fingerprint. Two tunnels, or another
// resolver, do not share the choice.
func TestFingerprintKept(t *testing.T) {
	options := connectOptions{fingerprints: new(Tunnel).fingerprintList}
	resolver := Resolver{ResolverType: ResolverTypeDOH, ResolverAddr: "https://a.example/", Fingerprints: "Chrome,Firefox"}
	first, _, err := resolver.tlsFingerprint(options)
	if err != nil {
		t.Fatal(err)
	}
	if again, _, _ := resolver.tlsFingerprint(options); again != first {
		t.Error("chosen again")
	}
	if other, _, _ := resolver.tlsFingerprint(connectOptions{fingerprints: new(Tunnel).fingerprintList}); other == first {
		t.Error("two tunnels share it")
	}
	resolver.ResolverAddr = "https://b.example/"
	if other, _, _ := resolver.tlsFingerprint(options); other == first {
		t.Error("the same for another resolver")
	}
	// With several resolvers in one tunnel, each keeps its own.
	resolver.ResolverAddr = "https://a.example/"
	if again, _, _ := resolver.tlsFingerprint(options); again != first {
		t.Error("chosen again after another resolver")
	}
}

// NewUTLSRoundTripper takes the same value for the TLS of Go. It cannot use a configuration
// of uTLS, so with one, uTLS connects, whose hello has other extensions and no ALPN.
func TestRoundTripperGoTLS(t *testing.T) {
	addr, hellos := helloServer(t)
	defer func(saved http.RoundTripper) { http.DefaultTransport = saved }(http.DefaultTransport)
	http.DefaultTransport = &http.Transport{ForceAttemptHTTP2: true}
	req := must(http.NewRequest("GET", "https://"+addr, nil))
	http.DefaultTransport.RoundTrip(req)
	expected := describeHello(nextHello(t, hellos))
	for _, id := range []*utls.ClientHelloID{nil, &utls.HelloGolang} {
		if _, err := NewUTLSRoundTripper(nil, id).RoundTrip(req); err == nil {
			t.Fatal("no error")
		}
		if got := describeHello(nextHello(t, hellos)); got != expected {
			t.Errorf("%v: got %s, expected %s", id, got, expected)
		}
	}
	srv := newDoHServer(t, "HTTP/1.1", slowAnswer)
	resp, err := NewUTLSRoundTripper(&utls.Config{InsecureSkipVerify: true}, &utls.HelloGolang).RoundTrip(must(http.NewRequest("POST", srv.URL, nil)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}
