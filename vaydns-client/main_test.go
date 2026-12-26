package main

import (
	"bufio"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/net2share/vaydns/dns"
)

// With this environment variable, the test program is the client.
const runClient = "VAYDNS_TEST_RUN_CLIENT"

func TestMain(m *testing.M) {
	if os.Getenv(runClient) != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

// startClient starts the client with a UDP resolver and args, and returns its log.
func startClient(t *testing.T, resolver string, args ...string) *bufio.Scanner {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"-udp", resolver, "-domain", "t.example.com",
		"-pubkey", strings.Repeat("01", 32), "-listen", "127.0.0.1:0"}, args...)...)
	cmd.Env = append(os.Environ(), runClient+"=1")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	timer := time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() })
	t.Cleanup(func() {
		timer.Stop()
		cmd.Process.Kill()
		cmd.Wait()
	})
	return bufio.NewScanner(stderr)
}

func TestStart(t *testing.T) {
	const starts = "effective MTU" // logged after all checks
	for _, test := range []struct {
		args     string
		expected string // part of the output
	}{
		{"", "effective MTU 50"},
		{"-clientid-size 2", "effective MTU 52"},
		{"", "clientid-size=4 compat=false"},
		{"-keepalive 10s", "-keepalive (10s) must be less than -idle-timeout (10s)"},
		{"-keepalive -1s", "-keepalive (-1s) must not be negative"},
		{"-keepalive 0", starts}, // the default
		{"-dnstt-compat", "effective MTU 133"},
		{"-dnstt-compat -max-qname-len 101", "effective MTU 40"},
		{"-dnstt-compat -record-type a", "-dnstt-compat forces record-type to txt"},
		// The defaults with -dnstt-compat are 10s and 2m.
		{"-dnstt-compat -keepalive 10s", starts},
		{"-dnstt-compat -keepalive 2m", "-keepalive (2m0s) must be less than -idle-timeout (2m0s)"},
		{"-dnstt-compat -idle-timeout 10s", "-keepalive (10s) must be less than -idle-timeout (10s)"},
		{"-utls 0*Firefox", "parsing -utls: all weights are zero"},
		{"-udp-queries-per-socket 0", "-udp-queries-per-socket (0) must be at least 1, or -1"},
		{"-udp-queries-per-socket -2", "-udp-queries-per-socket (-2) must be at least 1, or -1"},
		{"-udp-queries-per-socket -1", starts},
		{"-udp-queries-per-socket 10", starts},
		{"-udp-shared-socket -udp-queries-per-socket 10", "-udp-queries-per-socket has no effect"},
		{"-udp-shared-socket -udp-queries-per-socket -1", "-udp-queries-per-socket has no effect"},
	} {
		t.Run(test.args, func(t *testing.T) {
			var output strings.Builder
			for lines := startClient(t, "127.0.0.1:9", strings.Fields(test.args)...); lines.Scan(); {
				output.WriteString(lines.Text() + "\n")
				if strings.Contains(lines.Text(), test.expected) {
					return
				}
				if strings.Contains(lines.Text(), starts) {
					break
				}
			}
			t.Errorf("expected %q, got:\n%s", test.expected, output.String())
		})
	}
}

// dnstt knows only TXT, so -dnstt-compat must win over -record-type.
func TestDnsttCompatRecordType(t *testing.T) {
	resolver, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	startClient(t, resolver.LocalAddr().String(), "-dnstt-compat", "-record-type", "a")
	var buf [4096]byte
	resolver.SetReadDeadline(time.Now().Add(20 * time.Second))
	n, _, err := resolver.ReadFrom(buf[:])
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

// Without a TLS fingerprint, DoH uses the proxy from the environment. The log says so,
// but does not show the password.
func TestDoHProxy(t *testing.T) {
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	t.Setenv("HTTPS_PROXY", "http://user:secret@"+proxy.Addr().String())
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	expected := "DoH goes through the proxy http://" + proxy.Addr().String()
	lines := startClient(t, "", "-doh", "https://resolver.example/dns-query", "-utls", "none", "-log-level", "debug")
	for lines.Scan() {
		if strings.Contains(lines.Text(), "secret") {
			t.Errorf("the log shows the password: %s", lines.Text())
		}
		if strings.Contains(lines.Text(), expected) {
			return
		}
	}
	t.Errorf("the log does not say %q", expected)
}

// When no TLS handshake succeeds, the client tries another fingerprint from the list.
func TestAnotherFingerprint(t *testing.T) {
	resolver, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	go func() {
		for {
			conn, err := resolver.Accept()
			if err != nil {
				return
			}
			conn.Read(make([]byte, 1))
			conn.Close()
		}
	}()
	lines := startClient(t, "127.0.0.1:9", "-udp", "", "-dot", resolver.Addr().String(), "-utls", "Chrome_120,Firefox_120")
	for lines.Scan() {
		if strings.Contains(lines.Text(), "trying the TLS fingerprint") {
			return
		}
	}
	t.Error("the client has not tried another one")
}

// By default every query has a source port of its own.
func TestQueriesPerSocket(t *testing.T) {
	for args, ports := range map[string]int{"": 3, "-udp-queries-per-socket 100": 1, "-udp-queries-per-socket -1": 1} {
		t.Run(args, func(t *testing.T) {
			resolver, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer resolver.Close()
			startClient(t, resolver.LocalAddr().String(), append([]string{"-udp-workers", "1"}, strings.Fields(args)...)...)
			resolver.SetReadDeadline(time.Now().Add(20 * time.Second))
			seen := map[string]bool{}
			for range 3 {
				var buf [4096]byte
				_, addr, err := resolver.ReadFrom(buf[:])
				if err != nil {
					t.Fatal(err)
				}
				seen[addr.String()] = true
			}
			if len(seen) != ports {
				t.Errorf("three queries came from %d ports, expected %d", len(seen), ports)
			}
		})
	}
}
