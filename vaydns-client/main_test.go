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
