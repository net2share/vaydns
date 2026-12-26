package main

import (
	"bufio"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// With this environment variable, the test program is the server.
const runServer = "VAYDNS_TEST_RUN_SERVER"

func TestMain(m *testing.M) {
	if os.Getenv(runServer) != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

func TestStart(t *testing.T) {
	const started = "effective MTU" // logged after all checks
	for _, test := range []struct {
		args     string
		expected string // part of the output
		starts   bool
	}{
		{"", "effective MTU 932", true},
		{"-keepalive 0s", "-keepalive (0s) must be positive", false},
		{"-keepalive -1s", "-keepalive (-1s) must be positive", false},
		{"-keepalive 10s", "-keepalive (10s) must be less than -idle-timeout (10s)", false},
		{"-mtu 4096", "effective MTU 3785", true},
		{"-mtu 4097", "effective MTU 3785", true},
		{"-mtu 4097", "-mtu 4097 is more than the 4096 bytes that clients accept", true},
		{"-mtu 729 -record-type a", "-mtu must be at least 730 with -record-type a, but is 729", false},
		{"-mtu 730 -record-type a", "effective MTU 80", true},
		{"-mtu 449 -record-type aaaa", "-mtu must be at least 450 with -record-type aaaa", false},
		{"-mtu 450 -record-type aaaa", started, true},
		{"-mtu 376", "-mtu must be at least 377 with -record-type txt", false},
		{"-mtu 377", started, true},
		{"-mtu 100 -record-type cname", started, true}, // only the domain matters
		{"-record-type srv -domain aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.com", "the domain is too long for -record-type srv: it can have at most 118 characters", false},
		{"-record-type cname -domain " + strings.Repeat("abcdefg.", 14) + "abcdef", started, true}, // 118 characters
		{"-record-type cname -domain " + strings.Repeat("abcdefg.", 14) + "abcdefg", "too long", false},
		{"-mtu 382 -record-type caa", "-mtu must be at least 383 with -record-type caa", false},
		{"-mtu -1000000000 -record-type null", "-mtu must be at least 376 with -record-type null", false},
		{"-dnstt-compat", started, true},
		// The defaults with -dnstt-compat are 10s and 2m.
		{"-dnstt-compat -keepalive 10s", started, true},
		{"-dnstt-compat -keepalive 2m", "-keepalive (2m0s) must be less than -idle-timeout (2m0s)", false},
		{"-dnstt-compat -idle-timeout 10s", "-keepalive (10s) must be less than -idle-timeout (10s)", false},
	} {
		t.Run(test.args, func(t *testing.T) {
			args := append([]string{"-udp", "127.0.0.1:0", "-domain", "t.example.com",
				"-privkey", strings.Repeat("01", 32), "-upstream", "127.0.0.1:9"}, strings.Fields(test.args)...)
			cmd := exec.Command(os.Args[0], args...)
			cmd.Env = append(os.Environ(), runServer+"=1")
			stderr, err := cmd.StderrPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer cmd.Wait()
			defer cmd.Process.Kill()
			timer := time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() })
			defer timer.Stop()

			var output string
			for lines := bufio.NewScanner(stderr); !strings.Contains(output, started) && lines.Scan(); {
				output += lines.Text() + "\n"
			}
			if !strings.Contains(output, test.expected) || strings.Contains(output, started) != test.starts {
				t.Errorf("expected %q, got:\n%s", test.expected, output)
			}
		})
	}
}
