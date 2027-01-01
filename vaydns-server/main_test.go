package main

import (
	"bufio"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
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
	// A panic in the receiving loop has to end the test, not only a query.
	original := logPanic
	logPanic = func(v any) {
		if !panicExpected.Load() {
			panic(v)
		}
		original(v)
	}
	os.Exit(m.Run())
}

// panicExpected is for tests that cause panics.
var panicExpected atomic.Bool

func TestStart(t *testing.T) {
	const started = "effective MTU" // logged after all checks
	const itself = "is an address that the server itself listens on"
	// An address of this machine that is not a loopback one, if it has one.
	own := "127.0.0.1"
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok && !ipNet.IP.IsLoopback() && ipNet.IP.To4() != nil {
			own = ipNet.IP.String()
			break
		}
	}
	// PORT stands for a free port, and OWN for this address.
	for _, test := range []struct {
		args     string
		expected string // part of the output
		starts   bool
	}{
		{"", "effective MTU 929", true},
		{"-record-type txt", "effective MTU 932", true},
		{"-record-type 65400", "effective MTU 936", true},
		{"-record-type 65535", "a number for private use from 65280 to 65534", false},
		{"", "clientid-size=4 or 2 compat=false", true},
		{"-clientid-size 4", "clientid-size=4 compat=false", true},
		{"-clientid-size 2 -dnstt-compat", "clientid-size=8 compat=true", true},
		{"-clientid-size 0", "-clientid-size must be positive", false},
		{"-keepalive 0", started, true}, // the default
		{"-keepalive 0 -idle-timeout 2s", "-idle-timeout (2s) must be more than -keepalive (2s)", false},
		{"-keepalive -1s", "-keepalive (-1s) must not be negative", false},
		{"-keepalive 10s", "-keepalive (10s) must be less than -idle-timeout (10s)", false},
		{"-mtu 4096", "effective MTU 3785", true},
		{"-mtu 4097", "effective MTU 3785", true},
		{"-mtu 4097", "-mtu 4097 is more than the 4096 bytes that clients accept", true},
		{"-mtu 729 -record-type a", "-mtu must be at least 730 with -record-type a, but is 729", false},
		{"-mtu 730 -record-type a", "effective MTU 80", true},
		{"-mtu 449 -record-type aaaa", "-mtu must be at least 450 with -record-type aaaa", false},
		{"-mtu 450 -record-type aaaa", started, true},
		{"-mtu 376", "-mtu must be at least 377, but is 376", false},
		{"-mtu 376 -record-type txt", "-mtu must be at least 377 with -record-type txt, but is 376", false},
		{"-mtu 375 -record-type 65400", "-mtu must be at least 376 with -record-type 65400, but is 375", false},
		{"-mtu 377", started, true},
		{"-mtu 100 -record-type cname", "with -record-type cname, responses have about 400 bytes", true},
		{"-mtu 1232 -record-type srv", "a larger one does not help", true},
		{"-record-type srv -domain aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.com", "the domain is too long for -record-type srv: it can have at most 118 characters", false},
		{"-record-type cname -domain " + strings.Repeat("abcdefg.", 14) + "abcdef", started, true}, // 118 characters
		{"-record-type cname -domain " + strings.Repeat("abcdefg.", 14) + "abcdefg", "too long", false},
		{"-mtu 382 -record-type caa", "-mtu must be at least 383 with -record-type caa", false},
		{"-mtu 382 -record-type https", "-mtu must be at least 383 with -record-type https", false},
		{"-mtu 375 -record-type private", "-mtu must be at least 376 with -record-type private", false},
		{"-record-type ptr -domain " + strings.Repeat("abcdefg.", 14) + "abcdefg", "too long for -record-type ptr", false},
		{"-mtu -1000000000 -record-type null", "-mtu must be at least 376 with -record-type null", false},
		{"-queue-size 31", "-queue-size (31) must be at least 32", false},
		{"-queue-size 32", started, true},
		{"-help", "at least 32", false},
		{"-dnstt-compat", "effective MTU 932", true},
		// The defaults with -dnstt-compat are 10s and 2m.
		{"-dnstt-compat -keepalive 10s", started, true},
		{"-dnstt-compat -keepalive 2m", "-keepalive (2m0s) must be less than -idle-timeout (2m0s)", false},
		{"-dnstt-compat -idle-timeout 10s", "-idle-timeout (10s) must be more than -keepalive (10s)", false},
		{"-dnstt-compat -keepalive 0 -idle-timeout 10s", "-idle-timeout (10s) must be more than -keepalive (10s)", false},
		{"-udp 127.0.0.1:PORT -fallback 127.0.0.1:PORT", itself, false},
		{"-udp :PORT -fallback 127.0.0.1:PORT", itself, false},
		{"-udp :PORT -fallback OWN:PORT", itself, false},
		{"-udp 127.0.0.1:PORT -fallback 127.0.0.2:PORT", started, true},
	} {
		t.Run(test.args, func(t *testing.T) {
			output := "opening UDP listener"
			for try := 0; try < 3 && strings.Contains(output, "opening UDP listener"); try++ { // the port may be taken again
				output = runServerProgram(t, started, strings.NewReplacer("PORT", freePort(t), "OWN", own).Replace(test.args))
			}
			if !strings.Contains(output, test.expected) || strings.Contains(output, started) != test.starts {
				t.Errorf("expected %q, got:\n%s", test.expected, output)
			}
		})
	}
}

// The log warns once of a deprecated flag, and only if it is used. With -dnstt-compat, -clientid-size
// and -record-type have no effect, so the log does not say that they are deprecated.
func TestDeprecatedFlags(t *testing.T) {
	const dnstt, idSize = `level=warning msg="-dnstt-compat is deprecated`, `level=warning msg="-clientid-size is deprecated`
	const recordType, window = `level=warning msg="-record-type is deprecated`, `level=warning msg="-kcp-window-size is deprecated`
	const queue, overflow = `level=warning msg="-queue-size is deprecated`, `level=warning msg="-queue-overflow is deprecated`
	for args, expected := range map[string]string{"": "", "-dnstt-compat=false": "", "-dnstt-compat": dnstt,
		"-clientid-size 4": idSize, "-clientid-size 2 -dnstt-compat": dnstt,
		"-record-type txt": recordType, "-record-type 65280": recordType, "-record-type a -dnstt-compat": dnstt,
		"-kcp-window-size 128": window, "-queue-size 256": queue, "-queue-size 512": queue,
		"-queue-overflow block": overflow, "-queue-overflow drop": overflow} {
		output := runServerProgram(t, "effective MTU", args)
		if n := strings.Count(output, "deprecated"); n != min(len(expected), 1) || !strings.Contains(output, expected) {
			t.Errorf("%q: expected only %q, got:\n%s", args, expected, output)
		}
	}
	output := runServerProgram(t, "effective MTU", "-queue-overflow block -kcp-window-size 128 -queue-size 256")
	for _, expected := range []string{queue, window, overflow} {
		if strings.Count(output, expected) != 1 || strings.Count(output, "deprecated") != 3 {
			t.Errorf("expected %q once, got:\n%s", expected, output)
		}
	}
}

// runServerProgram starts a server with args, and stops it when it has logged started.
// It returns the log. Without a domain in args, that is t.example.com.
func runServerProgram(t *testing.T, started, args string) (output string) {
	t.Helper()
	if !strings.Contains(args, "-domain") {
		args = "-domain t.example.com " + args
	}
	cmd := exec.Command(os.Args[0], append([]string{"-udp", "127.0.0.1:0",
		"-privkey", strings.Repeat("01", 32), "-upstream", "127.0.0.1:9"}, strings.Fields(args)...)...)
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
	for lines := bufio.NewScanner(stderr); !strings.Contains(output, started) && lines.Scan(); {
		output += lines.Text() + "\n"
	}
	return output
}

// freePort returns a port that is free for UDP and TCP. It is none of those that Linux, macOS and Windows give to programs that
// ask for any port, so no other test takes it before the server is started.
func freePort(t *testing.T) string {
	t.Helper()
	for range 100 {
		port := strconv.Itoa(10000 + rand.IntN(20000))
		conn, err := net.ListenPacket("udp", ":"+port)
		if err != nil {
			continue
		}
		conn.Close()
		ln, err := net.Listen("tcp", ":"+port)
		if err != nil {
			continue
		}
		ln.Close()
		return port
	}
	t.Fatal("no port is free")
	return ""
}

func TestIsListenAddr(t *testing.T) {
	local := []net.Addr{
		&net.IPNet{IP: net.ParseIP("192.0.2.1")},
		&net.IPNet{IP: net.ParseIP("2001:db8::1")},
	}
	for _, test := range []struct {
		listen, addr string
		expected     bool
	}{
		{"127.0.0.1:53", "127.0.0.1:53", true},
		{"192.0.2.1:53", "192.0.2.1:53", true},
		{"[2001:db8::1]:53", "[2001:db8::1]:53", true},
		{"127.0.0.1:53", "127.0.0.1:5353", false},
		{"127.0.0.1:53", "127.0.0.2:53", false},
		{"192.0.2.1:53", "127.0.0.1:53", false},
		{"[::1]:53", ":53", true},
		{"[::1]:53", "0.0.0.0:53", true},
		{"192.0.2.1:53", ":53", false},
		// Listening on all addresses, as with -udp :53.
		{"[::]:53", "127.0.0.1:53", true},
		{"[::]:53", "127.0.1.1:53", true},
		{"[::]:53", "[::1]:53", true},
		{"[::]:53", ":53", true},
		{"[::]:53", "0.0.0.0:53", true},
		{"[::]:53", "[::]:53", true},
		{"0.0.0.0:53", "127.0.0.1:53", true},
		{"[::]:53", "192.0.2.1:53", true},
		{"[::]:53", "[2001:db8::1]:53", true},
		{"[::]:53", "192.0.2.2:53", false},
		{"[::]:53", "[2001:db8::2]:53", false},
		{"[::]:53", "127.0.0.1:8888", false},
		{"[::]:53", "192.0.2.1:8888", false},
	} {
		listen, err := net.ResolveUDPAddr("udp", test.listen)
		if err != nil {
			t.Fatal(err)
		}
		addr, err := net.ResolveUDPAddr("udp", test.addr)
		if err != nil {
			t.Fatal(err)
		}
		if got := isListenAddr(addr, listen, local); got != test.expected {
			t.Errorf("listening on %s, %s: got %v, expected %v", test.listen, test.addr, got, test.expected)
		}
	}
}
