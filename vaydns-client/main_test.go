package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	stdlog "log"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/internal/process"
	"github.com/net2share/vaydns/internal/settingstest"
	"github.com/net2share/vaydns/turbotunnel"
	log "github.com/sirupsen/logrus"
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

// fieldName finds the settings by the names that they have in the library. The MTU has no
// other name.
var fieldName = func() *regexp.Regexp {
	var names []string
	for _, t := range []reflect.Type{reflect.TypeFor[client.Tunnel](), reflect.TypeFor[client.Resolver](), reflect.TypeFor[client.TunnelServer]()} {
		for _, field := range reflect.VisibleFields(t) {
			if field.IsExported() && field.Name != "MTU" {
				names = append(names, field.Name)
			}
		}
	}
	return regexp.MustCompile(`\b(` + strings.Join(names, "|") + `)\b`)
}()

// runUntil starts the client with a UDP resolver and args, and returns its output up to the
// line with text, or all of it and the exit status if there is no such line. The output must
// not name the fields of the library.
func runUntil(t *testing.T, text string, args ...string) (output string, status int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"-udp", settingstest.Addr, "-domain", settingstest.Domain,
		"-pubkey", settingstest.PubKey, "-listen", "127.0.0.1:0"}, args...)...)
	cmd.Env = append(os.Environ(), runClient+"=1")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	timer := time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() })
	defer timer.Stop()
	for lines := bufio.NewScanner(stderr); lines.Scan(); {
		// logrus quotes messages.
		output += strings.NewReplacer(`\\`, `\`, `\"`, `"`).Replace(lines.Text()) + "\n"
		if strings.Contains(lines.Text(), text) {
			cmd.Process.Kill()
			break
		}
	}
	cmd.Wait()
	if name := fieldName.FindString(output); name != "" {
		t.Errorf("%v: the output calls a setting %s:\n%s", args, name, output)
	}
	return output, cmd.ProcessState.ExitCode()
}

const listening = "listening on" // logged after all checks

// The program refuses all that the library refuses, and what it has never accepted itself,
// with the status for wrong settings and before it opens a port.
func TestSettings(t *testing.T) {
	for _, test := range settingstest.Settings {
		if test.Args == nil {
			continue
		}
		t.Run(strings.Join(test.Args, " "), func(t *testing.T) {
			args := test.Args
			if slices.Contains(args, "-domain") { // in the place of the one that runUntil gives
				args = append([]string{"-domain="}, args...)
			}
			output, status := runUntil(t, listening, args...)
			started := strings.Contains(output, listening)
			expected := withFlagNames(test.Err)
			if i := slices.IndexFunc(test.Args, func(arg string) bool { return arg == "-tcp" || arg == "-dot" || arg == "-doh" }); i >= 0 {
				expected = strings.Replace(expected, "-udp", test.Args[i], 1)
			}
			if test.Err == "" && !started ||
				test.Err != "" && (started || status != process.ExitConfig || !strings.Contains(strings.ToLower(output), strings.ToLower(expected))) {
				t.Errorf("expected error %q, got status %d and:\n%s", expected, status, output)
			}
		})
	}
}

// Some flags do not take 0 or an empty text, which would be the default in the library.
func TestEmptyFlags(t *testing.T) {
	for _, arg := range []string{"-utls=", "-record-type=", "-idle-timeout=0", "-reconnect-min=0", "-reconnect-max=0", "-session-check-interval=0",
		"-open-stream-timeout=0", "-queue-size=0", "-udp-queries-per-socket=0", "-idle-timeout=", "-keepalive=", "-listen=", "-domain=", "-pubkey=", "-udp="} {
		output, status := runUntil(t, listening, arg)
		name, _, _ := strings.Cut(arg, "=")
		if strings.Contains(output, listening) || status != process.ExitConfig || !strings.Contains(output, name) {
			t.Errorf("%s: status %d and:\n%s", arg, status, output)
		}
	}
	for _, arg := range []string{"-keepalive=0", "-kcp-window-size=0", "-max-qname-len=0", "-clientid-size=0", "-udp-workers=0", "-udp-timeout=0", "-queue-overflow="} {
		if output, status := runUntil(t, listening, arg); !strings.Contains(output, listening) {
			t.Errorf("%s: status %d and:\n%s", arg, status, output)
		}
	}
}

func TestStart(t *testing.T) {
	for _, test := range []struct {
		args     string
		expected string // part of the output
	}{
		{"", "effective MTU 48"},
		{"", "-clientid-size=auto "},
		{"-clientid-size 4", "-clientid-size=4 "},
		{"-clientid-size 2", "effective MTU 50"},
		{"-dnstt-compat", "effective MTU 133"},
		{"-dnstt-compat", "-idle-timeout=2m0s -keepalive=10s"},
		{"-dnstt-compat -keepalive 2s", "-idle-timeout=2m0s -keepalive=2s"},
		{"-dnstt-compat -idle-timeout 11s", "-idle-timeout=11s -keepalive=10s"},
		{"-dnstt-compat -max-qname-len 101", "effective MTU 40"},
		{"-dnstt-compat -max-qname-len 0", "effective MTU 133"},
		{"-dnstt-compat -record-type a", "ignoring -record-type a"},
		{"-rps 4", "-rps (4) is very low"},
		{"-rps-per-resolver 4", "-rps-per-resolver (4) is very low"},
		{"-udp-accept-errors", "-udp-accept-errors turns the filter"},
		{"-udp-shared-socket -udp-queries-per-socket 10", "-udp-queries-per-socket has no effect with -udp-shared-socket"},
		{"-udp-shared-socket -udp-queries-per-socket -1", "-udp-queries-per-socket has no effect with -udp-shared-socket"},
	} {
		if output, _ := runUntil(t, listening, strings.Fields(test.args)...); !strings.Contains(output, test.expected) {
			t.Errorf("%s: expected %q, got:\n%s", test.args, test.expected, output)
		}
	}
}

// The log warns once of a flag that goes away, and only if it is used. With -dnstt-compat,
// -clientid-size has no effect, so the log says nothing about it. There is no warning for
// -max-qname-len, because v0.4 has nothing else for it.
func TestDeprecatedFlags(t *testing.T) {
	const dnstt, idSize = `level=warning msg="-dnstt-compat is deprecated`, `level=warning msg="-clientid-size is deprecated`
	const window, queue = `level=warning msg="-kcp-window-size is deprecated`, `level=warning msg="-queue-size is deprecated`
	const overflow, pause = `level=warning msg="-queue-overflow is deprecated`, `level=warning msg="-session-check-interval is deprecated`
	for args, expected := range map[string]string{"": "", "-dnstt-compat=false": "", "-dnstt-compat": dnstt,
		"-clientid-size 4": idSize, "-clientid-size 2 -dnstt-compat": dnstt, "-kcp-window-size 128": window,
		"-queue-size 256": queue, "-queue-size 512": queue, "-queue-overflow block": overflow, "-queue-overflow drop": overflow,
		"-record-type a": "", "-max-qname-len 80": "", "-session-check-interval 1s": pause} {
		output, _ := runUntil(t, listening, strings.Fields(args)...)
		if n := strings.Count(output, "deprecated"); n != min(len(expected), 1) || !strings.Contains(output, expected) {
			t.Errorf("%q: expected only %q, got:\n%s", args, expected, output)
		}
	}
	output, _ := runUntil(t, listening, "-queue-overflow=block", "-kcp-window-size=128", "-queue-size=256")
	for _, expected := range []string{queue, window, overflow} {
		if strings.Count(output, expected) != 1 || strings.Count(output, "deprecated") != 3 {
			t.Errorf("expected %q once, got:\n%s", expected, output)
		}
	}
}

// settingsOf returns the settings from a log of the program, by their flags.
func settingsOf(t *testing.T, log string) map[string]string {
	t.Helper()
	_, line, found := strings.Cut(log, "settings: ")
	if !found {
		t.Fatalf("no settings in:\n%s", log)
	}
	settings := make(map[string]string)
	for _, s := range strings.Fields(strings.SplitN(line, "\n", 2)[0]) {
		name, value, _ := strings.Cut(strings.Trim(s, `"`), "=")
		settings[name] = value
	}
	return settings
}

// Without flags, with the defaults that -help shows, and with a tunnel of the library where
// nothing is set, all settings are the same. With -dnstt-compat, some defaults are others,
// but the same as in the library.
func TestDefaults(t *testing.T) {
	help, _ := runUntil(t, "Known TLS fingerprints", "-help")
	defaults := map[string]string{"session-check-interval": "500ms"} // hidden
	for _, m := range regexp.MustCompile(`(?m)^  -(\S+).* \(default (.*)\)$`).FindAllStringSubmatch(help, -1) {
		if !strings.HasPrefix(m[1], "test.") { // of the test program
			defaults[m[1]] = m[2]
		}
	}
	if len(defaults) < 24 {
		t.Errorf("only %d flags with a default:\n%s", len(defaults), help)
	}

	for _, resolver := range []struct {
		resolverType client.ResolverType
		args         []string
		compat       bool
	}{
		{client.ResolverTypeUDP, []string{"-udp", settingstest.Addr}, false},
		{client.ResolverTypeTCP, []string{"-udp=", "-tcp", settingstest.Addr}, false},
		{client.ResolverTypeDOT, []string{"-udp=", "-dot", settingstest.Addr}, false},
		{client.ResolverTypeUDP, []string{"-udp", settingstest.Addr, "-dnstt-compat"}, true},
	} {
		// The library.
		var output bytes.Buffer
		started := make(chan struct{})
		var once sync.Once
		log.SetOutput(writerFunc(func(p []byte) (int, error) {
			output.Write(p)
			if bytes.Contains(p, []byte(listening)) {
				once.Do(func() { close(started) })
			}
			return len(p), nil
		}))
		server, err := client.NewTunnelServer(settingstest.Domain, settingstest.PubKey)
		if err != nil {
			t.Fatal(err)
		}
		server.DnsttCompat = resolver.compat
		tunnel, err := client.NewTunnel(client.Resolver{ResolverType: resolver.resolverType, ResolverAddr: settingstest.Addr}, server)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- tunnel.ListenAndServe("127.0.0.1:0") }()
		select {
		case <-started:
		case err := <-done:
			t.Fatal(err)
		case <-time.After(20 * time.Second):
			t.Fatal("not listening")
		}
		tunnel.Close()
		<-done
		log.SetOutput(os.Stderr)
		library := settingsOf(t, withFlagNames(output.String()))
		if _, shown := library["-utls"]; shown != (resolver.resolverType == client.ResolverTypeDOT) {
			t.Errorf("%s: the log shows -utls: %v", resolver.resolverType, shown)
		}

		// The program.
		plain, _ := runUntil(t, listening, resolver.args...)
		if resolver.compat {
			if got := settingsOf(t, plain); !maps.Equal(got, library) {
				t.Errorf("with -dnstt-compat:\n%v\nthe library:\n%v", got, library)
			}
			continue
		}
		explicit := slices.Clone(resolver.args)
		for name, value := range defaults {
			if name == "v" {
				continue
			}
			explicit = append(explicit, "-"+name+"="+value)
		}
		flags, _ := runUntil(t, listening, explicit...)
		for what, output := range map[string]string{"without flags": plain, "with the defaults as flags": flags} {
			if got := settingsOf(t, output); !maps.Equal(got, library) {
				t.Errorf("%s %s:\n%v\nthe library:\n%v", resolver.resolverType, what, got, library)
			}
		}
		for name, value := range defaults {
			switch overUDP := resolver.resolverType == client.ResolverTypeUDP; {
			case name == "v", name == "log-level", // not of the library
				strings.HasPrefix(name, "udp-") && !overUDP, name == "utls" && resolver.resolverType != client.ResolverTypeDOT:
				continue
			case name == "kcp-window-size": // 0 means half of the queue
				value = strconv.Itoa(turbotunnel.QueueSize / 2)
			case name == "clientid-size": // 0 means to find it
				value = "auto"
			}
			if got := library["-"+name]; got != value {
				t.Errorf("%s: -%s has the default %q, the library %q", resolver.resolverType, name, value, got)
			}
		}
	}
}

type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// The names after -help are those that -utls takes.
func TestHelpFingerprints(t *testing.T) {
	help, _ := runUntil(t, "no such line", "-help")
	_, names, _ := strings.Cut(help, "Known TLS fingerprints for -utls are:\n")
	if got := strings.Fields(names); !slices.Equal(got, client.FingerprintNames()) {
		t.Errorf("got %v", got)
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

// With -tcp, the queries go over one TCP connection, each after its length.
func TestTCP(t *testing.T) {
	resolver, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	startClient(t, "", "-tcp", resolver.Addr().String())
	resolver.(*net.TCPListener).SetDeadline(time.Now().Add(20 * time.Second))
	conn, err := resolver.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	for range 2 {
		var length [2]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			t.Fatal(err)
		}
		message := make([]byte, binary.BigEndian.Uint16(length[:]))
		if _, err := io.ReadFull(conn, message); err != nil {
			t.Fatal(err)
		}
		query, err := dns.MessageFromWireFormat(message)
		if err != nil {
			t.Fatal(err)
		}
		if name := query.Question[0].Name.String(); !strings.HasSuffix(name, ".t.example.com") {
			t.Errorf("the client asks for %s", name)
		}
	}
}

// The client needs at least one resolver. An error says which of them it is about.
func TestWrongResolver(t *testing.T) {
	for args, expected := range map[string]string{
		"":               "one of -doh, -dot, -tcp, or -udp is required",
		"-udp= -tcp=":    "one of -doh, -dot, -tcp, or -udp is required",
		"-tcp 127.0.0.1": "invalid -tcp \\\"127.0.0.1\\\": address 127.0.0.1: missing port in address",
		"-udp 127.0.0.1:9 -tcp 127.0.0.1:9 -dot 127.0.0.1": "-dot: invalid address \\\"127.0.0.1\\\": address 127.0.0.1: missing port in address",
	} {
		var output strings.Builder
		for lines := startClient(t, "", strings.Fields(args)...); lines.Scan(); {
			output.WriteString(lines.Text() + "\n")
		}
		if !strings.Contains(output.String(), expected) {
			t.Errorf("%q: expected %q, got:\n%s", args, expected, output.String())
		}
	}
}

// All resolver flags together make one list, and the client connects although only one of the resolvers
// works.
func TestSeveralResolvers(t *testing.T) {
	var sockets []net.PacketConn
	args := []string{"-tcp", "127.0.0.1:9"} // nobody is there
	for range 3 {
		socket, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		sockets = append(sockets, socket)
		args = append(args, "-udp", socket.LocalAddr().String())
	}
	startClient(t, "", args...)
	for i, socket := range sockets {
		socket.SetReadDeadline(time.Now().Add(20 * time.Second))
		if _, _, err := socket.ReadFrom(make([]byte, 4096)); err != nil {
			t.Errorf("resolver %d gets no query: %v", i, err)
		}
	}
}

// All -domain flags together make one list, and the client asks for each of them. An error says which one it is about.
func TestSeveralDomains(t *testing.T) {
	for _, test := range []struct{ args, expected string }{ // after -domain t.example.com
		{"-domain t.example.net", "using domain: t.example.com, t.example.net"},
		{"-domain= -domain t.example.net", "using domain: t.example.net"},
		{"-domain T.example.com", "a domain is in the list twice; using it once"},
		{"-domain a-much-longer-domain.example.org", "the domain a-much-longer-domain.example.org is too long beside t.example.com: a query has room for only 12 bytes of data, instead of 24"},
		{"-domain a-bit-longer.example.org", "the domain a-bit-longer.example.org is long: all queries have room for only 17 bytes of data, instead of 24 with t.example.com alone"},
		{"-domain longer-than.example -max-qname-len 66", "the domain longer-than.example is too long beside t.example.com: a query has room for only 1 byte of data, instead of 4, so the whole tunnel is much slower, small requests too; leave it out,"},
		{"-domain example.com", "invalid -domain: t.example.com is below example.com (-domain), and a server cannot have both"},
		{"-domain a..b", `invalid domain "a..b"`},
		{"-domain t.example.net,t.example.org", `invalid domain "t.example.net,t.example.org": use -domain once for each domain`},
		{"-domain " + strings.Repeat("l", 60) + ".example", "the domain " + strings.Repeat("l", 60) + ".example: MTU 16 is too small"},
	} {
		output, status := runUntil(t, listening, strings.Fields(test.args)...)
		fails := strings.Contains(test.expected, "invalid") || strings.Contains(test.expected, "too small")
		if !strings.Contains(output, test.expected) || fails && status != process.ExitConfig || fails == strings.Contains(output, listening) {
			t.Errorf("%s: expected %q, got status %d and:\n%s", test.args, test.expected, status, output)
		}
	}

	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	startClient(t, socket.LocalAddr().String(), "-domain", "t.example.net", "-domain", "u.example")
	socket.SetReadDeadline(time.Now().Add(20 * time.Second))
	missing := []string{"t.example.com", "t.example.net", "u.example"}
	for buf := make([]byte, 4096); len(missing) > 0; {
		n, _, err := socket.ReadFrom(buf)
		if err != nil {
			t.Fatalf("no query for %v: %v", missing, err)
		}
		m, err := dns.MessageFromWireFormat(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		missing = slices.DeleteFunc(missing, func(name string) bool { return strings.HasSuffix(m.Question[0].Name.String(), "."+name) })
	}
}

// Without a TLS fingerprint, DoH uses the proxy from the environment. The log says so,
// but does not show the password. With one, the client connects directly.
func TestDoHProxy(t *testing.T) {
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	t.Setenv("HTTPS_PROXY", "http://user:secret@"+proxy.Addr().String())
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	through := "DoH goes through the proxy http://" + proxy.Addr().String()
	for _, test := range []struct{ args, expected string }{
		{"-utls none", through},
		{"-utls Firefox", "cannot send to the resolver: "}, // there is no such host
		{"", "cannot send to the resolver: "},
	} {
		args := append([]string{"-udp=", "-doh", "https://resolver.example/dns-query", "-log-level", "debug"}, strings.Fields(test.args)...)
		output, _ := runUntil(t, test.expected, args...)
		if strings.Contains(output, "secret") {
			t.Errorf("%s: the log shows the password:\n%s", test.args, output)
		}
		if !strings.Contains(output, test.expected) || strings.Contains(output, through) != (test.expected == through) {
			t.Errorf("%s: expected %q, got:\n%s", test.args, test.expected, output)
		}
	}
}

// What a DoT resolver sees with -utls, and without it.
func TestFingerprint(t *testing.T) {
	hellos := make(chan string, 100)
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.Config.ErrorLog = stdlog.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		hellos <- fmt.Sprint(hello.CipherSuites, hello.Extensions)
		return nil, nil
	}}
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	if _, err := tls.Dial("tcp", addr, nil); err == nil {
		t.Fatal("the certificate is trusted")
	}
	ofGo := <-hellos
	for args, isGo := range map[string]bool{"": false, "-utls Firefox_120": false, "-utls none": true, "-utls 2*none,0*Chrome": true} {
		// The connection fails after the hello, because of the certificate.
		output, _ := runUntil(t, "transport rebuild failed", append([]string{"-udp=", "-dot", addr}, strings.Fields(args)...)...)
		select {
		case hello := <-hellos:
			if (hello == ofGo) != isGo {
				t.Errorf("%q: got %s, the one of Go is %s", args, hello, ofGo)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("%q: no TLS hello:\n%s", args, output)
		}
		for len(hellos) > 0 {
			<-hellos
		}
	}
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

// By default a source port is used for 5 queries.
func TestQueriesPerSocket(t *testing.T) {
	for args, want := range map[string]int{"": 2, "-udp-queries-per-socket 1": 6, "-udp-queries-per-socket 100": 1, "-udp-queries-per-socket -1": 1} {
		t.Run(args, func(t *testing.T) {
			got := portsOfSixQueries(t, args)
			// The system can give a new socket the port of a closed one, so it may take another try.
			for try := 1; got < want && try < 4; try++ {
				got = portsOfSixQueries(t, args)
			}
			if got != want {
				t.Errorf("six queries came from %d ports, expected %d", got, want)
			}
		})
	}
}

// portsOfSixQueries returns from how many ports the first six queries of a client with args come.
func portsOfSixQueries(t *testing.T, args string) int {
	resolver, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	startClient(t, resolver.LocalAddr().String(), append([]string{"-udp-workers", "1"}, strings.Fields(args)...)...)
	resolver.SetReadDeadline(time.Now().Add(20 * time.Second))
	seen := map[string]bool{}
	for range 6 {
		var buf [4096]byte
		n, addr, err := resolver.ReadFrom(buf[:])
		if err != nil {
			t.Fatal(err)
		}
		seen[addr.String()] = true
		resolver.WriteTo(answerWithData(t, buf[:n]), addr)
	}
	return len(seen)
}

// answerWithData answers query with a packet, so that the client sends the next query at
// once. The number of its ports then does not depend on how long the queries take.
func answerWithData(t *testing.T, query []byte) []byte {
	message, err := dns.MessageFromWireFormat(query)
	if err != nil {
		t.Fatal(err)
	}
	question := message.Question[0]
	answer, err := (&dns.Message{ID: message.ID, Flags: 0x8180, Question: message.Question, Answer: []dns.RR{
		{Name: question.Name, Type: question.Type, Class: question.Class, Data: dns.EncodeRDataTXT([]byte{0, 1, 'x'})},
	}}).WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	return answer
}
