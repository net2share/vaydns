package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/net2share/vaydns/client"
	"github.com/net2share/vaydns/internal/process"
	"github.com/net2share/vaydns/turbotunnel"
)

// runCheck runs the server with args, after some that are enough for a start, and returns what it writes. It has to end by itself.
func runCheck(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"-udp", "127.0.0.1:0", "-domain", "t.example.com",
		"-privkey", strings.Repeat("01", 32), "-upstream", "127.0.0.1:9"}, args...)...)
	cmd.Env = append(os.Environ(), runServer+"=1")
	var out, errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errs
	timer := time.AfterFunc(time.Minute, func() { cmd.Process.Kill() })
	defer timer.Stop()
	cmd.Run()
	return out.String(), errs.String(), cmd.ProcessState.ExitCode()
}

// The names are public: programs read them.
func TestCheckOutput(t *testing.T) {
	const expected = `{
  "version": "VERSION",
  "go_version": "GO",
  "platform": "PLATFORM",
  "public_key": "a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a209",
  "key_source": "flag",
  "privkey_file": "",
  "domains": [
    "t.example.com",
    "longer.example.com",
    "a.example.com"
  ],
  "domain_count": 3,
  "domain_file": "",
  "shortest_domain": {
    "name": "t.example.com",
    "length": 13,
    "query_bytes": 48,
    "answer_bytes": {
      "a": 173,
      "aaaa": 491,
      "caa": 929,
      "cname": 145,
      "https": 929,
      "mx": 145,
      "ns": 145,
      "null": 929,
      "private": 929,
      "ptr": 145,
      "srv": 145,
      "txt": 929
    }
  },
  "longest_domain": {
    "name": "longer.example.com",
    "length": 18,
    "query_bytes": 45,
    "answer_bytes": {
      "a": 173,
      "aaaa": 491,
      "caa": 929,
      "cname": 142,
      "https": 929,
      "mx": 142,
      "ns": 142,
      "null": 929,
      "private": 929,
      "ptr": 142,
      "srv": 142,
      "txt": 929
    }
  },
  "udp": ":53",
  "tcp": ":53",
  "upstream": "127.0.0.1:9",
  "fallback": "",
  "mtu": 1232,
  "idle_timeout": "10s",
  "session_timeout": "20s",
  "outage_timeout": "2m0s",
  "keepalive": "2s",
  "queue_size": 512,
  "kcp_window_size": 256,
  "queue_overflow": "drop",
  "max_silent_memory": "256",
  "max_silent_memory_bytes": 268435456,
  "log_level": "info",
  "answer_bytes": {
    "a": 173,
    "aaaa": 491,
    "caa": 929,
    "cname": 142,
    "https": 929,
    "mx": 142,
    "ns": 142,
    "null": 929,
    "private": 929,
    "ptr": 142,
    "srv": 142,
    "txt": 929
  },
  "limits": {
    "min_mtu": 377,
    "min_mtu_by_type": {
      "a": 730,
      "aaaa": 450,
      "caa": 383,
      "https": 383,
      "null": 376,
      "private": 376,
      "txt": 377
    },
    "max_mtu": 4096,
    "max_domain_length": 54,
    "max_domain_file_bytes": 16384,
    "min_queue_size": 32,
    "max_kcp_window_size": 65535,
    "max_pending_sessions": 256,
    "handshake_timeout": "15s",
    "upstream_dial_timeout": "30s",
    "max_streams_per_session": 2048,
    "max_tcp_connections": 512,
    "tcp_idle_timeout": "30s",
    "max_fallback_senders": 4096,
    "fallback_idle_timeout": "2m0s",
    "domain_file_interval": "1s",
    "answer_ttl": "1m0s",
    "max_message_bytes": 4096,
    "udp_read_buffer_bytes": 131072
  },
  "deprecated": {
    "dnstt_compat": false,
    "clientid_size": [
      4,
      2
    ],
    "record_type": "all"
  },
  "warnings": []
}
`
	out, errs, code := runCheck(t, "-check", "-max-silent-memory", "256", "-udp", ":53", "-domain", "longer.example.com", "-domain", "a.example.com", "-domain", "t.example.com")
	out = regexp.MustCompile(`"version": "[^"]+"`).ReplaceAllString(out, `"version": "VERSION"`)
	out = strings.Replace(out, runtime.Version(), "GO", 1)
	out = strings.Replace(out, runtime.GOOS+"/"+runtime.GOARCH, "PLATFORM", 1)
	if out != expected || errs != "" || code != 0 {
		t.Errorf("exit code %d, errors %q, output:\n%s", code, errs, out)
	}
}

// The example in docs/server-flags.md is real.
func TestCheckExample(t *testing.T) {
	page, err := os.ReadFile("../docs/server-flags.md")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(page), "\r\n", "\n") // Git on Windows may change them
	_, example, _ := strings.Cut(text, "## Checking the settings\n")
	_, example, _ = strings.Cut(example, "```json\n")
	example, _, _ = strings.Cut(example, "```")
	out, errs, _ := runCheck(t, "-check", "-udp", ":53", "-upstream", "127.0.0.1:8000")
	var expected, got map[string]any
	if err := errors.Join(json.Unmarshal([]byte(example), &expected), json.Unmarshal([]byte(out), &got)); err != nil {
		t.Fatal(err, errs)
	}
	for _, name := range []string{"version", "go_version", "platform", "key_source", "privkey_file", "max_silent_memory_bytes"} {
		expected[name] = got[name]
	}
	if !reflect.DeepEqual(got, expected) {
		t.Errorf("the output is\n%s", out)
	}
}

// The values are those in effect, with the warnings of a start.
func TestCheckValues(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "domains")
	if err := os.WriteFile(file, []byte("# two\nb.example.com\na.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	long, longer := strings.Repeat("a", 60)+".com", strings.Repeat(strings.Repeat("a", 50)+".", 4)+"com"
	for _, test := range []struct {
		args     []string
		expected map[string]any // by the name, or by both with a dot
		warnings []string       // a part of each
	}{
		{nil, map[string]any{"udp": "127.0.0.1:0", "tcp": "127.0.0.1:0"}, nil},
		{[]string{"-tcp", "none", "-fallback", "127.0.0.1:8888", "-keepalive", "0", "-idle-timeout", "2m"},
			map[string]any{"tcp": "none", "fallback": "127.0.0.1:8888", "keepalive": "2s", "idle_timeout": "2m0s", "session_timeout": "4m0s", "outage_timeout": "4m0s"}, nil},
		{[]string{"-mtu", "5000", "-queue-size", "100"}, map[string]any{"mtu": 4096, "answer_bytes.txt": 3785, "queue_size": 100, "kcp_window_size": 50}, []string{"-mtu 5000 is more than", "-queue-size is deprecated"}},
		{[]string{"-max-silent-memory", "1000"}, map[string]any{"max_silent_memory": "1000", "max_silent_memory_bytes": float64(1000 << 20), "session_timeout": "20s", "outage_timeout": "2m0s"}, nil},
		{[]string{"-max-silent-memory", "none"}, map[string]any{"max_silent_memory": "none", "max_silent_memory_bytes": 0, "session_timeout": "20s", "outage_timeout": "20s"}, nil},
		{[]string{"-queue-size", "200000"}, map[string]any{"queue_size": 200000, "kcp_window_size": 65535}, []string{"a KCP window of 100000 packets is more than KCP can use", "-queue-size is deprecated"}},
		{[]string{"-kcp-window-size", "128", "-queue-overflow", "block"}, map[string]any{"queue_size": 512, "kcp_window_size": 128, "queue_overflow": "block"}, []string{"-kcp-window-size is deprecated", "-queue-overflow is deprecated"}},
		{[]string{"-mtu", "600"}, map[string]any{"mtu": 600, "answer_bytes.a": nil, "limits.min_mtu_by_type.a": 730}, []string{"there is more room"}},
		{[]string{"-mtu", "512"}, map[string]any{"answer_bytes.txt": 362, "shortest_domain.answer_bytes.txt": 362}, nil}, // for clients with the default -max-qname-len
		{[]string{"-mtu", "382"}, map[string]any{"answer_bytes.txt": 238, "answer_bytes.caa": nil, "answer_bytes.https": nil}, nil},
		{[]string{"-mtu", "383"}, map[string]any{"answer_bytes.https": 233}, nil},
		{[]string{"-domain", long}, map[string]any{"limits.max_domain_length": 54, "shortest_domain.query_bytes": 48, "longest_domain.query_bytes": 0}, []string{long + ": the domain is too long"}},
		// Clients of the other domain can use cname.
		{[]string{"-domain", longer}, map[string]any{"answer_bytes.cname": 145, "longest_domain.length": 207, "longest_domain.answer_bytes": map[string]any{"a": 173, "aaaa": 491,
			"caa": 929, "https": 929, "null": 929, "private": 929, "txt": 929}}, []string{"too long for clients", "too long for the record types"}},
		{[]string{"-privkey="}, map[string]any{"public_key": "", "key_source": "new"}, []string{"temporary one-time keypair"}},
		{[]string{"-upstream", "unix:" + dir + "/none"}, map[string]any{"upstream": "unix:" + dir + "/none"}, []string{"the upstream cannot be reached yet"}},
		{[]string{"-upstream", "name.invalid:80", "-udp", "name.invalid:53", "-fallback", "name.invalid:54"}, map[string]any{"udp": "name.invalid:53"}, nil}, // looks up nothing
		{[]string{"-udp", "300.1.1.1:53"}, nil, []string{"-udp: 300.1.1.1 is not an IP address"}},
		{[]string{"-tcp", "1.2.3:53", "-fallback", "1.2.3.4.5:53", "-upstream", "1.2.3.256:80"}, nil,
			[]string{"-upstream: 1.2.3.256 is not an IP address", "-tcp: 1.2.3 is not an IP address", "-fallback: 1.2.3.4.5 is not an IP address"}},
		{[]string{"-upstream", "unix:app.sock"}, nil, []string{"for a Unix socket, the path must have a slash"}},
		{[]string{"-record-type", "cname"}, map[string]any{"answer_bytes": map[string]any{"cname": 145}, "limits.min_mtu": 0, "deprecated.record_type": "cname"}, []string{"-record-type is deprecated"}},
		{[]string{"-record-type", "65400"}, map[string]any{"answer_bytes": map[string]any{"65400": 936}}, []string{"-record-type is deprecated"}},
		{[]string{"-dnstt-compat"}, map[string]any{"answer_bytes": map[string]any{"txt": 932}, "limits.max_domain_length": 190, "keepalive": "10s", "deprecated.dnstt_compat": true, "deprecated.clientid_size": []any{8}}, []string{"-dnstt-compat is deprecated"}},
		{[]string{"-log-level", "error", "-clientid-size", "4"}, map[string]any{"limits.max_domain_length": 51, "log_level": "error", "deprecated.clientid_size": []any{4}}, []string{"-clientid-size is deprecated"}},
	} {
		if len(test.args) > 1 && strings.HasPrefix(test.args[1], "unix:") && os.PathSeparator == '\\' {
			continue
		}
		out, errs, code := runCheck(t, append([]string{"-check"}, test.args...)...)
		var got map[string]any
		if err := json.Unmarshal([]byte(out), &got); err != nil || errs != "" || code != 0 {
			t.Errorf("%q: exit code %d, %v, errors %q, output:\n%s", test.args, code, err, errs, out)
			continue
		}
		for name, expected := range test.expected {
			value := any(got)
			for part := range strings.SplitSeq(name, ".") {
				value = value.(map[string]any)[part]
			}
			if fmt.Sprint(value) != fmt.Sprint(expected) {
				t.Errorf("%q: %s is %v, expected %v", test.args, name, value, expected)
			}
		}
		warnings := got["warnings"].([]any)
		if len(warnings) != len(test.warnings) {
			t.Errorf("%q: warnings %q, expected %q", test.args, warnings, test.warnings)
			continue
		}
		for i, expected := range test.warnings {
			if !strings.Contains(warnings[i].(string), expected) {
				t.Errorf("%q: warning %q, expected %q", test.args, warnings[i], expected)
			}
		}
	}

	// The order of the domains is that of the file, and nothing shows the private key.
	keyFile := filepath.Join(dir, "server.key")
	if err := os.WriteFile(keyFile, []byte(strings.Repeat("01", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-check", "-udp", ":53", "-domain-file", file, "-privkey-file", keyFile, "-upstream", "127.0.0.1:9")
	cmd.Env = append(os.Environ(), runServer+"=1")
	out, err := cmd.CombinedOutput()
	for _, expected := range []string{fmt.Sprintf(`"domain_file": %q`, file), `"domain_count": 2`, `"key_source": "file"`, fmt.Sprintf(`"privkey_file": %q`, keyFile), `"public_key": "a4e09292`} {
		if !bytes.Contains(out, []byte(expected)) {
			t.Errorf("without %s:\n%s", expected, out)
		}
	}
	if err != nil || strings.Index(string(out), "b.example.com") > strings.Index(string(out), "a.example.com") || bytes.Contains(out, []byte("010101")) {
		t.Errorf("%v:\n%s", err, out)
	}
}

// The room in a query is that of the client's library, for each length of a domain.
func TestQueryBytes(t *testing.T) {
	for length := 3; length <= 240; length++ {
		name := nameOf(length + 2) // with the first length byte and the end
		for _, test := range []struct {
			wireConfig turbotunnel.WireConfig
			maxLen     int
			sizes      []int
		}{
			{turbotunnel.WireConfig{}, client.DefaultMaxQnameLen, []int{4, 2}},
			{turbotunnel.WireConfig{ClientIDSize: 4}, client.DefaultMaxQnameLen, []int{4}},
			{turbotunnel.WireConfig{ClientIDSize: 8, Compat: true}, 0, []int{8}},
		} {
			expected := 0
			for _, size := range test.sizes {
				room := client.DNSNameCapacity(name, test.maxLen, 0) - turbotunnel.WireConfig{ClientIDSize: size, Compat: test.wireConfig.Compat}.DataOverhead()
				least := 25
				if size == 4 && len(test.sizes) > 1 { // with less, the client takes 2
					least = 30
				}
				if expected == 0 && room >= least {
					expected = room
				}
			}
			if got := queryBytes(nameLen(name)-1, test.wireConfig); got != expected {
				t.Errorf("%+v, a domain of %d characters: %d bytes, expected %d", test.wireConfig, length, got, expected)
			}
		}
	}
}

// It is also what the client says in its log as the effective MTU.
func TestQueryBytesOfClient(t *testing.T) {
	for length := 30; length <= 54; length++ {
		var log refusals
		tunnel := newClient(t, "127.0.0.1:9", strings.Repeat("01", 32))
		tunnel.TunnelServer.Addr, tunnel.Logger = nameOf(length+2), log.logger()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond) // it only has to begin
		tunnel.Connect(ctx)
		cancel()
		tunnel.Close()
		got := fmt.Sprint(queryBytes(length+1, turbotunnel.WireConfig{}))
		if mtu := log.mtu.Load(); mtu == nil {
			t.Errorf("a domain of %d characters: the client says nothing", length)
		} else if *mtu != got {
			t.Errorf("a domain of %d characters: %s bytes, the client says %s", length, got, *mtu)
		}
	}
}

// -check opens nothing: it works while a server runs.
func TestCheckOpensNothing(t *testing.T) {
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tcp, err := net.Listen("tcp", udp.LocalAddr().String())
	if err != nil {
		t.Skip(err)
	}
	defer tcp.Close()
	args := []string{"-udp", udp.LocalAddr().String(), "-tcp", tcp.Addr().String()}
	if _, errs, code := runCheck(t, args...); code != 1 {
		t.Errorf("a start with both ports taken: exit code %d, %s", code, errs)
	}
	if _, errs, code := runCheck(t, append(args, "-check")...); code != 0 {
		t.Errorf("exit code %d, %s", code, errs)
	}
}

// For each wrong setting, -check says the same as a start, and the first flag that the message names is the wrong one. So a program can
// show it beside the right field.
func TestWrongSettings(t *testing.T) {
	dir := t.TempDir()
	missing, nested := filepath.Join(dir, "missing"), filepath.Join(dir, "nested")
	if err := os.WriteFile(nested, []byte("t.example.com\na.t.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	itself := "127.0.0.1:" + freePort(t)
	flagName := regexp.MustCompile(`(?:^|[ "])-([a-z][a-z-]*)`)
	timestamp := regexp.MustCompile(`(?m)^time="[^"]*" `)
	for _, args := range [][]string{ // the last flag is the wrong one
		{"-no-such-flag"},
		{"-log-level", "x"},
		{"-record-type", "x"}, {"-record-type", "5"},
		{"-domain", "a..b"}, {"-domain", "a.t.example.com"}, {"-domain="}, {"-domain=-a.t.example.com"}, {"-domain=-mtu.t.example.com"},
		{"-record-type", "cname", "-domain", strings.Repeat(strings.Repeat("a", 60)+".", 3) + "com"},
		{"-udp="}, {"-udp", "x"}, {"-udp", "127.0.0.1:x"}, {"-udp", "127.0.0.1:99999"},
		{"-tcp", "x"}, {"-tcp", "127.0.0.1:x"},
		{"-fallback", "x"}, {"-fallback", "127.0.0.1:x"}, {"-udp", itself, "-fallback", itself},
		{"-upstream="}, {"-upstream", "x"}, {"-upstream", ":80"}, {"-upstream", "unix:/" + strings.Repeat("a", 200)},
		{"-privkey", "01"}, {"-privkey", strings.Repeat("x", 64)},
		{"-privkey=", "-privkey-file", missing}, {"-privkey=", "-privkey-file", dir}, {"-privkey=", "-privkey-file", nested},
		// The key itself, also with what comes along when somebody pastes it.
		{"-privkey=", "-privkey-file", strings.Repeat("0a", 32)}, {"-privkey=", "-privkey-file", strings.Repeat("0A", 32) + " "},
		{"-privkey=", "-privkey-file", "\t" + strings.Repeat("0a", 32) + "\r\n"}, {"-privkey=", "-privkey-file", `"` + strings.Repeat("0a", 32) + `"`},
		{"-privkey=", "-privkey-file", "'" + strings.Repeat("0a", 32) + "'\n"},
		{"-privkey=", "-privkey-file", "privkey " + strings.Repeat("0a", 32)}, {"-privkey=", "-privkey-file", "0x" + strings.Repeat("0a", 32)},
		{"-privkey=", "-privkey-file", "privkey " + strings.Repeat("0a", 32) + "\npubkey  " + strings.Repeat("0b", 32)},
		{"-privkey=", "-privkey-file", "key=“" + strings.Repeat("0a", 31) + "”;"},
		{"-idle-timeout", "5"}, {"-idle-timeout="}, {"-idle-timeout", "1s"}, {"-dnstt-compat", "-idle-timeout", "5s"}, {"-idle-timeout", "5s", "-keepalive", "5s"},
		{"-keepalive", "x"}, {"-keepalive", "1h"}, {"-keepalive", "-1s"},
		{"-mtu", "x"}, {"-mtu", "376"}, {"-mtu", "-1"}, {"-record-type", "a", "-mtu", "729"},
		{"-queue-size", "x"}, {"-queue-size", "31"},
		{"-max-silent-memory", "x"}, {"-max-silent-memory", "-1"}, {"-max-silent-memory", "0"}, {"-max-silent-memory", ""},
		{"-kcp-window-size", "x"}, {"-kcp-window-size", "-1"}, {"-kcp-window-size", "513"},
		{"-queue-overflow", "x"},
		{"-clientid-size", "x"}, {"-clientid-size", "0"},
		{"-pubkey-file", missing}, {"-force"},
	} {
		wrong := ""
		for _, arg := range args {
			if name := flagName.FindStringSubmatch(arg); name != nil && !regexp.MustCompile(`^-\d`).MatchString(arg) {
				wrong = name[1]
			}
		}
		_, atStart, code := runCheck(t, args...)
		out, errs, codeOfCheck := runCheck(t, append([]string{"-check"}, args...)...)
		expected := process.ExitConfig
		if last := args[len(args)-1]; last == missing && wrong == "privkey-file" || last == dir {
			expected = 1 // it cannot be read now, but maybe the next time
		}
		if code != expected || codeOfCheck != expected || out != "" {
			t.Errorf("%q: exit code %d, with -check %d and the output %q, expected %d", args, code, codeOfCheck, out, expected)
		}
		last := func(log string) string { // without what a start logs before, and without the time
			log = timestamp.ReplaceAllString(log, "")
			lines := strings.Split(strings.TrimSpace(log), "\n")
			if strings.Contains(log, "\nUsage:") {
				return lines[0]
			}
			return lines[len(lines)-1]
		}
		if strings.Contains(strings.ToLower(atStart+errs), "0a0a0a") {
			t.Errorf("%q: the message shows the key", args)
		}
		if last(atStart) != last(errs) {
			t.Errorf("%q: a start says %q, and -check %q", args, last(atStart), last(errs))
		}
		if name := flagName.FindStringSubmatch(last(errs)); name == nil || name[1] != wrong {
			t.Errorf("%q: the message does not name -%s first: %q", args, wrong, last(errs))
		}
	}
	// The domains of a file belong to its flag.
	for name, code := range map[string]int{missing: 1, nested: process.ExitConfig} {
		cmd := exec.Command(os.Args[0], "-check", "-udp", ":53", "-domain-file", name, "-upstream", "127.0.0.1:9")
		cmd.Env = append(os.Environ(), runServer+"=1")
		out, _ := cmd.CombinedOutput()
		if found := flagName.FindStringSubmatch(string(out)); found == nil || found[1] != "domain-file" || cmd.ProcessState.ExitCode() != code {
			t.Errorf("%s: %s", name, out)
		}
	}
	cmd := exec.Command(os.Args[0], "-check", "-gen-key") // would print a private key
	cmd.Env = append(os.Environ(), runServer+"=1")
	if out, _ := cmd.CombinedOutput(); cmd.ProcessState.ExitCode() != process.ExitConfig || !bytes.HasPrefix(out, []byte("Usage:")) {
		t.Errorf("-check with -gen-key: exit code %d, %s", cmd.ProcessState.ExitCode(), out)
	}
}

// A key that somebody gives to the wrong flag is never shown, neither by a start nor by -check.
func TestKeyForOtherFlag(t *testing.T) {
	key := strings.Repeat("0a", 32)
	var names []string
	for _, line := range strings.Split(func() string { _, usage, _ := runCheck(t, "-h"); return usage }(), "\n") {
		if name, ok := strings.CutPrefix(line, "  -"); ok {
			name, _, takesValue := strings.Cut(name, " ")
			if takesValue && !strings.Contains(name, "\t") && name != "privkey" && name != "privkey-file" {
				names = append(names, name)
			}
		}
	}
	if len(names) < 15 {
		t.Fatalf("only %q", names)
	}
	for _, name := range names {
		for _, args := range [][]string{{"-" + name, key}, {"--" + name + "=" + key}, {"-" + name, "privkey " + key + "\n"}, {"-" + name, key + ":80"}} {
			for _, check := range [][]string{nil, {"-check"}} {
				out, errs, code := runCheck(t, append(check, args...)...)
				if code != process.ExitConfig || strings.TrimSpace(errs) != "-"+name+": this is a key" || out != "" {
					t.Errorf("%q %q: exit code %d, output %q, errors %q", check, args, code, out, errs)
				}
			}
		}
	}

	// A file can have such a name, and so can a directory.
	dir := filepath.Join(t.TempDir(), key)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, key), []byte("t.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{key, filepath.Join(dir, key)} {
		cmd := exec.Command(os.Args[0], "-check", "-udp", ":53", "-upstream", "127.0.0.1:9", "-domain-file", name)
		cmd.Env, cmd.Dir = append(os.Environ(), runServer+"=1"), dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
	// A path that is not there is a path, and the exit code is that of a missing file.
	if _, errs, code := runCheck(t, "-check", "-privkey=", "-privkey-file", "/volumes/"+key+"/server.key"); code != 1 {
		t.Errorf("a missing path: exit code %d, %s", code, errs)
	}
}
