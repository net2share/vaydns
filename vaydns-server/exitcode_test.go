package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/net2share/vaydns/internal/process"
)

// Whoever starts the server learns from the exit code whether it makes sense to try again without a change.
func TestExitCode(t *testing.T) {
	if process.ExitConfig != 78 { // service managers know this number
		t.Errorf("the code for wrong settings is %d", process.ExitConfig)
	}
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	dir := t.TempDir()
	file := func(name, content string, perm os.FileMode) string {
		name = filepath.Join(dir, name)
		if err := os.WriteFile(name, []byte(content), perm); err != nil {
			t.Fatal(err)
		}
		return name
	}
	missing := filepath.Join(dir, "missing")
	wrong, secret := file("wrong", "not a key\n", 0o600), file("secret", strings.Repeat("01", 32), 0)
	_, err = os.ReadFile(secret)
	readable := err == nil // for root, and on Windows
	for _, test := range []struct {
		args string
		code int
	}{
		{"-h", 0},
		{"-v", 0},
		{"-no-such-flag", process.ExitConfig},
		{"-mtu x", process.ExitConfig},
		{"-udp", process.ExitConfig}, // without a value
		{"argument", process.ExitConfig},
		{"-log-level x", process.ExitConfig},
		{"-idle-timeout 5", process.ExitConfig},
		{"-keepalive 1h", process.ExitConfig},
		{"-domain a.t.example.com", process.ExitConfig}, // below the other one
		{"-domain a..b", process.ExitConfig},
		{"-domain-file " + missing, process.ExitConfig}, // besides -domain
		{"-upstream 127.0.0.1", process.ExitConfig},

		{"-udp 127.0.0.1", process.ExitConfig},
		{"-udp 127.0.0.1:99999", process.ExitConfig},
		{"-udp 127.0.0.1:no-such-port", process.ExitConfig},
		{"-udp " + udp.LocalAddr().String(), 1},
		{"-udp name.invalid:53", 1},
		{"-tcp 127.0.0.1", process.ExitConfig},
		{"-tcp " + tcp.Addr().String(), 1},
		{"-fallback 127.0.0.1", process.ExitConfig},
		{"-fallback name.invalid:53", 1},

		{"-privkey 01", process.ExitConfig},
		{"-privkey-file " + missing, process.ExitConfig}, // besides -privkey
		{"-privkey= -privkey-file " + wrong, process.ExitConfig},
		{"-privkey= -privkey-file " + missing, 1}, // it may come later, and the right to read it as well
		{"-privkey= -privkey-file " + dir, 1},
		{"-privkey= -privkey-file " + secret, 1},
	} {
		if readable && strings.HasSuffix(test.args, secret) || strings.Contains(dir, " ") {
			continue
		}
		t.Run(strings.ReplaceAll(test.args, dir, "DIR"), func(t *testing.T) {
			cmd := exec.Command(os.Args[0], append([]string{"-udp", "127.0.0.1:0", "-tcp", "none", "-domain", "t.example.com",
				"-privkey", strings.Repeat("01", 32), "-upstream", "127.0.0.1:9"}, strings.Fields(test.args)...)...)
			cmd.Env = append(os.Environ(), runServer+"=1")
			timer := time.AfterFunc(time.Minute, func() { cmd.Process.Kill() })
			defer timer.Stop()
			output, _ := cmd.CombinedOutput()
			if code := cmd.ProcessState.ExitCode(); code != test.code || len(output) == 0 {
				t.Errorf("exit code %d, expected %d:\n%s", code, test.code, output)
			}
		})
	}
	start := []string{"-udp", "127.0.0.1:0", "-upstream", "127.0.0.1:9", "-domain-file"}
	for _, test := range []struct {
		args []string
		code int
	}{
		{append(start, missing), 1},
		{append(start, dir), 1},
		{append(start, file("no-domain", "# none\n", 0o600)), process.ExitConfig},
		{append(start, file("mistake", "a..b\n", 0o600)), process.ExitConfig},
		{append(start, file("large", strings.Repeat("#", maxDomainFile+1), 0o600)), process.ExitConfig},
		{[]string{"-gen-key", "-privkey-file", wrong, "-pubkey-file", missing}, process.ExitConfig}, // does not replace a file
		{[]string{"-gen-key", "-privkey-file", filepath.Join(missing, "key")}, 1},
	} {
		cmd := exec.Command(os.Args[0], test.args...)
		cmd.Env = append(os.Environ(), runServer+"=1")
		if output, _ := cmd.CombinedOutput(); cmd.ProcessState.ExitCode() != test.code {
			t.Errorf("%q: exit code %d, expected %d:\n%s", test.args, cmd.ProcessState.ExitCode(), test.code, output)
		}
	}
}
