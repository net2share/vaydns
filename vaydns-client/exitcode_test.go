package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/net2share/vaydns/internal/process"
)

// Whoever starts the client learns from the exit code whether it makes sense to try again without a change. TestSettings has the settings.
func TestExitCode(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	missing, wrong := filepath.Join(t.TempDir(), "missing"), filepath.Join(t.TempDir(), "wrong")
	if err := os.WriteFile(wrong, []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		args []string
		code int
	}{
		{[]string{"-h"}, 0},
		{[]string{"-v"}, 0},
		{[]string{"-no-such-flag"}, process.ExitConfig},
		{[]string{"-rps", "x"}, process.ExitConfig},
		{[]string{"argument"}, process.ExitConfig},
		{[]string{"-log-level", "x"}, process.ExitConfig},
		{[]string{"-pubkey=", "-pubkey-file", missing}, 1}, // it may come later
		{[]string{"-pubkey=", "-pubkey-file", wrong}, process.ExitConfig},
		{[]string{"-listen", "127.0.0.1"}, process.ExitConfig},
		{[]string{"-listen", "127.0.0.1:no-such-port"}, process.ExitConfig},
		{[]string{"-listen", ln.Addr().String()}, 1},
		{[]string{"-listen", "name.invalid:7000"}, 1},
	} {
		if output, code := runUntil(t, listening, test.args...); code != test.code {
			t.Errorf("%s: exit code %d, expected %d:\n%s", strings.Join(test.args, " "), code, test.code, output)
		}
	}
}
