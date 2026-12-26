//go:build unix

package process

import (
	"strings"
	"testing"
)

// Only root without its capabilities cannot open the files of others, which a
// test cannot count on, so the texts are checked by themselves.
func TestHint(t *testing.T) {
	for _, test := range []struct {
		uid, owner int
		dir        bool
		expected   string
	}{
		{0, 65532, false, "root without the right to open files of others, and /keys/server.key belongs to user 65532"},
		{0, 1000, true, "--user 1000), or add the capability DAC_OVERRIDE"},
		{65532, 0, false, `run "chown 65532 /keys/server.key" as root`},
		{65532, 1000, true, "use a directory of user 65532"},
	} {
		if got := hint(test.uid, test.owner, "/keys/server.key", test.dir); !strings.Contains(got, test.expected) {
			t.Errorf("%+v: got %q", test, got)
		}
	}
}
