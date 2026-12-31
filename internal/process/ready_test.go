package process

import (
	"os"
	"testing"
)

// Programs that this one starts must not speak to systemd in its name.
func TestReadyKeepsSocket(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", t.TempDir()+"/missing")
	Ready()
	if name, ok := os.LookupEnv("NOTIFY_SOCKET"); ok {
		t.Errorf("NOTIFY_SOCKET is still %q", name)
	}
}
