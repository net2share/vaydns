package main

import (
	"net"
	"os"
	"os/exec"
	"syscall"
	"testing"

	log "github.com/sirupsen/logrus"
)

// Without a free file, there is no socket for a new fallback sender. The test
// runs in a process of its own, to lower the limit.
func TestFallbackSocketWarnings(t *testing.T) {
	const env = "VAYDNS_TEST_NO_FILES"
	if os.Getenv(env) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestFallbackSocketWarnings$", "-test.v")
		cmd.Env = append(os.Environ(), env+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	hook := recordLog(t, log.InfoLevel)
	server, client := udpPair(t)
	m := NewFallbackManager(server, client.LocalAddr())
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	limit.Cur = 0
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	port := 1000
	expectOne(t, hook, &m.socketWarning, "failed to create fallback socket", func() {
		port++
		m.HandlePacket([]byte("junk"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	})
}
