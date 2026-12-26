package main

import (
	"bufio"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/net2share/vaydns/noise"
)

func TestGenerateKeypairFullDisk(t *testing.T) {
	privkey := filepath.Join(t.TempDir(), "server.key")
	writeTestFile(t, privkey, "old key\n")
	if err := generateKeypair(privkey, "/dev/full", true); err == nil {
		t.Fatal("expected an error")
	}
	checkContent(t, privkey, "old key\n")
}

// Written in place, the public key is first. If the private one then fails, the
// message says that they do not belong together.
func TestGenerateKeypairHalfWritten(t *testing.T) {
	pubkey := filepath.Join(t.TempDir(), "server.pub")
	writeTestFile(t, pubkey, "")
	err := generateKeypair("/dev/full", pubkey, false)
	if err == nil || !strings.Contains(err.Error(), "only "+pubkey+" has its new key") {
		t.Errorf("got %v", err)
	}
	// Nothing is left of a file that was new.
	err = generateKeypair("/dev/full", pubkey+".new", false)
	if err == nil || strings.Contains(err.Error(), "new key") {
		t.Errorf("new file: got %v", err)
	}
}

// The limit of the file size counts for a whole process, so the keys are written
// by one of its own. A full disk fails in the same way.
func TestGenerateKeypairFailedWrite(t *testing.T) {
	const env = "VAYDNS_TEST_KEY"
	if dir := os.Getenv(env); dir != "" {
		signal.Ignore(syscall.SIGXFSZ)
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 10, Max: 10}); err != nil {
			t.Fatal(err)
		}
		if err := generateKeypair(filepath.Join(dir, "server.key"), filepath.Join(dir, "server.pub"), true); err == nil {
			t.Fatal("expected an error")
		}
		return
	}
	dir := t.TempDir()
	privkey, pubkey := oldKeys(t, dir, 0400, 0444)
	cmd := exec.Command(os.Args[0], "-test.run=^TestGenerateKeypairFailedWrite$")
	cmd.Env = append(os.Environ(), env+"="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	checkContent(t, privkey, "old key\n")
	checkContent(t, pubkey, "old pubkey\n")
	checkOnly(t, dir, "server.key", "server.pub")
}

// Both keys on one stream come in the same order as before.
func TestGenerateKeypairOneStream(t *testing.T) {
	name := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(name, 0600); err != nil {
		t.Fatal(err)
	}
	// Opened for both, a FIFO does not wait for the other end.
	f, err := os.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := generateKeypair(name, name, false); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(f)
	var keys [2]string
	for i := range keys {
		if keys[i], err = r.ReadString('\n'); err != nil {
			t.Fatal(err)
		}
	}
	privkey, err := noise.DecodeKey(keys[0][:len(keys[0])-1])
	if err != nil {
		t.Fatal(err)
	}
	if got := noise.EncodeKey(noise.PubkeyFromPrivkey(privkey)) + "\n"; got != keys[1] {
		t.Error("the private key does not come first")
	}
}
