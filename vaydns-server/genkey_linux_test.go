package main

import (
	"bufio"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/net2share/vaydns/noise"
)

func TestGenerateKeypairFullDisk(t *testing.T) {
	privkey := filepath.Join(t.TempDir(), "server.key")
	writeTestFile(t, privkey, "old key\n")
	if err := generateKeypair(privkey, "/dev/full"); err == nil {
		t.Fatal("expected an error")
	}
	checkContent(t, privkey, "old key\n")
}

// The limit of the file size counts for a whole process, so the key is written
// by one of its own.
func TestGenerateKeypairFailedWrite(t *testing.T) {
	const env = "VAYDNS_TEST_KEY"
	if name := os.Getenv(env); name != "" {
		signal.Ignore(syscall.SIGXFSZ)
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{}); err != nil {
			t.Fatal(err)
		}
		if err := generateKeypair(name, ""); err == nil {
			t.Fatal("expected an error")
		}
		return
	}
	privkey := filepath.Join(t.TempDir(), "server.key")
	writeTestFile(t, privkey, "old key\n")
	cmd := exec.Command(os.Args[0], "-test.run=^TestGenerateKeypairFailedWrite$")
	cmd.Env = append(os.Environ(), env+"="+privkey)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	checkContent(t, privkey, "old key\n")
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
	if err := generateKeypair(name, name); err != nil {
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
