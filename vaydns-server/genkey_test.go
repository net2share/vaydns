package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/net2share/vaydns/noise"
)

func writeTestFile(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func checkContent(t *testing.T, name, content string) {
	t.Helper()
	got, err := os.ReadFile(name)
	if err != nil || string(got) != content {
		t.Errorf("%s: got %q, %v; expected %q", filepath.Base(name), got, err, content)
	}
}

func checkGone(t *testing.T, name string) {
	t.Helper()
	if _, err := os.Lstat(name); !os.IsNotExist(err) {
		t.Errorf("%s is left behind: %v", filepath.Base(name), err)
	}
}

// checkKeyPair reads both files and checks that the keys belong together.
func checkKeyPair(t *testing.T, privkeyFilename, pubkeyFilename string) {
	t.Helper()
	privkey, err := readKeyFromFile(privkeyFilename)
	if err != nil {
		t.Fatal(err)
	}
	pubkey, err := readKeyFromFile(pubkeyFilename)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pubkey, noise.PubkeyFromPrivkey(privkey)) {
		t.Error("the keys do not belong together")
	}
}

func TestGenerateKeypairKeepsFilesOnFailure(t *testing.T) {
	dir := t.TempDir()
	privkey := filepath.Join(dir, "server.key")
	bad := filepath.Join(dir, "missing", "server.pub")

	if err := generateKeypair(privkey, bad); err == nil {
		t.Fatal("expected an error")
	}
	checkGone(t, privkey)

	writeTestFile(t, privkey, "old key\n")
	if err := generateKeypair(privkey, bad); err == nil {
		t.Fatal("expected an error")
	}
	checkContent(t, privkey, "old key\n")
}

func TestGenerateKeypairOneFileForBoth(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "server.key")
	err := generateKeypair(name, name)
	if err == nil || !strings.Contains(err.Error(), "different files") {
		t.Errorf("new file: got %v", err)
	}
	checkGone(t, name)

	writeTestFile(t, name, "old key\n")
	link := filepath.Join(dir, "link")
	if err := os.Link(name, link); err != nil {
		t.Skip(err)
	}
	for _, pubkey := range []string{name, link} {
		if err := generateKeypair(name, pubkey); err == nil {
			t.Errorf("%s: expected an error", filepath.Base(pubkey))
		}
		checkContent(t, name, "old key\n")
	}
}

func TestGenerateKeypairExistingFiles(t *testing.T) {
	dir := t.TempDir()
	privkey := filepath.Join(dir, "server.key")
	pubkey := filepath.Join(dir, "server.pub")
	// One file is longer than a key file, the other one is empty.
	writeTestFile(t, privkey, strings.Repeat("x", 200))
	writeTestFile(t, pubkey, "")
	if err := generateKeypair(privkey, pubkey); err != nil {
		t.Fatal(err)
	}
	checkKeyPair(t, privkey, pubkey)
}

// Devices cannot be truncated, and both keys may go to the same one.
func TestGenerateKeypairDevice(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no /dev/null")
	}
	if err := generateKeypair(os.DevNull, os.DevNull); err != nil {
		t.Fatal(err)
	}
}

// The target of a link is created, and deleted again on failure.
func TestGenerateKeypairLinkWithoutTarget(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "server.key")
	target := filepath.Join(dir, "target")
	if err := os.Symlink("target", link); err != nil {
		t.Skip(err)
	}
	if err := generateKeypair(link, filepath.Join(dir, "missing", "server.pub")); err == nil {
		t.Fatal("expected an error")
	}
	checkGone(t, target)
	if _, err := os.Lstat(link); err != nil {
		t.Error("the link is gone")
	}
	if err := generateKeypair(link, filepath.Join(dir, "server.pub")); err != nil {
		t.Fatal(err)
	}
	checkKeyPair(t, link, filepath.Join(dir, "server.pub"))
}
