package main

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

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

	if err := generateKeypair(privkey, bad, true); err == nil {
		t.Fatal("expected an error")
	}
	checkGone(t, privkey)

	writeTestFile(t, privkey, "old key\n")
	if err := generateKeypair(privkey, bad, true); err == nil {
		t.Fatal("expected an error")
	}
	checkContent(t, privkey, "old key\n")
}

func TestGenerateKeypairOneFileForBoth(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "server.key")
	err := generateKeypair(name, name, true)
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
		if err := generateKeypair(name, pubkey, true); err == nil {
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
	if err := generateKeypair(privkey, pubkey, true); err != nil {
		t.Fatal(err)
	}
	checkKeyPair(t, privkey, pubkey)
}

// Without force, nothing that is in a file gets lost.
func TestGenerateKeypairRefusesToOverwrite(t *testing.T) {
	dir := t.TempDir()
	privkey := filepath.Join(dir, "server.key")
	pubkey := filepath.Join(dir, "server.pub")
	refused := func(privkey, pubkey, named string) {
		t.Helper()
		err := generateKeypair(privkey, pubkey, false)
		if err == nil || !strings.Contains(err.Error(), named+" exists") || !strings.Contains(err.Error(), "-force") {
			t.Errorf("got %v", err)
		}
	}

	writeTestFile(t, privkey, "old key\n")
	refused(privkey, pubkey, privkey)
	checkContent(t, privkey, "old key\n")
	checkGone(t, pubkey)

	// The second file is checked before the first one is written.
	other := filepath.Join(dir, "new.key")
	writeTestFile(t, pubkey, "old pubkey\n")
	refused(other, pubkey, pubkey)
	checkGone(t, other)
	checkContent(t, pubkey, "old pubkey\n")

	link := filepath.Join(dir, "link")
	if err := os.Symlink("server.key", link); err == nil {
		refused(link, "", link)
		checkContent(t, privkey, "old key\n")
	}

	// Only regular files count as such.
	if err := generateKeypair(dir, "", false); err == nil || strings.Contains(err.Error(), "-force") {
		t.Errorf("directory: got %v", err)
	}

	if err := generateKeypair(privkey, pubkey, true); err != nil {
		t.Fatal(err)
	}
	checkKeyPair(t, privkey, pubkey)
}

func TestGenerateKeypairEmptyFiles(t *testing.T) {
	dir := t.TempDir()
	privkey := filepath.Join(dir, "server.key")
	pubkey := filepath.Join(dir, "server.pub")
	writeTestFile(t, privkey, "")
	writeTestFile(t, pubkey, "")
	if err := generateKeypair(privkey, pubkey, false); err != nil {
		t.Fatal(err)
	}
	checkKeyPair(t, privkey, pubkey)
}

func TestForceFlag(t *testing.T) {
	name := filepath.Join(t.TempDir(), "server.pub")
	writeTestFile(t, name, "old key\n")
	run := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], args...)
		cmd.Env = append(os.Environ(), runServer+"=1")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	out, err := run("-gen-key", "-pubkey-file", name)
	if err == nil || !strings.Contains(out, "-force replaces it") {
		t.Errorf("without -force: %v, %s", err, out)
	}
	checkContent(t, name, "old key\n")
	if out, err := run("-gen-key", "-force", "-pubkey-file", name); err != nil {
		t.Errorf("with -force: %v, %s", err, out)
	}
	if _, err := readKeyFromFile(name); err != nil {
		t.Error(err)
	}
	out, err = run("-force", "-udp", "127.0.0.1:0", "-domain", "t.example.com",
		"-upstream", "127.0.0.1:9", "-privkey", strings.Repeat("01", 32))
	if err == nil || !strings.Contains(out, "-force may only be used with -gen-key") {
		t.Errorf("-force alone: %v, %s", err, out)
	}
}

// Devices cannot be truncated, and both keys may go to the same one.
func TestGenerateKeypairDevice(t *testing.T) {
	if err := generateKeypair(os.DevNull, os.DevNull, false); err != nil {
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
	if err := generateKeypair(link, filepath.Join(dir, "missing", "server.pub"), false); err == nil {
		t.Fatal("expected an error")
	}
	checkGone(t, target)
	if _, err := os.Lstat(link); err != nil {
		t.Error("the link is gone")
	}
	if err := generateKeypair(link, filepath.Join(dir, "server.pub"), false); err != nil {
		t.Fatal(err)
	}
	checkKeyPair(t, link, filepath.Join(dir, "server.pub"))
}

// On every system, and as any user.
func TestForceReplacesReadOnlyKeys(t *testing.T) {
	dir := t.TempDir()
	privkey := filepath.Join(dir, "server.key")
	pubkey := filepath.Join(dir, "server.pub")
	if err := generateKeypair(privkey, pubkey, false); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pubkey, 0400); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(privkey)
	if err != nil {
		t.Fatal(err)
	}
	if err := generateKeypair(privkey, pubkey, true); err != nil {
		t.Fatal(err)
	}
	checkKeyPair(t, privkey, pubkey)
	if got, err := os.ReadFile(privkey); err != nil || bytes.Equal(got, old) {
		t.Errorf("the key is not new: %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 2 {
		t.Errorf("left behind: %v %v", entries, err)
	}
	for _, name := range []string{privkey, pubkey} {
		if info, err := os.Stat(name); err != nil || info.Mode().Perm()&0222 != 0 {
			t.Errorf("%s is writable: %v", filepath.Base(name), err)
		}
	}
}

// failReplacing makes these calls of replaceFile fail, counted from 1.
func failReplacing(t *testing.T, err error, failing ...int) {
	replace, calls := replaceFile, 0
	t.Cleanup(func() { replaceFile = replace })
	replaceFile = func(from, to string) error {
		if calls++; slices.Contains(failing, calls) {
			return err
		}
		return replace(from, to)
	}
}

// The public key is replaced first. If the private one then cannot be, the old
// public key is put back, and where that fails too, the message says so.
func TestForceWayBack(t *testing.T) {
	for _, failing := range [][]int{{2}, {2, 3}} {
		dir := t.TempDir()
		privkey := filepath.Join(dir, "server.key")
		pubkey := filepath.Join(dir, "server.pub")
		writeTestFile(t, privkey, "old key\n")
		writeTestFile(t, pubkey, "old pubkey\n")
		failReplacing(t, errors.New("no"), failing...)
		err := generateKeypair(privkey, pubkey, true)
		if err == nil {
			t.Fatal("expected an error")
		}
		checkContent(t, privkey, "old key\n")
		says := strings.Contains(err.Error(), "no longer match: only "+pubkey+" has its new key")
		if len(failing) == 1 {
			checkContent(t, pubkey, "old pubkey\n")
			if says {
				t.Errorf("way back: %v", err)
			}
		} else if !says {
			t.Errorf("no way back: %v", err)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 2 {
			t.Errorf("left behind: %v %v", entries, err)
		}
	}
}

// A file that is a mount of its own cannot be renamed over, and is written in
// place.
func TestForceBusyFile(t *testing.T) {
	dir := t.TempDir()
	privkey := filepath.Join(dir, "server.key")
	pubkey := filepath.Join(dir, "server.pub")
	writeTestFile(t, privkey, "old key\n")
	writeTestFile(t, pubkey, "old pubkey\n")
	before, err := os.Stat(privkey)
	if err != nil {
		t.Fatal(err)
	}
	failReplacing(t, &os.LinkError{Op: "rename", Err: syscall.EBUSY}, 2)
	if err := generateKeypair(privkey, pubkey, true); err != nil {
		t.Fatal(err)
	}
	checkKeyPair(t, privkey, pubkey)
	if after, err := os.Stat(privkey); err != nil || !os.SameFile(before, after) {
		t.Errorf("not written in place: %v", err)
	}
}

// A file that was new is deleted again, so the message must not send anyone to
// it.
func TestMismatchWithNewFile(t *testing.T) {
	err := mismatch(errors.New("no"), &keyFile{name: "server.pub", changed: true}, &keyFile{name: "server.key", created: true})
	if got := err.Error(); !strings.Contains(got, "server.pub has a new key, but server.key was not saved") || strings.Contains(got, "match") {
		t.Errorf("got %q", got)
	}
	err = mismatch(errors.New("no"), &keyFile{name: "server.key", changed: true}, &keyFile{name: "server.pub"})
	if got := err.Error(); !strings.Contains(got, "server.key and server.pub no longer match: only server.key has its new key") {
		t.Errorf("got %q", got)
	}
}

// A key file that others can read stays so, and -gen-key says it.
func TestGenerateKeypairReadableHint(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the mode says nothing about who can read a file")
	}
	dir := t.TempDir()
	for _, test := range []struct {
		name  string
		mode  os.FileMode // of the file that is there, or 0
		force bool
		hint  bool
	}{
		{"new", 0, false, false},
		{"empty, for all", 0644, false, true},
		{"empty, for the group", 0640, false, true},
		{"empty, for the owner", 0600, false, false},
		{"replaced, for all", 0644, true, true},
		{"replaced, for the owner", 0400, true, false},
	} {
		privkey := filepath.Join(dir, test.name+".key")
		pubkey := filepath.Join(dir, test.name+".pub")
		if test.mode != 0 {
			content := ""
			if test.force {
				content = "old key\n"
			}
			writeTestFile(t, privkey, content)
			if err := os.Chmod(privkey, test.mode); err != nil {
				t.Fatal(err)
			}
		}
		stderr := os.Stderr
		f, err := os.Create(filepath.Join(dir, test.name+".stderr"))
		if err != nil {
			t.Fatal(err)
		}
		os.Stderr = f
		err = generateKeypair(privkey, pubkey, test.force)
		os.Stderr = stderr
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		said, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		if hint := strings.Contains(string(said), "chmod go-r"); hint != test.hint {
			t.Errorf("%s: said %q", test.name, said)
		}
		info, err := os.Stat(privkey)
		if err != nil {
			t.Fatal(err)
		}
		if want := cmp.Or(test.mode, 0400); info.Mode().Perm() != want {
			t.Errorf("%s: mode %04o, expected %04o", test.name, info.Mode().Perm(), want)
		}
	}
}
