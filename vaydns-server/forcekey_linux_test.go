package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A key file that is a mount of its own cannot be renamed over. It is written in
// place, and where that is not allowed, the old pair stays. The mount is made in
// namespaces of the test's own, which not every system allows.
func TestForceMountedFile(t *testing.T) {
	const env = "VAYDNS_TEST_MOUNT"
	if dir := os.Getenv(env); dir != "" {
		testForceMountedFile(t, dir)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestForceMountedFile$", "-test.v")
	cmd.Env = append(os.Environ(), env+"="+t.TempDir())
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState == nil || strings.Contains(string(out), "--- SKIP") {
		t.Skipf("not possible here: %v %s", err, out)
	}
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

func testForceMountedFile(t *testing.T, dir string) {
	privkey, pubkey := oldKeys(t, dir, 0600, 0444)
	source := filepath.Join(t.TempDir(), "source")
	writeTestFile(t, source, "mounted key\n")
	// Keeps the mounts of this namespace to itself.
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		t.Skip(err)
	}
	if err := syscall.Mount(source, privkey, "", syscall.MS_BIND, ""); err != nil {
		t.Skip(err)
	}
	defer syscall.Unmount(privkey, 0)

	if err := generateKeypair(privkey, pubkey, true); err != nil {
		t.Fatal(err)
	}
	checkKeyPair(t, privkey, pubkey)
	checkKeyPair(t, source, pubkey)
	checkOnly(t, dir, "server.key", "server.pub")

	// A mount that is read-only.
	before, err := os.ReadFile(pubkey)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount("", privkey, "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY, ""); err != nil {
		t.Skip(err)
	}
	if err := generateKeypair(privkey, pubkey, true); err == nil || strings.Contains(err.Error(), "match") {
		t.Fatalf("got %v", err)
	}
	checkContent(t, pubkey, string(before))
	checkKeyPair(t, privkey, pubkey)
	checkMode(t, pubkey, 0444)
	checkOnly(t, dir, "server.key", "server.pub")

	// Where the way back cannot be prepared, the message says what there is. It
	// is the third new file.
	keep, calls := keepOwner, 0
	keepOwner = func(f *os.File, info os.FileInfo) error {
		if calls++; calls == 3 {
			return syscall.EPERM
		}
		return keep(f, info)
	}
	if err := generateKeypair(privkey, pubkey, true); err == nil || !strings.Contains(err.Error(), "only "+pubkey+" has its new key") {
		t.Errorf("no way back: got %v", err)
	}
	keepOwner = keep

	// A key that standard output goes to is written in place. If the other one
	// then fails, the message says that they do not belong together.
	mismatched := func(stream, privkey, pubkey, expected string) {
		t.Helper()
		f, err := os.OpenFile(stream, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		stdout := os.Stdout
		os.Stdout = f
		err = generateKeypair(privkey, pubkey, true)
		os.Stdout = stdout
		if err == nil || !strings.Contains(err.Error(), "no longer match") || !strings.Contains(err.Error(), expected) {
			t.Errorf("got %v", err)
		}
	}
	if err := os.Chmod(pubkey, 0600); err != nil {
		t.Fatal(err)
	}
	mismatched(pubkey, privkey, pubkey, "only "+pubkey+" has its new key")

	// The other way around: the public key is the one that cannot be replaced.
	if err := syscall.Unmount(privkey, 0); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount(source, pubkey, "", syscall.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	defer syscall.Unmount(pubkey, 0)
	if err := syscall.Mount("", pubkey, "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY, ""); err != nil {
		t.Skip(err)
	}
	if err := os.Chmod(privkey, 0600); err != nil {
		t.Fatal(err)
	}
	mismatched(privkey, privkey, pubkey, "only "+privkey+" has its new key")
}
