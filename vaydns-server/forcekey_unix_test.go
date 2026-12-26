//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func checkMode(t *testing.T, name string, mode os.FileMode) {
	t.Helper()
	info, err := os.Stat(name)
	if err != nil {
		t.Errorf("%s: %v", filepath.Base(name), err)
	} else if info.Mode().Perm() != mode {
		t.Errorf("%s has mode %v, expected %v", filepath.Base(name), info.Mode(), mode)
	}
}

// checkOnly checks that dir holds these files and no others.
func checkOnly(t *testing.T, dir string, names ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if strings.Join(got, " ") != strings.Join(names, " ") {
		t.Errorf("got the files %v, expected %v", got, names)
	}
}

// oldKeys writes a pair of files as -gen-key leaves them, with these modes.
func oldKeys(t *testing.T, dir string, privMode, pubMode os.FileMode) (privkey, pubkey string) {
	t.Helper()
	privkey, pubkey = filepath.Join(dir, "server.key"), filepath.Join(dir, "server.pub")
	writeTestFile(t, privkey, "old key\n")
	writeTestFile(t, pubkey, "old pubkey\n")
	for name, mode := range map[string]os.FileMode{privkey: privMode, pubkey: pubMode} {
		if err := os.Chmod(name, mode); err != nil {
			t.Fatal(err)
		}
	}
	return privkey, pubkey
}

// The private key is read-only, and can be replaced all the same.
func TestForceReplacesReadOnlyFiles(t *testing.T) {
	dir := t.TempDir()
	privkey, pubkey := oldKeys(t, dir, 0400, 0444)
	// The owner keeps a group that they have set.
	if groups, err := os.Getgroups(); err == nil {
		for _, group := range groups {
			if group != os.Getgid() && os.Chown(privkey, -1, group) == nil {
				defer func() {
					info, err := os.Stat(privkey)
					if err != nil || int(info.Sys().(*syscall.Stat_t).Gid) != group {
						t.Errorf("the group is not %d: %v", group, err)
					}
				}()
				break
			}
		}
	}
	// An open file shows the old content after the new file took its place.
	old, err := os.Open(privkey)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()

	if err := generateKeypair(privkey, pubkey, true); err != nil {
		t.Fatal(err)
	}
	checkKeyPair(t, privkey, pubkey)
	checkMode(t, privkey, 0400)
	checkMode(t, pubkey, 0444)
	checkOnly(t, dir, "server.key", "server.pub")
	content := make([]byte, 100)
	if n, _ := old.Read(content); string(content[:n]) != "old key\n" {
		t.Errorf("the old file was written to: %q", content[:n])
	}
}

func TestForceKeepsLinks(t *testing.T) {
	dir := t.TempDir()
	privkey, _ := oldKeys(t, dir, 0400, 0444)
	links := t.TempDir()
	link := filepath.Join(links, "link")
	if err := os.Symlink(privkey, link); err != nil {
		t.Fatal(err)
	}
	pubkey := filepath.Join(links, "new.pub")
	if err := generateKeypair(link, pubkey, true); err != nil {
		t.Fatal(err)
	}
	checkKeyPair(t, privkey, pubkey)
	if target, err := os.Readlink(link); err != nil || target != privkey {
		t.Errorf("the link: %q, %v", target, err)
	}
}

// Standard output stays the file that it goes to.
func TestForceWritesStandardStreamInPlace(t *testing.T) {
	name := filepath.Join(t.TempDir(), "out")
	writeTestFile(t, name, "old content\n")
	out, err := os.OpenFile(name, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	stdout := os.Stdout
	os.Stdout = out
	defer func() { os.Stdout = stdout }()
	before, _ := os.Stat(name)
	if r, err := prepareReplacement(name, []byte("new\n")); r != nil || err != nil {
		t.Errorf("got %v, %v", r, err)
	}
	if after, _ := os.Stat(name); !os.SameFile(before, after) {
		t.Error("another file")
	}
}

// Nothing changes if one of the keys cannot be written.
func TestForceKeepsOldPair(t *testing.T) {
	dir := t.TempDir()
	privkey, pubkey := oldKeys(t, dir, 0400, 0444)
	for _, pair := range [][2]string{
		{privkey, filepath.Join(dir, "missing", "server.pub")},
		{privkey, dir},
		{filepath.Join(dir, "missing", "server.key"), pubkey},
	} {
		if err := generateKeypair(pair[0], pair[1], true); err == nil {
			t.Error("expected an error")
		}
		checkContent(t, privkey, "old key\n")
		checkContent(t, pubkey, "old pubkey\n")
		checkOnly(t, dir, "server.key", "server.pub")
	}
}

// Without the right to add files to the directory, a writable file is written
// in place, and a read-only one stays as it is.
func TestForceInReadOnlyDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may write anywhere")
	}
	dir := t.TempDir()
	privkey, pubkey := oldKeys(t, dir, 0600, 0600)
	writeTestFile(t, privkey, strings.Repeat("x", 200))
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	if err := generateKeypair(privkey, pubkey, true); err != nil {
		t.Fatal(err)
	}
	checkKeyPair(t, privkey, pubkey)
	checkMode(t, privkey, 0600)

	if err := os.Chmod(privkey, 0400); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(privkey)
	if err != nil {
		t.Fatal(err)
	}
	if err := generateKeypair(privkey, "", true); !os.IsPermission(err) {
		t.Errorf("got %v", err)
	}
	checkContent(t, privkey, string(before))
}

// A new file gets the owner of the old one, or the old one is written in place.
func TestForceKeepsOwner(t *testing.T) {
	keep := keepOwner
	defer func() { keepOwner = keep }()
	calls := 0
	keepOwner = func(*os.File, os.FileInfo) error {
		calls++
		return syscall.EPERM // as for the file of another user
	}

	dir := t.TempDir()
	privkey, pubkey := oldKeys(t, dir, 0600, 0600)
	before, err := os.Stat(privkey)
	if err != nil {
		t.Fatal(err)
	}
	if err := generateKeypair(privkey, pubkey, true); err != nil {
		t.Fatal(err)
	}
	checkKeyPair(t, privkey, pubkey)
	checkOnly(t, dir, "server.key", "server.pub")
	if after, err := os.Stat(privkey); err != nil || !os.SameFile(before, after) || calls == 0 {
		t.Errorf("replaced by a file without the owner: %v", err)
	}
}

func TestForceOverAnotherUsersFiles(t *testing.T) {
	dir := t.TempDir()
	privkey, pubkey := oldKeys(t, dir, 0400, 0444)
	const other = 65534
	for _, name := range []string{privkey, pubkey} {
		if err := os.Chown(name, other, other); err != nil {
			t.Skip("only root can try this: ", err)
		}
	}
	if err := generateKeypair(privkey, pubkey, true); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{privkey, pubkey} {
		info, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		if stat := info.Sys().(*syscall.Stat_t); stat.Uid != other || stat.Gid != other {
			t.Errorf("%s belongs to %d:%d", filepath.Base(name), stat.Uid, stat.Gid)
		}
	}
}

// Who controls the directory can put a link in the place of the new file while it
// is made. Nothing may follow it.
func TestForceFollowsNoLinkFromDirectory(t *testing.T) {
	dir := t.TempDir()
	privkey, pubkey := oldKeys(t, dir, 0400, 0444)
	victim := filepath.Join(t.TempDir(), "victim")
	writeTestFile(t, victim, "secret\n")
	keep := keepOwner
	defer func() { keepOwner = keep }()
	keepOwner = func(f *os.File, info os.FileInfo) error {
		if err := os.Remove(f.Name()); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, f.Name()); err != nil {
			t.Fatal(err)
		}
		return keep(f, info)
	}
	generateKeypair(privkey, pubkey, true) // whatever comes of it
	checkMode(t, victim, 0600)
	checkContent(t, victim, "secret\n")
}

// Nor may the way back read through a link that has taken the place of the old
// public key.
func TestForceWayBackReadsNoLink(t *testing.T) {
	dir := t.TempDir()
	privkey, pubkey := oldKeys(t, dir, 0400, 0444)
	victim := filepath.Join(t.TempDir(), "victim")
	writeTestFile(t, victim, "secret\n")
	keep, replace := keepOwner, replaceFile
	defer func() { keepOwner, replaceFile = keep, replace }()
	calls := 0
	keepOwner = func(f *os.File, info os.FileInfo) error {
		if calls++; calls == 2 { // both old files are found
			if err := os.Remove(pubkey); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(victim, pubkey); err != nil {
				t.Fatal(err)
			}
		}
		return keep(f, info)
	}
	replaceFile = func(from, to string) error {
		names, err := filepath.Glob(filepath.Join(dir, ".key-*"))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			if content, _ := os.ReadFile(name); strings.Contains(string(content), "secret") {
				t.Errorf("%s holds what the link leads to", filepath.Base(name))
			}
		}
		return replace(from, to)
	}
	if err := generateKeypair(privkey, pubkey, true); err != nil {
		t.Fatal(err)
	}
	checkContent(t, victim, "secret\n")
}
