package main

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// acl returns a POSIX ACL in the form of the extended attribute: that of a mode,
// which also lets one more user read.
func acl(mode os.FileMode, user int) []byte {
	b := binary.LittleEndian.AppendUint32(nil, 2) // version
	add := func(tag, perm uint16, id uint32) {
		b = binary.LittleEndian.AppendUint16(b, tag)
		b = binary.LittleEndian.AppendUint16(b, perm)
		b = binary.LittleEndian.AppendUint32(b, id)
	}
	const none = 1<<32 - 1
	add(0x01, uint16(mode>>6&7), none) // owner
	add(0x02, 4, uint32(user))         // a user
	add(0x04, 0, none)                 // owning group
	add(0x10, 4, none)                 // mask, which shows as group permission
	add(0x20, uint16(mode&7), none)    // others
	return b
}

func setACL(t *testing.T, name, attr string, value []byte) {
	t.Helper()
	if err := syscall.Setxattr(name, attr, value, 0); err != nil {
		t.Skip("no ACLs here: ", err)
	}
}

// A new file would lose the ACL, and its group could read what the mask showed.
func TestForceRefusesACL(t *testing.T) {
	for _, which := range []string{"server.key", "server.pub"} {
		dir := t.TempDir()
		privkey, pubkey := oldKeys(t, dir, 0400, 0444)
		setACL(t, filepath.Join(dir, which), accessACL, acl(0400, os.Getuid()))
		err := generateKeypair(privkey, pubkey, true)
		if err == nil || !strings.Contains(err.Error(), which+" has an ACL") || !strings.Contains(err.Error(), "setfacl -b") {
			t.Errorf("%s: got %v", which, err)
		}
		checkContent(t, privkey, "old key\n")
		checkContent(t, pubkey, "old pubkey\n")
		checkOnly(t, dir, "server.key", "server.pub")
	}
}

// Nor does a new file get more readers from the ACL that its directory gives.
func TestForceTakesNoACLOfDirectory(t *testing.T) {
	dir := t.TempDir()
	privkey, pubkey := oldKeys(t, dir, 0440, 0444)
	setACL(t, dir, "system.posix_acl_default", acl(0700, os.Getuid()))
	if err := generateKeypair(privkey, pubkey, true); err != nil {
		t.Fatal(err)
	}
	checkKeyPair(t, privkey, pubkey)
	checkMode(t, privkey, 0440)
	for _, name := range []string{privkey, pubkey} {
		if _, err := syscall.Getxattr(name, accessACL, nil); !errors.Is(err, syscall.ENODATA) {
			t.Errorf("%s has an ACL: %v", filepath.Base(name), err)
		}
	}
}

// The ACL that is taken from the new file is not that of a file that a link in
// its place leads to.
func TestForceKeepsACLBehindLink(t *testing.T) {
	dir := t.TempDir()
	privkey, pubkey := oldKeys(t, dir, 0400, 0444)
	victim := filepath.Join(t.TempDir(), "victim")
	writeTestFile(t, victim, "secret\n")
	setACL(t, victim, accessACL, acl(0600, os.Getuid()))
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
	if has, err := hasACL(victim); !has || err != nil {
		t.Errorf("the ACL is gone: %v", err)
	}
}
