//go:build unix

package main

import (
	"os"
	"syscall"
)

// noFollow opens what a name is, not what it leads to, and does not wait for
// the other end of a FIFO.
const noFollow = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// keepOwner gives f the owner and the group of the file that info describes. It
// is a variable for tests.
var keepOwner = func(f *os.File, info os.FileInfo) error {
	old, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	err := f.Chown(int(old.Uid), int(old.Gid))
	// The group does not matter if it may do what everyone may.
	perm := info.Mode().Perm()
	if err != nil && int(old.Uid) == os.Geteuid() && perm>>3&7 == perm&7 {
		return nil
	}
	return err
}

// replaceFile is a variable for tests.
var replaceFile = os.Rename

// othersCanRead reports whether others than the owner can read the file of info.
func othersCanRead(info os.FileInfo) bool {
	return info.Mode().Perm()&0044 != 0
}
