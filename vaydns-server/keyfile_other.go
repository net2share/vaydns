//go:build !unix

package main

import (
	"fmt"
	"os"
)

// keepOwner does nothing: a new file gets the permissions of its directory. It
// is a variable as on other systems.
var keepOwner = func(*os.File, os.FileInfo) error {
	return nil
}

// removeOld removes the file that a new one has replaced.
var removeOld = os.Remove

// othersCanRead is false: the mode says nothing about who can read a file here.
func othersCanRead(os.FileInfo) bool {
	return false
}

// Windows has no such flag.
const noFollow = 0

// replaceFile is os.Rename, but also replaces a read-only file, which Windows
// does not rename over. It is a variable for tests.
var replaceFile = func(from, to string) error {
	err := os.Rename(from, to)
	if err == nil {
		return nil
	}
	old := from + ".old"
	if os.Rename(to, old) != nil {
		return err
	}
	if err := os.Rename(from, to); err != nil {
		if restoreErr := os.Rename(old, to); restoreErr != nil {
			return fmt.Errorf("%w; the old key is in %s", err, old)
		}
		return err
	}
	// The new key is in place, so this is no failure.
	if err := removeOld(old); err != nil {
		fmt.Fprintf(os.Stderr, "warning: cannot remove %s, which holds the old key: %v\n", old, err)
	}
	return nil
}
