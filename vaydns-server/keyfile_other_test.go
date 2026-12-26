//go:build !unix

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// An old file that cannot be removed is no failure: the new key is in place.
func TestReplaceFileCannotRemove(t *testing.T) {
	remove := removeOld
	defer func() { removeOld = remove }()
	called := false
	removeOld = func(string) error {
		called = true
		return errors.New("no")
	}

	dir := t.TempDir()
	from, to := filepath.Join(dir, "new"), filepath.Join(dir, "old")
	writeTestFile(t, from, "new key\n")
	writeTestFile(t, to, "old key\n")
	if err := os.Chmod(to, 0400); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(to, 0600)
	if err := replaceFile(from, to); err != nil {
		t.Fatal(err)
	}
	checkContent(t, to, "new key\n")
	if !called {
		t.Skip("this system renames over a read-only file")
	}
}
