package main

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

const accessACL = "system.posix_acl_access"

// hasACL reports whether name has a POSIX ACL beyond its mode.
func hasACL(name string) (bool, error) {
	_, err := syscall.Getxattr(name, accessACL, nil)
	if errors.Is(err, syscall.ENODATA) || errors.Is(err, syscall.ENOTSUP) {
		return false, nil
	}
	return err == nil, err
}

// removeACL leaves f with its mode only.
func removeACL(f *os.File) error {
	err := unix.Fremovexattr(int(f.Fd()), accessACL)
	if errors.Is(err, syscall.ENODATA) || errors.Is(err, syscall.ENOTSUP) {
		return nil
	}
	return err
}
