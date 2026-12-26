//go:build !linux

package main

import "os"

// POSIX ACLs, which show in the mode of a file, are looked for on Linux only.
func hasACL(string) (bool, error) { return false, nil }

func removeACL(*os.File) error { return nil }
