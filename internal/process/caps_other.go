//go:build !linux

package process

// RaiseNetBindService does nothing where there are no capabilities.
func RaiseNetBindService() {}
