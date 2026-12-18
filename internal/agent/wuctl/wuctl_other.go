//go:build !windows

package wuctl

// Ensure does nothing outside Windows.
func Ensure(string) Status { return Status{} }

// Restore does nothing outside Windows.
func Restore(string) error { return nil }
