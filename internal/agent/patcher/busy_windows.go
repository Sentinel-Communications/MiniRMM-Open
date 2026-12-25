//go:build windows

package patcher

// Installing: Windows finishes or undoes what a restart interrupts by
// itself.
func Installing() string { return "" }
