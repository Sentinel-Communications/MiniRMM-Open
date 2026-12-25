//go:build !linux

package command

func newOutput() (*output, error) { return diskOutput() }
