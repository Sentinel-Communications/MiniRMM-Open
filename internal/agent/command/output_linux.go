//go:build linux

package command

import (
	"os"

	"golang.org/x/sys/unix"
)

// newOutput is a file in memory, so that a full disk can't stop an
// installation; one on disk where the kernel has none.
func newOutput() (*output, error) {
	fd, err := unix.MemfdCreate("minirmm-output", unix.MFD_CLOEXEC)
	if err != nil {
		return diskOutput()
	}
	// Writers append, whatever their offset is.
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFL, unix.O_RDWR|unix.O_APPEND); err != nil {
		unix.Close(fd)
		return diskOutput()
	}
	f := os.NewFile(uintptr(fd), "minirmm-output")
	return &output{w: f, r: f, close: func() { f.Close() }}, nil
}
