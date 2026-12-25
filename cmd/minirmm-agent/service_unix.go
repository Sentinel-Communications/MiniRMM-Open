//go:build !windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// runAsService: on Linux, systemd or OpenRC run `minirmm-agent run` as a
// plain process, so there's nothing to do here.
func runAsService(string) (bool, error) { return false, nil }

func cmdService([]string) error {
	return errors.New("the service command is for Windows; on Linux install.sh sets up the systemd or OpenRC service")
}

const serviceUsage = ""

// logMax is how large the log may grow under OpenRC, plus one old copy.
const logMax = 5 << 20

// tidyLog keeps the log small under OpenRC, which appends the agent's
// output to a plain file that nothing else looks after.
func tidyLog(ctx context.Context, log *slog.Logger) {
	if os.Getenv("RC_SVCNAME") == "" {
		return
	}
	for {
		if err := trimLog(os.Stderr, logMax); err != nil {
			log.Warn("the log file could not be shortened", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(24 * time.Hour):
		}
	}
}

// trimLog moves what a log file holds to <name>.1 once it is over max. The
// file itself stays, as the service manager has it open for appending.
func trimLog(f *os.File, max int64) error {
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= max {
		return err
	}
	if fl, err := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0); err != nil || fl&unix.O_APPEND == 0 {
		return err
	}
	path, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	if err != nil {
		return err
	}
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	old := path + ".1"
	_ = os.Remove(old)
	out, err := os.OpenFile(old, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	// The end of a very long one is enough.
	if _, err = in.Seek(-min(fi.Size(), 2*max), io.SeekEnd); err == nil {
		_, err = io.Copy(out, in)
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return f.Truncate(0)
}
