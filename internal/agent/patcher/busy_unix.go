//go:build !windows

package patcher

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

// locks are held by a package manager from the start of an installation to
// its end.
var locks = []struct {
	path  string
	flock bool // apk 2 uses flock, the others fcntl
}{
	{"/var/lib/dpkg/lock-frontend", false},
	{"/var/lib/dpkg/lock", false},
	{"/var/lib/rpm/.rpm.lock", false},
	{"/usr/lib/sysimage/rpm/.rpm.lock", false},
	{"/lib/apk/db/lock", true},
	{"/lib/apk/db/lock", false},
}

// Installing names the program that is installing packages on this host
// right now; "" if there is none. A restart would cut it off, half-way.
func Installing() string { return installing("") }

func installing(root string) string {
	for _, l := range locks {
		pid, held := holder(root+l.path, l.flock)
		if !held {
			continue
		}
		who := "a package manager"
		if pid > 0 {
			who = fmt.Sprintf("process %d", pid)
			if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); err == nil {
				who = fmt.Sprintf("%s (process %d)", strings.TrimSpace(string(b)), pid)
			}
		}
		return who + " is installing packages (it holds " + l.path + ")"
	}
	return ""
}

// holder reports whether another process has locked a file, and which one
// where that can be seen.
func holder(path string, flock bool) (pid int, held bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	if flock {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
		return 0, errors.Is(err, syscall.EWOULDBLOCK)
	}
	l := syscall.Flock_t{Type: syscall.F_RDLCK, Whence: io.SeekStart}
	if err := syscall.FcntlFlock(f.Fd(), syscall.F_GETLK, &l); err != nil || l.Type == syscall.F_UNLCK {
		return 0, false
	}
	return int(l.Pid), true
}
