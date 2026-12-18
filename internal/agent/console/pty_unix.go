//go:build !windows

package console

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type unixPTY struct {
	master *os.File
	cmd    *exec.Cmd
	once   sync.Once
	done   chan struct{} // the shell has ended
	code   int
	size   atomic.Uint32 // cols<<16 | rows, as last asked for
}

// startShell starts the account's login shell on a new pseudo terminal, in
// its own session, with a clean environment.
func startShell(account string, cols, rows int, id string) (Terminal, error) {
	a, err := lookup(account)
	if err != nil {
		return nil, err
	}
	master, slave, err := openPTY()
	if err != nil {
		return nil, fmt.Errorf("no terminal: %w", err)
	}
	defer slave.Close()
	p := &unixPTY{master: master, done: make(chan struct{})}
	_ = p.Resize(cols, rows)
	home := a.home
	if fi, err := os.Stat(home); err != nil || !fi.IsDir() {
		home = "/"
	}
	lang := os.Getenv("LANG")
	if l := strings.ToLower(lang); !strings.Contains(l, "utf-8") && !strings.Contains(l, "utf8") {
		lang = "C.UTF-8" // the browser's terminal speaks UTF-8 only
	}
	p.cmd = &exec.Cmd{
		Path: a.shell,
		Args: []string{"-" + filepath.Base(a.shell)}, // the dash makes it a login shell
		Dir:  home,
		Env: []string{"TERM=xterm-256color", "HOME=" + a.home, "USER=" + a.name, "LOGNAME=" + a.name, "SHELL=" + a.shell,
			"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=" + lang, "MINIRMM_CONSOLE=" + id},
		Stdin: slave, Stdout: slave, Stderr: slave,
		SysProcAttr: &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0},
	}
	if a.uid != uint32(os.Geteuid()) || os.Geteuid() == 0 {
		p.cmd.SysProcAttr.Credential = &syscall.Credential{Uid: a.uid, Gid: a.gid, Groups: a.groups}
		_ = slave.Chown(int(a.uid), int(a.gid)) // so the shell can reopen its terminal
	}
	if err := p.cmd.Start(); err != nil {
		master.Close()
		return nil, err
	}
	go func() {
		_ = p.cmd.Wait()
		p.code = p.cmd.ProcessState.ExitCode()
		close(p.done)
	}()
	return p, nil
}

func openPTY() (master, slave *os.File, err error) {
	master, err = os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	var n int
	err = control(master, func(fd int) error {
		if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
			return err
		}
		n, err = unix.IoctlGetInt(fd, unix.TIOCGPTN)
		return err
	})
	if err == nil {
		slave, err = os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|unix.O_NOCTTY, 0)
	}
	if err != nil {
		master.Close()
		return nil, nil, err
	}
	return master, slave, nil
}

// control runs f on the descriptor without switching the file to blocking
// mode, as Fd() would: closing it must wake a blocked Read.
func control(f *os.File, fn func(fd int) error) error {
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	if err := rc.Control(func(fd uintptr) { ferr = fn(int(fd)) }); err != nil {
		return err
	}
	return ferr
}

func (p *unixPTY) Read(b []byte) (int, error)  { return p.master.Read(b) }
func (p *unixPTY) Write(b []byte) (int, error) { return p.master.Write(b) }

// Resize sets the terminal's size, and looks again shortly after: bash's
// line editor reads the size and writes it back at every prompt, which now
// and then undoes a change made in between.
func (p *unixPTY) Resize(cols, rows int) error {
	want := uint32(uint16(cols))<<16 | uint32(uint16(rows))
	p.size.Store(want)
	err := p.setSize(want)
	for _, d := range []time.Duration{50 * time.Millisecond, 500 * time.Millisecond} {
		time.AfterFunc(d, func() {
			if p.size.Load() == want {
				_ = p.setSize(want)
			}
		})
	}
	return err
}

// setSize changes the size if it is another one.
func (p *unixPTY) setSize(v uint32) error {
	w := unix.Winsize{Col: uint16(v >> 16), Row: uint16(v)}
	return control(p.master, func(fd int) error {
		if now, err := unix.IoctlGetWinsize(fd, unix.TIOCGWINSZ); err == nil && now.Col == w.Col && now.Row == w.Row {
			return nil
		}
		return unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &w)
	})
}

func (p *unixPTY) Wait() int { <-p.done; return p.code }

// Close hangs up the terminal, which sends SIGHUP to what runs on it, and
// kills the shell and its process group if they don't go.
func (p *unixPTY) Close() {
	p.once.Do(func() {
		pid := p.cmd.Process.Pid
		p.master.Close()
		select {
		case <-p.done:
			return
		case <-time.After(2 * time.Second):
		}
		// Not yet waited for, so the number still belongs to the shell.
		_ = unix.Kill(-pid, unix.SIGKILL)
		<-p.done
	})
}

type account struct {
	name, home, shell string
	uid, gid          uint32
	groups            []uint32
}

// lookup finds a local account in /etc/passwd.
func lookup(name string) (*account, error) {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		c := strings.Split(sc.Text(), ":")
		if len(c) != 7 || c[0] != name {
			continue
		}
		uid, err1 := strconv.ParseUint(c[2], 10, 32)
		gid, err2 := strconv.ParseUint(c[3], 10, 32)
		if err := errors.Join(err1, err2); err != nil {
			return nil, err
		}
		a := &account{name: name, home: c[5], shell: c[6], uid: uint32(uid), gid: uint32(gid)}
		if a.shell == "" {
			a.shell = "/bin/sh"
		}
		if !filepath.IsAbs(a.home) {
			a.home = "/"
		}
		a.groups = []uint32{a.gid}
		if u, err := user.Lookup(name); err == nil {
			ids, _ := u.GroupIds()
			for _, s := range ids {
				if g, err := strconv.ParseUint(s, 10, 32); err == nil && uint32(g) != a.gid {
					a.groups = append(a.groups, uint32(g))
				}
			}
		}
		return a, nil
	}
	return nil, fmt.Errorf("no local account %q on this host (remote_console.user)", name)
}
