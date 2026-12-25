// Package command runs the programs the agent needs, so that none of them
// can hold the agent up, and none is cut off where that does harm.
//
//   - New is for programs that look something up. When their context ends
//     they are killed with everything they started, and a program they left
//     in the background that keeps the output open is not waited for.
//   - Finish is for programs that change the system, above all package
//     managers. They are never killed: one that is stopped half-way leaves
//     packages broken, and every later installation fails until someone
//     repairs that by hand.
package command

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Linger is how long the output of a program that ended may stay open: a
// service it started may have inherited it, and holds it for good.
var Linger = 5 * time.Second

// New is exec.CommandContext with those limits. Pass what Run, Output or
// CombinedOutput return through OK.
func New(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	ownGroup(cmd)
	cmd.WaitDelay = Linger
	return cmd
}

// OK is nil for a program that ended well, even if something it started
// still held its output.
func OK(err error) error {
	if errors.Is(err, exec.ErrWaitDelay) {
		return nil
	}
	return err
}

// LeftRunning: Finish stopped waiting, and the program goes on.
type LeftRunning struct {
	Name string
	PID  int
	Why  string
}

func (e *LeftRunning) Error() string {
	return fmt.Sprintf("%s; %s (process %d) was left running, because stopping it half-way does harm", e.Why, e.Name, e.PID)
}

// Finish runs cmd (made with exec.Command) to its end, with its output to
// w as it comes. It returns the end of the output and the exit code; err
// only when the program could not be started, or was left running: at the
// end of ctx (the time limit, or the agent stops) or after Quiet.
func Finish(ctx context.Context, cmd *exec.Cmd, w io.Writer) ([]byte, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, -1, err
	}
	if cmd.Err != nil {
		return nil, -1, cmd.Err // not found
	}
	name := filepath.Base(cmd.Path)
	out, err := newOutput()
	if err != nil {
		return nil, -1, err
	}
	defer out.close()
	scope := apart()
	if len(scope) > 0 {
		cmd.Args = append(append(append([]string(nil), scope...), cmd.Path), cmd.Args[1:]...)
		cmd.Path = scope[0]
	}
	cmd.Stdin = strings.NewReader("")
	cmd.Stdout, cmd.Stderr = out.w, out.w
	ownSession(cmd)
	if err := cmd.Start(); err != nil {
		return nil, -1, err
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()

	tick := time.NewTicker(every)
	defer tick.Stop()
	end := func(err error) ([]byte, int, error) {
		out.copy(w)
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return out.last, ee.ExitCode(), nil
		}
		if err != nil {
			return out.last, -1, err
		}
		return out.last, 0, nil
	}
	left := func(why string) ([]byte, int, error) {
		select {
		case err := <-ended:
			return end(err)
		default:
		}
		out.copy(w)
		return out.last, -1, &LeftRunning{Name: name, PID: cmd.Process.Pid, Why: why}
	}
	stop, heard := ctx.Done(), time.Now()
	for {
		select {
		case err := <-ended:
			return end(err)
		case <-tick.C:
			if out.copy(w) {
				heard = time.Now()
			} else if time.Since(heard) > Quiet {
				return left("no output for " + Quiet.String())
			}
		case <-stop:
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return left("the time limit was reached")
			}
			if len(scope) > 0 || !diesWithAgent() {
				return left("the agent was stopped")
			}
			stop = nil // it would be killed with the agent: wait as long as we may
		}
	}
}

// every is how often Finish looks for new output.
const every = 300 * time.Millisecond

// output is where a program run by Finish writes: a file, not a pipe. A
// pipe breaks when the agent ends, and that kills who writes to it next.
type output struct {
	w, r  *os.File
	close func()
	off   int64
	last  []byte // the end of the output, at most keepLast
}

const keepLast = 64 << 10

// copy passes on what was added since the last time.
func (o *output) copy(w io.Writer) (more bool) {
	if fi, err := o.r.Stat(); err == nil && fi.Size() < o.off {
		o.off = 0 // a script truncated it (echo > /dev/stdout)
	}
	buf := make([]byte, 32<<10)
	for {
		n, err := o.r.ReadAt(buf, o.off)
		if n > 0 {
			more = true
			o.off += int64(n)
			_, _ = w.Write(buf[:n])
			if o.last = append(o.last, buf[:n]...); len(o.last) > keepLast {
				o.last = append([]byte(nil), o.last[len(o.last)-keepLast:]...)
			}
		}
		if err != nil || n == 0 {
			return more
		}
	}
}

const outputPrefix = "minirmm-output-"

// diskOutput is an output in the temporary directory.
func diskOutput() (*output, error) {
	r, err := os.CreateTemp("", outputPrefix)
	if err != nil {
		return nil, err
	}
	w, err := os.OpenFile(r.Name(), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		r.Close()
		os.Remove(r.Name())
		return nil, err
	}
	o := &output{w: w, r: r}
	if os.Remove(r.Name()) == nil { // gone once nobody has it open
		o.close = func() { w.Close(); r.Close() }
		return o, nil
	}
	// Windows keeps the name of an open file. One whose program was left
	// running goes the next time.
	o.close = func() { w.Close(); r.Close(); os.Remove(r.Name()) }
	if old, err := filepath.Glob(filepath.Join(os.TempDir(), outputPrefix+"*")); err == nil {
		for _, f := range old {
			if fi, err := os.Lstat(f); err == nil && time.Since(fi.ModTime()) > 24*time.Hour {
				os.Remove(f)
			}
		}
	}
	return o, nil
}
