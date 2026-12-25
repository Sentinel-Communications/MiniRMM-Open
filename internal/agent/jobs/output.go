package jobs

import (
	"fmt"
	"strings"
	"sync"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// MaxOutput is how much job output is kept: the start (where the plan and
// refusals are) and the end (where errors are), with a marker between.
const (
	maxHead   = 32 << 10
	maxTail   = 192 << 10
	MaxOutput = maxHead + maxTail
)

// Output collects a job's output. It is safe for concurrent use: commands
// write to it while the progress reporter reads it.
type Output struct {
	mu      sync.Mutex
	head    []byte
	tail    []byte // up to twice maxTail, so that it isn't moved for every line
	dropped int64
	written int64
}

// Write implements io.Writer.
func (o *Output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := len(p)
	o.written += int64(n)
	if room := maxHead - len(o.head); room > 0 {
		k := min(room, len(p))
		o.head = append(o.head, p[:k]...)
		p = p[k:]
	}
	if len(p) > 0 {
		if over := len(p) - maxTail; over > 0 {
			o.dropped += int64(len(o.tail) + over)
			o.tail, p = o.tail[:0], p[over:]
		}
		if len(o.tail)+len(p) > 2*maxTail {
			over := len(o.tail) + len(p) - maxTail
			o.dropped += int64(over)
			o.tail = o.tail[:copy(o.tail, o.tail[over:])]
		}
		o.tail = append(o.tail, p...)
	}
	return n, nil
}

// Printf writes a formatted line.
func (o *Output) Printf(format string, a ...any) {
	s := fmt.Sprintf(format, a...)
	if !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	_, _ = o.Write([]byte(s))
}

// String returns the kept output.
func (o *Output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	tail, dropped := o.tail, o.dropped
	if over := len(tail) - maxTail; over > 0 {
		tail, dropped = tail[over:], dropped+int64(over)
	}
	if dropped == 0 {
		return string(o.head) + string(tail)
	}
	return string(o.head) + fmt.Sprintf("\n[… %d bytes of output omitted …]\n", dropped) + string(tail)
}

// Written is how many bytes were written so far.
func (o *Output) Written() int64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.written
}

// Tail returns the last n bytes, for progress reports.
func (o *Output) Tail(n int) string {
	s := o.String()
	if len(s) > n {
		return "…" + api.ClipStart(s, n)
	}
	return s
}
