package jobs

import (
	"fmt"
	"strings"
	"sync"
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
	tail    []byte
	dropped int64
}

// Write implements io.Writer.
func (o *Output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := len(p)
	if room := maxHead - len(o.head); room > 0 {
		k := min(room, len(p))
		o.head = append(o.head, p[:k]...)
		p = p[k:]
	}
	if len(p) > 0 {
		o.tail = append(o.tail, p...)
		if over := len(o.tail) - maxTail; over > 0 {
			o.dropped += int64(over)
			o.tail = append(o.tail[:0:0], o.tail[over:]...)
		}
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
	if o.dropped == 0 {
		return string(o.head) + string(o.tail)
	}
	return string(o.head) + fmt.Sprintf("\n[… %d bytes of output omitted …]\n", o.dropped) + string(o.tail)
}

// Tail returns the last n bytes, for progress reports.
func (o *Output) Tail(n int) string {
	s := o.String()
	if len(s) > n {
		return "…" + s[len(s)-n:]
	}
	return s
}
