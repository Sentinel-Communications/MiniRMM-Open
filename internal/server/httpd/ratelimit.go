package httpd

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// What one agent may ask of the server. A healthy one stays far below: it
// checks in every minute, every 5 seconds during a patch run at most, and
// reports a running job's output every 10 seconds. A hacked or broken one
// must not fill the disk, or keep the server from the others.
const (
	checkinsPerMin  = 30
	reportsPerMin   = 60 // results, output, scans, inventories, downloads: together
	renewalsPerHour = 5
	alertsPerHost   = 20 // new health alerts of one host, per hour
)

// rateLimiter allows n events per key per window (fixed window). It is
// enough to slow down token and password guessing from one address.
type rateLimiter struct {
	mu     sync.Mutex
	n      int
	window time.Duration
	hits   map[string]*rlEntry
	swept  time.Time
}

type rlEntry struct {
	start time.Time
	count int
}

func newRateLimiter(n int, window time.Duration) *rateLimiter {
	return &rateLimiter{n: n, window: window, hits: map[string]*rlEntry{}}
}

// entry is key's current window. Called with the lock held.
func (l *rateLimiter) entry(key string) *rlEntry {
	now := time.Now()
	if len(l.hits) > 10000 && now.Sub(l.swept) > time.Second { // bound memory, without a walk per call
		l.swept = now
		for k, e := range l.hits {
			if now.Sub(e.start) > l.window {
				delete(l.hits, k)
			}
		}
	}
	e := l.hits[key]
	if e == nil || now.Sub(e.start) > l.window {
		e = &rlEntry{start: now}
		l.hits[key] = e
	}
	return e
}

// Count counts an event and returns how many there were in this window.
func (l *rateLimiter) Count(key string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entry(key)
	e.count++
	return e.count
}

// Allow counts an event and reports whether it is within the limit.
func (l *rateLimiter) Allow(key string) bool { return l.Count(key) <= l.n }

// Blocked reports whether key has used up its budget in the current window,
// without counting an attempt.
func (l *rateLimiter) Blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.hits[key]
	return e != nil && time.Since(e.start) <= l.window && e.count >= l.n
}

// budget is one limit that a guess at a secret counts against.
type budget struct {
	limiter *rateLimiter
	key     string
}

// guess is one guess at a secret. It is counted before it is checked, so
// that guesses sent at the same moment can't get past a limit together.
type guess struct {
	back  []func()
	wrong bool // set it for a wrong one
}

// take counts a guess against every budget; nil, and nothing is counted,
// when one is used up. Defer done.
func take(budgets ...budget) *guess {
	g := &guess{}
	for _, b := range budgets {
		l := b.limiter
		l.mu.Lock()
		e := l.entry(b.key)
		ok := e.count < l.n
		if ok {
			e.count++
		}
		l.mu.Unlock()
		if !ok {
			g.done()
			return nil
		}
		g.back = append(g.back, func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			e.count-- // of its own window, even if that has passed
		})
	}
	return g
}

// done gives back a guess that was not wrong.
func (g *guess) done() {
	if g.wrong {
		return
	}
	for _, f := range g.back {
		f()
	}
}

// auditStranger records what someone did without being logged in or
// enrolled, at most so many of a kind per minute: nobody outside may fill
// the audit log, or bury its other entries. The server's log has them all.
func (s *Server) auditStranger(ctx context.Context, actor, action, detail, ip string) {
	switch n := s.strangers.Count(action); {
	case n == s.strangers.n+1:
		actor, detail, ip = "system", fmt.Sprintf("more than %d a minute; the others are only in the server's log", s.strangers.n), ""
	case n > s.strangers.n:
		return
	}
	_ = s.st.Audit(ctx, actor, action, "", detail, ip)
}

// limited is requireAgent's handler h, for at most l's limit per agent.
func (s *Server) limited(l *rateLimiter, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a := agentFrom(r.Context())
		switch n := l.Count(a.ID); {
		case n == l.n+1:
			s.log.Warn("an agent sends far too many requests; refusing the rest for now", "agent", a.ID, "path", r.URL.Path, "limit", l.n, "per", l.window, "ip", agentIP(r))
			fallthrough
		case n > l.n:
			agentError(w, http.StatusTooManyRequests, fmt.Sprintf("too many requests: at most %d per %s", l.n, l.window), "")
			return
		}
		h(w, r)
	}
}

// addressKey is what limits per address count by: an IPv4 address, or an
// IPv6 network of 64 bits, since anyone with an IPv6 address has that many.
func addressKey(r *http.Request) string { return networkOf(remoteIP(r)) }

func networkOf(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	if a = a.Unmap(); a.Is4() {
		return a.String()
	}
	p, _ := a.WithZone("").Prefix(64)
	return p.String()
}
