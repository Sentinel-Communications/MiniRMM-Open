package store

import (
	"context"
	"time"
)

// serverTime turns a time by a host's clock into one by the server's. offset
// is how far the server's clock was ahead at a check-in, so the result is
// about right at best, but it is never later than now.
func serverTime(t time.Time, offset time.Duration, now time.Time) time.Time {
	if t.IsZero() {
		return t
	}
	if t = t.Add(offset); t.After(now) {
		return now
	}
	return t
}

// clockOffset is how far the server's clock was ahead of a host's at its last
// check-in.
func (s *Store) clockOffset(ctx context.Context, agentID string) (time.Duration, error) {
	a, err := s.GetAgent(ctx, agentID)
	if err != nil {
		return 0, err
	}
	return a.ClockOffset, nil
}

// maxDelay is how long a report may be on its way: agents give up on a
// request after a minute.
const maxDelay = 2 * time.Minute

// staleReport reports whether a scan report is the stored one, sent again, or
// an older one that was held up on its way. madeMS and storedMS are by the
// host's clock, received is when the stored one came in. An older time long
// after that means something else: the host's clock was set back, or the
// machine was restored from a snapshot.
func staleReport(madeMS, storedMS int64, received, now time.Time) bool {
	return madeMS == storedMS || madeMS < storedMS && now.Sub(received).Abs() < maxDelay
}
