package store

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"
)

// The history of hosts and devices, for graphs and uptimes. Every value
// goes into two rows that sum up a stretch of time: one of 15 minutes, kept
// for the 24-hour graph, and one of 2 hours, kept for 30 days. A host with
// five graphs takes about 0.15 MB that way; 15-minute rows alone took ten
// times as much.
//
// The values of the last minutes wait in memory (live.go). A table's rows
// are in the order owner, step, time, metric: what is written together is
// next to each other.
const (
	fineStep   = 15 * time.Minute
	fineKept   = 26 * time.Hour
	coarseStep = 2 * time.Hour
)

// history is one of the two tables.
type history struct{ table, owner, owners string }

var (
	hostHistory   = history{"agent_metrics", "agent_id", "agents"}
	deviceHistory = history{"device_metrics", "device_id", "devices"}
)

// MetricPoint is one point of a graph.
type MetricPoint struct {
	At        time.Time
	Avg, Peak float64
}

// addTx adds sums to both of their rows.
func (h history) addTx(ctx context.Context, tx *dbTx, id string, list []*stretch) error {
	q := `INSERT INTO ` + h.table + ` (` + h.owner + `, step, at, metric, n, total, peak) VALUES (?1,?2,?3,?4,?5,?6,?7)
		ON CONFLICT DO UPDATE SET n = n + excluded.n, total = total + excluded.total, peak = max(peak, excluded.peak)`
	for _, x := range list {
		for _, step := range []time.Duration{fineStep, coarseStep} {
			sec := int64(step / time.Second)
			for m, v := range x.by {
				if _, err := tx.ExecContext(ctx, q, id, sec, x.at/sec*sec, m, v.n, v.total, v.peak); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// stepFor is the rows' step that serves a graph with this step.
func stepFor(step time.Duration) int64 {
	if step >= coarseStep {
		return int64(coarseStep / time.Second)
	}
	return int64(fineStep / time.Second)
}

// points returns the history since a time by metric, oldest first, with
// points joined to cover step each (at least 15 minutes).
func (h history) points(ctx context.Context, s *Store, id string, since time.Time, step time.Duration) (map[string][]MetricPoint, error) {
	sec := int64(max(step, fineStep) / time.Second)
	sums := map[string]map[int64]*sum{}
	add := func(m string, at, n int64, total, peak float64) {
		if sums[m] == nil {
			sums[m] = map[int64]*sum{}
		}
		if sums[m][at] == nil {
			sums[m][at] = &sum{}
		}
		sums[m][at].add(n, total, peak)
	}
	// What is still in memory knows nothing of tenants.
	if err := s.mine(ctx, h.owners, id); errors.Is(err, ErrNotFound) {
		return map[string][]MetricPoint{}, nil
	} else if err != nil {
		return nil, err
	}
	for _, x := range s.live.owned(h, id) {
		if x.at >= since.Unix() {
			for m, v := range x.by {
				add(m, x.at/sec*sec, v.n, v.total, v.peak)
			}
		}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT metric, (at / ?1) * ?1 AS t, sum(n), sum(total), max(peak) FROM `+h.table+`
		WHERE `+h.owner+` = ?2 AND step = ?3 AND at >= ?4 GROUP BY metric, t`, sec, id, stepFor(step), since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var m string
		var at, n int64
		var total, peak float64
		if err := rows.Scan(&m, &at, &n, &total, &peak); err != nil {
			return nil, err
		}
		add(m, at, n, total, peak)
	}
	out := map[string][]MetricPoint{}
	for m, by := range sums {
		for at, v := range by {
			out[m] = append(out[m], MetricPoint{At: time.Unix(at, 0), Avg: v.total / float64(v.n), Peak: v.peak})
		}
		slices.SortFunc(out[m], func(a, b MetricPoint) int { return cmp.Compare(a.At.Unix(), b.At.Unix()) })
	}
	return out, rows.Err()
}

// PruneMetrics deletes history older than it is kept: owner by owner, so
// nobody waits long. It looks first, which brings what it deletes into
// memory: nobody has to wait for the disk to read it.
func (s *Store) PruneMetrics(ctx context.Context, now time.Time, kept time.Duration) error {
	fine, coarse := now.Add(-min(fineKept, kept)).Unix(), now.Add(-kept).Unix()
	for h, table := range map[history]string{hostHistory: "agents", deviceHistory: "devices"} {
		owners, err := s.ids(ctx, `SELECT id FROM `+table+` ORDER BY id`)
		if err != nil {
			return err
		}
		old := ` FROM ` + h.table + ` WHERE ` + h.owner + ` = ? AND step = ? AND at < ?`
		for _, id := range owners {
			for step, before := range map[time.Duration]int64{fineStep: fine, coarseStep: coarse} {
				var n int
				if err := s.db.QueryRowContext(ctx, `SELECT count(*)`+old, id, int64(step/time.Second), before).Scan(&n); err != nil {
					return err
				}
				if n == 0 {
					continue
				}
				if _, err := s.db.ExecContext(ctx, `DELETE`+old, id, int64(step/time.Second), before); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
