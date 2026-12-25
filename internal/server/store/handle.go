package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// handle is the database: one connection for everything that writes, as
// SQLite has one writer at a time, and a few that only read. A page that
// reads a lot doesn't hold up the agents' check-ins that way.
//
// It keeps the statements prepared: with small rows, reading the text of a
// statement takes SQLite longer than running it.
//
// Writes go to a log first (WAL). SQLite moves it into the database file
// within the write that makes it too long, and that write, with everybody
// behind it, waits until the disk has it: seconds, if the disk is busy. So
// a connection of its own does that, next to the others.
type handle struct {
	write, read, move *sql.DB

	stop    chan struct{}
	closing sync.Once
	stopped sync.WaitGroup

	mu       sync.Mutex
	prepared map[stmtKey]*sql.Stmt
	wanted   map[string]bool // used in a transaction, not prepared yet
}

type stmtKey struct {
	db *sql.DB
	q  string
}

const (
	readers       = 4   // can read at the same time
	statementsMax = 400 // kept prepared; filters and lists make some differ every time

	logLong    = 4 << 20             // bytes; a longer log is moved, and cut to this when it starts anew
	logTooLong = 64 << 20 / pageSize // pages; the write itself moves it, as a last resort
	pageSize   = 4096
)

func openHandle(path string) (*handle, error) {
	dsn := "file:" + path +
		"?_pragma=journal_mode(WAL)" +
		"&_pragma=busy_timeout(10000)" +
		"&_pragma=foreign_keys(1)" +
		"&_pragma=synchronous(NORMAL)" +
		// A transaction that reads first and writes later fails at once
		// ("busy") if a command-line tool wrote in between; one that takes
		// the write lock at its start waits for the tool instead.
		"&_txlock=immediate"
	h := &handle{prepared: map[stmtKey]*sql.Stmt{}, wanted: map[string]bool{}, stop: make(chan struct{})}
	var errs [3]error
	h.write, errs[0] = sql.Open("sqlite", fmt.Sprintf("%s&_pragma=wal_autocheckpoint(%d)&_pragma=journal_size_limit(%d)", dsn, logTooLong, logLong))
	h.read, errs[1] = sql.Open("sqlite", dsn+"&_pragma=query_only(1)")
	h.move, errs[2] = sql.Open("sqlite", dsn)
	if err := errors.Join(errs[:]...); err != nil {
		return nil, err // the driver's name or the address is wrong: nothing is open yet
	}
	h.write.SetMaxOpenConns(1)
	h.read.SetMaxOpenConns(readers)
	h.read.SetMaxIdleConns(readers)
	h.move.SetMaxOpenConns(1)
	h.stopped.Go(func() { h.mover(path + "-wal") })
	return h, nil
}

// mover moves the log into the database whenever it has become long. Other
// connections go on meanwhile; the next write after it starts the log anew.
func (h *handle) mover(log string) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-h.stop:
			return
		case <-t.C:
		}
		if fi, err := os.Stat(log); err == nil && fi.Size() > logLong {
			// What it can't move now, because somebody still reads an
			// older state, it moves in a second.
			_, _ = h.move.Exec(`PRAGMA wal_checkpoint(PASSIVE)`)
		}
	}
}

// Close closes the statements too. The last connection to close moves the
// rest of the log.
func (h *handle) Close() error {
	h.closing.Do(func() { close(h.stop) })
	h.stopped.Wait()
	return errors.Join(h.move.Close(), h.read.Close(), h.write.Close())
}

// known is q prepared on db, or nil.
func (h *handle) known(db *sql.DB, q string) *sql.Stmt {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.prepared[stmtKey{db, q}]
}

// stmt prepares q on db; nil if there are too many already, or if it can't
// be (running it then says why).
func (h *handle) stmt(ctx context.Context, db *sql.DB, q string) *sql.Stmt {
	if st := h.known(db, q); st != nil {
		return st
	}
	h.mu.Lock()
	full := len(h.prepared) >= statementsMax
	h.mu.Unlock()
	if full {
		return nil
	}
	st, err := db.PrepareContext(ctx, q)
	if err != nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	k := stmtKey{db, q}
	if other := h.prepared[k]; other != nil { // somebody was faster
		st.Close()
		return other
	}
	h.prepared[k] = st
	return st
}

func (h *handle) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	if st := h.stmt(ctx, h.read, q); st != nil {
		return st.QueryContext(ctx, args...)
	}
	return h.read.QueryContext(ctx, q, args...)
}

func (h *handle) QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row {
	if st := h.stmt(ctx, h.read, q); st != nil {
		return st.QueryRowContext(ctx, args...)
	}
	return h.read.QueryRowContext(ctx, q, args...)
}

func (h *handle) ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error) {
	if st := h.stmt(ctx, h.write, q); st != nil {
		return st.ExecContext(ctx, args...)
	}
	return h.write.ExecContext(ctx, q, args...)
}

// dbTx is a transaction on the writing connection.
type dbTx struct {
	*sql.Tx
	h   *handle
	own map[string]*sql.Stmt
}

func (h *handle) BeginTx(ctx context.Context) (*dbTx, error) {
	// A transaction holds the only connection, so what earlier ones wanted
	// prepared is prepared before the next one starts.
	h.mu.Lock()
	var todo []string
	for q := range h.wanted {
		todo = append(todo, q)
	}
	clear(h.wanted)
	h.mu.Unlock()
	for _, q := range todo {
		h.stmt(ctx, h.write, q)
	}
	t, err := h.write.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	return &dbTx{Tx: t, h: h, own: map[string]*sql.Stmt{}}, nil
}

func (t *dbTx) stmt(ctx context.Context, q string) *sql.Stmt {
	if st := t.own[q]; st != nil {
		return st
	}
	st := t.h.known(t.h.write, q)
	if st == nil {
		t.h.mu.Lock()
		if len(t.h.prepared) < statementsMax {
			t.h.wanted[q] = true
		}
		t.h.mu.Unlock()
		return nil
	}
	t.own[q] = t.Tx.StmtContext(ctx, st)
	return t.own[q]
}

func (t *dbTx) ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error) {
	if st := t.stmt(ctx, q); st != nil {
		return st.ExecContext(ctx, args...)
	}
	return t.Tx.ExecContext(ctx, q, args...)
}

// QueryRowContext is for prepared statements too. QueryContext is not: while
// its rows are read, the same query could be asked again on the connection,
// and the two would get into each other's way.
func (t *dbTx) QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row {
	if st := t.stmt(ctx, q); st != nil {
		return st.QueryRowContext(ctx, args...)
	}
	return t.Tx.QueryRowContext(ctx, q, args...)
}
