package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// handle is the database as one part of the program uses it. server: what
// doesn't say for whom it is, is the server's (Store.ForServer).
type handle struct {
	*files
	server bool
}

// files is the database: one connection for everything that writes, as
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
//
// Whoever may see only some tenants reads through connections of their own,
// with views over the tables (tenancy.go). They cost 1 MB each, and close
// when nobody has used them for a minute.
type files struct {
	write, read, move *sql.DB
	dsn               string

	stop    chan struct{}
	closing sync.Once
	stopped sync.WaitGroup

	mu       sync.Mutex
	prepared map[*sql.DB]map[string]*sql.Stmt
	wanted   map[string]bool    // used in a transaction, not prepared yet
	limited  map[string]*sql.DB // for some tenants, by their list
}

const (
	readers       = 4   // can read at the same time
	statementsMax = 400 // kept prepared of each; filters and lists make some differ every time

	limitedReaders = 2 // the same for each list of tenants
	limitedKept    = time.Minute

	logLong    = 4 << 20             // bytes; a longer log is moved, and cut to this when it starts anew
	logTooLong = 64 << 20 / pageSize // pages; the write itself moves it, as a last resort
	pageSize   = 4096
)

const foreignKeys = "&_pragma=foreign_keys(1)"

func address(path string) string {
	return "file:" + path +
		"?_pragma=journal_mode(WAL)" +
		"&_pragma=busy_timeout(10000)" +
		"&_pragma=synchronous(NORMAL)" +
		// A transaction that reads first and writes later fails at once
		// ("busy") if a command-line tool wrote in between; one that takes
		// the write lock at its start waits for the tool instead.
		"&_txlock=immediate"
}

// connector opens connections and runs statements on each before its use:
// temporary views and triggers belong to one connection only.
type connector struct {
	driver driver.Driver
	dsn    string
	first  []string
}

func (c *connector) Driver() driver.Driver { return c.driver }

func (c *connector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.driver.Open(c.dsn)
	if err != nil {
		return nil, err
	}
	run, ok := conn.(driver.ExecerContext)
	if !ok {
		conn.Close()
		return nil, errors.New("store: the database driver runs no statements")
	}
	for _, q := range c.first {
		if _, err := run.ExecContext(ctx, q, nil); err != nil {
			conn.Close()
			return nil, fmt.Errorf("store: %.60s…: %w", q, err)
		}
	}
	return conn, nil
}

// openHandle opens a database that has been migrated.
func openHandle(path string) (*handle, error) {
	h := &files{prepared: map[*sql.DB]map[string]*sql.Stmt{}, wanted: map[string]bool{}, limited: map[string]*sql.DB{}, stop: make(chan struct{})}
	h.dsn = address(path) + foreignKeys
	var err error
	if h.move, err = sql.Open("sqlite", h.dsn); err != nil {
		return nil, err // the driver's name or the address is wrong
	}
	h.write = sql.OpenDB(&connector{h.move.Driver(),
		fmt.Sprintf("%s&_pragma=wal_autocheckpoint(%d)&_pragma=journal_size_limit(%d)", h.dsn, logTooLong, logLong), triggers()})
	h.read = sql.OpenDB(&connector{h.move.Driver(), h.dsn + "&_pragma=query_only(1)", nil})
	h.write.SetMaxOpenConns(1)
	h.read.SetMaxOpenConns(readers)
	h.read.SetMaxIdleConns(readers)
	h.move.SetMaxOpenConns(1)
	if err := h.write.Ping(); err != nil {
		return nil, errors.Join(err, h.write.Close(), h.read.Close(), h.move.Close())
	}
	h.stopped.Go(func() { h.mover(path + "-wal") })
	return &handle{files: h}, nil
}

// reader is where a caller reads: from the tables, or through its tenants'
// views.
func (h *handle) reader(ctx context.Context) (*sql.DB, error) {
	a, err := h.access(ctx)
	if err != nil || a.all {
		return h.read, err
	}
	list := a.list()
	h.mu.Lock()
	defer h.mu.Unlock()
	if db := h.limited[list]; db != nil {
		return db, nil
	}
	// Creating the views counts as writing, so that is forbidden after.
	db := sql.OpenDB(&connector{h.move.Driver(), h.dsn, append(a.views(), "PRAGMA query_only = 1")})
	db.SetMaxOpenConns(limitedReaders)
	db.SetMaxIdleConns(limitedReaders)
	db.SetConnMaxIdleTime(limitedKept)
	h.limited[list] = db
	return db, nil
}

// mover moves the log into the database whenever it has become long. Other
// connections go on meanwhile; the next write after it starts the log anew.
func (h *files) mover(log string) {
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
func (h *files) Close() error {
	h.closing.Do(func() { close(h.stop) })
	h.stopped.Wait()
	h.mu.Lock()
	defer h.mu.Unlock()
	var errs []error
	for _, db := range h.limited {
		errs = append(errs, db.Close())
	}
	return errors.Join(append(errs, h.move.Close(), h.read.Close(), h.write.Close())...)
}

// known is q prepared on db, or nil.
func (h *files) known(db *sql.DB, q string) *sql.Stmt {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.prepared[db][q]
}

// stmt prepares q on db; nil if there are too many already, or if it can't
// be (running it then says why).
func (h *files) stmt(ctx context.Context, db *sql.DB, q string) *sql.Stmt {
	if st := h.known(db, q); st != nil {
		return st
	}
	h.mu.Lock()
	full := len(h.prepared[db]) >= statementsMax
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
	if other := h.prepared[db][q]; other != nil { // somebody was faster
		st.Close()
		return other
	}
	if h.prepared[db] == nil {
		h.prepared[db] = map[string]*sql.Stmt{}
	}
	h.prepared[db][q] = st
	return st
}

func (h *handle) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	db, err := h.reader(ctx)
	if err != nil {
		return nil, err
	}
	if st := h.stmt(ctx, db, q); st != nil {
		return st.QueryContext(ctx, args...)
	}
	return db.QueryContext(ctx, q, args...)
}

// row is one row, or why there is none.
type row struct {
	*sql.Row
	err error
}

func (r *row) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	return notTheirs(r.Row.Scan(dest...))
}

func (h *handle) QueryRowContext(ctx context.Context, q string, args ...any) *row {
	db, err := h.reader(ctx)
	if err != nil {
		return &row{err: err}
	}
	if st := h.stmt(ctx, db, q); st != nil {
		return &row{Row: st.QueryRowContext(ctx, args...)}
	}
	return &row{Row: db.QueryRowContext(ctx, q, args...)}
}

func (h *handle) ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error) {
	a, err := h.access(ctx)
	if err != nil {
		return nil, err
	}
	if !a.all {
		// Only a transaction can say for whom it writes.
		tx, err := h.BeginTx(ctx)
		if err != nil {
			return nil, err
		}
		defer tx.Rollback()
		res, err := tx.ExecContext(ctx, q, args...)
		if err != nil {
			return nil, err
		}
		return res, tx.Commit()
	}
	if st := h.stmt(ctx, h.write, q); st != nil {
		return st.ExecContext(ctx, args...)
	}
	return h.write.ExecContext(ctx, q, args...)
}

// dbTx is a transaction on the writing connection.
type dbTx struct {
	*sql.Tx
	h       *files
	own     map[string]*sql.Stmt
	limited bool // to some tenants
}

func (h *handle) BeginTx(ctx context.Context) (*dbTx, error) {
	a, err := h.access(ctx)
	if err != nil {
		return nil, err
	}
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
	tx := &dbTx{Tx: t, h: h.files, own: map[string]*sql.Stmt{}, limited: !a.all}
	if tx.limited {
		// Tenant 0 doesn't exist: with it alone, nothing may be written. If
		// the transaction is given up, these rows go with it.
		for _, id := range append([]int64{0}, a.tenants...) {
			if _, err := t.ExecContext(ctx, `INSERT INTO temp.may (tenant_id) VALUES (?)`, id); err != nil {
				t.Rollback()
				return nil, err
			}
		}
	}
	return tx, nil
}

// Commit ends the limits with the transaction.
func (t *dbTx) Commit() error {
	if t.limited {
		if _, err := t.Tx.Exec(`DELETE FROM temp.may`); err != nil {
			return errors.Join(err, t.Tx.Rollback())
		}
	}
	return t.Tx.Commit()
}

func (t *dbTx) stmt(ctx context.Context, q string) *sql.Stmt {
	if st := t.own[q]; st != nil {
		return st
	}
	st := t.h.known(t.h.write, q)
	if st == nil {
		t.h.mu.Lock()
		if len(t.h.prepared[t.h.write]) < statementsMax {
			t.h.wanted[q] = true
		}
		t.h.mu.Unlock()
		return nil
	}
	t.own[q] = t.Tx.StmtContext(ctx, st)
	return t.own[q]
}

func (t *dbTx) ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error) {
	var res sql.Result
	var err error
	if st := t.stmt(ctx, q); st != nil {
		res, err = st.ExecContext(ctx, args...)
	} else {
		res, err = t.Tx.ExecContext(ctx, q, args...)
	}
	return res, notTheirs(err)
}

// QueryRowContext is for prepared statements too. QueryContext is not: while
// its rows are read, the same query could be asked again on the connection,
// and the two would get into each other's way.
func (t *dbTx) QueryRowContext(ctx context.Context, q string, args ...any) *row {
	if st := t.stmt(ctx, q); st != nil {
		return &row{Row: st.QueryRowContext(ctx, args...)}
	}
	return &row{Row: t.Tx.QueryRowContext(ctx, q, args...)}
}
