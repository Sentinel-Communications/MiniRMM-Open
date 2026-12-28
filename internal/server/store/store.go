// Package store is MiniRMM's SQLite persistence layer.
//
// One database file, WAL mode, a busy timeout, foreign keys on, a single
// connection that writes (so nobody gets SQLITE_BUSY from another goroutine)
// and a few that read. Schema changes are numbered migrations tracked in
// PRAGMA user_version and applied on open.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
)

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("store: not found")

// Store wraps the database handle.
type Store struct {
	db   *handle
	live *live
}

// Open opens (creating if needed) the database at path and applies migrations.
func Open(path string) (*Store, error) {
	if err := migrate(context.Background(), path); err != nil {
		return nil, err
	}
	h, err := openHandle(path)
	if err != nil {
		return nil, err
	}
	return &Store{db: h, live: newLive()}, nil
}

// Close writes what waits in memory and closes the database.
func (s *Store) Close() error {
	ctx, cancel := context.WithTimeout(AsServer(context.Background()), 45*time.Second)
	defer cancel()
	return errors.Join(s.Flush(ctx, time.Time{}), s.db.Close())
}

// DB exposes the writing connection for tests and for backups (VACUUM INTO).
func (s *Store) DB() *sql.DB { return s.db.write }

// migrate uses a connection of its own, before the others: some migrations
// need foreign keys off, and the triggers of the writing connection
// (tenancy.go) would be in the way.
func migrate(ctx context.Context, path string) error {
	db, err := sql.Open("sqlite", address(path))
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var v int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	if v > len(migrations) {
		return fmt.Errorf("store: a newer MiniRMM has converted this database (schema %d, this version knows %d): install that version again, or restore the backup from before the upgrade", v, len(migrations))
	}
	for i := v; i < len(migrations); i++ {
		if err := migrateOnce(ctx, db, i+1); err != nil {
			return fmt.Errorf("store: migration %d: %w", i+1, err)
		}
	}
	return nil
}

func migrateOnce(ctx context.Context, db *sql.DB, n int) error {
	// Inside a transaction this would do nothing.
	if _, err := db.ExecContext(ctx, fmt.Sprintf("PRAGMA foreign_keys = %t", !rebuilds[n])); err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, migrations[n-1]); err != nil {
		return err
	}
	if rebuilds[n] {
		var table, parent string
		var row, key any
		err := tx.QueryRowContext(ctx, "PRAGMA foreign_key_check").Scan(&table, &row, &parent, &key)
		if err == nil {
			return fmt.Errorf("row %v of %s points to nothing in %s", row, table, parent)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", n)); err != nil {
		return err
	}
	return tx.Commit()
}

// SchemaVersion returns the applied migration count.
func (s *Store) SchemaVersion() (int, error) {
	var v int
	err := s.db.QueryRowContext(AsServer(context.Background()), "PRAGMA user_version").Scan(&v)
	return v, err
}

// --- shared helpers ---

// NewSecret returns a random 256-bit value, base64url-encoded, with a prefix
// that makes leaked tokens easy to recognize (for example in secret scanners).
func NewSecret(prefix string) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// HashSecret is how tokens are stored: SHA-256 of the full token string.
// Tokens are 256-bit random values, so a fast hash is appropriate.
func HashSecret(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// NewID returns a short random identifier (128 bits, base32-ish, lowercase).
func NewID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	const alphabet = "abcdefghijklmnopqrstuvwxyz234567"
	out := make([]byte, 0, 26)
	var acc, bits uint
	for _, c := range b {
		acc = acc<<8 | uint(c)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out = append(out, alphabet[(acc>>bits)&31])
		}
	}
	if bits > 0 {
		out = append(out, alphabet[(acc<<(5-bits))&31])
	}
	return string(out)
}

func unix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func fromUnix(n sql.NullInt64) time.Time {
	if !n.Valid || n.Int64 == 0 {
		return time.Time{}
	}
	return time.Unix(n.Int64, 0)
}
