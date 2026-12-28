package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Enrollment token prefixes and agent token prefix.
const (
	EnrollTokenPrefix = "mre_"
	AgentTokenPrefix  = "mra_"
)

// ErrTokenInvalid covers unknown, expired and used-up enrollment tokens. The
// caller gets one error for all three so the API does not reveal which.
var ErrTokenInvalid = errors.New("store: enrollment token invalid or expired")

// EnrollToken is an enrollment token as listed in the UI (never the secret).
type EnrollToken struct {
	ID         int64
	Label      string
	GroupID    sql.NullInt64
	UsesLeft   sql.NullInt64
	ExpiresAt  time.Time
	CreatedBy  string
	CreatedAt  time.Time
	LastUsedAt time.Time
	UseCount   int64
	Tenant     int64
}

// Active reports whether the token can still be used.
func (t *EnrollToken) Active() bool {
	return time.Now().Before(t.ExpiresAt) && (!t.UsesLeft.Valid || t.UsesLeft.Int64 > 0)
}

// CreateEnrollToken creates a token and returns its secret value. uses <= 0
// means unlimited uses until expiry (for Ansible rollouts); 1 is single-use.
func (s *Store) CreateEnrollToken(ctx context.Context, label string, groupID int64, uses int, ttl time.Duration, createdBy string) (string, *EnrollToken, error) {
	if ttl <= 0 {
		return "", nil, errors.New("store: enrollment token needs a positive lifetime")
	}
	secret := NewSecret(EnrollTokenPrefix)
	now := time.Now()
	var g, u any
	if groupID > 0 {
		g = groupID
	}
	if uses > 0 {
		u = uses
	}
	tenant, err := s.tenantOfGroup(ctx, groupID)
	if err != nil {
		return "", nil, err
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO enroll_tokens (tenant_id, token_hash, label, group_id, uses_left, expires_at, created_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, tenant, HashSecret(secret), label, g, u, now.Add(ttl).Unix(), createdBy, now.Unix())
	if err != nil {
		return "", nil, err
	}
	id, _ := res.LastInsertId()
	t, err := s.getEnrollToken(ctx, id)
	return secret, t, err
}

func (s *Store) getEnrollToken(ctx context.Context, id int64) (*EnrollToken, error) {
	rows, err := s.db.QueryContext(ctx, enrollTokenSelect+` WHERE id = ?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, ErrNotFound
	}
	return scanEnrollToken(rows)
}

const enrollTokenSelect = `SELECT id, label, group_id, uses_left, expires_at, created_by, created_at, last_used_at, use_count, tenant_id FROM enroll_tokens`

func scanEnrollToken(rows *sql.Rows) (*EnrollToken, error) {
	var t EnrollToken
	var exp, created int64
	var used sql.NullInt64
	if err := rows.Scan(&t.ID, &t.Label, &t.GroupID, &t.UsesLeft, &exp, &t.CreatedBy, &created, &used, &t.UseCount, &t.Tenant); err != nil {
		return nil, err
	}
	t.ExpiresAt = time.Unix(exp, 0)
	t.CreatedAt = time.Unix(created, 0)
	t.LastUsedAt = fromUnix(used)
	return &t, nil
}

// ListEnrollTokens returns tokens, newest first.
func (s *Store) ListEnrollTokens(ctx context.Context) ([]*EnrollToken, error) {
	rows, err := s.db.QueryContext(ctx, enrollTokenSelect+` ORDER BY created_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*EnrollToken
	for rows.Next() {
		t, err := scanEnrollToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ExpireEnrollToken makes a token unusable immediately.
func (s *Store) ExpireEnrollToken(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `UPDATE enroll_tokens SET expires_at = min(expires_at, ?) WHERE id = ?`, time.Now().Unix()-1, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ConsumeEnrollToken checks a token and uses it up in one statement, so two
// agents racing on a single-use token cannot both succeed. It returns the
// tenant and the group the token enrolls into (group 0: the default).
func (s *Store) ConsumeEnrollToken(ctx context.Context, secret string) (tenant, groupID int64, err error) {
	// Written with QueryRowContext, which reads elsewhere: so it asks itself.
	if a, err := s.db.access(ctx); err != nil || !a.all {
		return 0, 0, errors.Join(err, ErrTokenInvalid)
	}
	now := time.Now().Unix()
	var g sql.NullInt64
	err = s.db.write.QueryRowContext(ctx, `UPDATE enroll_tokens
		SET uses_left = CASE WHEN uses_left IS NULL THEN NULL ELSE uses_left - 1 END,
			use_count = use_count + 1, last_used_at = ?
		WHERE token_hash = ? AND expires_at > ? AND (uses_left IS NULL OR uses_left > 0)
		RETURNING tenant_id, group_id`, now, HashSecret(secret), now).Scan(&tenant, &g)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, ErrTokenInvalid
	}
	if err != nil {
		return 0, 0, err
	}
	return tenant, g.Int64, nil
}
