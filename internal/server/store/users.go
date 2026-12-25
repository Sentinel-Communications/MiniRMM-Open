package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// User is a local admin account.
type User struct {
	ID            int64
	Username      string
	PasswordHash  string
	TOTPSealed    string // encrypted TOTP secret; "" when TOTP is not set up
	TOTPLastStep  int64
	TOTPEnabledAt time.Time
	CreatedAt     time.Time
	LastLoginAt   time.Time
}

// TOTPEnabled reports whether the user has finished TOTP setup.
func (u *User) TOTPEnabled() bool { return u.TOTPSealed != "" && !u.TOTPEnabledAt.IsZero() }

// ErrUserExists is returned when creating a duplicate username.
var ErrUserExists = errors.New("store: user already exists")

// CreateUser adds an admin account with an already-hashed password.
func (s *Store) CreateUser(ctx context.Context, username, passwordHash string) error {
	_, err := insertUser(ctx, s.db, username, passwordHash)
	return err
}

// insertUser adds a user. Names that differ only in upper and lower case
// count as the same: Admin next to admin would only fool people.
func insertUser(ctx context.Context, db interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
}, username, passwordHash string) (int64, error) {
	res, err := db.ExecContext(ctx, `INSERT INTO users (username, password_hash, created_at) SELECT ?1, ?2, ?3
		WHERE NOT EXISTS (SELECT 1 FROM users WHERE username = ?1 COLLATE NOCASE)`, username, passwordHash, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, ErrUserExists
	}
	return res.LastInsertId()
}

// UserLike returns the user whose name differs from username at most in
// upper and lower case; "" if there is none.
func (s *Store) UserLike(ctx context.Context, username string) (string, error) {
	var name string
	err := s.db.QueryRowContext(ctx, `SELECT username FROM users WHERE username = ? COLLATE NOCASE LIMIT 1`, username).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return name, err
}

// LoggedInFrom reports whether a user has completed a login from this
// address (in the audit log).
func (s *Store) LoggedInFrom(ctx context.Context, username, ip string) (bool, error) {
	var ok bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM audit WHERE actor = ? AND action = 'login' AND ip = ?)`, username, ip).Scan(&ok)
	return ok, err
}

func (s *Store) userID(ctx context.Context, tx *dbTx, username string) (int64, error) {
	var id int64
	err := tx.QueryRowContext(ctx, `SELECT id FROM users WHERE username = ?`, username).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return id, err
}

// SetPassword replaces a user's password hash and ends their sessions.
func (s *Store) SetPassword(ctx context.Context, username, passwordHash string) error {
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	id, err := s.userID(ctx, tx, username)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, passwordHash, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// ResetUser sets a new password and clears TOTP, recovery codes and sessions:
// the user sets up TOTP again on next login.
func (s *Store) ResetUser(ctx context.Context, username, passwordHash string) error {
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	id, err := s.userID(ctx, tx, username)
	if err != nil {
		return err
	}
	for _, q := range []string{
		`UPDATE users SET password_hash = ?1, totp_secret = NULL, totp_enabled_at = NULL, totp_last_step = 0 WHERE id = ?2`,
		`DELETE FROM recovery_codes WHERE user_id = ?2`,
		`DELETE FROM sessions WHERE user_id = ?2`,
	} {
		if _, err := tx.ExecContext(ctx, q, passwordHash, id); err != nil {
			return err
		}
	}
	if err := dropLinksByTx(ctx, tx, username); err != nil {
		return err
	}
	return tx.Commit()
}

const userSelect = `SELECT id, username, password_hash, coalesce(totp_secret, ''), totp_last_step, totp_enabled_at, created_at, last_login_at FROM users`

func scanUser(sc interface{ Scan(...any) error }) (*User, error) {
	var u User
	var created int64
	var enabled, last sql.NullInt64
	if err := sc.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.TOTPSealed, &u.TOTPLastStep, &enabled, &created, &last); err != nil {
		return nil, err
	}
	u.TOTPEnabledAt, u.CreatedAt, u.LastLoginAt = fromUnix(enabled), time.Unix(created, 0), fromUnix(last)
	return &u, nil
}

// GetUser loads a user by name.
func (s *Store) GetUser(ctx context.Context, username string) (*User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, userSelect+` WHERE username = ?`, username))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

// GetUserByID loads a user by ID.
func (s *Store) GetUserByID(ctx context.Context, id int64) (*User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, userSelect+` WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

// ListUsers returns all admin accounts by name.
func (s *Store) ListUsers(ctx context.Context) ([]*User, error) {
	rows, err := s.db.QueryContext(ctx, userSelect+` ORDER BY username COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CountUsers returns the number of admin accounts.
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&n)
	return n, err
}

// dropLinksByTx ends the unused setup links an admin made, when the account
// is deleted or reset: they would let whoever made them back in.
func dropLinksByTx(ctx context.Context, tx *dbTx, username string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM setup_links WHERE created_by = ? COLLATE NOCASE AND used_at IS NULL`, username)
	return err
}

// ErrLastUser stops deleting the only remaining admin.
var ErrLastUser = errors.New("store: cannot delete the last admin account")

// DeleteUser removes an account (sessions and recovery codes cascade).
func (s *Store) DeleteUser(ctx context.Context, username string) error {
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&n); err != nil {
		return err
	}
	if n <= 1 {
		return ErrLastUser
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM users WHERE username = ?`, username)
	if err != nil {
		return err
	}
	if k, _ := res.RowsAffected(); k == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM setup_links WHERE username = ? AND used_at IS NULL`, username); err != nil {
		return err
	}
	if err := dropLinksByTx(ctx, tx, username); err != nil {
		return err
	}
	return tx.Commit()
}

// --- TOTP and recovery codes ---

// EnableTOTP stores a sealed secret (confirmed by a code at step) and
// replaces the recovery codes with the given hashes.
func (s *Store) EnableTOTP(ctx context.Context, userID int64, sealed string, step int64, codeHashes []string) error {
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	if _, err := tx.ExecContext(ctx, `UPDATE users SET totp_secret = ?, totp_last_step = ?, totp_enabled_at = ? WHERE id = ?`,
		sealed, step, now, userID); err != nil {
		return err
	}
	if err := replaceCodesTx(ctx, tx, userID, codeHashes); err != nil {
		return err
	}
	return tx.Commit()
}

// UseTOTPStep records that a code for step was used. It succeeds only if the
// step is newer than the last one used, so two logins racing with the same
// code cannot both win.
func (s *Store) UseTOTPStep(ctx context.Context, userID, step int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?`, step, userID, step)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// ReplaceRecoveryCodes swaps in a new set of code hashes.
func (s *Store) ReplaceRecoveryCodes(ctx context.Context, userID int64, codeHashes []string) error {
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := replaceCodesTx(ctx, tx, userID, codeHashes); err != nil {
		return err
	}
	return tx.Commit()
}

func replaceCodesTx(ctx context.Context, tx *dbTx, userID int64, hashes []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	now := time.Now().Unix()
	for _, h := range hashes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_codes (user_id, code_hash, created_at) VALUES (?, ?, ?)`, userID, h, now); err != nil {
			return err
		}
	}
	return nil
}

// UseRecoveryCode marks a code used; it reports false for unknown or used codes.
func (s *Store) UseRecoveryCode(ctx context.Context, userID int64, codeHash string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL`,
		time.Now().Unix(), userID, codeHash)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// UnusedRecoveryCodes counts a user's remaining codes.
func (s *Store) UnusedRecoveryCodes(ctx context.Context, userID int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL`, userID).Scan(&n)
	return n, err
}

// --- sessions ---

// Session is an admin session. MFAOK is false between the password step and
// the TOTP step; such a session can only reach the TOTP pages.
type Session struct {
	UserID      int64
	Username    string
	CSRF        string
	MFAOK       bool
	TOTPEnabled bool
	ExpiresAt   time.Time
}

// CreateSession stores a session and returns its secret ID (for the cookie).
func (s *Store) CreateSession(ctx context.Context, userID int64, ip string, ttl time.Duration, mfaOK bool) (id string, sess *Session, err error) {
	id = NewSecret("")
	csrf := NewSecret("")
	now := time.Now()
	mfa := 0
	if mfaOK {
		mfa = 1
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO sessions (id_hash, user_id, csrf, ip, created_at, expires_at, mfa_ok) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		HashSecret(id), userID, csrf, ip, now.Unix(), now.Add(ttl).Unix(), mfa); err != nil {
		return "", nil, err
	}
	if mfaOK {
		if _, err := s.db.ExecContext(ctx, `UPDATE users SET last_login_at = ? WHERE id = ?`, now.Unix(), userID); err != nil {
			return "", nil, err
		}
	}
	sess, err = s.GetSession(ctx, id)
	return id, sess, err
}

// GetSession returns a live session, or ErrNotFound if unknown or expired.
func (s *Store) GetSession(ctx context.Context, id string) (*Session, error) {
	var sess Session
	var exp int64
	var mfa int
	var totp sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT s.user_id, u.username, s.csrf, s.expires_at, s.mfa_ok, u.totp_enabled_at
		FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.id_hash = ? AND s.expires_at > ?`, HashSecret(id), time.Now().Unix()).Scan(&sess.UserID, &sess.Username, &sess.CSRF, &exp, &mfa, &totp)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	sess.ExpiresAt, sess.MFAOK, sess.TOTPEnabled = time.Unix(exp, 0), mfa == 1, totp.Valid
	return &sess, nil
}

// DeleteSession ends a session.
func (s *Store) DeleteSession(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash = ?`, HashSecret(id))
	return err
}

// DeleteUserSessions ends all of a user's sessions except keepID (may be "").
func (s *Store) DeleteUserSessions(ctx context.Context, userID int64, keepID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND id_hash != ?`, userID, HashSecret(keepID))
	return err
}

// PurgeExpiredSessions removes expired sessions and setup links.
func (s *Store) PurgeExpiredSessions(ctx context.Context) error {
	now := time.Now().Unix()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, now); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM setup_links WHERE expires_at <= ? - 30*86400`, now)
	return err
}

// --- setup links ---

// Setup link purposes.
const (
	SetupFirstAdmin = "first-admin" // creates the first account; any username
	SetupNewUser    = "new-user"    // creates the named account
	SetupReset      = "reset"       // resets the named account's password and TOTP
)

// SetupLink is a one-time link for creating or resetting an account.
type SetupLink struct {
	Username  string
	Purpose   string
	CreatedBy string
	ExpiresAt time.Time
}

// CreateSetupLink returns a new one-time token. Older unused links for the
// same username and purpose are invalidated.
func (s *Store) CreateSetupLink(ctx context.Context, username, purpose, createdBy string, ttl time.Duration) (string, error) {
	tok := NewSecret("mrs_")
	now := time.Now()
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE setup_links SET expires_at = ? WHERE username = ? AND purpose = ? AND used_at IS NULL AND expires_at > ?`,
		now.Unix()-1, username, purpose, now.Unix()); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO setup_links (token_hash, username, purpose, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
		HashSecret(tok), username, purpose, createdBy, now.Unix(), now.Add(ttl).Unix()); err != nil {
		return "", err
	}
	return tok, tx.Commit()
}

// ErrSetupLinkInvalid covers unknown, used and expired links.
var ErrSetupLinkInvalid = errors.New("store: setup link invalid, used or expired")

// GetSetupLink returns a usable link without consuming it.
func (s *Store) GetSetupLink(ctx context.Context, tok string) (*SetupLink, error) {
	var l SetupLink
	var exp int64
	err := s.db.QueryRowContext(ctx, `SELECT username, purpose, created_by, expires_at FROM setup_links
		WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`, HashSecret(tok), time.Now().Unix()).Scan(&l.Username, &l.Purpose, &l.CreatedBy, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSetupLinkInvalid
	}
	if err != nil {
		return nil, err
	}
	l.ExpiresAt = time.Unix(exp, 0)
	return &l, nil
}

// CompleteSetupLink consumes a link and applies it in one transaction:
//   - first-admin: creates user `username` (any name) if no users exist yet;
//   - new-user: creates the named user;
//   - reset: sets the password and clears TOTP, codes and sessions.
//
// It returns the user's ID. TOTP is set up afterwards, on the user's first
// login.
func (s *Store) CompleteSetupLink(ctx context.Context, tok, username, passwordHash string) (int64, error) {
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	var l SetupLink
	err = tx.QueryRowContext(ctx, `UPDATE setup_links SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?
		RETURNING username, purpose`, now, HashSecret(tok), now).Scan(&l.Username, &l.Purpose)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrSetupLinkInvalid
	}
	if err != nil {
		return 0, err
	}
	switch l.Purpose {
	case SetupFirstAdmin:
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&n); err != nil {
			return 0, err
		}
		if n > 0 {
			return 0, ErrSetupLinkInvalid // an admin exists: first-admin links are dead
		}
	case SetupNewUser, SetupReset:
		username = l.Username
	default:
		return 0, ErrSetupLinkInvalid
	}
	var id int64
	if l.Purpose == SetupReset {
		if id, err = s.userID(ctx, tx, username); err != nil {
			return 0, err
		}
		for _, q := range []string{
			`UPDATE users SET password_hash = ?1, totp_secret = NULL, totp_enabled_at = NULL, totp_last_step = 0 WHERE id = ?2`,
			`DELETE FROM recovery_codes WHERE user_id = ?2`,
			`DELETE FROM sessions WHERE user_id = ?2`,
		} {
			if _, err := tx.ExecContext(ctx, q, passwordHash, id); err != nil {
				return 0, err
			}
		}
		if err := dropLinksByTx(ctx, tx, username); err != nil {
			return 0, err
		}
	} else {
		if id, err = insertUser(ctx, tx, username, passwordHash); err != nil {
			return 0, err
		}
	}
	return id, tx.Commit()
}

// ExpireFirstAdminLinks kills unused first-admin links (once an admin exists).
func (s *Store) ExpireFirstAdminLinks(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE setup_links SET expires_at = ? WHERE purpose = ? AND used_at IS NULL`, time.Now().Unix()-1, SetupFirstAdmin)
	return err
}
