package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"
)

// User is a local account.
type User struct {
	ID            int64
	Username      string
	PasswordHash  string
	TOTPSealed    string // encrypted TOTP secret; "" when TOTP is not set up
	TOTPLastStep  int64
	TOTPEnabledAt time.Time
	CreatedAt     time.Time
	LastLoginAt   time.Time
	Roles         []Role // only from ListUsers and GetUserRoles
}

// TOTPEnabled reports whether the user has finished TOTP setup.
func (u *User) TOTPEnabled() bool { return u.TOTPSealed != "" && !u.TOTPEnabledAt.IsZero() }

// ErrUserExists is returned when creating a duplicate username.
var ErrUserExists = errors.New("store: user already exists")

// CreateUser adds a server admin with an already-hashed password.
func (s *Store) CreateUser(ctx context.Context, username, passwordHash string) error {
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := insertUserTx(ctx, tx, username, passwordHash, Role{Name: RoleAdmin}); err != nil {
		return err
	}
	return tx.Commit()
}

// insertUserTx adds a user with a role. Names that differ only in upper and
// lower case count as the same: Admin next to admin would only fool people.
func insertUserTx(ctx context.Context, tx *dbTx, username, passwordHash string, role Role) (int64, error) {
	if err := role.check(); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO users (username, password_hash, created_at) SELECT ?1, ?2, ?3
		WHERE NOT EXISTS (SELECT 1 FROM users WHERE username = ?1 COLLATE NOCASE)`, username, passwordHash, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, ErrUserExists
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	return id, addRoleTx(ctx, tx, id, role)
}

func addRoleTx(ctx context.Context, tx *dbTx, userID int64, r Role) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO roles (user_id, tenant_id, role, console, scripts) VALUES (?, nullif(?, 0), ?, ?, ?)`, userID, r.Tenant, r.Name, r.Console, r.Scripts)
	return err
}

// otherAdminsTx counts the server admins besides one user.
func otherAdminsTx(ctx context.Context, tx *dbTx, userID int64) (n int, err error) {
	err = tx.QueryRowContext(ctx, `SELECT count(DISTINCT user_id) FROM roles WHERE role = ? AND tenant_id IS NULL AND user_id != ?`, RoleAdmin, userID).Scan(&n)
	return n, err
}

// SetRole gives a user this role at its tenant, or at all of them, instead
// of the one they have there; one at a tenant counts more than one at all. A
// server admin has that role and no other. It counts from their next
// request. The last server admin stays one.
func (s *Store) SetRole(ctx context.Context, username string, r Role) error {
	if err := r.check(); err != nil {
		return err
	}
	return s.changeRole(ctx, username, func(tx *dbTx, id int64) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM roles WHERE user_id = ?1 AND (?2 = 'admin' OR role = 'admin' OR coalesce(tenant_id, 0) = ?3)`, id, r.Name, r.Tenant); err != nil {
			return err
		}
		return addRoleTx(ctx, tx, id, r)
	}, r.Name == RoleAdmin)
}

// DropRole takes the role that a user has at a tenant, or at all (0).
func (s *Store) DropRole(ctx context.Context, username string, tenant int64) error {
	return s.changeRole(ctx, username, func(tx *dbTx, id int64) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM roles WHERE user_id = ? AND coalesce(tenant_id, 0) = ?`, id, tenant)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	}, false)
}

// changeRole changes a user's roles. The unused setup links of somebody who
// is no server admin afterwards end: they could have made one for themselves.
func (s *Store) changeRole(ctx context.Context, username string, change func(tx *dbTx, id int64) error, admin bool) error {
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	id, err := s.userID(ctx, tx, username)
	if err != nil {
		return err
	}
	if !admin {
		if n, err := otherAdminsTx(ctx, tx, id); err != nil {
			return err
		} else if n == 0 {
			return ErrLastAdmin
		}
		if err := dropLinksByTx(ctx, tx, username); err != nil {
			return err
		}
	}
	if err := change(tx, id); err != nil {
		return err
	}
	return tx.Commit()
}

// everywhere puts a role at all tenants into one per tenant, except where
// the user has another one. A server admin's stays: it is more than that.
func (s *Store) everywhere(ctx context.Context, have []Role) ([]Role, error) {
	i := slices.IndexFunc(have, func(r Role) bool { return r.Tenant == 0 && r.Name != RoleAdmin })
	if i < 0 {
		return have, nil
	}
	ids, err := s.tenantIDs(ctx)
	if err != nil {
		return nil, err
	}
	all := have[i]
	out := slices.Delete(slices.Clone(have), i, i+1)
	for _, id := range ids {
		if !slices.ContainsFunc(out, func(r Role) bool { return r.Tenant == id }) {
			r := all
			r.Tenant = id
			out = append(out, r)
		}
	}
	return out, nil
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

// GetUserRoles loads a user by name, with their roles.
func (s *Store) GetUserRoles(ctx context.Context, username string) (*User, error) {
	u, err := s.GetUser(ctx, username)
	if err != nil {
		return nil, err
	}
	byUser, err := s.roles(ctx, u.ID)
	u.Roles = byUser[u.ID]
	return u, err
}

// roles are the roles of one user, or of all of them (0).
func (s *Store) roles(ctx context.Context, userID int64) (map[int64][]Role, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT user_id, coalesce(tenant_id, 0), role, console, scripts FROM roles WHERE ?1 = 0 OR user_id = ?1 ORDER BY 1, 2`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]Role{}
	for rows.Next() {
		var id int64
		var r Role
		if err := rows.Scan(&id, &r.Tenant, &r.Name, &r.Console, &r.Scripts); err != nil {
			return nil, err
		}
		out[id] = append(out[id], r)
	}
	return out, rows.Err()
}

// ListUsers returns all accounts by name, with their roles.
func (s *Store) ListUsers(ctx context.Context) ([]*User, error) {
	byUser, err := s.roles(ctx, 0)
	if err != nil {
		return nil, err
	}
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
		u.Roles = byUser[u.ID]
		out = append(out, u)
	}
	return out, rows.Err()
}

// CountUsers returns the number of accounts.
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

// ErrLastAdmin keeps the only remaining server admin.
var ErrLastAdmin = errors.New("store: this is the last server admin")

// DeleteUser removes an account (sessions and recovery codes cascade).
func (s *Store) DeleteUser(ctx context.Context, username string) error {
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	id, err := s.userID(ctx, tx, username)
	if err != nil {
		return err
	}
	if n, err := otherAdminsTx(ctx, tx, id); err != nil {
		return err
	} else if n == 0 {
		return ErrLastAdmin
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id); err != nil {
		return err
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

// Session is a login. MFAOK is false between the password step and
// the TOTP step; such a session can only reach the TOTP pages.
type Session struct {
	UserID      int64
	Username    string
	CSRF        string
	MFAOK       bool
	TOTPEnabled bool
	ExpiresAt   time.Time
	Roles       []Role // one at all tenants is one at each here, except a server admin's
}

// Role is what a user may do for a tenant.
type Role struct {
	Tenant  int64 // 0: every tenant, those added later too
	Name    string
	Console bool // may open consoles: root on the hosts
	Scripts bool // may write and run scripts: root on the hosts
}

// The roles. What each may do is in httpd/routes.go.
const (
	RoleAdmin      = "admin" // a server admin, who may do everything
	RoleManager    = "manager"
	RoleTechnician = "technician"
	RoleViewer     = "viewer"
)

// DefaultTenant is the tenant everything belonged to when tenants came.
const DefaultTenant int64 = 1

// ErrRole refuses a role that doesn't exist, or not like that.
var ErrRole = errors.New("store: no such role")

func (r Role) check() error {
	switch r.Name {
	case RoleAdmin: // of the whole server, and needs no extras
		if r.Tenant == 0 && !r.Console && !r.Scripts {
			return nil
		}
	case RoleManager, RoleTechnician:
		return nil
	case RoleViewer: // only looks
		if !r.Console && !r.Scripts {
			return nil
		}
	}
	return ErrRole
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
	byUser, err := s.roles(ctx, sess.UserID)
	if err != nil {
		return nil, err
	}
	sess.Roles, err = s.everywhere(ctx, byUser[sess.UserID])
	return &sess, err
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
	Role      Role // of the new account
	CreatedBy string
	ExpiresAt time.Time
}

// CreateSetupLink returns a new one-time token. Older unused links for the
// same username and purpose are invalidated. The role is a new account's; a
// reset doesn't change the one there is.
func (s *Store) CreateSetupLink(ctx context.Context, username, purpose string, role Role, createdBy string, ttl time.Duration) (string, error) {
	if purpose == SetupReset {
		role = Role{}
	} else if err := role.check(); err != nil {
		return "", err
	}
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
	if _, err := tx.ExecContext(ctx, `INSERT INTO setup_links (token_hash, username, purpose, created_by, created_at, expires_at, role, tenant_id, console, scripts)
		VALUES (?, ?, ?, ?, ?, ?, ?, nullif(?, 0), ?, ?)`,
		HashSecret(tok), username, purpose, createdBy, now.Unix(), now.Add(ttl).Unix(), role.Name, role.Tenant, role.Console, role.Scripts); err != nil {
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
	err := s.db.QueryRowContext(ctx, `SELECT username, purpose, created_by, expires_at, role, coalesce(tenant_id, 0), console, scripts FROM setup_links
		WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`, HashSecret(tok), time.Now().Unix()).Scan(&l.Username, &l.Purpose, &l.CreatedBy, &exp,
		&l.Role.Name, &l.Role.Tenant, &l.Role.Console, &l.Role.Scripts)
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
//   - new-user: creates the named user, with the link's role;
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
		RETURNING username, purpose, role, coalesce(tenant_id, 0), console, scripts`, now, HashSecret(tok), now).Scan(&l.Username, &l.Purpose,
		&l.Role.Name, &l.Role.Tenant, &l.Role.Console, &l.Role.Scripts)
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
		if id, err = insertUserTx(ctx, tx, username, passwordHash, l.Role); err != nil {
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
