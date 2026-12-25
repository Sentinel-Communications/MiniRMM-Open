package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/release"
)

// Release is one signed agent binary. The binary itself is a file named
// after its SHA-256 in the server's releases directory.
type Release struct {
	Version     string
	Platform    string
	Protocol    int
	SHA256      string
	Size        int64
	Manifest    []byte
	Signature   string
	CreatedBy   string
	CreatedAt   time.Time
	WithdrawnAt time.Time
}

// Withdrawn reports whether the release may no longer be offered.
func (r *Release) Withdrawn() bool { return !r.WithdrawnAt.IsZero() }

const releaseColumns = `version, platform, protocol, sha256, size, manifest, signature, created_by, created_at, withdrawn_at`

func scanRelease(row interface{ Scan(...any) error }) (*Release, error) {
	var r Release
	var created int64
	var withdrawn sql.NullInt64
	if err := row.Scan(&r.Version, &r.Platform, &r.Protocol, &r.SHA256, &r.Size, &r.Manifest, &r.Signature, &r.CreatedBy, &created, &withdrawn); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	r.CreatedAt = time.Unix(created, 0)
	if withdrawn.Valid {
		r.WithdrawnAt = time.Unix(withdrawn.Int64, 0)
	}
	return &r, nil
}

// AddRelease records a verified release. ErrExists if that version and
// platform is already there (releases are immutable).
func (s *Store) AddRelease(ctx context.Context, r *Release) error {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM releases WHERE version = ? AND platform = ?`, r.Version, r.Platform).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrExists
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO releases (`+releaseColumns+`) VALUES (?,?,?,?,?,?,?,?,?,NULL)`,
		r.Version, r.Platform, r.Protocol, r.SHA256, r.Size, r.Manifest, r.Signature, r.CreatedBy, time.Now().Unix())
	return err
}

// GetRelease returns one release.
func (s *Store) GetRelease(ctx context.Context, version, platform string) (*Release, error) {
	return scanRelease(s.db.QueryRowContext(ctx, `SELECT `+releaseColumns+` FROM releases WHERE version = ? AND platform = ?`, version, platform))
}

// ListReleases returns all releases, newest version first.
func (s *Store) ListReleases(ctx context.Context) ([]*Release, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+releaseColumns+` FROM releases`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Release
	for rows.Next() {
		r, err := scanRelease(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sortReleases(out)
	return out, nil
}

func sortReleases(rs []*Release) {
	for i := 1; i < len(rs); i++ {
		for j := i; j > 0 && releaseLess(rs[j-1], rs[j]); j-- {
			rs[j-1], rs[j] = rs[j], rs[j-1]
		}
	}
}

// releaseLess orders newest version first, then by platform.
func releaseLess(a, b *Release) bool {
	if c := release.Compare(a.Version, b.Version); c != 0 {
		return c < 0
	}
	return a.Platform > b.Platform
}

// LatestRelease is the newest release for a platform that is not
// withdrawn, or nil.
func (s *Store) LatestRelease(ctx context.Context, platform string) (*Release, error) {
	return s.LatestReleaseUpTo(ctx, platform, "")
}

// LatestReleaseUpTo is LatestRelease without releases newer than version
// ("" = any).
func (s *Store) LatestReleaseUpTo(ctx context.Context, platform, version string) (*Release, error) {
	rs, err := s.ListReleases(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range rs {
		if r.Platform == platform && !r.Withdrawn() && (version == "" || release.Compare(r.Version, version) <= 0) {
			return r, nil
		}
	}
	return nil, nil
}

// WithdrawRelease stops a release from being offered.
func (s *Store) WithdrawRelease(ctx context.Context, version string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE releases SET withdrawn_at = ? WHERE version = ? AND withdrawn_at IS NULL`, time.Now().Unix(), version)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteRelease removes a release's record. Its files are the caller's.
func (s *Store) DeleteRelease(ctx context.Context, version, platform string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM releases WHERE version = ? AND platform = ?`, version, platform)
	return err
}

// VersionsInUse lists the versions that open update jobs (of this type)
// install.
func (s *Store) VersionsInUse(ctx context.Context, typ string) ([]string, error) {
	return s.ids(ctx, `SELECT DISTINCT coalesce(json_extract(params, '$.version'), '') FROM jobs WHERE type = ? AND `+openJob, typ)
}
