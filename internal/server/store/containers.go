package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// ContainerRow is a container on a host.
type ContainerRow struct {
	AgentID, Hostname string
	Tenant            int64
	api.Container
}

// Containers lists a host's containers, or every host's (""), without
// those of revoked agents.
func (s *Store) Containers(ctx context.Context, agentID string) ([]ContainerRow, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT c.agent_id, a.hostname, a.tenant_id, c.name, c.image, c.digests, c.state, c.project, c.can_update, c.why_not
		FROM containers c JOIN agents a ON a.id = c.agent_id WHERE a.revoked_at IS NULL AND (?1 = '' OR c.agent_id = ?1)
		ORDER BY a.hostname COLLATE NOCASE, c.agent_id, c.project, c.name`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ContainerRow
	for rows.Next() {
		var r ContainerRow
		var ds string
		if err := rows.Scan(&r.AgentID, &r.Hostname, &r.Tenant, &r.Name, &r.Image, &ds, &r.State, &r.Project, &r.CanUpdate, &r.WhyNot); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(ds), &r.Digests)
		out = append(out, r)
	}
	return out, rows.Err()
}

// Image is what a registry said about an image name.
type Image struct {
	Image     string
	Digest    string // the newest known; "" = never found out
	DigestAt  time.Time
	CheckedAt time.Time
	Error     string // of the last check
}

// Images returns what is known, by image name.
func (s *Store) Images(ctx context.Context) (map[string]Image, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT image, digest, digest_at, checked_at, error FROM images`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Image{}
	for rows.Next() {
		var i Image
		var d, c int64
		if err := rows.Scan(&i.Image, &i.Digest, &d, &c, &i.Error); err != nil {
			return nil, err
		}
		i.DigestAt, i.CheckedAt = time.Unix(d, 0), time.Unix(c, 0)
		out[i.Image] = i
	}
	return out, rows.Err()
}

// SaveImage records a check. After a failure the digest known before stays.
func (s *Store) SaveImage(ctx context.Context, image, digest, errText string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO images (image, digest, digest_at, checked_at, error) VALUES (?1, ?2, CASE WHEN ?2 = '' THEN 0 ELSE ?3 END, ?3, ?4)
		ON CONFLICT(image) DO UPDATE SET checked_at = ?3, error = ?4,
			digest_at = CASE WHEN ?2 = '' OR ?2 = digest THEN digest_at ELSE ?3 END,
			digest = CASE WHEN ?2 = '' THEN digest ELSE ?2 END`, image, digest, now.Unix(), errText)
	return err
}

// DeleteImage forgets an image no container uses, or all of them ("").
func (s *Store) DeleteImage(ctx context.Context, image string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM images WHERE ?1 = '' OR image = ?1`, image)
	return err
}
