package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// Agent is one row of the agents table joined with its latest facts.
type Agent struct {
	ID             string
	Hostname       string
	GroupID        int64
	GroupName      string
	Role           string
	OSID           string
	OSVersion      string
	OSPretty       string
	Kernel         string
	Arch           string
	Virt           string
	Container      bool
	MachineID      string
	SMBIOSUUID     string
	IPs            []string
	MACs           []string
	Transport      string // unused milestone 1 column
	TransportWant  string // transport_override: '' = agent's local config
	LastTransport  string
	LastSeen       time.Time
	LastIP         string
	ClockOffset    time.Duration
	AgentVersion   string
	CertSerial     string
	CertNotAfter   time.Time
	RevokedAt      time.Time
	EnrolledAt     time.Time
	CreatedAt      time.Time
	FactsUpdatedAt time.Time
	UptimeSec      int64
	Load1          float64
	Load5          float64
	Load15         float64
	MemTotalKB     int64
	MemAvailKB     int64
	DiskTotalKB    int64
	DiskAvailKB    int64
	// Proxmox guest mapping (milestone 7).
	PVEVMID int
	PVENode string
	PVEType string // qemu, lxc
	PVEMap  string // '', auto, manual, none
	PVENote string
	// Protocol is the agent protocol it last spoke (milestone 9).
	Protocol int
	// PVEConfirmedAt is when an admin confirmed this agent as a Proxmox node
	// (zero: not confirmed; its node facts are not used).
	PVEConfirmedAt time.Time
	// Console is the account remote consoles run as on this host; "" while
	// its own config refuses them. ConsoleMode is what that config says.
	Console     string
	ConsoleMode string
	// ScriptsMode is what the host's config says about saved scripts ("":
	// an agent before 0.16). HealthIgnore: failed services not alerted on.
	ScriptsMode  string
	HealthIgnore []string
}

// PVE map modes.
const (
	MapAuto   = "auto"
	MapManual = "manual"
	MapNone   = "none"
)

// Guest reports whether the agent is mapped to a Proxmox guest.
func (a *Agent) Guest() bool { return a.PVEVMID > 0 && (a.PVEMap == MapAuto || a.PVEMap == MapManual) }

// Revoked reports whether the agent has been revoked.
func (a *Agent) Revoked() bool { return !a.RevokedAt.IsZero() }

// Enrollment describes a successful enrollment to record.
type Enrollment struct {
	RequestedID string // agent ID the agent asked to keep, may be empty
	// OldToken is the agent token the caller holds for RequestedID. The ID is
	// kept only when it matches: an enrollment token alone must not let
	// anyone take over another host's identity.
	OldToken  string
	GroupID   int64 // 0: default group (or Proxmox nodes for pve-node agents)
	TokenHash []byte
	Facts     api.Facts
	RemoteIP  string
	Transport string
}

// EnrollAgent creates an agent, or re-enrolls an existing one when the agent
// asks to keep its ID, proves it with that agent's current token, and that
// agent exists and is not revoked. Otherwise (a revoked agent, or no proof)
// the caller is enrolled under a new ID.
// newID is called to pick the ID; it lets the caller sign the certificate in
// the same step. finish runs inside the transaction with the chosen ID and
// returns the certificate serial and expiry to store; if it fails nothing is
// recorded.
func (s *Store) EnrollAgent(ctx context.Context, e Enrollment, finish func(agentID string) (serial string, notAfter time.Time, err error)) (agentID string, reenrolled bool, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()

	now := time.Now().Unix()
	if e.RequestedID != "" {
		var revoked sql.NullInt64
		var hash []byte
		err := tx.QueryRowContext(ctx, `SELECT revoked_at, token_hash FROM agents WHERE id = ?`, e.RequestedID).Scan(&revoked, &hash)
		proven := e.OldToken != "" && (&AgentAuth{TokenHash: hash}).TokenMatches(e.OldToken)
		if err == nil && !revoked.Valid && proven {
			agentID, reenrolled = e.RequestedID, true
		} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return "", false, err
		}
	}
	if agentID == "" {
		agentID = NewID()
	}

	serial, notAfter, err := finish(agentID)
	if err != nil {
		return "", false, err
	}

	if reenrolled {
		_, err = tx.ExecContext(ctx, `UPDATE agents SET token_hash = ?, prev_cert_serial = cert_serial, cert_serial = ?,
			cert_not_after = ?, enrolled_at = ? WHERE id = ?`,
			e.TokenHash, serial, notAfter.Unix(), now, agentID)
	} else {
		groupID := e.GroupID
		if groupID == 0 {
			builtin := "default"
			if e.Facts.Role == api.RolePVENode {
				builtin = "pve-nodes"
			}
			if err := tx.QueryRowContext(ctx, `SELECT id FROM groups WHERE builtin = ?`, builtin).Scan(&groupID); err != nil {
				return "", false, err
			}
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO agents (id, group_id, token_hash, cert_serial, cert_not_after, enrolled_at, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, agentID, groupID, e.TokenHash, serial, notAfter.Unix(), now, now)
	}
	if err != nil {
		return "", false, err
	}
	if err := updateFactsTx(ctx, tx, agentID, e.Facts, e.RemoteIP, e.Transport, false); err != nil {
		return "", false, err
	}
	return agentID, reenrolled, tx.Commit()
}

// AgentAuth is what the agent API needs to authenticate a request.
type AgentAuth struct {
	TokenHash      []byte
	CertSerial     string
	PrevCertSerial string
	Revoked        bool
}

// GetAgentAuth loads authentication data for an agent.
func (s *Store) GetAgentAuth(ctx context.Context, agentID string) (*AgentAuth, error) {
	var a AgentAuth
	var revoked sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT token_hash, cert_serial, prev_cert_serial, revoked_at FROM agents WHERE id = ?`, agentID).
		Scan(&a.TokenHash, &a.CertSerial, &a.PrevCertSerial, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	a.Revoked = revoked.Valid
	return &a, nil
}

// TokenMatches compares a presented token with the stored hash in constant time.
func (a *AgentAuth) TokenMatches(token string) bool {
	return len(a.TokenHash) > 0 && subtle.ConstantTimeCompare(a.TokenHash, HashSecret(token)) == 1
}

// SerialRevoked reports whether a certificate serial is on the deny list.
func (s *Store) SerialRevoked(ctx context.Context, serial string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM revoked_serials WHERE serial = ?`, serial).Scan(&n)
	return n > 0, err
}

// RecordCheckin stores the facts from a check-in.
func (s *Store) RecordCheckin(ctx context.Context, agentID string, f api.Facts, remoteIP, transport string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := updateFactsTx(ctx, tx, agentID, f, remoteIP, transport, true); err != nil {
		return err
	}
	return tx.Commit()
}

func updateFactsTx(ctx context.Context, tx *sql.Tx, agentID string, f api.Facts, remoteIP, transport string, seen bool) error {
	for _, v := range []*string{&f.Hostname, &f.Role, &f.OSID, &f.OSVersion, &f.OSPretty, &f.Kernel, &f.Arch, &f.Virt, &f.MachineID, &f.SMBIOSUUID, &f.AgentVersion} {
		*v = clipTo(*v, maxFact)
	}
	f.IPs, f.MACs = clipList(f.IPs, 256), clipList(f.MACs, 256)
	ips, _ := json.Marshal(nonNil(f.IPs))
	macs, _ := json.Marshal(nonNil(f.MACs))
	now := time.Now()
	var offsetMS int64
	if !f.AgentTime.IsZero() {
		offsetMS = now.Sub(f.AgentTime).Milliseconds()
	}
	role := f.Role
	if role == "" {
		role = api.RoleGuest
	}
	container := 0
	if f.Container {
		container = 1
	}
	console := f.Console
	if len(console) > 64 {
		console = console[:64]
	}
	mode := f.ConsoleMode
	switch mode {
	case "", api.ConsoleOn, api.ConsoleAuto:
	default: // off, or something newer: refuse
		mode, console = api.ConsoleOff, ""
	}
	smode := f.ScriptsMode
	switch smode {
	case "", api.ScriptsOn, api.ScriptsAuto:
	default:
		smode = api.ScriptsOff
	}
	var lastSeen any
	if seen {
		lastSeen = now.Unix()
	}
	_, err := tx.ExecContext(ctx, `UPDATE agents SET hostname = ?, role = ?, os_id = ?, os_version = ?, os_pretty = ?, kernel = ?,
		arch = ?, virt = ?, container = ?, machine_id = ?, smbios_uuid = ?, ips = ?, macs = ?, last_transport = ?,
		last_seen = coalesce(?, last_seen), last_ip = ?, clock_offset_ms = ?, agent_version = ?, console = ?, console_mode = ?, scripts_mode = ?,
		pve_confirmed_at = CASE WHEN ? = 'pve-node' THEN pve_confirmed_at END WHERE id = ?`,
		f.Hostname, role, f.OSID, f.OSVersion, f.OSPretty, f.Kernel, f.Arch, f.Virt, container, f.MachineID, f.SMBIOSUUID,
		string(ips), string(macs), transport, lastSeen, remoteIP, offsetMS, f.AgentVersion, console, mode, smode, role, agentID)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO facts (agent_id, updated_at, uptime_sec, load1, load5, load15, mem_total_kb, mem_avail_kb, disk_total_kb, disk_avail_kb)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(agent_id) DO UPDATE SET updated_at = excluded.updated_at, uptime_sec = excluded.uptime_sec,
			load1 = excluded.load1, load5 = excluded.load5, load15 = excluded.load15,
			mem_total_kb = excluded.mem_total_kb, mem_avail_kb = excluded.mem_avail_kb,
			disk_total_kb = excluded.disk_total_kb, disk_avail_kb = excluded.disk_avail_kb`,
		agentID, now.Unix(), f.UptimeSec, f.Load1, f.Load5, f.Load15, f.MemTotalKB, f.MemAvailKB, f.DiskTotalKB, f.DiskAvailKB)
	if err != nil {
		return err
	}
	if !seen {
		return nil // enrollment: no history from its first facts
	}
	return saveHealthTx(ctx, tx, agentID, f, now)
}

// maxFact is the longest text kept of one fact an agent reports.
const maxFact = 256

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// SetAgentCert records a renewed certificate. usedSerial is the serial the
// agent authenticated with; it stays accepted until the agent switches, so an
// agent that crashed before saving its new certificate can still connect.
func (s *Store) SetAgentCert(ctx context.Context, agentID, usedSerial, newSerial string, notAfter time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE agents SET prev_cert_serial = ?, cert_serial = ?, cert_not_after = ? WHERE id = ?`,
		usedSerial, newSerial, notAfter.Unix(), agentID)
	return err
}

// RevokeAgent invalidates an agent's token and puts its certificate serials
// on the deny list.
// ErrNotRevoked: only revoked agents can be deleted.
var ErrNotRevoked = errors.New("store: agent is not revoked")

// ErrInRun: the agent is part of a running patch run or rollout.
var ErrInRun = errors.New("store: agent is part of a running run")

// DeleteAgent removes a revoked agent and, through ON DELETE CASCADE, its
// facts, jobs, scans, packages, approvals, run rows, snapshots records and
// node facts. revoked_serials and the audit log are kept, so its
// certificates stay revoked and its history stays on record. It returns the
// hostname for the audit entry.
func (s *Store) DeleteAgent(ctx context.Context, agentID string) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var host string
	var revoked sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT hostname, revoked_at FROM agents WHERE id = ?`, agentID).Scan(&host, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if !revoked.Valid {
		return host, ErrNotRevoked
	}
	var inRun int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM run_hosts h JOIN runs r ON r.id = h.run_id
		WHERE h.agent_id = ? AND r.state = ?`, agentID, RunRunning).Scan(&inRun); err != nil {
		return host, err
	}
	if inRun > 0 {
		return host, ErrInRun
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM alert_state WHERE key = ?`, "offline:"+agentID); err != nil {
		return host, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM agents WHERE id = ?`, agentID); err != nil {
		return host, err
	}
	return host, tx.Commit()
}

func (s *Store) RevokeAgent(ctx context.Context, agentID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var cur, prev string
	err = tx.QueryRowContext(ctx, `SELECT cert_serial, prev_cert_serial FROM agents WHERE id = ?`, agentID).Scan(&cur, &prev)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	for _, sn := range []string{cur, prev} {
		if sn == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO revoked_serials (serial, agent_id, revoked_at) VALUES (?, ?, ?)`, sn, agentID, now); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE agents SET token_hash = NULL, revoked_at = ? WHERE id = ?`, now, agentID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE jobs SET status = 'cancelled', finished_at = ? WHERE agent_id = ? AND status IN ('queued','sent')`, now, agentID); err != nil {
		return err
	}
	return tx.Commit()
}

const agentSelect = `SELECT a.id, a.hostname, a.group_id, g.name, a.role, a.os_id, a.os_version, a.os_pretty, a.kernel, a.arch,
	a.virt, a.container, a.machine_id, a.smbios_uuid, a.ips, a.macs, a.transport, a.transport_override, a.last_transport, a.last_seen, a.last_ip,
	a.clock_offset_ms, a.agent_version, a.cert_serial, a.cert_not_after, a.revoked_at, a.enrolled_at, a.created_at,
	f.updated_at, coalesce(f.uptime_sec,0), coalesce(f.load1,0), coalesce(f.load5,0), coalesce(f.load15,0),
	coalesce(f.mem_total_kb,0), coalesce(f.mem_avail_kb,0), coalesce(f.disk_total_kb,0), coalesce(f.disk_avail_kb,0),
	coalesce(a.pve_vmid, 0), coalesce(a.pve_node, ''), a.pve_type, a.pve_map, a.pve_note, a.protocol, a.pve_confirmed_at, a.console, a.console_mode,
	a.scripts_mode, a.health_ignore
	FROM agents a JOIN groups g ON g.id = a.group_id LEFT JOIN facts f ON f.agent_id = a.id`

func scanAgent(sc interface{ Scan(...any) error }) (*Agent, error) {
	var a Agent
	var container int
	var ips, macs string
	var lastSeen, certNotAfter, revokedAt, enrolledAt, createdAt, factsAt, confirmedAt sql.NullInt64
	var offsetMS int64
	var ignore string
	err := sc.Scan(&a.ID, &a.Hostname, &a.GroupID, &a.GroupName, &a.Role, &a.OSID, &a.OSVersion, &a.OSPretty, &a.Kernel, &a.Arch,
		&a.Virt, &container, &a.MachineID, &a.SMBIOSUUID, &ips, &macs, &a.Transport, &a.TransportWant, &a.LastTransport, &lastSeen, &a.LastIP,
		&offsetMS, &a.AgentVersion, &a.CertSerial, &certNotAfter, &revokedAt, &enrolledAt, &createdAt,
		&factsAt, &a.UptimeSec, &a.Load1, &a.Load5, &a.Load15, &a.MemTotalKB, &a.MemAvailKB, &a.DiskTotalKB, &a.DiskAvailKB,
		&a.PVEVMID, &a.PVENode, &a.PVEType, &a.PVEMap, &a.PVENote, &a.Protocol, &confirmedAt, &a.Console, &a.ConsoleMode,
		&a.ScriptsMode, &ignore)
	if err != nil {
		return nil, err
	}
	a.Container = container != 0
	_ = json.Unmarshal([]byte(ips), &a.IPs)
	_ = json.Unmarshal([]byte(macs), &a.MACs)
	a.LastSeen = fromUnix(lastSeen)
	a.ClockOffset = time.Duration(offsetMS) * time.Millisecond
	a.CertNotAfter = fromUnix(certNotAfter)
	a.RevokedAt = fromUnix(revokedAt)
	a.EnrolledAt = fromUnix(enrolledAt)
	a.CreatedAt = fromUnix(createdAt)
	a.FactsUpdatedAt = fromUnix(factsAt)
	a.PVEConfirmedAt = fromUnix(confirmedAt)
	_ = json.Unmarshal([]byte(ignore), &a.HealthIgnore)
	return &a, nil
}

// ListAgents returns all agents, revoked ones last, then by hostname.
func (s *Store) ListAgents(ctx context.Context) ([]*Agent, error) {
	rows, err := s.db.QueryContext(ctx, agentSelect+` ORDER BY a.revoked_at IS NOT NULL, a.hostname COLLATE NOCASE, a.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Agent
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetAgent returns one agent.
func (s *Store) GetAgent(ctx context.Context, id string) (*Agent, error) {
	a, err := scanAgent(s.db.QueryRowContext(ctx, agentSelect+` WHERE a.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

// SetTransportOverride sets the transport the server asks the agent to use:
// "lan", "tunnel", "auto", or "" for the agent's local config.
func (s *Store) SetTransportOverride(ctx context.Context, agentID, transport string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE agents SET transport_override = ? WHERE id = ?`, transport, agentID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// TransportOverride returns the server-side transport setting for an agent.
func (s *Store) TransportOverride(ctx context.Context, agentID string) (string, error) {
	var t string
	err := s.db.QueryRowContext(ctx, `SELECT transport_override FROM agents WHERE id = ?`, agentID).Scan(&t)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return t, err
}

// SetAgentProtocol records the protocol an agent last spoke.
func (s *Store) SetAgentProtocol(ctx context.Context, agentID string, p int) error {
	_, err := s.db.ExecContext(ctx, `UPDATE agents SET protocol = ? WHERE id = ? AND protocol != ?`, p, agentID, p)
	return err
}
