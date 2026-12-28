package store

// Milestone 5: groups, policies, approvals and patch runs.

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/sentinel-communications/minirmm-open/internal/api"
)

// --- groups ---

// Group is a set of hosts sharing a policy.
type Group struct {
	ID      int64
	Name    string
	Builtin string // "default", "pve-nodes" or ""
	Hosts   int    // enrolled, not revoked
	Tenant  int64
}

// ErrExists is returned when a name is taken.
var ErrExists = errors.New("store: already exists")

// ErrBuiltin is returned for changes built-in groups do not allow.
var ErrBuiltin = errors.New("store: built-in group")

// ListGroups lists groups with their host counts, built-in first.
func (s *Store) ListGroups(ctx context.Context) ([]Group, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT g.id, g.name, coalesce(g.builtin, ''),
		(SELECT count(*) FROM agents a WHERE a.group_id = g.id AND a.revoked_at IS NULL), g.tenant_id
		FROM groups g ORDER BY g.builtin IS NULL, g.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Group
	for rows.Next() {
		var g Group
		if err := rows.Scan(&g.ID, &g.Name, &g.Builtin, &g.Hosts, &g.Tenant); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// GetGroup returns one group.
func (s *Store) GetGroup(ctx context.Context, id int64) (*Group, error) {
	var g Group
	err := s.db.QueryRowContext(ctx, `SELECT g.id, g.name, coalesce(g.builtin, ''),
		(SELECT count(*) FROM agents a WHERE a.group_id = g.id AND a.revoked_at IS NULL), g.tenant_id
		FROM groups g WHERE g.id = ?`, id).Scan(&g.ID, &g.Name, &g.Builtin, &g.Hosts, &g.Tenant)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &g, err
}

// tenantOfGroup is the group's tenant; of group 0, that of something new.
func (s *Store) tenantOfGroup(ctx context.Context, id int64) (tenant int64, err error) {
	if id == 0 {
		return s.newFor(ctx)
	}
	err = s.db.QueryRowContext(ctx, `SELECT tenant_id FROM groups WHERE id = ?`, id).Scan(&tenant)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return tenant, err
}

// CreateGroup adds a group. Alert rules, maintenance times and devices may
// still name a deleted one, so no number is used twice.
func (s *Store) CreateGroup(ctx context.Context, name string) (int64, error) {
	tenant, err := s.newFor(ctx)
	if err != nil {
		return 0, err
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM groups WHERE tenant_id = ? AND lower(name) = lower(?)`, tenant, name).Scan(&n); err != nil {
		return 0, err
	}
	if n > 0 {
		return 0, ErrExists
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO groups (tenant_id, name, created_at) VALUES (?, ?, ?)`, tenant, name, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// DeleteGroup removes a group that is not built in. Its hosts move to the
// default group; enrollment tokens for it enroll into the default group.
func (s *Store) DeleteGroup(ctx context.Context, id int64) error {
	g, err := s.GetGroup(ctx, id)
	if err != nil {
		return err
	}
	if g.Builtin != "" {
		return ErrBuiltin
	}
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var def int64
	if err := tx.QueryRowContext(ctx, `SELECT d.id FROM groups g JOIN groups d ON d.tenant_id = g.tenant_id AND d.builtin = 'default' WHERE g.id = ?`, id).Scan(&def); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE agents SET group_id = ? WHERE group_id = ?`, def, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE enroll_tokens SET group_id = NULL WHERE group_id = ?`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM groups WHERE id = ?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// SetAgentGroup moves a host to a group.
func (s *Store) SetAgentGroup(ctx context.Context, agentID string, groupID int64) error {
	res, err := s.db.ExecContext(ctx, `UPDATE agents SET group_id = ? WHERE id = ?`, groupID, agentID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- policies ---

// Approval modes, reboot options and patch run host states.
const (
	ModeAuto         = "auto"
	ModeApprove      = "approve"
	ModeAutoSecurity = "auto-security"

	RebootNever      = "never"
	RebootIfRequired = "if-required"
	RebootAlways     = "always"

	// What to do when a guest's storage cannot snapshot or the snapshot
	// fails.
	FallbackSkip   = "skip"
	FallbackPatch  = "patch"
	FallbackVzdump = "vzdump"
)

// Policy is a group's patch policy.
type Policy struct {
	GroupID          int64  `json:"group_id"`
	Enabled          bool   `json:"enabled"`
	Days             int    `json:"days"` // bit 0 = Sunday; 0 = manual only
	StartTime        string `json:"start_time"`
	TimeZone         string `json:"time_zone"`
	ApprovalMode     string `json:"approval_mode"`
	Scope            string `json:"scope"`
	BatchSize        int    `json:"batch_size"`
	FailureThreshold int    `json:"failure_threshold"`
	Reboot           string `json:"reboot"`
	WindowMinutes    int    `json:"window_minutes"`
	AcceptNewer      bool   `json:"accept_newer"`
	// Proxmox snapshots before patching (milestone 7).
	Snapshot         bool   `json:"snapshot"`
	SnapshotFallback string `json:"snapshot_fallback"` // skip, patch, vzdump
	VzdumpStorage    string `json:"vzdump_storage"`
	SnapshotKeep     int    `json:"snapshot_keep"`
	// Proxmox nodes (milestone 8): see pveroll.Options.
	NodeUnmovable   string `json:"node_unmovable"`   // shutdown, block
	NodeLocalDisks  string `json:"node_local_disks"` // migrate, shutdown, block
	NodeMoveBack    bool   `json:"node_move_back"`
	NodeGuided      bool   `json:"node_guided"`
	NodeTwoNodeAuto bool   `json:"node_two_node_auto"`
	NodeStandalone  bool   `json:"node_standalone"`
	// Extras is what the policy installs on Windows besides the normal
	// updates: kinds of optional ones (api.Kind*) and ExtraPrograms.
	Extras []string `json:"extras,omitempty"`
	// ProgramSkip are the programs that are left alone: winget IDs, or
	// beginnings of them that end in *.
	ProgramSkip []string `json:"program_skip,omitempty"`
	LastSlot    int64    `json:"-"`
	UpdatedAt   time.Time
	UpdatedBy   string
	Exists      bool `json:"-"` // false: the defaults, never saved
}

// ExtraPrograms in Policy.Extras: programs that Windows Update doesn't know
// (api.ChannelPrograms).
const ExtraPrograms = "programs"

// LeftAlone are the programs that a policy doesn't update unless an admin
// says otherwise: those that keep themselves up to date, and database servers
// that winget would take to a new major version, which their data may not
// survive (MongoDB from 7 to 9, for example). PostgreSQL has an ID for each
// major version. Schema 22 has the same list for the policies from before it.
var LeftAlone = []string{"Brave.Brave*", "Google.Chrome*", "Microsoft.Edge*", "Microsoft.Office*", "Microsoft.OneDrive*", "Microsoft.Teams*",
	"Mozilla.Firefox*", "Opera.Opera*",
	"MariaDB.Server", "Microsoft.SQLServer.20*", "MongoDB.Server", "Oracle.MySQL"}

// Takes reports whether the policy installs an update, once it is approved
// where the policy asks for that.
func (p Policy) Takes(pk Package) bool {
	switch pk.Channel {
	case api.ChannelDefinitions:
		return false // Windows installs them itself
	case api.ChannelOptional:
		return pk.Kind != "" && slices.Contains(p.Extras, pk.Kind)
	case api.ChannelPrograms:
		return p.TakesProgram(pk.Name)
	}
	return true
}

// TakesProgram is Takes for a program (api.ChannelPrograms).
func (p Policy) TakesProgram(id string) bool {
	return slices.Contains(p.Extras, ExtraPrograms) && !p.Skips(id)
}

// Skips reports whether the policy leaves a program alone.
func (p Policy) Skips(id string) bool {
	id = strings.ToLower(id)
	return slices.ContainsFunc(p.ProgramSkip, func(s string) bool {
		s = strings.ToLower(s)
		if begin, ok := strings.CutSuffix(s, "*"); ok {
			return strings.HasPrefix(id, begin)
		}
		return id == s
	})
}

// Concern leaves out the programs that a policy doesn't update: its
// approvals aren't about them.
func (p Policy) Concern(pkgs []Package) []Package {
	out := make([]Package, 0, len(pkgs))
	for _, pk := range pkgs {
		if pk.Channel != api.ChannelPrograms || p.Takes(pk) {
			out = append(out, pk)
		}
	}
	return out
}

// DefaultPolicy is the plan's defaults: Sunday 03:00 server time,
// approve, all, batches of 5, stop after 2 failures, reboot if required,
// 2-hour window.
func DefaultPolicy(groupID int64) Policy {
	return Policy{GroupID: groupID, Enabled: true, Days: 1, StartTime: "03:00", ApprovalMode: ModeApprove, Scope: "all",
		BatchSize: 5, FailureThreshold: 2, Reboot: RebootIfRequired, WindowMinutes: 120,
		SnapshotFallback: FallbackSkip, SnapshotKeep: 2, NodeUnmovable: "shutdown", NodeLocalDisks: "shutdown", ProgramSkip: slices.Clone(LeftAlone)}
}

const policyColumns = `group_id, enabled, days, start_time, time_zone, approval_mode, scope, batch_size, failure_threshold,
	reboot, window_minutes, accept_newer, last_slot, updated_at, updated_by, snapshot, snapshot_fallback, vzdump_storage, snapshot_keep,
	node_unmovable, node_local_disks, node_move_back, node_guided, node_two_node_auto, node_standalone, extras, program_skip`

func scanPolicy(sc interface{ Scan(...any) error }) (*Policy, error) {
	var p Policy
	var enabled, accept, snap, back, guided, two, alone int
	var updated int64
	var extras, skip string
	if err := sc.Scan(&p.GroupID, &enabled, &p.Days, &p.StartTime, &p.TimeZone, &p.ApprovalMode, &p.Scope, &p.BatchSize,
		&p.FailureThreshold, &p.Reboot, &p.WindowMinutes, &accept, &p.LastSlot, &updated, &p.UpdatedBy,
		&snap, &p.SnapshotFallback, &p.VzdumpStorage, &p.SnapshotKeep,
		&p.NodeUnmovable, &p.NodeLocalDisks, &back, &guided, &two, &alone, &extras, &skip); err != nil {
		return nil, err
	}
	p.Extras, p.ProgramSkip = splitList(extras), splitList(skip)
	p.NodeMoveBack, p.NodeGuided, p.NodeTwoNodeAuto, p.NodeStandalone = back == 1, guided == 1, two == 1, alone == 1
	p.Enabled, p.AcceptNewer, p.Snapshot, p.Exists = enabled == 1, accept == 1, snap == 1, true
	p.UpdatedAt = time.Unix(updated, 0)
	return &p, nil
}

// GetPolicy returns a group's policy, or the defaults if none was saved.
func (s *Store) GetPolicy(ctx context.Context, groupID int64) (Policy, error) {
	p, err := scanPolicy(s.db.QueryRowContext(ctx, `SELECT `+policyColumns+` FROM policies WHERE group_id = ?`, groupID))
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultPolicy(groupID), nil
	}
	if err != nil {
		return Policy{}, err
	}
	return *p, nil
}

// ListPolicies returns every saved policy by group ID.
func (s *Store) ListPolicies(ctx context.Context) (map[int64]Policy, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+policyColumns+` FROM policies`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]Policy{}
	for rows.Next() {
		p, err := scanPolicy(rows)
		if err != nil {
			return nil, err
		}
		out[p.GroupID] = *p
	}
	return out, rows.Err()
}

// SavePolicy stores a group's policy (validated by the caller). The
// last scheduled slot is kept.
func (s *Store) SavePolicy(ctx context.Context, p Policy, by string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO policies (group_id, enabled, days, start_time, time_zone, approval_mode, scope, batch_size,
			failure_threshold, reboot, window_minutes, accept_newer, updated_at, updated_by, snapshot, snapshot_fallback, vzdump_storage, snapshot_keep,
			node_unmovable, node_local_disks, node_move_back, node_guided, node_two_node_auto, node_standalone, extras, program_skip)
		VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26)
		ON CONFLICT(group_id) DO UPDATE SET enabled = ?2, days = ?3, start_time = ?4, time_zone = ?5, approval_mode = ?6, scope = ?7,
			batch_size = ?8, failure_threshold = ?9, reboot = ?10, window_minutes = ?11, accept_newer = ?12, updated_at = ?13, updated_by = ?14,
			snapshot = ?15, snapshot_fallback = ?16, vzdump_storage = ?17, snapshot_keep = ?18,
			node_unmovable = ?19, node_local_disks = ?20, node_move_back = ?21, node_guided = ?22, node_two_node_auto = ?23, node_standalone = ?24,
			extras = ?25, program_skip = ?26`,
		p.GroupID, b2i(p.Enabled), p.Days, p.StartTime, p.TimeZone, p.ApprovalMode, p.Scope, p.BatchSize, p.FailureThreshold,
		p.Reboot, p.WindowMinutes, b2i(p.AcceptNewer), time.Now().Unix(), by,
		b2i(p.Snapshot), p.SnapshotFallback, p.VzdumpStorage, p.SnapshotKeep,
		p.NodeUnmovable, p.NodeLocalDisks, b2i(p.NodeMoveBack), b2i(p.NodeGuided), b2i(p.NodeTwoNodeAuto), b2i(p.NodeStandalone),
		strings.Join(p.Extras, ","), strings.Join(p.ProgramSkip, ","))
	return err
}

// splitList is the opposite of strings.Join with a comma.
func splitList(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// SetPolicySlot records the window a scheduled run was made for. It
// returns false if another caller recorded it first.
func (s *Store) SetPolicySlot(ctx context.Context, groupID, slot int64) (bool, error) {
	p, err := s.GetPolicy(ctx, groupID)
	if err != nil {
		return false, err
	}
	if !p.Exists {
		if err := s.SavePolicy(ctx, p, "system"); err != nil {
			return false, err
		}
	}
	res, err := s.db.ExecContext(ctx, `UPDATE policies SET last_slot = ? WHERE group_id = ? AND last_slot < ?`, slot, groupID, slot)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// --- approvals ---

// Approval kinds and states.
const (
	ApproveAll      = "all"
	ApproveSecurity = "security"
	ApproveReject   = "reject"
	// ApproveOptional (Windows): all, plus drivers, previews and feature
	// updates, which "all" never includes.
	ApproveOptional = "optional"

	ApprovalActive     = "active"
	ApprovalUsed       = "used"
	ApprovalStale      = "stale"
	ApprovalSuperseded = "superseded"
)

// Approval is an admin's decision on a host's pending packages.
type Approval struct {
	ID        int64
	AgentID   string
	Kind      string
	State     string
	Packages  []api.PackageUpdate
	ScanHash  string
	ScannedAt time.Time
	Note      string
	CreatedBy string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// PackagesHash identifies a scan's package set: names, architectures,
// actions and versions. If there are programs in it, the same follows
// without their versions, after a space (see Covers).
func PackagesHash(pkgs []Package) string {
	keys, loose, programs := make([]string, 0, len(pkgs)), make([]string, 0, len(pkgs)), false
	for _, p := range pkgs {
		if p.Channel == api.ChannelDefinitions {
			// Defender definitions change several times a day and are never
			// approved: they must not make an approval "changed".
			continue
		}
		k := strings.Join([]string{p.Name, p.Arch, p.Action, p.Current, p.Available}, "\x00")
		keys = append(keys, k)
		if p.Channel == api.ChannelPrograms {
			k, programs = p.Name+"\x00"+p.Channel, true
		}
		loose = append(loose, k)
	}
	hash := func(keys []string) string {
		sort.Strings(keys)
		h := sha256.Sum256([]byte(strings.Join(keys, "\n")))
		return hex.EncodeToString(h[:12])
	}
	if programs {
		return hash(keys) + " " + hash(loose)
	}
	return hash(keys)
}

// Covers reports whether a decision was about the package set with this
// hash. An approval that is still to be used holds for a program whatever
// its version: older versions often can't be had any more.
func (a *Approval) Covers(hash string) bool {
	if a.State != ApprovalActive {
		return a.ScanHash == hash
	}
	loose := func(h string) string { return h[strings.LastIndexByte(h, ' ')+1:] }
	return loose(a.ScanHash) == loose(hash)
}

// CreateApproval records a decision and supersedes the host's earlier ones.
func (s *Store) CreateApproval(ctx context.Context, a *Approval) (int64, error) {
	b, err := json.Marshal(a.Packages)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	if _, err := tx.ExecContext(ctx, `UPDATE approvals SET state = ?, updated_at = ? WHERE agent_id = ? AND state IN (?, ?)`,
		ApprovalSuperseded, now, a.AgentID, ApprovalActive, ApprovalStale); err != nil {
		return 0, err
	}
	state := ApprovalActive
	if a.Kind == ApproveReject {
		state = ApprovalUsed // a rejection is final for this package set
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO approvals (agent_id, kind, state, packages, scan_hash, scanned_at, note, created_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, a.AgentID, a.Kind, state, string(b), a.ScanHash, a.ScannedAt.Unix(), a.Note, a.CreatedBy, now, now)
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	return id, tx.Commit()
}

const approvalColumns = `id, agent_id, kind, state, packages, scan_hash, scanned_at, note, created_by, created_at, updated_at`

func scanApproval(sc interface{ Scan(...any) error }) (*Approval, error) {
	var a Approval
	var pk string
	var scanned, created, updated int64
	if err := sc.Scan(&a.ID, &a.AgentID, &a.Kind, &a.State, &pk, &a.ScanHash, &scanned, &a.Note, &a.CreatedBy, &created, &updated); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(pk), &a.Packages)
	a.ScannedAt, a.CreatedAt, a.UpdatedAt = time.Unix(scanned, 0), time.Unix(created, 0), time.Unix(updated, 0)
	return &a, nil
}

// GetApproval returns one approval.
func (s *Store) GetApproval(ctx context.Context, id int64) (*Approval, error) {
	a, err := scanApproval(s.db.QueryRowContext(ctx, `SELECT `+approvalColumns+` FROM approvals WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

// LatestDecisions returns each host's newest approval that has not been
// superseded (active, used, stale, or a rejection), without the packages.
func (s *Store) LatestDecisions(ctx context.Context) (map[string]*Approval, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+strings.Replace(approvalColumns, "packages", "''", 1)+` FROM approvals a
		WHERE state != ? AND id = (SELECT max(id) FROM approvals b WHERE b.agent_id = a.agent_id AND b.state != ?)`,
		ApprovalSuperseded, ApprovalSuperseded)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*Approval{}
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, err
		}
		out[a.AgentID] = a
	}
	return out, rows.Err()
}

// LatestDecision returns one host's newest decision, or nil.
func (s *Store) LatestDecision(ctx context.Context, agentID string) (*Approval, error) {
	a, err := scanApproval(s.db.QueryRowContext(ctx, `SELECT `+approvalColumns+` FROM approvals
		WHERE agent_id = ? AND state != ? ORDER BY id DESC LIMIT 1`, agentID, ApprovalSuperseded))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return a, err
}

// SetApprovalState changes an approval's state, with a note.
func (s *Store) SetApprovalState(ctx context.Context, id int64, state, note string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE approvals SET state = ?, note = ?, updated_at = ? WHERE id = ?`, state, note, time.Now().Unix(), id)
	return err
}

// --- runs ---

// Run states and run host states.
const (
	RunRunning = "running"
	RunDone    = "done"
	RunStopped = "stopped"

	HostPending         = "pending"
	HostPatching        = "patching"
	HostRebooting       = "rebooting"
	HostSnapshotting    = "snapshotting" // snapshot or vzdump before patching
	HostDone            = "done"
	HostFailed          = "failed"
	HostSkipped         = "skipped"
	HostWaitingApproval = "waiting-approval"
	HostNeedsReapproval = "needs-reapproval"
)

// HostFinal reports whether a run host state is final.
func HostFinal(state string) bool {
	switch state {
	case HostPending, HostSnapshotting, HostPatching, HostRebooting:
		return false
	}
	return true
}

// Run is a patch run for one group.
type Run struct {
	ID        string
	Kind      string
	GroupID   int64
	GroupName string
	Policy    Policy
	State     string
	Trigger   string
	CreatedBy string
	StartedAt time.Time
	WindowEnd time.Time
	EndedAt   time.Time
	Summary   string
	StoppedBy string         // the admin who pressed Stop, else ""
	About     string         // of a node update: the cluster, if there are several
	Tenant    int64          // 0: an agent rollout
	Counts    map[string]int // host states, filled by ListRuns and GetRun
}

// RunHost is one host's progress in a run.
type RunHost struct {
	RunID      string
	AgentID    string
	Hostname   string
	State      string
	PatchJob   string
	RebootJob  string
	ApprovalID int64
	Detail     string
	UpdatedAt  time.Time
	SnapID     int64     // the snapshot or backup for this run (snapshots.id)
	RetryAt    time.Time // a locked guest: not before this
	Order      int       // its place in the patch order when the run started; 0 in CreateRun: PatchNormal
}

// Results of the hosts of a patch run, instead of HostDone.
const (
	ResultPatched  = "patched"
	ResultUpToDate = "up to date"
)

// Result is a host's state in a run of a kind, as people see it. In a patch
// run a host is also done, without a job, if it has nothing to install.
func (h RunHost) Result(kind string) string {
	switch {
	case h.State != HostDone || kind != RunKindPatch:
		return h.State
	case h.PatchJob == "":
		return ResultUpToDate
	}
	return ResultPatched
}

// HostRun is a run that a host was part of.
type HostRun struct {
	RunHost
	Kind, GroupName, Trigger string
	StartedAt                time.Time
}

// HostRuns lists the patch runs and node updates that a host was part of,
// newest first. Rollouts of the agent have their own page, and always a job.
func (s *Store) HostRuns(ctx context.Context, agentID string, limit int) ([]HostRun, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT r.id, r.kind, r.group_name, r.trigger, r.started_at, h.state, coalesce(h.patch_job, ''), h.detail
		FROM run_hosts h JOIN runs r ON r.id = h.run_id WHERE h.agent_id = ? AND r.kind != ?
		ORDER BY r.started_at DESC, r.rowid DESC LIMIT ?`, agentID, RunKindRollout, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostRun
	for rows.Next() {
		h := HostRun{RunHost: RunHost{AgentID: agentID}}
		var started int64
		if err := rows.Scan(&h.RunID, &h.Kind, &h.GroupName, &h.Trigger, &started, &h.State, &h.PatchJob, &h.Detail); err != nil {
			return nil, err
		}
		h.StartedAt = time.Unix(started, 0)
		out = append(out, h)
	}
	return out, rows.Err()
}

// CreateRun stores a new run and its hosts. It belongs to its group's
// tenant; an agent rollout, which has hosts of every tenant, to nobody.
func (s *Store) CreateRun(ctx context.Context, r *Run, hosts []RunHost) error {
	pol, err := json.Marshal(r.Policy)
	if err != nil {
		return err
	}
	var of int64
	if r.Kind != RunKindRollout {
		if of, err = s.tenantOfGroup(ctx, r.GroupID); err != nil {
			return err
		}
	}
	tx, err := s.db.BeginTx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if r.ID == "" {
		r.ID = NewID()
	}
	var gid any
	if r.GroupID > 0 {
		gid = r.GroupID
	}
	var tenant any
	if r.Kind != RunKindRollout {
		tenant = of
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO runs (id, tenant_id, kind, group_id, group_name, about, policy, state, trigger, created_by, started_at, window_end, summary)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, r.ID, tenant, kindOr(r.Kind), gid, r.GroupName, clip(r.About), string(pol), RunRunning, r.Trigger, r.CreatedBy,
		r.StartedAt.Unix(), r.WindowEnd.Unix(), r.Summary); err != nil {
		return err
	}
	now := time.Now().Unix()
	for _, h := range hosts {
		if _, err := tx.ExecContext(ctx, `INSERT INTO run_hosts (run_id, agent_id, hostname, state, detail, updated_at, patch_order) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			r.ID, h.AgentID, h.Hostname, h.State, h.Detail, now, cmp.Or(h.Order, PatchNormal)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

const runColumns = `id, kind, coalesce(group_id, 0), group_name, policy, state, trigger, created_by, started_at, window_end, ended_at, summary, stopped_by, about, coalesce(tenant_id, 0)`

func scanRun(sc interface{ Scan(...any) error }) (*Run, error) {
	var r Run
	var pol string
	var started, wend int64
	var ended sql.NullInt64
	if err := sc.Scan(&r.ID, &r.Kind, &r.GroupID, &r.GroupName, &pol, &r.State, &r.Trigger, &r.CreatedBy, &started, &wend, &ended, &r.Summary, &r.StoppedBy, &r.About, &r.Tenant); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(pol), &r.Policy)
	r.StartedAt, r.WindowEnd, r.EndedAt = time.Unix(started, 0), time.Unix(wend, 0), fromUnix(ended)
	return &r, nil
}

func (s *Store) runCounts(ctx context.Context, r *Run) error {
	rows, err := s.db.QueryContext(ctx, `SELECT state, count(*) FROM run_hosts WHERE run_id = ? GROUP BY state`, r.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	r.Counts = map[string]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return err
		}
		r.Counts[st] = n
		r.Counts["total"] += n
	}
	return rows.Err()
}

// GetRun returns one run with its host counts.
func (s *Store) GetRun(ctx context.Context, id string) (*Run, error) {
	r, err := scanRun(s.db.QueryRowContext(ctx, `SELECT `+runColumns+` FROM runs WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return r, s.runCounts(ctx, r)
}

// NodesInUpdate returns the agents of the Proxmox nodes that rolling updates
// work on now.
func (s *Store) NodesInUpdate(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT h.agent_id FROM runs r JOIN run_hosts h ON h.run_id = r.id
		WHERE r.state = ? AND r.kind = ? AND h.state IN (?, ?)`, RunRunning, RunKindRolling, HostPatching, HostRebooting)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ListRuns lists runs newest first; state "" means any.
func (s *Store) ListRuns(ctx context.Context, state string, limit int) ([]*Run, error) {
	q := `SELECT ` + runColumns + ` FROM runs`
	var args []any
	if state != "" {
		q += ` WHERE state = ?`
		args = append(args, state)
	}
	q += ` ORDER BY started_at DESC, rowid DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	var out []*Run
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, r)
	}
	rows.Close()
	for _, r := range out {
		if err := s.runCounts(ctx, r); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// CountRuns counts the runs started after t by state.
func (s *Store) CountRuns(ctx context.Context, after time.Time) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT state, count(*) FROM runs WHERE started_at > ? GROUP BY state`, after.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var state string
		var n int
		if err := rows.Scan(&state, &n); err != nil {
			return nil, err
		}
		out[state] = n
	}
	return out, rows.Err()
}

// RunHosts lists a run's hosts by their place in the patch order, then by
// host name.
func (s *Store) RunHosts(ctx context.Context, runID string) ([]*RunHost, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT run_id, agent_id, hostname, state, coalesce(patch_job, ''), coalesce(reboot_job, ''),
		coalesce(approval_id, 0), detail, updated_at, coalesce(snap_id, 0), retry_at, patch_order FROM run_hosts WHERE run_id = ?
		ORDER BY patch_order, hostname, agent_id`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*RunHost
	for rows.Next() {
		var h RunHost
		var upd int64
		var retry sql.NullInt64
		if err := rows.Scan(&h.RunID, &h.AgentID, &h.Hostname, &h.State, &h.PatchJob, &h.RebootJob, &h.ApprovalID, &h.Detail, &upd, &h.SnapID, &retry, &h.Order); err != nil {
			return nil, err
		}
		h.UpdatedAt = time.Unix(upd, 0)
		h.RetryAt = fromUnix(retry)
		out = append(out, &h)
	}
	return out, rows.Err()
}

// UpdateRunHost saves a run host's state.
func (s *Store) UpdateRunHost(ctx context.Context, h *RunHost) error {
	var pj, rj, ap, sn any
	if h.PatchJob != "" {
		pj = h.PatchJob
	}
	if h.RebootJob != "" {
		rj = h.RebootJob
	}
	if h.ApprovalID != 0 {
		ap = h.ApprovalID
	}
	if h.SnapID != 0 {
		sn = h.SnapID
	}
	_, err := s.db.ExecContext(ctx, `UPDATE run_hosts SET state = ?, patch_job = ?, reboot_job = ?, approval_id = ?, detail = ?, updated_at = ?,
		snap_id = ?, retry_at = ? WHERE run_id = ? AND agent_id = ?`, h.State, pj, rj, ap, h.Detail, time.Now().Unix(), sn, nullUnix(h.RetryAt), h.RunID, h.AgentID)
	return err
}

// FinishRun ends a run.
func (s *Store) FinishRun(ctx context.Context, id, state, summary string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE runs SET state = ?, summary = ?, ended_at = ? WHERE id = ? AND state = ?`,
		state, summary, time.Now().Unix(), id, RunRunning)
	return err
}

// StopRun notes who stopped a run, so that no more of its hosts start.
func (s *Store) StopRun(ctx context.Context, id, by string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE runs SET stopped_by = ? WHERE id = ? AND state = ?`, by, id, RunRunning)
	return err
}

// RunStoppedBy returns who stopped a run, or "".
func (s *Store) RunStoppedBy(ctx context.Context, id string) (by string, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT stopped_by FROM runs WHERE id = ?`, id).Scan(&by)
	return by, err
}

// SetRunSummary updates a running run's summary line.
func (s *Store) SetRunSummary(ctx context.Context, id, summary string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE runs SET summary = ?1 WHERE id = ?2 AND summary != ?1`, summary, id)
	return err
}

// ActiveRunForGroup returns the group's running run, or nil. Of several node
// updates it is one that has begun.
func (s *Store) ActiveRunForGroup(ctx context.Context, groupID int64) (*Run, error) {
	r, err := scanRun(s.db.QueryRowContext(ctx, `SELECT `+runColumns+` FROM runs LEFT JOIN rolling ON run_id = id WHERE group_id = ? AND state = ?
		ORDER BY coalesce(begun, 1) DESC, runs.rowid LIMIT 1`, groupID, RunRunning))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

// InActiveRun reports whether a host is pending or busy in a running run
// (it then checks in faster).
func (s *Store) InActiveRun(ctx context.Context, agentID string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM run_hosts h JOIN runs r ON r.id = h.run_id
		WHERE h.agent_id = ? AND r.state = ? AND r.kind != 'rollout' AND h.state IN (?, ?, ?, ?)`, agentID, RunRunning, HostPending, HostSnapshotting, HostPatching, HostRebooting).Scan(&n)
	return n > 0, err
}

// Title is the group, and what else tells the run from others.
func (r *Run) Title() string {
	if r.About == "" {
		return r.GroupName
	}
	return r.GroupName + ": " + r.About
}

// RunLabel is a short description of a run for lists.
func (r *Run) RunLabel() string {
	return fmt.Sprintf("%s · %s · %s", r.GroupName, r.Policy.ApprovalMode, r.Policy.Scope)
}

// RunKindPatch is a patch run of a group's hosts.
const RunKindPatch = "patch"

func kindOr(k string) string {
	if k == "" {
		return RunKindPatch
	}
	return k
}
