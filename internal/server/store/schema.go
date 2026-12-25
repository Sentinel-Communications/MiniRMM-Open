package store

// migrations are applied in order; never edit one that has shipped, add a new
// one instead. Times are Unix seconds. JSON columns hold arrays or objects.
var migrations = []string{
	// 1: milestone 1 schema.
	`
CREATE TABLE groups (
	id          INTEGER PRIMARY KEY,
	name        TEXT NOT NULL UNIQUE,
	builtin     TEXT,            -- 'default', 'pve-nodes' or NULL
	created_at  INTEGER NOT NULL
);
INSERT INTO groups (name, builtin, created_at) VALUES
	('Default', 'default', unixepoch()),
	('Proxmox nodes', 'pve-nodes', unixepoch());

CREATE TABLE agents (
	id               TEXT PRIMARY KEY,
	hostname         TEXT NOT NULL DEFAULT '',
	group_id         INTEGER NOT NULL REFERENCES groups(id),
	role             TEXT NOT NULL DEFAULT 'guest',
	os_id            TEXT NOT NULL DEFAULT '',
	os_version       TEXT NOT NULL DEFAULT '',
	os_pretty        TEXT NOT NULL DEFAULT '',
	kernel           TEXT NOT NULL DEFAULT '',
	arch             TEXT NOT NULL DEFAULT '',
	virt             TEXT NOT NULL DEFAULT '',
	container        INTEGER NOT NULL DEFAULT 0,
	machine_id       TEXT NOT NULL DEFAULT '',
	smbios_uuid      TEXT NOT NULL DEFAULT '',
	ips              TEXT NOT NULL DEFAULT '[]',
	macs             TEXT NOT NULL DEFAULT '[]',
	pve_vmid         INTEGER,
	pve_node         TEXT,
	transport        TEXT NOT NULL DEFAULT 'auto',  -- configured: lan, tunnel, auto
	last_transport   TEXT NOT NULL DEFAULT '',      -- path the last check-in used
	last_seen        INTEGER,
	last_ip          TEXT NOT NULL DEFAULT '',
	clock_offset_ms  INTEGER NOT NULL DEFAULT 0,    -- server clock minus agent clock
	agent_version    TEXT NOT NULL DEFAULT '',
	token_hash       BLOB,                          -- NULL once revoked
	cert_serial      TEXT NOT NULL DEFAULT '',
	cert_not_after   INTEGER,
	prev_cert_serial TEXT NOT NULL DEFAULT '',      -- accepted until the agent uses the new one
	revoked_at       INTEGER,
	enrolled_at      INTEGER NOT NULL,
	created_at       INTEGER NOT NULL
);
CREATE INDEX agents_group ON agents(group_id);

CREATE TABLE facts (
	agent_id      TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
	updated_at    INTEGER NOT NULL,
	uptime_sec    INTEGER NOT NULL,
	load1         REAL NOT NULL,
	load5         REAL NOT NULL,
	load15        REAL NOT NULL,
	mem_total_kb  INTEGER NOT NULL,
	mem_avail_kb  INTEGER NOT NULL,
	disk_total_kb INTEGER NOT NULL,
	disk_avail_kb INTEGER NOT NULL
);

CREATE TABLE revoked_serials (
	serial     TEXT PRIMARY KEY,
	agent_id   TEXT NOT NULL,
	revoked_at INTEGER NOT NULL
);

CREATE TABLE enroll_tokens (
	id           INTEGER PRIMARY KEY,
	token_hash   BLOB NOT NULL UNIQUE,
	label        TEXT NOT NULL DEFAULT '',
	group_id     INTEGER REFERENCES groups(id),  -- NULL: default group
	uses_left    INTEGER,                         -- NULL: unlimited until expiry
	expires_at   INTEGER NOT NULL,
	created_by   TEXT NOT NULL,
	created_at   INTEGER NOT NULL,
	last_used_at INTEGER,
	use_count    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE jobs (
	id          TEXT PRIMARY KEY,
	agent_id    TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
	run_id      TEXT,
	type        TEXT NOT NULL,
	params      TEXT NOT NULL DEFAULT '{}',
	status      TEXT NOT NULL,      -- queued, sent, running, done, failed, unsupported, cancelled
	attempt     INTEGER NOT NULL DEFAULT 1,
	output      TEXT NOT NULL DEFAULT '',
	created_by  TEXT NOT NULL,
	created_at  INTEGER NOT NULL,
	sent_at     INTEGER,
	started_at  INTEGER,
	finished_at INTEGER
);
CREATE INDEX jobs_agent_status ON jobs(agent_id, status);

CREATE TABLE users (
	id            INTEGER PRIMARY KEY,
	username      TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	totp_secret   TEXT,             -- milestone 2, encrypted
	created_at    INTEGER NOT NULL,
	last_login_at INTEGER
);

CREATE TABLE sessions (
	id_hash    BLOB PRIMARY KEY,
	user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	csrf       TEXT NOT NULL,
	ip         TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);

CREATE TABLE settings (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE audit (
	id     INTEGER PRIMARY KEY,
	at     INTEGER NOT NULL,
	actor  TEXT NOT NULL,     -- admin username, 'system', 'cli', or 'agent:<id>'
	action TEXT NOT NULL,
	target TEXT NOT NULL DEFAULT '',
	detail TEXT NOT NULL DEFAULT '',
	ip     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX audit_at ON audit(at);
`,

	// 2: milestone 2: TOTP, recovery codes, setup links, MFA sessions,
	// per-agent transport override.
	`
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN totp_enabled_at INTEGER;

ALTER TABLE sessions ADD COLUMN mfa_ok INTEGER NOT NULL DEFAULT 0;

CREATE TABLE recovery_codes (
	id         INTEGER PRIMARY KEY,
	user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	code_hash  TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	used_at    INTEGER
);
CREATE INDEX recovery_codes_user ON recovery_codes(user_id);

CREATE TABLE setup_links (
	token_hash BLOB PRIMARY KEY,
	username   TEXT NOT NULL,
	purpose    TEXT NOT NULL,      -- first-admin, new-user, reset
	created_by TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL,
	used_at    INTEGER
);

-- '' means "use the agent's local config". The milestone 1 column
-- agents.transport (default 'auto') is left unused.
ALTER TABLE agents ADD COLUMN transport_override TEXT NOT NULL DEFAULT '';

CREATE INDEX audit_actor ON audit(actor);
CREATE INDEX audit_target ON audit(target);
`,

	// 3: milestone 3: package scans.
	`
-- The latest scan per agent. A failed scan (error set) keeps the previous
-- package list and counts; scanned_at is the last successful scan.
CREATE TABLE scans (
	agent_id         TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
	manager          TEXT NOT NULL,
	scanned_at       INTEGER,          -- agent clock, last successful scan
	attempted_at     INTEGER NOT NULL, -- agent clock, last scan (ok or not)
	received_at      INTEGER NOT NULL,
	report_ms        INTEGER NOT NULL DEFAULT 0, -- agent clock of the latest report, for ordering resends
	error            TEXT NOT NULL DEFAULT '',
	pending          INTEGER NOT NULL DEFAULT 0,
	security         INTEGER NOT NULL DEFAULT 0,
	security_known   INTEGER NOT NULL DEFAULT 0,
	removals         INTEGER NOT NULL DEFAULT 0,
	reboot_required  INTEGER NOT NULL DEFAULT 0,
	reboot_reasons   TEXT NOT NULL DEFAULT '[]',
	services_restart TEXT NOT NULL DEFAULT '[]',
	held             TEXT NOT NULL DEFAULT '[]',
	refresh_warnings TEXT NOT NULL DEFAULT ''
);

CREATE TABLE packages (
	agent_id  TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
	name      TEXT NOT NULL,
	arch      TEXT NOT NULL DEFAULT '',
	action    TEXT NOT NULL,      -- upgrade, install, remove
	current   TEXT NOT NULL DEFAULT '',
	available TEXT NOT NULL DEFAULT '',
	repo      TEXT NOT NULL DEFAULT '',
	security  INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (agent_id, name, arch, action)
);
`,
	// 4: milestone 4, on-demand jobs: live progress, server-side
	// timeouts and cancelling.
	`
ALTER TABLE jobs ADD COLUMN progress_at INTEGER;
-- 1 when the server closed the job (timeout, cancel) without the agent's
-- result; a late result from the agent still replaces it.
ALTER TABLE jobs ADD COLUMN closed_by_server INTEGER NOT NULL DEFAULT 0;
CREATE INDEX jobs_created ON jobs(created_at);
`,
	// 5: milestone 5, policies, approvals and patch runs.
	`
CREATE TABLE policies (
	group_id          INTEGER PRIMARY KEY REFERENCES groups(id) ON DELETE CASCADE,
	enabled           INTEGER NOT NULL DEFAULT 1,     -- 0: paused, no scheduled runs
	days              INTEGER NOT NULL DEFAULT 1,     -- bit 0 = Sunday ... bit 6 = Saturday; 0 = manual only
	start_time        TEXT NOT NULL DEFAULT '03:00',  -- HH:MM in time_zone
	time_zone         TEXT NOT NULL DEFAULT '',       -- IANA name; '' = server time zone
	approval_mode     TEXT NOT NULL DEFAULT 'approve',-- auto, approve, auto-security
	scope             TEXT NOT NULL DEFAULT 'all',    -- security, all
	batch_size        INTEGER NOT NULL DEFAULT 5,
	failure_threshold INTEGER NOT NULL DEFAULT 2,
	reboot            TEXT NOT NULL DEFAULT 'if-required', -- never, if-required, always
	window_minutes    INTEGER NOT NULL DEFAULT 120,
	accept_newer      INTEGER NOT NULL DEFAULT 0,
	last_slot         INTEGER NOT NULL DEFAULT 0,     -- start (unix) of the last scheduled window a run was made for
	updated_at        INTEGER NOT NULL,
	updated_by        TEXT NOT NULL DEFAULT ''
);

CREATE TABLE approvals (
	id          INTEGER PRIMARY KEY,
	agent_id    TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
	kind        TEXT NOT NULL,      -- all, security, reject
	state       TEXT NOT NULL,      -- active, used, stale, superseded
	packages    TEXT NOT NULL,      -- JSON []api.PackageUpdate: the exact transaction approved
	scan_hash   TEXT NOT NULL,      -- the scan's package set it was made from
	scanned_at  INTEGER NOT NULL,   -- that scan's time
	note        TEXT NOT NULL DEFAULT '',
	created_by  TEXT NOT NULL,
	created_at  INTEGER NOT NULL,
	updated_at  INTEGER NOT NULL
);
CREATE INDEX approvals_agent ON approvals(agent_id, state);

CREATE TABLE runs (
	id          TEXT PRIMARY KEY,
	kind        TEXT NOT NULL DEFAULT 'patch',
	group_id    INTEGER REFERENCES groups(id) ON DELETE SET NULL,
	group_name  TEXT NOT NULL,
	policy      TEXT NOT NULL,      -- JSON copy of the policy at the start
	state       TEXT NOT NULL,      -- running, done, stopped
	trigger     TEXT NOT NULL,      -- schedule, manual
	created_by  TEXT NOT NULL,
	started_at  INTEGER NOT NULL,
	window_end  INTEGER NOT NULL,
	ended_at    INTEGER,
	summary     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX runs_state ON runs(state);

CREATE TABLE run_hosts (
	run_id        TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
	agent_id      TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
	hostname      TEXT NOT NULL DEFAULT '',
	state         TEXT NOT NULL,   -- pending, patching, rebooting, done, failed, skipped, waiting-approval, needs-reapproval
	patch_job     TEXT,
	reboot_job    TEXT,
	approval_id   INTEGER,
	detail        TEXT NOT NULL DEFAULT '',
	updated_at    INTEGER NOT NULL,
	PRIMARY KEY (run_id, agent_id)
);
CREATE INDEX run_hosts_agent ON run_hosts(agent_id, state);
`,
	// 6: signed agent releases (self-update).
	`
CREATE TABLE releases (
	version     TEXT NOT NULL,
	platform    TEXT NOT NULL,     -- linux/amd64
	protocol    INTEGER NOT NULL,
	sha256      TEXT NOT NULL,
	size        INTEGER NOT NULL,
	manifest    BLOB NOT NULL,     -- the signed bytes, kept verbatim
	signature   TEXT NOT NULL,
	created_by  TEXT NOT NULL,
	created_at  INTEGER NOT NULL,
	withdrawn_at INTEGER,
	PRIMARY KEY (version, platform)
);
`,
	// 7: milestone 6, alerts.
	`
-- One row per message: an alert, or a group of repeats of it. Delivery
-- state is kept per channel: '' (not routed), pending, sent, failed.
CREATE TABLE alerts (
	id          INTEGER PRIMARY KEY,
	type        TEXT NOT NULL,
	key         TEXT NOT NULL,           -- what it is about, for grouping (agent ID, run ID, ...)
	agent_id    TEXT,
	title       TEXT NOT NULL,
	body        TEXT NOT NULL DEFAULT '',
	html        TEXT NOT NULL DEFAULT '',
	priority    TEXT NOT NULL,
	url         TEXT NOT NULL DEFAULT '',
	state       TEXT NOT NULL,           -- pending, sent, failed, logged (no channel), cleared
	count       INTEGER NOT NULL DEFAULT 1,
	ntfy        TEXT NOT NULL DEFAULT '',
	email       TEXT NOT NULL DEFAULT '',
	attempts    INTEGER NOT NULL DEFAULT 0,
	last_error  TEXT NOT NULL DEFAULT '',
	created_at  INTEGER NOT NULL,
	updated_at  INTEGER NOT NULL,
	due_at      INTEGER NOT NULL,        -- not sent before this (grouping, retries)
	sent_at     INTEGER
);
CREATE INDEX alerts_key ON alerts(type, key, created_at);
CREATE INDEX alerts_state ON alerts(state, due_at);
CREATE INDEX alerts_created ON alerts(created_at);

-- Conditions the alert worker tracks between passes (offline hosts, ...).
CREATE TABLE alert_state (
	key        TEXT PRIMARY KEY,
	value      TEXT NOT NULL DEFAULT '',
	since      INTEGER NOT NULL
);

-- When the host first reported that it needs a reboot (NULL: it does not).
ALTER TABLE scans ADD COLUMN reboot_since INTEGER;
UPDATE scans SET reboot_since = received_at WHERE reboot_required = 1;
`,
	// 8: milestone 7, Proxmox snapshots.
	`
-- Mapping of agents to guests. pve_vmid and pve_node exist since
-- milestone 1. pve_map: '' (not mapped), auto, manual, none (an admin said
-- it is not a Proxmox guest). pve_note says why a host is not mapped
-- (no match, several matches, a duplicate).
ALTER TABLE agents ADD COLUMN pve_type TEXT NOT NULL DEFAULT '';
ALTER TABLE agents ADD COLUMN pve_map TEXT NOT NULL DEFAULT '';
ALTER TABLE agents ADD COLUMN pve_note TEXT NOT NULL DEFAULT '';

-- The cluster's guests as of the last sync.
CREATE TABLE pve_guests (
	vmid      INTEGER PRIMARY KEY,
	node      TEXT NOT NULL,
	type      TEXT NOT NULL,     -- qemu, lxc
	name      TEXT NOT NULL DEFAULT '',
	status    TEXT NOT NULL DEFAULT '',
	uuid      TEXT NOT NULL DEFAULT '',
	macs      TEXT NOT NULL DEFAULT '[]',
	lock      TEXT NOT NULL DEFAULT '',
	synced_at INTEGER NOT NULL
);

ALTER TABLE policies ADD COLUMN snapshot INTEGER NOT NULL DEFAULT 0;
ALTER TABLE policies ADD COLUMN snapshot_fallback TEXT NOT NULL DEFAULT 'skip'; -- skip, patch, vzdump
ALTER TABLE policies ADD COLUMN vzdump_storage TEXT NOT NULL DEFAULT '';
ALTER TABLE policies ADD COLUMN snapshot_keep INTEGER NOT NULL DEFAULT 2;

-- A host's snapshot (or vzdump) step in a run.
ALTER TABLE run_hosts ADD COLUMN snap_id INTEGER;        -- snapshots.id
ALTER TABLE run_hosts ADD COLUMN retry_at INTEGER;       -- a locked guest: not before this

-- Every snapshot and backup MiniRMM started.
CREATE TABLE snapshots (
	id          INTEGER PRIMARY KEY,
	agent_id    TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
	run_id      TEXT,
	kind        TEXT NOT NULL,     -- snapshot, vzdump
	vmid        INTEGER NOT NULL,
	node        TEXT NOT NULL,
	type        TEXT NOT NULL,
	name        TEXT NOT NULL DEFAULT '',
	upid        TEXT NOT NULL DEFAULT '',
	state       TEXT NOT NULL,     -- running, ok, failed, deleted
	error       TEXT NOT NULL DEFAULT '',
	created_at  INTEGER NOT NULL,
	finished_at INTEGER,
	deleted_at  INTEGER
);
CREATE INDEX snapshots_agent ON snapshots(agent_id, created_at);
`,
	// 9: milestone 8, Proxmox node agents and rolling node updates.
	`
-- The latest facts each node agent sent (the cluster as its node sees it).
CREATE TABLE pve_nodes (
	agent_id   TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
	node       TEXT NOT NULL,
	cluster    TEXT NOT NULL DEFAULT '',
	facts      TEXT NOT NULL,      -- JSON api.PVEFacts
	updated_at INTEGER NOT NULL
);

-- Node policy (the built-in Proxmox nodes group).
ALTER TABLE policies ADD COLUMN node_unmovable TEXT NOT NULL DEFAULT 'shutdown';   -- shutdown, block
ALTER TABLE policies ADD COLUMN node_local_disks TEXT NOT NULL DEFAULT 'shutdown'; -- migrate, shutdown, block
ALTER TABLE policies ADD COLUMN node_move_back INTEGER NOT NULL DEFAULT 0;
ALTER TABLE policies ADD COLUMN node_guided INTEGER NOT NULL DEFAULT 0;
ALTER TABLE policies ADD COLUMN node_two_node_auto INTEGER NOT NULL DEFAULT 0;
ALTER TABLE policies ADD COLUMN node_standalone INTEGER NOT NULL DEFAULT 0;

-- A rolling node run's progress (runs.kind = 'rolling'; its nodes are its
-- run_hosts). One row per run; the engine resumes from it after a restart.
CREATE TABLE rolling (
	run_id     TEXT PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE,
	nodes      TEXT NOT NULL,              -- JSON [agent ID] in update order
	idx        INTEGER NOT NULL DEFAULT 0, -- current node
	step       TEXT NOT NULL,
	job_id     TEXT NOT NULL DEFAULT '',
	step_at    INTEGER NOT NULL,           -- when the step started
	next_at    INTEGER NOT NULL DEFAULT 0, -- a polling step: not before this
	waiting    INTEGER NOT NULL DEFAULT 0, -- guided: waits for Continue
	baseline   TEXT NOT NULL DEFAULT '',   -- JSON pveroll.Baseline
	placement  TEXT NOT NULL DEFAULT '{}', -- JSON vmid → node at the start
	plan       TEXT NOT NULL DEFAULT '',   -- JSON pveroll.Plan of the current node
	maint      TEXT NOT NULL DEFAULT '[]'  -- JSON nodes this run put in maintenance
);

-- What a rolling run did, step by step.
CREATE TABLE run_events (
	id      INTEGER PRIMARY KEY,
	run_id  TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
	at      INTEGER NOT NULL,
	node    TEXT NOT NULL DEFAULT '',
	text    TEXT NOT NULL
);
CREATE INDEX run_events_run ON run_events(run_id, id);
`,
	// 10: milestone 9, protocol gating and agent update rollouts.
	`
ALTER TABLE agents ADD COLUMN protocol INTEGER NOT NULL DEFAULT 1;

-- An agent update rollout (runs.kind = 'rollout'; its agents are its
-- run_hosts).
CREATE TABLE rollouts (
	run_id      TEXT PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE,
	version     TEXT NOT NULL,      -- the newest release when it started
	phase       TEXT NOT NULL,      -- canary, soak, guests, nodes
	canary      TEXT NOT NULL DEFAULT '[]', -- JSON agent IDs
	nodes       TEXT NOT NULL DEFAULT '[]', -- JSON agent IDs (Proxmox nodes)
	soak_until  INTEGER NOT NULL DEFAULT 0, -- 0 in manual mode: wait for Continue
	waiting     INTEGER NOT NULL DEFAULT 0,
	batch       INTEGER NOT NULL,
	threshold   INTEGER NOT NULL,
	closes_at   INTEGER NOT NULL    -- offline agents are skipped after this
);
`,
	// 11: milestone 10 (security audit). An agent reports its own role, so a
	// compromised guest could claim to be a Proxmox node and feed the server
	// false cluster facts. Node facts count only once an admin confirms the
	// agent. Node agents that exist at upgrade were trusted already.
	`
ALTER TABLE agents ADD COLUMN pve_confirmed_at INTEGER;
UPDATE agents SET pve_confirmed_at = strftime('%s', 'now') WHERE role = 'pve-node' AND revoked_at IS NULL;
`,
	// 12: notification manager. Alerts go to any number of named channels,
	// so the delivery state per channel moves from the ntfy and email
	// columns (kept, unused) to a JSON map keyed by channel ID. The two old
	// channels keep the IDs "ntfy" and "email". group_id: the group an
	// alert is about (from its host, or the patch run), for routing rules.
	`
ALTER TABLE alerts ADD COLUMN deliveries TEXT NOT NULL DEFAULT '{}';
ALTER TABLE alerts ADD COLUMN group_id INTEGER;
UPDATE alerts SET deliveries = CASE
	WHEN ntfy != '' AND email != '' THEN json_object('ntfy', ntfy, 'email', email)
	WHEN ntfy != '' THEN json_object('ntfy', ntfy)
	WHEN email != '' THEN json_object('email', email)
	ELSE '{}' END;
UPDATE alerts SET group_id = (SELECT group_id FROM agents WHERE agents.id = alerts.agent_id) WHERE agent_id IS NOT NULL;
`,
	// 13: milestone 12, release upgrades. One row per upgrade started from
	// the dashboard: its snapshot, its job and how it ended. recovered_at:
	// an admin cleared a failed upgrade, so its snapshot may be deleted.
	`
CREATE TABLE release_upgrades (
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	agent_id      TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
	from_release  TEXT NOT NULL,
	to_release    TEXT NOT NULL,
	target        TEXT NOT NULL,
	precheck_job  TEXT NOT NULL,
	snap_id       INTEGER,
	job_id        TEXT,
	state         TEXT NOT NULL,
	detail        TEXT NOT NULL DEFAULT '',
	created_by    TEXT NOT NULL,
	created_at    INTEGER NOT NULL,
	finished_at   INTEGER,
	recovered_at  INTEGER
);
CREATE INDEX release_upgrades_agent ON release_upgrades(agent_id, id);
`,
	// 14: milestone 13, Windows agent. Windows updates have a title, a
	// channel (api.Channel*) and a size; scans carry notes about how the
	// host gets its updates, and the count of optional updates.
	`
ALTER TABLE packages ADD COLUMN title TEXT NOT NULL DEFAULT '';
ALTER TABLE packages ADD COLUMN channel TEXT NOT NULL DEFAULT '';
ALTER TABLE packages ADD COLUMN size INTEGER NOT NULL DEFAULT 0;
ALTER TABLE scans ADD COLUMN notes TEXT NOT NULL DEFAULT '[]';
ALTER TABLE scans ADD COLUMN optional INTEGER NOT NULL DEFAULT 0;
`,
	// 15: milestone 14, ping and SNMP monitoring of devices without an
	// agent. config: JSON DeviceConfig, its credentials sealed. state: JSON,
	// the last check's result (package httpd). device_metrics holds
	// averages per 15 minutes for the graphs.
	`
CREATE TABLE devices (
	id         TEXT PRIMARY KEY,
	name       TEXT NOT NULL,
	address    TEXT NOT NULL,
	kind       TEXT NOT NULL,
	enabled    INTEGER NOT NULL DEFAULT 1,
	config     TEXT NOT NULL,
	state      TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL
);
CREATE TABLE device_metrics (
	device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	metric    TEXT NOT NULL,
	at        INTEGER NOT NULL,   -- start of the 15 minutes
	n         INTEGER NOT NULL,
	total     REAL NOT NULL,
	peak      REAL NOT NULL,
	PRIMARY KEY (device_id, metric, at)
) WITHOUT ROWID;
CREATE INDEX device_metrics_at ON device_metrics(at);
`,
	// 16: milestone 15, remote console. agents.console: the account consoles
	// run as, '' while the host doesn't allow them. Sessions keep the host's
	// name and no foreign key: they are a record that outlives the host.
	// recording: size in bytes of recordings/<id>.cast, 0: none (any more).
	`
ALTER TABLE agents ADD COLUMN console TEXT NOT NULL DEFAULT '';
CREATE TABLE console_sessions (
	id           TEXT PRIMARY KEY,
	agent_id     TEXT NOT NULL,
	hostname     TEXT NOT NULL,
	account      TEXT NOT NULL,
	admin        TEXT NOT NULL,
	ip           TEXT NOT NULL,
	state        TEXT NOT NULL,        -- requested, open, closed, refused
	requested_at INTEGER NOT NULL,
	opened_at    INTEGER,
	closed_at    INTEGER,
	reason       TEXT NOT NULL DEFAULT '',
	bytes_in     INTEGER NOT NULL DEFAULT 0,
	bytes_out    INTEGER NOT NULL DEFAULT 0,
	recording    INTEGER NOT NULL DEFAULT 0,
	cut          INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX console_sessions_requested ON console_sessions(requested_at);
`,
	// 17: agents.console_mode: what the host's own config says about
	// consoles (on, off, auto), '' from agents before 0.15.0-alpha.2.
	`ALTER TABLE agents ADD COLUMN console_mode TEXT NOT NULL DEFAULT '';`,
	// 18: milestones 16, 20 and 21: host health, inventory and saved
	// scripts. agent_health: the latest health facts (JSON api types);
	// agent_metrics: 15-minute history like device_metrics. inventory and
	// software: the latest inventory only. script_runs keep a copy of the
	// body they ran; their jobs carry the run's ID in params.
	`
ALTER TABLE agents ADD COLUMN scripts_mode TEXT NOT NULL DEFAULT '';
ALTER TABLE agents ADD COLUMN health_ignore TEXT NOT NULL DEFAULT '[]';
CREATE TABLE agent_health (
	agent_id       TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
	cpus           INTEGER NOT NULL DEFAULT 0,
	disks          TEXT NOT NULL DEFAULT '[]',
	services_known INTEGER NOT NULL DEFAULT 0,
	failed         TEXT NOT NULL DEFAULT '[]',
	smart          TEXT NOT NULL DEFAULT '',
	updated_at     INTEGER NOT NULL
);
CREATE TABLE agent_metrics (
	agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
	metric   TEXT NOT NULL,
	at       INTEGER NOT NULL,
	n        INTEGER NOT NULL,
	total    REAL NOT NULL,
	peak     REAL NOT NULL,
	PRIMARY KEY (agent_id, metric, at)
) WITHOUT ROWID;
CREATE INDEX agent_metrics_at ON agent_metrics(at);
CREATE TABLE inventory (
	agent_id     TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
	hardware     TEXT NOT NULL,
	manager      TEXT NOT NULL DEFAULT '',
	error        TEXT NOT NULL DEFAULT '',
	software_n   INTEGER NOT NULL DEFAULT 0,
	hash         TEXT NOT NULL,
	collected_at INTEGER NOT NULL,
	changed_at   INTEGER NOT NULL
);
CREATE TABLE software (
	agent_id  TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
	name      TEXT NOT NULL,
	version   TEXT NOT NULL,
	publisher TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (agent_id, name, version)
) WITHOUT ROWID;
CREATE TABLE scripts (
	id          INTEGER PRIMARY KEY,
	name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
	description TEXT NOT NULL DEFAULT '',
	lang        TEXT NOT NULL,
	body        TEXT NOT NULL,
	timeout_sec INTEGER NOT NULL,
	created_by  TEXT NOT NULL,
	created_at  INTEGER NOT NULL,
	updated_by  TEXT NOT NULL,
	updated_at  INTEGER NOT NULL
);
CREATE TABLE script_runs (
	id         TEXT PRIMARY KEY,
	script_id  INTEGER,
	name       TEXT NOT NULL,
	lang       TEXT NOT NULL,
	body       TEXT NOT NULL,
	created_by TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	hosts      INTEGER NOT NULL
);
CREATE INDEX script_runs_created ON script_runs(created_at);
`,
	// Known vulnerabilities: what the packages were built from, and the
	// CVEs found in them.
	`
ALTER TABLE software ADD COLUMN source TEXT NOT NULL DEFAULT '';
ALTER TABLE software ADD COLUMN source_version TEXT NOT NULL DEFAULT '';
ALTER TABLE inventory ADD COLUMN sources INTEGER NOT NULL DEFAULT 0;
CREATE TABLE vulns (
	cve          TEXT PRIMARY KEY,
	severity     TEXT NOT NULL,
	cvss         TEXT NOT NULL,
	summary      TEXT NOT NULL,
	exploited    INTEGER NOT NULL,
	exploit_name TEXT NOT NULL,
	exploit_from TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE host_vulns (
	agent_id   TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
	cve        TEXT NOT NULL,
	source     TEXT NOT NULL,
	version    TEXT NOT NULL,
	fixed      TEXT NOT NULL,
	state      TEXT NOT NULL,   -- fix, pro, restart, none
	first_seen INTEGER NOT NULL,
	PRIMARY KEY (agent_id, cve, source)
) WITHOUT ROWID;
CREATE INDEX host_vulns_cve ON host_vulns(cve);
CREATE TABLE vulns_told (cve TEXT PRIMARY KEY, at INTEGER NOT NULL) WITHOUT ROWID;
`,
	// Containers, and what the registries say about their images.
	`
ALTER TABLE inventory ADD COLUMN docker INTEGER NOT NULL DEFAULT 0;
ALTER TABLE inventory ADD COLUMN containers_error TEXT NOT NULL DEFAULT '';
CREATE TABLE containers (
	agent_id   TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
	name       TEXT NOT NULL,
	image      TEXT NOT NULL,
	digests    TEXT NOT NULL,
	state      TEXT NOT NULL,
	project    TEXT NOT NULL,
	can_update INTEGER NOT NULL,
	why_not    TEXT NOT NULL,
	PRIMARY KEY (agent_id, name)
) WITHOUT ROWID;
CREATE TABLE images (
	image      TEXT PRIMARY KEY, -- full name with its tag
	digest     TEXT NOT NULL DEFAULT '',
	digest_at  INTEGER NOT NULL DEFAULT 0, -- when this digest was first seen
	checked_at INTEGER NOT NULL,
	error      TEXT NOT NULL DEFAULT ''
) WITHOUT ROWID;
`,
	// Audit 6 and big fleets.
	`
-- The admin who stopped a run; its hosts finish what they have started.
ALTER TABLE runs ADD COLUMN stopped_by TEXT NOT NULL DEFAULT '';
UPDATE runs SET stopped_by = coalesce((SELECT substr(detail, 16) FROM run_hosts h WHERE h.run_id = runs.id AND h.detail LIKE 'run stopped by %' LIMIT 1),
	CASE WHEN summary LIKE 'run stopped by %' THEN substr(summary, 16, instr(summary || ';', ';') - 16) ELSE '' END) WHERE state = 'running';
ALTER TABLE devices ADD COLUMN checked_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE devices ADD COLUMN failing INTEGER NOT NULL DEFAULT 0; -- the last check got no answer
-- Open jobs, and a host's or a script run's jobs, among many finished ones.
DROP INDEX jobs_agent_status;
DROP INDEX jobs_created;
CREATE INDEX jobs_open ON jobs(agent_id, type) WHERE status IN ('queued', 'sent', 'running');
CREATE INDEX jobs_agent ON jobs(agent_id);
CREATE INDEX jobs_script_run ON jobs(json_extract(params, '$.script_run')) WHERE type = 'script';
-- History in two steps, 15 minutes for a day and 2 hours for a month, and
-- without an index by time: a tenth of the size (metrics.go).
CREATE TABLE agent_metrics2 (
	agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
	step     INTEGER NOT NULL, -- seconds a row covers
	metric   TEXT NOT NULL,
	at       INTEGER NOT NULL,
	n        INTEGER NOT NULL,
	total    REAL NOT NULL,
	peak     REAL NOT NULL,
	PRIMARY KEY (agent_id, step, at, metric)
) WITHOUT ROWID;
INSERT INTO agent_metrics2 SELECT agent_id, 900, metric, at, n, total, peak FROM agent_metrics WHERE at >= (SELECT max(at) FROM agent_metrics) - 93600;
INSERT INTO agent_metrics2 SELECT agent_id, 7200, metric, at / 7200 * 7200, sum(n), sum(total), max(peak) FROM agent_metrics GROUP BY agent_id, metric, at / 7200;
DROP TABLE agent_metrics;
ALTER TABLE agent_metrics2 RENAME TO agent_metrics;
CREATE TABLE device_metrics2 (
	device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	step      INTEGER NOT NULL,
	metric    TEXT NOT NULL,
	at        INTEGER NOT NULL,
	n         INTEGER NOT NULL,
	total     REAL NOT NULL,
	peak      REAL NOT NULL,
	PRIMARY KEY (device_id, step, at, metric)
) WITHOUT ROWID;
INSERT INTO device_metrics2 SELECT device_id, 900, metric, at, n, total, peak FROM device_metrics WHERE at >= (SELECT max(at) FROM device_metrics) - 93600;
INSERT INTO device_metrics2 SELECT device_id, 7200, metric, at / 7200 * 7200, sum(n), sum(total), max(peak) FROM device_metrics GROUP BY device_id, metric, at / 7200;
DROP TABLE device_metrics;
ALTER TABLE device_metrics2 RENAME TO device_metrics;
-- Of name and version of every program (vulnerability check).
ALTER TABLE inventory ADD COLUMN software_hash TEXT NOT NULL DEFAULT '';
-- How many hosts have a CVE, by state, and a host's CVEs.
ALTER TABLE vulns ADD COLUMN sources TEXT NOT NULL DEFAULT '';
ALTER TABLE vulns ADD COLUMN hosts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vulns ADD COLUMN todo INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vulns ADD COLUMN fix INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vulns ADD COLUMN restart INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vulns ADD COLUMN pro INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vulns ADD COLUMN none INTEGER NOT NULL DEFAULT 0;
UPDATE vulns SET (sources, hosts, todo, fix, restart, pro, none) = (SELECT coalesce(group_concat(DISTINCT source), ''), count(DISTINCT agent_id),
	count(DISTINCT CASE WHEN state != 'none' THEN agent_id END), count(DISTINCT CASE WHEN state = 'fix' THEN agent_id END),
	count(DISTINCT CASE WHEN state = 'restart' THEN agent_id END), count(DISTINCT CASE WHEN state = 'pro' THEN agent_id END),
	count(DISTINCT CASE WHEN state = 'none' THEN agent_id END) FROM host_vulns h WHERE h.cve = vulns.cve);
CREATE TABLE vuln_hosts (
	agent_id  TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
	fix       INTEGER NOT NULL,
	restart   INTEGER NOT NULL,
	pro       INTEGER NOT NULL,
	none      INTEGER NOT NULL,
	exploited INTEGER NOT NULL
) WITHOUT ROWID;
INSERT INTO vuln_hosts SELECT h.agent_id, count(DISTINCT CASE WHEN h.state = 'fix' THEN h.cve END), count(DISTINCT CASE WHEN h.state = 'restart' THEN h.cve END),
	count(DISTINCT CASE WHEN h.state = 'pro' THEN h.cve END), count(DISTINCT CASE WHEN h.state = 'none' THEN h.cve END),
	count(DISTINCT CASE WHEN v.exploited = 1 THEN h.cve END) FROM host_vulns h JOIN vulns v ON v.cve = h.cve GROUP BY h.agent_id;
-- Most of the work of writing a host's CVEs. A CVE's hosts are looked up
-- host by host instead.
DROP INDEX host_vulns_cve;
`,
	// 22: milestone 23. Maintenance times; the place in a group's patch order;
	// what a policy installs besides the normal updates.
	`
CREATE TABLE maintenance (
	id         INTEGER PRIMARY KEY,
	name       TEXT NOT NULL,
	scope      TEXT NOT NULL,              -- JSON Scope
	start_at   INTEGER NOT NULL DEFAULT 0, -- once
	end_at     INTEGER NOT NULL DEFAULT 0,
	days       INTEGER NOT NULL DEFAULT 0, -- every week: bit 0 = Sunday; 0 = once
	start_time TEXT NOT NULL DEFAULT '',   -- HH:MM in time_zone
	minutes    INTEGER NOT NULL DEFAULT 0,
	time_zone  TEXT NOT NULL DEFAULT '',   -- '' = the server's
	skip_until INTEGER NOT NULL DEFAULT 0, -- every week: ended early
	created_by TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE INDEX audit_backup ON audit(id) WHERE action IN ('backup', 'backup.failed');
ALTER TABLE agents ADD COLUMN patch_order INTEGER NOT NULL DEFAULT 5;
ALTER TABLE run_hosts ADD COLUMN patch_order INTEGER NOT NULL DEFAULT 5;
ALTER TABLE packages ADD COLUMN kind TEXT NOT NULL DEFAULT '';     -- of an optional Windows update: api.Kind*
ALTER TABLE scans ADD COLUMN program_notes TEXT NOT NULL DEFAULT ''; -- JSON
ALTER TABLE agent_health ADD COLUMN protection TEXT NOT NULL DEFAULT ''; -- JSON api.Protection
ALTER TABLE policies ADD COLUMN extras TEXT NOT NULL DEFAULT '';   -- Policy.Extras, with commas
ALTER TABLE policies ADD COLUMN program_skip TEXT NOT NULL         -- Policy.ProgramSkip, with commas; the default: LeftAlone
	DEFAULT 'Brave.Brave*,Google.Chrome*,Microsoft.Edge*,Microsoft.Office*,Microsoft.OneDrive*,Microsoft.Teams*,Mozilla.Firefox*,Opera.Opera*,MariaDB.Server,Microsoft.SQLServer.20*,MongoDB.Server,Oracle.MySQL';
`,
}
