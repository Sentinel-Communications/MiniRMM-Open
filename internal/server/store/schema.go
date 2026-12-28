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
	// 23: milestone 22 (tenants), step 1. Every Proxmox cluster is an entry
	// of its own, and so is every standalone machine: guest numbers repeat
	// from one to the next. The server sorts the node agents into them when
	// it starts (httpd/clusterconvert.go), as SQL can't tell clusters apart.
	`
CREATE TABLE clusters (
	id          INTEGER PRIMARY KEY AUTOINCREMENT, -- never used twice: hosts and links point to it
	ident       TEXT NOT NULL DEFAULT '',    -- SHA-256 of its root certificate; '' = not known
	name        TEXT NOT NULL DEFAULT '',    -- Proxmox's own; of a standalone machine its node's
	alone       INTEGER NOT NULL DEFAULT 0,  -- a standalone machine
	members     TEXT NOT NULL DEFAULT '[]',  -- JSON: names of its nodes
	label       TEXT NOT NULL DEFAULT '',    -- what the admin calls it
	updates     INTEGER NOT NULL DEFAULT 1,  -- the node policy's runs include it
	method      TEXT NOT NULL DEFAULT '',    -- '' = through its node agents, 'token' = API token
	url         TEXT NOT NULL DEFAULT '',
	token_id    TEXT NOT NULL DEFAULT '',
	secret      TEXT NOT NULL DEFAULT '',    -- sealed for this entry
	fingerprint TEXT NOT NULL DEFAULT '',
	keep_days       INTEGER NOT NULL DEFAULT 7, -- snapshots before patching
	keep_relup_days INTEGER NOT NULL DEFAULT 7, -- snapshots before release upgrades
	sync_at     INTEGER NOT NULL DEFAULT 0,
	sync_error  TEXT NOT NULL DEFAULT '',
	created_at  INTEGER NOT NULL
);
-- The old setting with an API token. The node agent method has no entry
-- before the server has looked at the node agents.
INSERT INTO clusters (method, url, token_id, secret, fingerprint, keep_days, keep_relup_days, created_at)
SELECT 'token', json_extract(value, '$.url'), json_extract(value, '$.token_id'), json_extract(value, '$.secret_sealed'),
	coalesce(json_extract(value, '$.fingerprint'), ''), coalesce(nullif(json_extract(value, '$.retention_days'), 0), 7),
	coalesce(nullif(json_extract(value, '$.relup_retention_days'), 0), 7), unixepoch()
FROM settings WHERE key = 'proxmox' AND coalesce(json_extract(value, '$.method'), '') = '' AND coalesce(json_extract(value, '$.url'), '') != ''
	AND coalesce(json_extract(value, '$.token_id'), '') != '' AND coalesce(json_extract(value, '$.secret_sealed'), '') != '';

ALTER TABLE pve_guests RENAME TO old_guests;
CREATE TABLE pve_guests (
	cluster_id INTEGER NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
	vmid      INTEGER NOT NULL,
	node      TEXT NOT NULL,
	type      TEXT NOT NULL,     -- qemu, lxc
	name      TEXT NOT NULL DEFAULT '',
	status    TEXT NOT NULL DEFAULT '',
	uuid      TEXT NOT NULL DEFAULT '',
	macs      TEXT NOT NULL DEFAULT '[]',
	lock      TEXT NOT NULL DEFAULT '',
	synced_at INTEGER NOT NULL,  -- when the cluster said so
	PRIMARY KEY (cluster_id, vmid)
) WITHOUT ROWID;
INSERT INTO pve_guests SELECT c.id, g.vmid, g.node, g.type, g.name, g.status, g.uuid, g.macs, g.lock, g.synced_at FROM old_guests g, clusters c;
DROP TABLE old_guests;

ALTER TABLE agents ADD COLUMN pve_cluster INTEGER REFERENCES clusters(id) ON DELETE SET NULL; -- of the guest it is
UPDATE agents SET pve_cluster = (SELECT id FROM clusters) WHERE pve_vmid IS NOT NULL;
ALTER TABLE pve_nodes ADD COLUMN cluster_id INTEGER REFERENCES clusters(id) ON DELETE SET NULL; -- NULL: not sorted yet
ALTER TABLE pve_nodes ADD COLUMN tells TEXT NOT NULL DEFAULT ''; -- a hash of what tells its cluster
ALTER TABLE snapshots ADD COLUMN cluster_id INTEGER REFERENCES clusters(id) ON DELETE SET NULL;
UPDATE snapshots SET cluster_id = (SELECT id FROM clusters);
ALTER TABLE rolling ADD COLUMN cluster_id INTEGER REFERENCES clusters(id) ON DELETE SET NULL; -- NULL: a run from before
ALTER TABLE rolling ADD COLUMN batch TEXT NOT NULL DEFAULT '';     -- the first of the runs that take turns
ALTER TABLE rolling ADD COLUMN begun INTEGER NOT NULL DEFAULT 1;   -- 0: not its turn yet
ALTER TABLE runs ADD COLUMN about TEXT NOT NULL DEFAULT '';        -- of a node update: the cluster, if there are several
-- The server's part is still to do.
INSERT INTO settings (key, value) VALUES ('clusters.convert', '1') ON CONFLICT(key) DO UPDATE SET value = excluded.value;
`,
	// 24: milestone 22 (tenants), step 2. Everything gets the tenant it
	// belongs to, for now the only one (tenancy.go). The default tenant 0
	// doesn't exist: a statement that forgets to say whose a new row is
	// fails. NULL: the server's own. Foreign keys are off in this one, as
	// tables that others point to are built anew.
	`
CREATE TABLE tenants (
	id         INTEGER PRIMARY KEY AUTOINCREMENT, -- never used twice
	name       TEXT NOT NULL UNIQUE COLLATE NOCASE,
	created_at INTEGER NOT NULL
);
INSERT INTO tenants (id, name, created_at) VALUES (1, 'Default', unixepoch());
-- What a user may do: one row per tenant, or one for all of them.
CREATE TABLE roles (
	user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	tenant_id INTEGER REFERENCES tenants(id) ON DELETE CASCADE, -- NULL: all, later ones too
	role      TEXT NOT NULL
);
CREATE UNIQUE INDEX roles_user ON roles(user_id, coalesce(tenant_id, 0));
INSERT INTO roles (user_id, tenant_id, role) SELECT id, NULL, 'admin' FROM users;

CREATE TABLE new_groups (
	id         INTEGER PRIMARY KEY AUTOINCREMENT, -- never used twice: rules, maintenance times and devices may still name a deleted one
	tenant_id  INTEGER NOT NULL REFERENCES tenants(id),
	name       TEXT NOT NULL,
	builtin    TEXT,             -- 'default', 'pve-nodes' or NULL
	created_at INTEGER NOT NULL,
	UNIQUE (tenant_id, name),
	UNIQUE (id, tenant_id)       -- hosts and tokens point to both
);
INSERT INTO new_groups (id, tenant_id, name, builtin, created_at) SELECT id, 1, name, builtin, created_at FROM groups;
UPDATE sqlite_sequence SET seq = max(seq, coalesce((SELECT CAST(value AS INTEGER) FROM settings WHERE key = 'groups.last_id'), 0)) WHERE name = 'new_groups';
DELETE FROM settings WHERE key = 'groups.last_id';
DROP TABLE groups;
ALTER TABLE new_groups RENAME TO groups;
CREATE UNIQUE INDEX groups_builtin ON groups(tenant_id, builtin) WHERE builtin IS NOT NULL;

CREATE TABLE new_agents (
	id                 TEXT PRIMARY KEY,
	tenant_id          INTEGER NOT NULL,
	hostname           TEXT NOT NULL DEFAULT '',
	group_id           INTEGER NOT NULL,
	role               TEXT NOT NULL DEFAULT 'guest',
	os_id              TEXT NOT NULL DEFAULT '',
	os_version         TEXT NOT NULL DEFAULT '',
	os_pretty          TEXT NOT NULL DEFAULT '',
	kernel             TEXT NOT NULL DEFAULT '',
	arch               TEXT NOT NULL DEFAULT '',
	virt               TEXT NOT NULL DEFAULT '',
	container          INTEGER NOT NULL DEFAULT 0,
	machine_id         TEXT NOT NULL DEFAULT '',
	smbios_uuid        TEXT NOT NULL DEFAULT '',
	ips                TEXT NOT NULL DEFAULT '[]',
	macs               TEXT NOT NULL DEFAULT '[]',
	pve_cluster        INTEGER REFERENCES clusters(id) ON DELETE SET NULL, -- of the guest it is
	pve_vmid           INTEGER,
	pve_node           TEXT,
	pve_type           TEXT NOT NULL DEFAULT '',
	pve_map            TEXT NOT NULL DEFAULT '', -- '' (not mapped), auto, manual, none (not a guest)
	pve_note           TEXT NOT NULL DEFAULT '', -- why it isn't mapped
	pve_confirmed_at   INTEGER, -- an admin confirmed it as a Proxmox node
	transport          TEXT NOT NULL DEFAULT 'auto', -- not used any more
	transport_override TEXT NOT NULL DEFAULT '', -- '' = the agent's own config
	last_transport     TEXT NOT NULL DEFAULT '', -- path the last check-in used
	last_seen          INTEGER,
	last_ip            TEXT NOT NULL DEFAULT '',
	clock_offset_ms    INTEGER NOT NULL DEFAULT 0, -- server clock minus agent clock
	agent_version      TEXT NOT NULL DEFAULT '',
	protocol           INTEGER NOT NULL DEFAULT 1,
	console            TEXT NOT NULL DEFAULT '', -- account consoles run as; '' = refused
	console_mode       TEXT NOT NULL DEFAULT '',
	scripts_mode       TEXT NOT NULL DEFAULT '',
	health_ignore      TEXT NOT NULL DEFAULT '[]',
	patch_order        INTEGER NOT NULL DEFAULT 5,
	token_hash         BLOB, -- NULL once revoked
	cert_serial        TEXT NOT NULL DEFAULT '',
	cert_not_after     INTEGER,
	prev_cert_serial   TEXT NOT NULL DEFAULT '', -- accepted until the agent uses the new one
	revoked_at         INTEGER,
	enrolled_at        INTEGER NOT NULL,
	created_at         INTEGER NOT NULL,
	FOREIGN KEY (group_id, tenant_id) REFERENCES groups(id, tenant_id)
);
INSERT INTO new_agents (rowid, tenant_id, id, hostname, group_id, role, os_id, os_version, os_pretty, kernel, arch, virt, container, machine_id, smbios_uuid, ips, macs, pve_cluster, pve_vmid,
	pve_node, pve_type, pve_map, pve_note, pve_confirmed_at, transport, transport_override, last_transport, last_seen, last_ip, clock_offset_ms,
	agent_version, protocol, console, console_mode, scripts_mode, health_ignore, patch_order, token_hash, cert_serial, cert_not_after, prev_cert_serial,
	revoked_at, enrolled_at, created_at)
SELECT rowid, 1, id, hostname, group_id, role, os_id, os_version, os_pretty, kernel, arch, virt, container, machine_id, smbios_uuid, ips, macs, pve_cluster, pve_vmid,
	pve_node, pve_type, pve_map, pve_note, pve_confirmed_at, transport, transport_override, last_transport, last_seen, last_ip, clock_offset_ms,
	agent_version, protocol, console, console_mode, scripts_mode, health_ignore, patch_order, token_hash, cert_serial, cert_not_after, prev_cert_serial,
	revoked_at, enrolled_at, created_at
	FROM agents ORDER BY rowid;
DROP TABLE agents;
ALTER TABLE new_agents RENAME TO agents;
CREATE INDEX agents_group ON agents(group_id);
CREATE INDEX agents_tenant ON agents(tenant_id);

CREATE TABLE new_tokens (
	id           INTEGER PRIMARY KEY,
	tenant_id    INTEGER NOT NULL REFERENCES tenants(id),
	token_hash   BLOB NOT NULL UNIQUE,
	label        TEXT NOT NULL DEFAULT '',
	group_id     INTEGER,        -- NULL: the tenant's default group
	uses_left    INTEGER,        -- NULL: unlimited until expiry
	expires_at   INTEGER NOT NULL,
	created_by   TEXT NOT NULL,
	created_at   INTEGER NOT NULL,
	last_used_at INTEGER,
	use_count    INTEGER NOT NULL DEFAULT 0,
	FOREIGN KEY (group_id, tenant_id) REFERENCES groups(id, tenant_id)
);
INSERT INTO new_tokens (id, tenant_id, token_hash, label, group_id, uses_left, expires_at, created_by, created_at, last_used_at, use_count)
SELECT id, 1, token_hash, label, group_id, uses_left, expires_at, created_by, created_at, last_used_at, use_count FROM enroll_tokens;
DROP TABLE enroll_tokens;
ALTER TABLE new_tokens RENAME TO enroll_tokens;

CREATE TABLE new_scripts (
	id          INTEGER PRIMARY KEY,
	tenant_id   INTEGER NOT NULL REFERENCES tenants(id),
	name        TEXT NOT NULL COLLATE NOCASE,
	description TEXT NOT NULL DEFAULT '',
	lang        TEXT NOT NULL,
	body        TEXT NOT NULL,
	timeout_sec INTEGER NOT NULL,
	created_by  TEXT NOT NULL,
	created_at  INTEGER NOT NULL,
	updated_by  TEXT NOT NULL,
	updated_at  INTEGER NOT NULL,
	UNIQUE (tenant_id, name)
);
INSERT INTO new_scripts (id, tenant_id, name, description, lang, body, timeout_sec, created_by, created_at, updated_by, updated_at)
SELECT id, 1, name, description, lang, body, timeout_sec, created_by, created_at, updated_by, updated_at FROM scripts;
DROP TABLE scripts;
ALTER TABLE new_scripts RENAME TO scripts;

ALTER TABLE clusters ADD COLUMN tenant_id INTEGER NOT NULL DEFAULT 0 REFERENCES tenants(id);
ALTER TABLE console_sessions ADD COLUMN tenant_id INTEGER NOT NULL DEFAULT 0 REFERENCES tenants(id);
ALTER TABLE devices ADD COLUMN tenant_id INTEGER NOT NULL DEFAULT 0 REFERENCES tenants(id);
ALTER TABLE maintenance ADD COLUMN tenant_id INTEGER NOT NULL DEFAULT 0 REFERENCES tenants(id);
ALTER TABLE script_runs ADD COLUMN tenant_id INTEGER NOT NULL DEFAULT 0 REFERENCES tenants(id);
UPDATE clusters SET tenant_id = 1;
UPDATE console_sessions SET tenant_id = 1;
UPDATE devices SET tenant_id = 1;
UPDATE maintenance SET tenant_id = 1;
UPDATE script_runs SET tenant_id = 1;
ALTER TABLE runs ADD COLUMN tenant_id INTEGER DEFAULT 0 REFERENCES tenants(id);        -- NULL: an agent rollout
ALTER TABLE alerts ADD COLUMN tenant_id INTEGER DEFAULT 0 REFERENCES tenants(id);      -- NULL: about the server itself
ALTER TABLE alert_state ADD COLUMN tenant_id INTEGER DEFAULT 0 REFERENCES tenants(id); -- NULL: about the server itself
ALTER TABLE audit ADD COLUMN tenant_id INTEGER DEFAULT 0 REFERENCES tenants(id);       -- NULL: the server and its users
UPDATE runs SET tenant_id = CASE WHEN kind != 'rollout' THEN 1 END;
UPDATE alerts SET tenant_id = CASE WHEN type NOT IN ('backup-failed', 'backup-ok', 'admin-change', 'console-settings', 'script-settings', 'test')
	AND key NOT LIKE 'server:%' AND key NOT LIKE 'rollout:%' AND key NOT LIKE '%:canary' THEN 1 END;
UPDATE alert_state SET tenant_id = CASE WHEN key != 'backup' THEN 1 END;
-- The list in audit.go (serverActions), as it was at this version.
UPDATE audit SET tenant_id = CASE WHEN action NOT IN ('login', 'login.fail', 'login.totp-locked', 'logout', 'backup', 'backup.failed', 'cluster.convert',
		'release.import', 'release.delete', 'release.withdraw', 'containers.check', 'containers.settings', 'script.settings', 'console.settings', 'agent.enroll-refused')
	AND action NOT LIKE 'user.%' AND action NOT LIKE 'session.%' AND action NOT LIKE 'server%' AND action NOT LIKE 'ca.%' AND action NOT LIKE 'rollout.%'
	AND action NOT LIKE 'updates.%' AND action NOT LIKE 'settings.%' AND action NOT LIKE 'vulns.%' THEN 1 END;

-- How many hosts have a CVE, per tenant.
CREATE TABLE vuln_counts (
	tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
	cve       TEXT NOT NULL,
	sources   TEXT NOT NULL,     -- comma-separated
	hosts     INTEGER NOT NULL,
	todo      INTEGER NOT NULL,
	fix       INTEGER NOT NULL,
	restart   INTEGER NOT NULL,
	pro       INTEGER NOT NULL,
	none      INTEGER NOT NULL,
	PRIMARY KEY (tenant_id, cve)
) WITHOUT ROWID;
INSERT INTO vuln_counts SELECT 1, cve, sources, hosts, todo, fix, restart, pro, none FROM vulns WHERE hosts > 0;
CREATE TABLE new_vulns (
	cve          TEXT PRIMARY KEY,
	severity     TEXT NOT NULL,
	cvss         TEXT NOT NULL,
	summary      TEXT NOT NULL,
	exploited    INTEGER NOT NULL,
	exploit_name TEXT NOT NULL,
	exploit_from TEXT NOT NULL
) WITHOUT ROWID;
INSERT INTO new_vulns SELECT cve, severity, cvss, summary, exploited, exploit_name, exploit_from FROM vulns;
DROP TABLE vulns;
ALTER TABLE new_vulns RENAME TO vulns;
CREATE TABLE new_told (
	tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
	cve       TEXT NOT NULL,
	at        INTEGER NOT NULL,
	PRIMARY KEY (tenant_id, cve)
) WITHOUT ROWID;
INSERT INTO new_told SELECT 1, cve, at FROM vulns_told;
DROP TABLE vulns_told;
ALTER TABLE new_told RENAME TO vulns_told;
`,
	// 25: roles other than server admin (docs/plan.md, "Step 3 in detail").
	// Consoles and scripts are root on the hosts, so they are extra. A link
	// for a new account carries the role it is for; one without makes none.
	`
ALTER TABLE roles ADD COLUMN console INTEGER NOT NULL DEFAULT 0;
ALTER TABLE roles ADD COLUMN scripts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE setup_links ADD COLUMN role TEXT NOT NULL DEFAULT '';
ALTER TABLE setup_links ADD COLUMN tenant_id INTEGER REFERENCES tenants(id) ON DELETE CASCADE;
ALTER TABLE setup_links ADD COLUMN console INTEGER NOT NULL DEFAULT 0;
ALTER TABLE setup_links ADD COLUMN scripts INTEGER NOT NULL DEFAULT 0;
UPDATE setup_links SET role = 'admin' WHERE purpose IN ('first-admin', 'new-user');
`,
	// 26: several tenants (docs/plan.md, "Step 4 in detail"). One without a
	// setting of its own uses the server's. A cluster can be open to tenants
	// whose VMs run there.
	`
CREATE TABLE tenant_settings (
	tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
	key       TEXT NOT NULL,
	value     TEXT NOT NULL,
	PRIMARY KEY (tenant_id, key)
) WITHOUT ROWID;
CREATE TABLE cluster_tenants (
	cluster_id INTEGER NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
	tenant_id  INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
	snapshots  INTEGER NOT NULL,
	PRIMARY KEY (cluster_id, tenant_id)
) WITHOUT ROWID;
`,
}

// rebuilds are the migrations that run with foreign keys off, as they drop
// tables others point to. The keys are checked before they are committed.
var rebuilds = map[int]bool{24: true}
