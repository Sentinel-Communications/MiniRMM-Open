# MiniRMM security audits

These audits were done with AI (Claude), working for the developer. They are not independent: no outside firm has checked MiniRMM.

1. [Audit 6: the whole code base, also under load (2026-12-25)](#audit-6-the-whole-code-base-also-under-load-2026-12-25)
2. [Audit 5: the whole code base (2026-12-24)](#audit-5-the-whole-code-base-2026-12-24)
3. [Audit 4: the whole code base (2026-12-22)](#audit-4-the-whole-code-base-2026-12-22)
4. [Audit 3: before the public release (2026-12-20)](#audit-3-before-the-public-release-2026-12-20): everything since the milestone 12 audit, 0.13 to 0.17.
5. [Milestone 12 audit (2026-12-13)](#milestone-12-audit-2026-12-13): everything since the milestone 10 audit, plus every trust boundary checked again.
6. [Milestone 10 audit (2026-12-12)](#minirmm-security-audit-milestone-10): the whole code base, read package by package.

## Audit 6: the whole code base, also under load (2026-12-25)

Audit of 0.20.0, fixed in 0.21.0. All 362 files were read, line by line except the bundled terminal library (compared with its checksums) and the license texts. It looked at security and also at what goes wrong at bad moments: requests at the same time, networks that hang, answers that are incomplete, thousands of hosts. Each fix has a test, except the one for the Windows installer.

| # | Severity | Finding | State |
|---|---|---|---|
| L1 | High (reliability) | A rolling Proxmox node update took a missing guest list, or a guest of unknown status, for "nothing is running" and could restart the node under its guests. Ceph health that couldn't be read counted as healthy | Fixed: the run stops when facts are incomplete, and the agent looks for running guests right before the restart |
| L2 | High (reliability) | A package manager still at work after 60 minutes, or when the agent stopped, was killed in the middle of the installation. Later updates failed until someone repaired the host | Fixed: an installation always finishes, and the next patch first repairs what an interrupted one left |
| L3 | Medium (needs the password or a stolen session) | Authenticator codes sent at the same moment were checked before they were counted, so hundreds got past the limit | Fixed: a guess counts before it is checked |
| L4 | Medium | Nothing limited how much one agent sends. A hacked host could fill the disk with history, flood the admins with alerts and bury the audit log under certificate renewals | Fixed: limits per host |
| L5 | Medium | A job result the server refused for good kept its agent from ever checking in again | Fixed: it is sent again without its output, then given up |
| L6 | Medium | A program left running by a script or an update could freeze the agent | Fixed: a time limit ends the whole group of processes |
| L7 | Medium | An alert channel that didn't answer delayed all others. An ntfy server behind a redirect counted as delivered though nothing arrived | Fixed: every channel on its own; a redirect is an error |
| L8 | Medium | Many unreachable devices kept the others from being checked | Fixed: devices that don't answer wait in a queue of their own |
| L9 | Low | Wrong passwords counted per address only, and every IPv6 address on its own | Fixed: per user too, and an IPv6 network counts as one address |
| L10 | Low | User names that differ only in upper and lower case could be two accounts | Fixed: refused |
| L11 | Low | Two clicks at the same moment could queue a job twice, and a check for new releases could undo a setting changed meanwhile | Fixed |
| L12 | Low | Failed logins and refused enrollments could flood the audit log, and jobs, audit entries and old agent programs were kept forever | Fixed: a limit per minute, a clean-up once a day |
| L13 | Low | The Windows installer checked the agent and then ran it from the user's TEMP folder, where that user's other programs could swap it in between | Fixed: it works in Program Files |
| L14 | Low | `minirmm-server` commands with a misplaced or mistyped `-config` worked on the installed server without saying so, and an older server started on the database of a newer one | Fixed: both are refused |

**Load:** a test with thousands of simulated agents (`internal/loadtest`) found what slowed the server down. How many hosts it handles now: docs/install.md, "How many hosts a server handles".

**Checked:** fuzzing of the parsers for command output and other foreign text; the race detector on the whole code; connections, memory and open files stay level over many consoles, check-ins and pages; known vulnerabilities (OSV) in the modules and Go 1.26.12: none.

**Not covered:** the Windows installer on a real host, the new code on a real Proxmox cluster, Docker or Alpine, the dashboard in a browser, and the source of third-party modules.

## Audit 5: the whole code base (2026-12-24)

Audit of 0.20.0 before its release, fixed in 0.20.0. The code new since audit 4 (vulnerabilities, websites, containers) came first, then what audit 4 only skimmed (rollouts, rolling node updates, policies, Windows), then the rest. Each fix has a test that fails without it.

| # | Severity | Finding | State |
|---|---|---|---|
| K1 | Medium | An agent rollout installed the newest release at each step. One imported while the canary soaked went to all other hosts without any canary having run it (it had to be signed) | Fixed: a rollout keeps its version |
| K2 | Medium (needs an admin session) | Alert channels and rules could be changed or deleted without a code or an alert, which also silenced the alerts about later changes | Fixed: code; the channels used before the change are told |
| K3 | Low | With every canary offline, a rollout went on to all guests | Fixed: it waits for an admin |
| K4 | Low | A monitored website could redirect the server's check to an address inside the network (a GET whose answer the site doesn't see) | Fixed: redirects from a public to a private address, or to the server itself, are refused when connecting |
| K5 | Low | Compose updates run as root, but only the Compose file's own mode was checked, not its folders, `.env` or files it includes | Fixed: all are checked |
| K6 | Low | A hacked agent could name ever new images and use up the registries' request limits | Fixed: a daily limit per host |
| K7 | Low (needs an admin session) | Wrong codes in a stolen session locked the admin's codes everywhere for an hour | Fixed: counted per session |
| K8 | Low (needs an admin session) | Closing the connection right after sending a change could cancel its audit entry and alert | Fixed: changes run to their end |

**Accepted:** a Compose file may belong to an account other than root, as is usual in home folders; that account then decides what root starts. Compose paths with variables aren't followed.

**Checked:** every route's session or agent check, escaping, SQL, outgoing connections; fuzzing of the image name, version and feed parsers; the race detector on the new code; known vulnerabilities (OSV) in the modules and Go 1.26.12: none.

**Not covered:** the Windows code on a real host, a Compose update on a real Docker, a real Cloudflare tunnel and load tests.

## Audit 4: the whole code base (2026-12-22)

Audit of 0.18.2, fixed in 0.18.3. Login, sessions, the agent API, the agent, outgoing requests, installers and workflows were read again; every lead was tested where it could be. Rollout, rolling-update and policy code was only skimmed. Each fix has a test that fails without it, except J4 and J10.

| # | Severity | Finding | State |
|---|---|---|---|
| J1 | High (needs an admin session) | The tunnel settings and a host's transport could be changed without an authenticator code or an alert. That could point agents at another HTTPS server, which they trusted enough to run its scripts as root, even with scripts turned off | Fixed: code and alert; the "all hosts" settings count only over the LAN; `transport: lan` on a host can't be overridden |
| J2 | High (needs an admin session) | A session could make a new admin, or a reset link for another, without a code. The new admin's own authenticator then opened consoles and scripts | Fixed: code and alert |
| J3 | Medium (needs the server's account) | `install-server.sh`, run as root, followed a symlink that the `minirmm` account could put in place of its download folder, and gave that account the folder it pointed to | Fixed: everything inside the data folder is written as `minirmm` |
| J4 | Medium | Releases were built with Go 1.26.0, without later security fixes | Fixed: exact, current version in the workflows. Update it for each release |
| J5 | Medium | The login page put usernames of up to 10 MB into the audit log, without logging in | Fixed: form limits (64 KiB before login), audit fields and host facts cut |
| J6 | Low | A stored secret (Proxmox, email, ntfy, webhook, SNMP) was kept when its address changed, so a session could have it sent elsewhere | Fixed: enter it again |
| J7 | Low | A setup link outlived the admin who made it | Fixed |
| J8 | Low | The agent followed redirects, which carry the Cloudflare Access secret to other hosts | Fixed: none followed |
| J9 | Low | `install-server.sh` accepted an older signed release than the one asked for or installed | Fixed |
| J10 | Info (design) | Consoles and scripts are refused on the server's machine, but root on the Proxmox node that runs it can still get in | Documented: turn them off on those nodes |

**What remains over the tunnel:** whoever controls the tunnel's hostname can still send patch, reboot and agent update jobs, within the limits the agent sets itself, and sees the agent's token. Use `transport: lan` on hosts that don't need the tunnel.

**Not covered:** `govulncheck`, running the Windows code, a real Cloudflare tunnel and load tests.

## Audit 3: before the public release (2026-12-20)

Audit of commit `f9f2f2d` (0.17.0-alpha.1) plus the fix below, done 2026-12-20 before the code goes public.
- **Changes since the milestone 12 audit:** the Windows agent and installer (0.13), device monitoring with ping and SNMP (0.14), the remote console (0.15), host health, inventory and saved scripts (0.16), the reworked dashboard, several trusted release keys, and the GitHub workflows that build and sign releases (0.17). About 15,000 lines in 188 files.
- **Method:** the new trust boundaries were read closely: browser → console and scripts, agent → server (health, inventory, console), server → agent (console, scripts, Windows updates), release source → agents (several keys, CI signing), installer → Windows host. The rest was checked for routes, escaping and SQL. Small tests were written where behaviour needed proving. No external scanners or network services were used.

### Summary

| # | Severity | Finding | State |
|---|---|---|---|
| H1 | Low | Names in an agent's health and hardware reports (disk mounts, file systems, SMART and hardware fields) had no length limit. Each mount also becomes a stored graph, so a misbehaving agent could grow the database by about a megabyte a minute | Fixed |
| H2 | Info (deployment) | Signing a release should wait for a maintainer's approval. GitHub offers required reviewers on environments only for public repositories, so the `release` environment had none while the repository was private | Maintainer's setting: Required reviewers on `release` |
| H3 | Info (deployment) | Private keys belong off the MiniRMM server: the backup encryption key (G3) and any release signing key | Advice for every install |
| H4 | Info (design) | Trusting the GitHub signing key means a release from GitHub can run on every host. The controls are the maintainer's 2FA, the approval step (H2), tag rules and build provenance | Accepted |

No High or Medium findings.

### H1 (Low, fixed): no length limit on names in agent reports

**What:** the server kept at most 32 disks and 50 failed services, and cut service names to 200 bytes, but disk mounts, file system names, the SMART report's fields and the inventory's hardware fields were kept at whatever length the agent sent. Every mount also becomes the name of a stored graph (`disk:<mount>`), one row per 15-minute slot.

**Impact:** an agent (or someone with its key and token) could send 32 mounts of ~30 KB each on every check-in, and change them each time, adding roughly a megabyte a minute to the database and long strings to pages. Text is always escaped, so this was size only.

**Fix:** `store.saveHealthTx` drops disks whose mount is empty or longer than 200 bytes, cuts file system names to 32 bytes and every SMART field to 200 (notes and errors to 500), on a character boundary; `SaveInventory` cuts the hardware fields to 200 bytes and keeps at most 64 disks. The agent's own message isn't changed. Test: `TestAgentReportsClipped` (fails without the fix).

### H2 (Info, deployment): approval before signing

Releases are signed in the `release` environment, which holds the signing key, and only for `v*` tags. It should also wait for a maintainer's approval: set Required reviewers on it. GitHub offers that on environments only for public repositories, so it couldn't be set while MiniRMM-Open was private. Keep the tag ruleset on too, so that only maintainers can create `v*` tags.

### Checked, no change needed

- **Remote console, server:**
  - Opening one needs the session, the CSRF token and a fresh authenticator code (one use, with the login's rate limit).
  - The terminal page carries a one-time ticket for that login session only, valid for a minute. The WebSocket needs the session cookie (SameSite=Strict), an `https` Origin equal to the host, and the ticket.
  - The agent connects with a single-use 256-bit token, only for its own session. Comparisons are constant-time.
  - At most 10 sessions at once; idle and total time limits; messages limited to 64 KiB; panics end only that session.
  - Recordings are 0600 in a 0700 folder, named by the session ID from the database, and each download is audited.
- **Remote console, agent:**
  - Runs only if the host's config says `on`, or `auto` while the server allows all hosts. `off` stops it even when the server is compromised.
  - The session ID is checked against `[A-Za-z0-9_-]{8,64}`. The size is clamped. The server's time limit can only shorten the host's own. Admin names are stripped of control characters before they reach the terminal or the log.
  - The connection goes only to the server the agent is enrolled with, and redirects are refused.
- **Saved scripts:**
  - Each run needs a fresh authenticator code. The body run is the one saved at that moment, and its SHA-256 is audited.
  - The agent checks its own switch, the language and the size again.
  - Scripts are written to the state folder, 0700 on Linux. On Windows that folder has a protected ACL (SYSTEM and Administrators only), and a folder planted there by another user is refused. So no local user can swap a script between writing and running it.
- **Windows agent:**
  - Update IDs are checked as GUIDs and handed to PowerShell in a file, with the scripts run by `-File` from the private folder: no server text becomes PowerShell code.
  - The service binary lives in Program Files. Self-update moves the running binary aside and restores it on failure.
  - `install.ps1` pins the server's key with `curl.exe`, checks SHA256SUMS, tests its ed25519 code against RFC 8032 vectors, then checks the manifest against any trusted key. Size, hash and platform must all match. The enrollment token goes in an environment variable, not on the command line.
- **Devices:**
  - SNMP communities and v3 passwords are sealed per device and field and never sent back to the browser.
  - The server never sends SNMP SET (a test checks this).
  - Ping uses ICMP sockets, not a command line.
  - Each check runs with panic recovery, and the number of checks running at once is limited.
- **Health and inventory:**
  - Request bodies are capped (1 MiB; inventory 4 MiB).
  - Software lists are capped and validated.
  - The software search uses bound parameters with LIKE escaping.
- **Several release keys:**
  - At most 8 keys, and every key must parse.
  - A malformed manifest stops the check at once rather than trying the next key. An agent's own `Verify` for one key is unchanged, so older agents keep working.
  - The installers loop over the same list.
- **GitHub workflows:**
  - Every action is pinned to a full commit.
  - No `${{ }}` inside `run:` scripts, and checkout doesn't keep credentials.
  - Only the sign job, in the `release` environment, sees `RELEASE_KEY`. It is written to a 0600 temporary file and removed on exit. Tests run in the build job without it.
  - Only the publish job can write to the repository, and every job is limited to the real repository.
  - `internal/citest` enforces all of this.
- **Admin web:**
  - Every new route is behind the session and CSRF check, and every new GET route only reads.
  - The hosts list's refresh inserts only same-origin HTML that the server rendered.
  - No inline scripts or styles (a test checks this). The terminal pages allow inline styles only for xterm.js.
  - The footer's source link is used only if it starts with `https://`.
- **Live install:**
  - `server.yaml` 0640 root:minirmm; `secret.key` 0600; database 0640.
  - `pki/`, `backups/` and `recordings/` 0700; `releases/` 0750.
  - The release keys are 0600 root, in a 0700 folder outside the repository.

### Not covered

- **Dependency scanning:** `govulncheck` needs network access. This build uses go1.26.0; build releases with the newest Go 1.26 patch release, and consider adding `govulncheck` to the test workflow.
- **Windows:** `install.ps1` with several keys hasn't been run on Windows yet (planned on a throwaway clone). Since 0.21.1 the project's tests do that. Until then a bug in its signature check stopped every installation, so nothing unchecked was ever installed.
- **Live testing:** no attacks were tried against a running server; this was a code review with tests.

## Milestone 12 audit (2026-12-13)

Audit of branch `milestone-12` (commit `69953a3` plus the fixes below), done 2026-12-13.
- **Changes since the milestone 10 audit:** the notification manager with webhooks (milestone 11), live output and job activity, release upgrades (milestone 12), the Proxmox token-rights check, the agent's re-enroll fix, the Debian 11 installer fix, and deleting revoked hosts. About 6,900 lines across 69 files, all read line by line.
- **Re-checked:** every trust boundary from the milestone 10 audit (browser → admin, network → agent API, agent → server data, server → agent jobs, release source → agents, installer → host, server → outside services), for anything the new code changed or relies on.

Severity as before. **High:** an attacker gains control or secrets they should not have. **Medium:** a real weakness that needs another condition first. **Low:** defence in depth or hardening. **Info:** noted, no change.

### Summary

| # | Severity | Finding | State |
|---|---|---|---|
| G1 | Low | The release precheck downloaded and parsed repository data as root, outside apt's `_apt` sandbox | Fixed |
| G2 | Low | Text in a release upgrade's log could turn a failed upgrade into "needs recheck", which drops the failure alert and lets the snapshot be deleted after 7 days | Fixed |
| G3 | Info (deployment) | The backup secret key belongs off the server | Advice for every install |

No High or Medium findings. Everything else checked is listed under "Checked, no change needed".

### G1 (Low, fixed): precheck downloads ran unsandboxed as root

- **Where:** `agent/relup/precheck.go`, the temporary apt tree for the dry run.
- **Problem:** the tree lived under the agent's state directory (0700 root), and the options set `APT::Sandbox::User=root`. apt normally runs its download methods and Release-file parsing as the unprivileged `_apt` user. When `_apt` cannot reach the `partial` directory, apt falls back to root and says so ("Download is performed unsandboxed as root"). Confirmed with apt 3.0 here, against a dead local address so nothing was fetched.
  - So a bug in an apt method, triggered by a hostile mirror or network path, would have run as root during the precheck. During a normal scan it runs as `_apt`.
- **Fix:**
  - The tree is a fresh `os.MkdirTemp` directory under `/var/tmp` (unique, created safely), made traversable (0755).
  - The sources copied into it stay 0600 root.
  - The `Sandbox::User` override is gone.
  - Verified with apt: `partial` goes to `_apt` and there is no unsandboxed warning.
- **Test:** the precheck tests now use a separate tree parent and check that it is left empty.

### G2 (Low, fixed): output text could turn a failed upgrade into "needs recheck"

- **Where:** `httpd/relup.go`, `finishRelup`.
- **Problem:** the server called a failed `release-upgrade` job "needs recheck" if `needs recheck:` appeared anywhere in its output. The output carries the upgrade unit's log: apt, dpkg and package maintainer scripts. "Needs recheck" means nothing was changed, so:
  - no "Release upgrade failed" alert is sent;
  - the snapshot follows the 7-day retention instead of being kept until an admin clears the upgrade.
  - So a half-upgraded host could lose its way back without anyone being told.
- **Condition:** writing that text into the log needs a package script or repository the host already runs as root, or an accident. That is why it is Low, although losing the rollback point is serious.
- **Fix:** only the agent's own summary, the last line before the report line, can mark a recheck.
- **Test:** in `TestReleaseUpgradeFailure` the failing step prints a `needs recheck:` line. The test expects "failed", and it fails on the old code (checked).

### G3 (Info, deployment): the backup secret key belongs off the server

The secret half of the backup recipient (from `minirmm-server backup keygen`) must not stay on the server. Backups are encrypted so that someone who takes the server cannot read them, which only holds once this key lives somewhere else. Keep it in a password manager or offline storage, check that a backup decrypts with it there, and delete every copy on the server. The same goes for release signing keys: they belong in the build system's secret store and offline storage, never on a MiniRMM server.

### Checked, no change needed

- **Release upgrades, agent side (what a compromised server can make an agent do):**
  - The target comes from the agent's own table, and the server's `target` must equal it.
  - The upgrade needs the agent's own passing precheck, under an hour old, stored locally. The precheck ID is checked against `[A-Za-z0-9_-]` before it becomes a file name, and job IDs are checked the same way by the journal before any handler runs, so directory and unit names are safe.
  - Refused on Proxmox nodes by local detection, even with a rollout parameter, and refused with `release_upgrades: false`.
  - Only sources the host already has are used: switched, kept or commented out, never added.
  - The unit runs the agent binary as root with a fixed command. State and log files are 0600 in a 0700 directory.
  - Other jobs and self-updates wait while an upgrade runs.
  - As documented in the plan, a compromised server can still start an upgrade (and skip the snapshot) on any host that allows it. The local switch is the control.
- **Release upgrades, server side:**
  - Every route needs a session and the CSRF token.
  - Clearing an upgrade checks it belongs to the host in the URL.
  - Starting is serialised (`relupMu`) so two admins cannot both pass "one at a time".
  - The report line is plain JSON decoded into fixed structs, and all of it is rendered through `html/template`. It is agent-controlled, but only says things about that agent's own host.
  - `minirmm-relup-*` snapshots are excluded from patch retention (`pve.Ours`), covered by a test that fails without it.
- **Webhooks:**
  - http(s) only, no user info or fragment, at most 2 KiB.
  - Redirects are never followed, and the URL is kept out of every error (it often holds the credential).
  - The URL, signing secret and Authorization header are sealed per channel and field, and never sent back to the browser (only a hint).
  - Go refuses CR/LF in header values. The reply is read up to 64 KiB, with 300 bytes shown in errors.
  - Discord bodies set `allowed_mentions` to none, so agent text cannot ping `@everyone`.
  - Webhooks may go to LAN addresses on purpose (Home Assistant, Node-RED). Only admins configure them, and admins already control the fleet.
- **Agent API changes:** progress and results mark the agent active only after the job is confirmed as its own. Request bodies are size-capped, and progress output is trimmed to its tail.
- **Admin web:**
  - The public routes are unchanged (`/static/`, `/ca.crt`, `/dl/{name}` with a strict name pattern and regular files only, login, setup, TOTP).
  - The only escaping bypass is still the generated QR data URL.
  - `app.js` inserts only same-origin pages rendered by the server.
  - New pages use the same CSRF-checked forms.
- **Proxmox client:** the new permissions query escapes its path. The certificate pin is checked on every connection (`VerifyConnection`).
- **Installer:** the new OpenSSL test vector only gives a clearer message when openssl is too old. A failed signature check still stops the install.
- **Re-enrolling with another server:** files are set aside only from the local CLI with `--force`.
- **Live install here:**
  - `server.yaml` 0640 root:minirmm;
  - `secret.key` 0600;
  - database 0640;
  - `pki/` and `backups/` 0700;
  - release key 0600 root, outside the repository and never published.
- **Robustness:** the apt sources parser and rewriter were fuzzed (`relup.FuzzRewrite`, 45 s, ~63,000 runs): no panics, and nothing still to switch after a rewrite. The target stays as a regression test.
- **Dependencies:** `go.mod` gained `github.com/coder/websocket` (indirect, from the console design). It is not compiled into either binary. *(Since 0.15.0 both are used by the remote console, and xterm.js lives in `internal/server/web/static/vendor/xterm`.)* The vendored `third_party/xterm` files are not embedded or served.

### Not covered

- **Dependency scanning:** `govulncheck` and a vulnerability database need network access, which this audit did not use. Run `govulncheck ./...` where it is allowed, and build with the newest Go 1.26 patch release (this build is go1.26.0).
- **Real hosts:** real Debian and Ubuntu upgrades on hosts (planned on throwaway test machines), real Discord and other webhook receivers, and real Proxmox clusters.
- **Load:** denial of service beyond the earlier cases.

---

# MiniRMM security audit (milestone 10)

Audit of the whole code base on branch `milestone-10` (from `milestone-9`, commit `caaa1cf`), done 2026-12-12. Every package was read by trust boundary. Each finding lists severity, where, what an attacker could do, and what was done.

Severity: **High** — an attacker gains control or secrets they should not have. **Medium** — a real weakness that needs another condition first. **Low** — defence in depth or hardening. **Info** — noted, no change.

## Summary

| # | Severity | Finding | State |
|---|---|---|---|
| F1 | High | An enrollment token let anyone take over an existing agent's ID | Fixed |
| F2 | Medium | Snapshot and node names from the server reached `pvesh` unchecked on node agents | Fixed |
| F3 | High | Any agent could claim to be a Proxmox node and feed the server false cluster facts | Fixed |
| F4 | Medium | Unbounded concurrent password hashing on the login page | Fixed |
| F5 | Low | GitHub downloads followed redirects to plain HTTP | Fixed |
| F6 | Medium | Open redirect after login through tab or newline characters | Fixed |
| F7 | Low | CSRF token compared in variable time | Fixed |
| F8 | Low | Admin TLS 1.2 accepted CBC-SHA1 suites; `/static/` listed its files | Fixed |
| F9 | Low | Backup decryption read header lines without a size limit | Fixed |
| F10 | Medium | A panic in any background loop stopped the whole server | Fixed |

Every fix has a test that fails without it (F7 is a one-line change). Behaviour changes for users: re-enrollment needs the agent's old identity (agents built before this milestone re-enroll under a new ID), and Proxmox node agents must be confirmed once on the Cluster page (existing ones are confirmed by the upgrade). Accepted risks and items noted without a change are listed after the findings.

## Scope

| Area | Files |
|---|---|
| Admin web: login, TOTP, setup links, sessions, CSRF, headers, templates | `httpd/auth.go`, `httpd/admin.go`, `httpd/server.go`, `auth/`, `store/users.go`, `web/` (templates, `app.js`) |
| Agent API: enrollment, mTLS and token checks, check-in, results, progress, scans, renewals, update download | `httpd/agentapi.go`, `httpd/jobs.go`, `httpd/updates.go`, `store/agents.go`, `store/tokens.go`, `store/jobs.go`, `pki/` |
| Tunnel listener and Cloudflare Access tokens | `httpd/agentapi.go`, `tunnel/`, `config/` |
| Server trust in agent reports (Proxmox facts, precheck results) | `httpd/agentapi.go`, `httpd/cluster.go`, `httpd/rolling.go`, `httpd/pveagent.go`, `store/pvenodes.go` |
| Agent: job list, journal, patch limits, package managers, Proxmox node jobs | `agent/jobs`, `agent/journal`, `agent/patcher`, `agent/pvejobs.go`, `agent/pvenode` |
| Self-update and releases | `agent/updatejob.go`, `agent/selfupdate`, `release/`, `releases/`, `httpd/github.go` |
| Agent TLS and stored identity | `agent/client` |
| Installers and service units | `deploy/install.sh`, `deploy/install-server.sh`, `deploy/systemd/*`, `deploy/openrc/*` |
| Notifications | `notify/` (email headers and bodies), `httpd/alertreports.go` |
| Proxmox API client | `pve/`, `httpd/proxmox.go` |
| Stored secrets, backups, age format | `secrets/`, `backup/`, `agecrypt/`, `cmd/minirmm-server/backup.go` |
| SQL | every query in `store/` |
| Server CLI | `cmd/minirmm-server` |

Method: reading the code at each trust boundary (browser → admin listener, network → agent listener, agent → server data, server → agent jobs, release source → agents, installer → host), plus small scratch programs where behaviour depended on a library (for example what `http.Redirect` sends). No external scanners or network services were used.

## Findings

### F1 (High, fixed): an enrollment token let anyone take over an existing agent's ID

- **Where:** `store.EnrollAgent`, `httpd.handleEnroll`.
- **Problem:** an enrollment request may name an agent ID to keep (re-enrollment keeps history). The server kept the ID whenever that agent existed and was not revoked, with no proof that the caller was that agent. Anyone with any valid enrollment token (bulk and unlimited tokens are pasted onto many hosts, and the one-liner shows the token in the target's process list) who knew an agent ID (shown in dashboard URLs, logs and the audit log) got a fresh certificate and token for that agent. The real agent was locked out, and the impostor received its jobs and could send fake results, for example a passing Proxmox precheck.
- **Fix:** the agent now sends its current agent token with the ID (`EnrollRequest.AgentToken`); the server keeps the ID only when the token matches the stored hash (constant-time). Otherwise it enrolls a new ID, logs a warning and writes `agent.reenroll-refused` to the audit log.
- **Compatibility:** agents built before this fix send no token, so a re-run of the installer on them now gives a new agent ID (the old record stays and can be revoked). Agents with an expired or superseded certificate still have their token, so normal re-enrollment keeps the ID.
- **Test:** `TestAgentLifecycle` — a second host with a valid token and the victim's ID gets a new ID, and the real agent keeps checking in. Fails without the fix.

### F2 (Medium, fixed): snapshot and node names from the server reached `pvesh` unchecked

- **Where:** `agent/pvejobs.go`, `agent/pvenode/actions.go`.
- **Problem:** the agent is meant to limit what even a compromised server can make it do. For `pve-snapshot` it only checked that the name started with `minirmm-`, then put it into a `pvesh` API path (`/nodes/N/qemu/ID/snapshot/NAME` for delete). A name such as `minirmm-x/../../…` could point the call at another API path. Move steps passed the server's target node straight to `--target`, and the snapshot description to `--description`, where a value starting with `-` could be read as an option.
- **Condition:** a compromised or malicious server, on a node with `pve_host_jobs: true`.
- **Fix:** snapshot names must match `minirmm-[A-Za-z0-9_-]{1,32}` (Proxmox's own rules, with MiniRMM's prefix); migrate targets must be host names; descriptions lose control characters and leading dashes and are capped at 200 characters. The checks are in the `pvenode` functions themselves, so every caller gets them.
- **Tests:** `pvenode.TestServerNamesChecked`, `TestMoveRefusesBadTarget`.

### F3 (High, fixed): any agent could claim to be a Proxmox node and feed the server false cluster facts

- **Where:** `httpd/agentapi.go` (check-in and precheck results), `store.ListNodeFacts`, everything built on it (`clusterView`, `nodeAgentFor`, `guestsFromFacts`, rolling updates).
- **Problem:** an agent reports its own role on every check-in, and the server stored and used Proxmox facts from any agent that said `role: pve-node`. Root on a single guest was enough to claim a node name and send a made-up cluster: those facts become the "latest" view the server plans from. That drives evacuation plans run by the real nodes (including guest shutdowns), guest-to-VMID mapping (which guest gets snapshotted), which agent receives agent-method snapshot jobs (a fake node can answer "done" without a snapshot), quorum and HA checks, and the Cluster page.
- **Fix:** migration 11 adds `agents.pve_confirmed_at`. Node facts are used only from agents an admin has confirmed with **Confirm as node** on the Cluster page, which lists unconfirmed node agents with the node name they report, their address and enrollment date. Reporting any other role clears the confirmation. Confirmation is in the audit log (`node.confirm`). Node agents that exist at upgrade are confirmed by the migration, since they were already trusted.
- **Test:** `TestNodeRoleNeedsConfirmation` — a guest claiming the node role is listed but its facts are ignored and a rolling update ignores it; after confirmation the facts are used; a role change drops the confirmation; a guest cannot be confirmed. Fails without the fix.

### F4 (Medium, fixed): unbounded concurrent password hashing on the login page

- **Where:** `auth.HashPassword` / `CheckPassword`, reached from `POST /login` without a session.
- **Problem:** each check is argon2id with 64 MiB. The login limit is 5 a minute **per address**, and unknown usernames are hashed too (on purpose, against username probing). Many addresses posting at once (a LAN segment, or anything that can reach the admin port) could start enough hashes to exhaust the server's memory.
- **Fix:** at most 4 argon2 runs at a time; further requests wait. A login under attack gets slower instead of the server failing.
- **Test:** `auth.TestHashConcurrencyBounded`.

### F5 (Low, fixed): GitHub downloads followed redirects to plain HTTP

- **Where:** `httpd/github.go` (`githubClient`).
- **Problem:** `ghGet` refused non-HTTPS URLs, but the default HTTP client followed redirects anywhere, including `http://`. Release signatures still protect the content, so the impact was limited to a downgraded connection.
- **Fix:** the client refuses redirects to non-HTTPS URLs and stops after 5 redirects.
- **Test:** `TestGitHubRedirectsHTTPSOnly`.

### F6 (Medium, fixed): open redirect after login through tab or newline characters

- **Where:** `httpd/auth.go` (`safeNext`), used for `next=` after login.
- **Problem:** `safeNext` refused `//host` and `/\host`, but not `/<tab>/host`. Go sends the tab in the `Location` header unchanged, and browsers remove tabs and newlines from URLs (WHATWG URL parser), so `/login?next=/%09/evil.example` sent a freshly logged-in admin to another site: a good set-up for a "please log in again" phishing page.
- **Fix:** any control character, space or backslash is refused, and anything that parses with a scheme or host.
- **Test:** `TestSafeNext` (four of its cases fail on the old code).

### F7 (Low, fixed): CSRF token compared in variable time

- **Where:** `httpd/auth.go` (`guard`).
- **Problem:** the session's CSRF token was compared with `!=`. The same-origin check already refuses cross-site posts, so this was not exploitable on its own.
- **Fix:** `subtle.ConstantTimeCompare`.

### F8 (Low, fixed): admin TLS 1.2 accepted CBC-SHA1 cipher suites; static directory listing

- **Where:** `httpd/server.go` (`AdminTLSConfig`), `web/web.go`.
- **Found by:** live testing of the test server with `openssl s_client` (round 2). TLS 1.0 and 1.1 are refused on the admin port and the agent port is TLS 1.3 only, but TLS 1.2 on the admin port accepted `ECDHE-ECDSA-AES128-SHA` (Go's default list still has CBC-SHA1 suites). `GET /static/` returned a listing of the two public files.
- **Fix:** TLS 1.2 limited to ECDHE with AES-GCM or ChaCha20-Poly1305; `/static/` paths ending in `/` return 404.
- **Test:** `TestAdminTLSAndStatic`.

### F9 (Low, fixed): backup decryption read header lines without a size limit

- **Where:** `agecrypt.Decrypt`, used by `minirmm-server backup decrypt`.
- **Problem:** header lines and stanzas were read with `ReadString` without a bound, so a crafted file (a line with no newline, or endless stanzas) made the command use unbounded memory before failing. Only an admin decrypting a file they chose is affected.
- **Fix:** the header may be at most 1 MiB.
- **Test:** `agecrypt.TestHeaderBounded`.

### F10 (Medium, fixed): a panic in any background loop stopped the whole server

- **Where:** `runEngine`, `alertWorker`, `pveWorker`, `jobSweeper`, `githubWorker`, `watchdog`.
- **Problem:** HTTP handlers recover from panics (net/http does that), but the background loops did not. These loops process data agents send (scan reports, node facts, job results). Any bug that such data could set off, for example an index out of range on an unusual report, would stop the server; under systemd it restarts and could crash again on the next pass, so one hostile agent could keep the dashboard and every patch run down.
- **Fix:** each pass runs in `safely`, which logs the panic with its stack and lets the loop go on. Every pass releases its locks with `defer`, so recovering is safe.
- **Test:** `TestBackgroundPanicRecovered`.

## Fuzzing (round 2)

Go's native fuzzer, run for 45–60 seconds each; the targets stay in the repo as regression tests (their seeds run with `go test`):

| Target | Input | Checks | Result |
|---|---|---|---|
| `tunnel.FuzzVerify` | Cloudflare Access token header (unauthenticated) | no panic; nothing accepted but the seeded valid token's header and claims | ~950,000 runs, no failure |
| `agecrypt.FuzzDecrypt`, `FuzzParse` | backup files, `age1…` / `AGE-SECRET-KEY-1…` strings | no panic | no failure |
| `release.FuzzVerify` | release manifest and signature | no panic; only the exact signed bytes accepted | no failure |
| `httpd.FuzzSafeNext` | `next=` after login | the result, as a browser reads it (tabs and newlines dropped, `\` as `/`), stays on the site | no failure |

## Checked, no change needed

- **Passwords:** argon2id (64 MiB, 3 passes), constant-time compare, same work for unknown users, 12-character minimum on every path, rate limit per address.
- **TOTP:** required for every account; constant-time compare; a code works once (last step stored atomically); lockouts per user per minute and hour and per address; setup secrets round-trip sealed and bound to the user ID; recovery codes 80 bits, stored as SHA-256, single use.
- **Sessions:** 256-bit IDs stored hashed; `__Host-` cookie, `Secure`, `HttpOnly`, `SameSite=Strict`; a new ID after the TOTP step and after a password change; password change and user deletion end sessions (foreign keys on).
- **CSRF and framing:** per-session token on every POST, plus a same-origin check using `Sec-Fetch-Site` / `Origin` / `Referer` that also covers the login form; CSP `default-src 'self'` with no inline script, `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `nosniff`, `no-store`.
- **Output escaping:** `html/template` for pages and HTML email; the only `template.URL` is a PNG data URL the server generates; `app.js` inserts only server-rendered HTML; email headers drop control characters; the audit CSV guards against formula injection.
- **SQL:** every query uses placeholders; dynamic parts are fixed column lists and fixed `AND` clauses.
- **Agent authentication:** on the LAN a client certificate from the agent intermediate, matching the agent header, not on the deny list, the current or previous serial, plus the bearer token (constant-time); on the tunnel the Access token, then the bearer token. Results, progress and update downloads are tied to the calling agent's own open jobs.
- **PKI:** CSR subjects are ignored (CN is the agent ID, no names), keys must be ECDSA P-256/P-384, client-auth only; private keys 0600 in a 0700 directory.
- **Cloudflare Access:** RS256 only, issuer, audience, expiry and not-before checked; keys fetched over HTTPS, refreshed hourly, at most every 30 seconds for unknown key IDs.
- **Agent side:** only the fixed job list; host-only jobs need the local `pve_host_jobs` opt-in; job IDs checked before they become file names; `patch` requests only packages the agent's own scan lists, with a strict name pattern (no option injection) and a simulated transaction first; secrets written 0600/0700.
- **Self-update:** ed25519 over the exact manifest; platform, version and size checked; no downgrades; 128 MiB cap; the new binary is checked before it runs; rollback by the previous binary. Server intake checks the same signature before storing; file names are the verified SHA-256.
- **Agent TLS:** the server certificate must chain to the pinned CA fingerprint, with hostname and key usage checked (default verification is replaced, not skipped).
- **Proxmox API client:** certificate pinned by fingerprint when set; path parts escaped.
- **Stored secrets:** AES-256-GCM with the field's purpose as associated data, so a sealed value cannot be moved to another field or user.
- **Backups:** written 0600 in a 0700 directory, encrypted to a recipient kept off the server; the database inside is 0600; X25519 shares of all zeros are refused (Go's `crypto/ecdh`), and the header MAC is compared with `hmac.Equal`.
- **Service:** the server runs as `minirmm` with a strict systemd sandbox, `UMask=0027`, no capabilities; the backup unit has no network; the CLI refuses to run as root against a data directory owned by another user.
- **Logs:** no tokens, passwords or secrets in log lines.

## Accepted risks and notes (no change)

- **The server is trusted with the installer.** `install.sh` is downloaded from the server, so a compromised server can serve a changed script; the release signature check inside it protects against a tampered binary, not a tampered script. The pinned server key only proves which server answered. This is the plan's "server compromise is fleet compromise" risk; publishing `install.sh` from GitHub releases (plan, revision 2) would remove it for new hosts.
- **The one-liner puts the enrollment token on the command line** of the target host while the installer runs (visible in `ps`). The documented SSH loop sends it on stdin instead. Use short-lived tokens.
- **Every agent receives the Cloudflare Access service token** when the tunnel is on, because every agent may need the tunnel. A compromised host can reach the tunnel listener, but still needs a valid agent token there.
- **On the tunnel, an agent token alone renews a certificate,** since no client certificate survives Cloudflare. A stolen agent token is already that agent's full identity on the tunnel.
- **All admins are equal.** Any admin can create reset links for, or delete, another admin (never the last one). There are no roles.
- **No HSTS header.** Most installs use the internal CA without importing it; HSTS would stop click-through on those browsers. Worth adding once the CA is imported everywhere, or behind a setting.
- **Links built from the `Host` header.** Setup links and install commands use the host the admin's browser asked for; an attacker cannot change it without breaking TLS.
- **The root CA key stays on the server,** needed to issue intermediates; the root is name-constrained to the configured names and addresses.
- **The agent runs as root without a sandbox,** on purpose: it patches the system. Its limits are in code (fixed job list, patch limits, local opt-in for node jobs).
- **Any Host header is accepted on the admin port.** A DNS-rebinding page would first meet a certificate error for its own name, and the `__Host-` session cookie is never sent to it, so it reaches only the public pages.
- **Agents report their own MACs and SMBIOS UUIDs,** which map hosts to Proxmox guests. A compromised guest that copies another guest's values can get both flagged as clones for manual mapping, or get the other VM snapshotted in its place; it cannot patch or reboot the other guest.
- **Rate limiter memory:** entries are kept for the window only when the table is over 10,000; a flood from very many addresses (IPv6) grows it for a minute at a time. Acceptable for a LAN tool.
- **Installer and release manifest:** `install.sh` does not compare the signed manifest's platform with the host's; a mismatched binary fails to run. A compromised server could also serve an older signed release at install time (the agent then updates through normal rollouts).

## Not covered

- Real Proxmox clusters and nodes (the Proxmox parts were read and tested against the simulator only).
- Interoperability of the backup format with the real `age` tool.
- Third-party dependencies beyond their use here: no vulnerability database was consulted, since that needs network access, and `govulncheck` is not installed here. Running `govulncheck ./...` where network access is allowed is recommended, and building with the newest Go 1.26 patch release (this build used go1.26.0). Modules in use: `golang.org/x/crypto` v0.61.0 (argon2, chacha20poly1305), `modernc.org/sqlite` v1.64.0 (with `modernc.org/libc` v1.80.1), `gopkg.in/yaml.v3` v3.0.1 (local config files only), `rsc.io/qr` v0.2.0 (TOTP QR codes), `golang.org/x/sys` v0.51.0.
- Denial of service beyond the cases above (for example a slow-loris on the admin port is bounded by the server's read and header timeouts, but was not load-tested).
