# MiniRMM

Self-hosted monitoring and patching for a Proxmox cluster: Linux guests, Windows guests and the Proxmox nodes, from one dashboard.
- Two static Go binaries (server and agent), SQLite and systemd. No Docker, no external services.
- **Current release:** 0.12.2 (milestone 12) for Linux.
- **In progress:** 0.13.0, the Windows agent (Windows agent 0.13.0-alpha.9), 0.14.0, device monitoring, 0.15.0, the remote console (0.15.0-alpha.2), and 0.16.0, host health, inventory and saved scripts (0.16.0-alpha.1). Enrolling, scanning, patching and self-update have been tested on one Windows 11 machine; the one-line installer has not been run on Windows yet. See [Windows hosts](docs/install.md#windows-hosts-alpha).

## What it does

**Hosts and agents**
- One-line enrollment over HTTPS, with the server key pinned and the download checked. SSH loop for many hosts.
- Mutual TLS check-in, automatic certificate renewal, and a job journal that survives restarts.
- Agents reach the server on the LAN, through a Cloudflare tunnel, or both (`auto`).
- Works on Debian, Ubuntu, RHEL-family and Alpine, with systemd or OpenRC.

**Devices without an agent**
- Ping and SNMP (v2c and v3) checks of switches, UPS units, NAS boxes, printers and your own OIDs, with graphs and alerts. See [Monitoring devices](docs/install.md#monitoring-devices-ping-and-snmp).

**Health, inventory and scripts (alpha, 0.16)**
- Limits and alerts for every disk, memory, load, failed services and disk health (SMART), with 30-day graphs. See [Host health](docs/install.md#host-health).
- Hardware, serial numbers and installed software of every host, searchable. See [Inventory](docs/install.md#inventory).
- Saved shell and PowerShell scripts run on many hosts at once, with their own switch like the console's and an authenticator code per run. See [Saved scripts](docs/install.md#saved-scripts).

**Remote console (alpha)**
- A terminal in the browser on Linux (root or another account) and Windows (PowerShell) hosts, over the LAN or the tunnel. Off by default; allowed per host or on all hosts, and any host can refuse. With a fresh authenticator code per session, recordings, alerts and time limits. See [Remote console](docs/install.md#remote-console).

**Dashboard**
- Works on phones and tablets: a folding menu, tables shown as cards, and touch-sized controls.

**Patching**
- Package scans with apt, dnf and apk: pending updates, security updates and reboot needed.
- Scan, patch and reboot jobs for one host or many, with live output. Patch limits are enforced on the agent itself.
- Groups with patch policies and time-zone-aware schedules. Runs go in batches and stop at a failure threshold.
- Three approval modes: `approve`, `auto-security` and `auto`. Approvals cover exact transactions.

**Release upgrades**
- Moves a host to the next release: Debian 11 → 12 → 13, Ubuntu 22.04 → 24.04 → 26.04.
- A read-only precheck simulates the upgrade in a temporary apt directory before anything changes.
- A Proxmox snapshot is taken first, upgrades run one at a time, and you have to confirm by typing the hostname. Any host can opt out locally.
- "Upgrade available" shows only when the next release is out.

**Proxmox**
- Snapshots before patching, through an API token or the node agents. Retention by count and age, with a fallback policy.
- Hosts are matched to guests by SMBIOS UUID or MAC.
- A Cluster page: quorum, kernels, repositories, ZFS and Ceph health, migration blockers.
- Rolling node updates, one node at a time: HA maintenance, evacuation, Ceph `noout`, upgrade, reboot, a health wait, then restore. Resumable, with the MiniRMM server's own node last.
- Or, with node reboots set to "never", patching in place: each node gets `apt-get dist-upgrade` while its guests keep running, and nothing is moved, shut down or restarted. You restart the nodes when it suits you.

**Windows (alpha)**
- The agent runs as the "MiniRMM Agent" service on Windows 10 1803+, Windows 11 and Windows Server 2019+.
- Scans Windows Update and lists pending updates by channel: security, other updates, optional (drivers, previews) and Defender definitions.
- Patch jobs, approvals and scheduled patch runs install updates through the Windows Update API, with download progress in the job output. Restarts are done by MiniRMM, never during a patch job.
- Sets Windows Update to "download, don't install", so Windows doesn't install or restart on its own. The original settings are restored on uninstall, and a Group Policy that overrides them raises an alert.
- Self-updates from signed releases, like the Linux agent.
- One-line installer (`install.ps1`) with the download pinned and the release signature checked, plus a PowerShell remoting loop for many hosts. Details: [Windows hosts](docs/install.md#windows-hosts-alpha).

**Agent updates**
- Signed releases, verified by the agent with an offline key. The previous binary is restored if the new one does not check in.
- Rollouts with a canary group, batches, a soak time, failure and rollback thresholds, and a maintenance window. Proxmox nodes go last, one at a time.
- Optional daily release fetch from GitHub, through the same signature check.

**Alerts and notifications**
- Alerts by ntfy, email and webhooks (Discord, or a signed JSON body for Home Assistant, Node-RED and the like), chosen per alert type.
- Quiet hours and grouping of repeats. Expected reboots and updates don't trigger offline alerts.
- Patch run summaries and a weekly email report.

**Security**
- TOTP for every admin, with recovery codes. One-time setup links, CSRF protection, and an audit log with CSV export.
- Secrets are encrypted at rest. Encrypted backups (age format) run on a nightly timer.
- Two full audits: [docs/security-audit.md](docs/security-audit.md).

## Documentation

- [docs/install.md](docs/install.md): installing, operating and upgrading, feature by feature.
- [docs/security-audit.md](docs/security-audit.md): audit reports (milestones 10 and 12).

## Build

You need Go (the module pins 1.26; Go's toolchain switching downloads it if needed) and `make`.

```bash
make test
make dist        # dist/: server (amd64), Linux agents (amd64, arm64), Windows agent (amd64), install.sh, install.ps1, SHA256SUMS
make dist RELEASE_KEY=~/minirmm-release.key   # also signs the agents for self-update
make dist SIGNED=1 && make sign RELEASE_KEY=…   # the same in two steps (how CI signs releases)
```

The version comes from the `VERSION` file; override it with `make dist VERSION=x.y.z`.

Agents update themselves only to a release signed with the key in `deploy/release.pub`. Make your own key before installing agents: see [The release key](docs/install.md#the-release-key).

## Install the server (Debian 13 LXC)

1. Build: `make dist`.
2. Run the installer as root: `sudo deploy/install-server.sh`.
3. Review `/etc/minirmm/server.yaml` **before the first start**. Check `dns_names`, `ips` and the CA name constraints (`ca_permitted_dns`, `ca_permitted_nets`): they are fixed when the CA is created.
4. Start the server and note the CA fingerprint it logs:
   ```bash
   systemctl enable --now minirmm-server && journalctl -u minirmm-server
   ```
5. Create the first admin. Until an admin exists, the server logs a one-time setup link on every start (`journalctl -u minirmm-server | grep setup`). You can also make a fresh one with `sudo -u minirmm minirmm-server admin setup-link`. Open the link, check that the certificate fingerprint matches, and choose a username and password.
6. Log in. The first login asks you to scan a QR code with an authenticator app (every account needs TOTP) and shows 10 recovery codes once. Then open **Enroll**.
7. Add other admins under **Users**. Each one gets a one-time link and sets their own password and authenticator.
8. Set up backups: [Backups](docs/install.md#backups).
9. Optional: let agents outside the LAN connect through a Cloudflare tunnel; see [Agents through a Cloudflare tunnel](docs/install.md#agents-through-a-cloudflare-tunnel).

**Upgrading the server:** take a backup, `make dist`, `DIST=dist sh deploy/install-server.sh`, `systemctl restart minirmm-server`. Then import the new agents with `release import` and roll them out from the dashboard; see [Upgrading agents](docs/install.md#upgrading-agents).

## Install agents

- **One host:** create a token on the Enroll page and run the one-liner it shows, as root. It downloads `install.sh` and the agent over HTTPS with the server key pinned, checks the signature and SHA-256, enrolls the host, and starts the service. See [One host](docs/install.md#one-host).
- **Many hosts:** create a token with N uses and run the SSH loop the Enroll page shows; see [Many hosts](docs/install.md#many-hosts-ssh-loop-no-extra-software). An optional Ansible example is in `deploy/contrib/ansible/`; nothing depends on it.
- **Windows hosts:** the Enroll page also shows a one-liner for an elevated PowerShell, and a remoting loop for many hosts; see [Windows hosts](docs/install.md#windows-hosts-alpha).
- **Proxmox nodes:** see [Proxmox nodes](docs/install.md#proxmox-nodes).

## Server commands

```
minirmm-server serve | fingerprint | version
minirmm-server enroll-token [-label L] [-uses N] [-ttl 24h]
minirmm-server admin setup-link | list | add-user NAME | reset NAME
minirmm-server agent list | revoke ID
minirmm-server release import DIR | list
minirmm-server backup | backup keygen | backup decrypt -identity KEYFILE [-o OUT] FILE
```

Run them as the `minirmm` user (`sudo -u minirmm ...`); `-config` goes after any arguments. Use `admin reset NAME` when an admin has lost both their authenticator and recovery codes. It sets a new password, removes TOTP and the recovery codes, and ends their sessions.

## Agent commands

```
minirmm-agent enroll --server HOST:8444 --ca-fp SHA256 --token TOKEN [--transport lan|tunnel|auto] [--force]
minirmm-agent run | status | facts | version
minirmm-agent scan [--json]
minirmm-agent patch [--scope security|all] [--apply]
minirmm-agent service install | uninstall | start | stop | status    (Windows only)
```

`scan` and `patch` print their results locally and send nothing to the server. `patch` installs only with `--apply`. Settings that only the host can change, such as `release_upgrades: false` or, on Windows, `windows_update_control: false`, go in `agent.yaml`: `/etc/minirmm/agent.yaml` on Linux, `C:\ProgramData\MiniRMM\agent.yaml` on Windows.

## Default ports

- **8443:** admin web UI.
- **8444:** agent API (mTLS).

Both can be changed in `server.yaml`.

## Licence

MiniRMM is free software under the [GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0). You may use, change and share it. If you run a changed version for other people over a network, you must offer them its source code too. Third-party parts keep their own licences: xterm.js (MIT, `internal/server/web/static/vendor/xterm/`) and the Go modules listed in `go.mod`.
