# MiniRMM

> [!IMPORTANT]
> **This application was written with the assistance of AI, under the oversight and review of its developer.**

MiniRMM is a self-hosted tool for monitoring and patching the machines in a small Proxmox setup: Linux guests, Windows guests and the Proxmox nodes themselves, from one web dashboard.

- **Small:** two static Go binaries (a server and an agent), SQLite and systemd. No Docker, no database server, no cloud account.
- **Careful with changes:** patches can need your approval, run in batches that stop on failure, and take a Proxmox snapshot first.
- **Secure by default:** mutual TLS between agents and server, signed agent updates, TOTP for every user, secrets encrypted at rest.

> [!WARNING]
> MiniRMM is **alpha** software. It manages a real Proxmox cluster every day, but it has one main user so far. Expect rough edges and breaking changes between versions, take backups, and try it on machines you can afford to restore.

## Who it's for

- You run a handful to a few dozen Linux or Windows machines, most of them on Proxmox, and patch them yourself.
- You want one place to see what needs updates, what is offline and what is failing, and to patch it on a schedule.
- You'd rather run one small service than a large RMM suite.

**What it isn't:** there is no remote desktop (use a tool such as MeshCentral or RustDesk), no ticketing or billing, and no separation between customers. It isn't built for managed service providers with many clients.

## What it does

**Hosts and agents**
- One-line enrollment over HTTPS, with the server's certificate pinned and the download checked. An SSH loop covers many hosts at once.
- Agents check in over mutual TLS, renew their certificates automatically and keep a job journal that survives restarts.
- Agents reach the server on the LAN, through a Cloudflare tunnel, or both (`auto`).
- Linux: Debian, Ubuntu, RHEL-family and Alpine, with systemd or OpenRC.
- Windows (alpha): Windows 10 1803+ (64-bit or 32-bit), Windows 11 and Windows Server 2019+, as the "MiniRMM Agent" service.

**Patching**
- Package scans with apt, dnf, apk and Windows Update: pending updates, security updates, reboot needed.
- Scan, patch and reboot jobs for one host or many, with live output. Patch limits are enforced on the agent itself.
- Groups with patch policies and time-zone-aware schedules. Runs go in batches and stop at a failure threshold, in an order you choose (the DNS server last, for example).
- Three approval modes: `approve`, `auto-security` and `auto`. An approval covers the exact set of updates you saw.
- On Windows, MiniRMM sets Windows Update to "download, don't install", so Windows doesn't install or restart on its own. The original settings come back on uninstall.
- If a policy says so, Windows hosts also get drivers, previews, new versions of Windows, and updates of other programs through winget.

**Release upgrades**
- Moves a host to the next release: Debian 11 → 12 → 13, Ubuntu 22.04 → 24.04 → 26.04.
- A read-only precheck simulates the upgrade first. A Proxmox snapshot is taken, hosts go one at a time, and you confirm by typing the hostname. Any host can opt out locally.

**Proxmox**
- Snapshots before patching, through an API token or the node agents, with retention by count and age.
- Any number of clusters and standalone machines, each with its own settings and page.
- Hosts are matched to guests by SMBIOS UUID or MAC address.
- A Cluster page: quorum, kernels, repositories, ZFS and Ceph health, migration blockers.
- Rolling node updates, one node at a time, and one cluster after the other: HA maintenance, evacuation, Ceph `noout`, upgrade, reboot, health wait, restore. Or patch nodes in place and restart them yourself.

**Monitoring**
- Host health: limits and alerts for every disk, memory, load, failed services and disk health (SMART), with 30-day graphs.
- Windows: Microsoft Defender, other antivirus programs and BitLocker, with alerts when something is off.
- Devices without an agent: ping and SNMP (v2c and v3) checks of switches, UPS units, NAS boxes, printers and your own OIDs.
- Inventory: hardware, serial numbers and installed software of every host, searchable.

**Remote work (off by default)**
- A terminal in the browser on Linux and Windows hosts, allowed per host or on all hosts. Any host can refuse it locally. Each session needs a fresh authenticator code and is recorded.
- Saved shell and PowerShell scripts, run on many hosts at once, with the same safeguards.

**Agent updates**
- Agents update themselves only to releases signed with a key they trust. If a new agent doesn't check in, the previous one comes back.
- Rollouts with a canary group, batches, a soak time, failure and rollback thresholds and a maintenance window.

**Alerts**
- ntfy, email and webhooks (Discord, or a signed JSON body for Home Assistant, Node-RED and the like), chosen per alert type.
- Quiet hours and grouping of repeats. Expected reboots don't raise offline alerts.
- Maintenance times without alerts, and one alert instead of many when a switch or a Proxmox node goes down.
- An alert when MiniRMM's own backup fails or doesn't run.
- Patch run summaries and a weekly email report.

**Security**
- Roles: server admin, manager, technician and viewer. Remote consoles and scripts are given to each person separately.
- TOTP for every user, with recovery codes. One-time setup links, CSRF protection, a strict content security policy and an audit log with CSV export.
- Secrets encrypted at rest. Encrypted backups (age format) on a nightly timer.
- Regular security audits of the whole code, each with its report: [docs/security-audit.md](docs/security-audit.md).

The dashboard works on phones and tablets.

## Quick start

The server runs on Debian 12 or 13, or Ubuntu 24.04 or 26.04, on amd64 or arm64. A small container is enough: 1 CPU and 512 MB of memory look after [well over a thousand hosts](docs/install.md#how-many-hosts-a-server-handles).

**On Proxmox VE:** run this on a node, as root. It creates an unprivileged Debian 13 container and installs the server in it:

```bash
curl -fsSLO https://github.com/Sentinel-Communications/MiniRMM-Open/releases/latest/download/proxmox-lxc.sh
less proxmox-lxc.sh
sh proxmox-lxc.sh
```

**On any Debian or Ubuntu machine:**

```bash
curl -fsSLO https://github.com/Sentinel-Communications/MiniRMM-Open/releases/latest/download/install-server.sh
less install-server.sh
sudo sh install-server.sh
```

Both check the release's signature with keys built into the script before they use anything they download. The installer asks once for the server's DNS name and addresses, then starts the server and prints the dashboard address, the certificate fingerprint and a one-time setup link. Then:

1. **Open the setup link,** check that the browser shows the same fingerprint, and choose your username, password and authenticator.
2. **Enroll hosts:** open **Hosts › Enroll**, create a token and run the one-liner it shows on each host, as root (or the PowerShell one on Windows).
3. **Set up backups:** see [Backups](docs/install.md#backups).

**Upgrading:** run the newest `install-server.sh` again. It takes a backup, replaces the server, restarts it and checks it answers. Then roll the new agents out from **Updates › Agent updates**.

More options (`--help`), building it yourself and installing by hand: [Installing the server](docs/install.md#installing-the-server).

## Documentation

- [docs/install.md](docs/install.md): installing, operating and upgrading, feature by feature.
- [docs/security-audit.md](docs/security-audit.md): the security audit reports.
- [CHANGELOG.md](CHANGELOG.md): what changed in each version.
- [SECURITY.md](SECURITY.md): how to report a vulnerability.
- [CONTRIBUTING.md](CONTRIBUTING.md): building, testing and sending changes.

## Build

```bash
make test
make dist        # dist/: servers and Linux agents (amd64, arm64), Windows agents (amd64, 386), the installers, SHA256SUMS
make dist RELEASE_KEY=~/minirmm-release.key   # also signs the agents for self-update
make dist SIGNED=1 && make sign RELEASE_KEY=…   # the same in two steps (how CI signs releases)
make licenses    # regenerate THIRD_PARTY_LICENSES
```

- The version comes from the `VERSION` file; override it with `make dist VERSION=x.y.z`.
- The trusted release keys come from `deploy/release.pub`; `RELEASE_PUB` names other key files, and several keys may be trusted at once. See [The release key](docs/install.md#the-release-key).
- If you run a changed version, set `SOURCE_URL` to your own repository so the dashboard's "source code" link points to your code.

## Server commands

```
minirmm-server serve | fingerprint | version
minirmm-server enroll-token [-label L] [-uses N] [-ttl 24h]
minirmm-server admin setup-link | list | add-user NAME | reset NAME
minirmm-server agent list | revoke ID
minirmm-server release import DIR | list
minirmm-server backup | backup keygen | backup decrypt -identity KEYFILE [-o OUT] FILE
```

Run them as the `minirmm` user (`sudo -u minirmm ...`); `-config` goes after any arguments. `admin add-user` makes a server admin; other roles are given on the Users page. `admin reset NAME` is for somebody who has lost both their authenticator and recovery codes: it sets a new password, removes TOTP and the recovery codes, and ends their sessions.

## Agent commands

```
minirmm-agent enroll --server HOST:8444 --ca-fp SHA256 --token TOKEN [--transport lan|tunnel|auto] [--force]
minirmm-agent run | status | facts | version
minirmm-agent scan [--json]
minirmm-agent patch [--scope security|all] [--apply]
minirmm-agent service install | uninstall | start | stop | status    (Windows only)
```

`scan` and `patch` print their results locally and send nothing to the server. `patch` installs only with `--apply`. Settings only the host itself can change, such as `release_upgrades: false`, go in `agent.yaml`: `/etc/minirmm/agent.yaml` on Linux, `C:\ProgramData\MiniRMM\agent.yaml` on Windows.

## Default ports

- **8443:** the admin dashboard.
- **8444:** the agent API (mutual TLS).

Both can be changed in `server.yaml`.

## Licence

MiniRMM is free software under the [GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0). You may use, change and share it. If you run a changed version for other people over a network, you must offer them its source code too.

Third-party parts keep their own licences; their notices are in [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).
