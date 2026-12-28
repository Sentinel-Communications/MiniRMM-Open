# Changelog

Each version's section is also its release notes on GitHub. MiniRMM is alpha software: any version may change settings, the database or the agent protocol. The server upgrades its own database, and agents too old for the server are told to update.

## 0.24.1 (2026-12-28)

**Upgrading:** the server and the agents on Proxmox nodes. The database doesn't change.

- **Node jobs that are off are explained.** A Proxmox node takes jobs only with `pve_host_jobs: true` in its own `agent.yaml`. If a node refuses, the page of the run, of the cluster and of the job, and the alert, now say which nodes it is and which command turns it on. The run's page says when they all accept jobs, so that you can resume it.
- **A rolling update stops before anything is updated** if any of its nodes refuses node jobs. Until now it updated the nodes before that one first.
- **Run now on the list of policies:** start a group's patching by hand without opening its policy.
- **Fixed:** nodes warned about the enterprise repository although it was switched off on Proxmox's Repositories page. Agents before this version keep warning.

## 0.24.0 (2026-12-28)

One MiniRMM server can now look after several customers or companies, and keeps them apart. They are called tenants. This is for your own staff so far: customers can't get logins yet.

**Upgrading:** only the server changes; the agents can stay as they are. The database changes, so going back to 0.23 needs the backup the installer takes first (docs/install.md, Backups). **If you don't add a tenant, nothing looks different** except the new page **Settings › Tenants**.

**Tenants** (docs/install.md, "Tenants"):

- **Each tenant has its own** hosts, devices, groups, policies, approvals, scripts, maintenance times, Proxmox clusters, alerts and weekly report. Hosts join by the enrollment command made for their tenant, and a server admin can move them later.
- **Lists get a choice at the top:** all tenants or one. With all, every entry says whose it is. Anything new asks for whom it is.
- **Roles count at one tenant or at every one.** Who has a role at one tenant sees nothing of the others.
- **Alerts go by the server's settings,** with the tenant's name in front, or by settings of the tenant's own: channels, rules, quiet hours and weekly report.
- **A Proxmox cluster can be opened to other tenants,** for customers' VMs on your machines, with or without snapshots. A server admin confirms which guest such a host is.

**Webhooks:** the JSON has a new field, `tenant`, if there are several and the channel belongs to the server.

**Fixed:** on a user's page, the round buttons of the roles had different sizes on a computer, and the roles' names ran into their descriptions.

## 0.23.0 (2026-12-28)

One MiniRMM server now works with any number of Proxmox clusters and standalone Proxmox machines. Until now it worked with one cluster and only watched the others. And users have roles, so not everybody who logs in may do everything.

**Upgrading:** only the server changes; the agents can stay as they are. The database changes, so going back to 0.22 needs the backup the installer takes first (docs/install.md, Backups).

- **If you have more than one cluster, or standalone machines beside a cluster:** node updates are off for those that MiniRMM only watched until now. Turn them on in the settings of each, under **Proxmox › Cluster**. Hosts that are guests there are matched at once, and get snapshots where their policy wants them.
- **If you have node agents but never filled in Settings › Proxmox:** your hosts are matched to their guests now, through the node agents. Policies that want a snapshot before patching get one.
- **Existing accounts become server admins,** who may do everything, as before.

**Roles** (docs/install.md, "Users and roles"):

- **Server admin, manager, technician and viewer.** You choose one when you add somebody under **Settings › Users**, and can change it there later.
- **Remote consoles and scripts are extra ticks** for managers and technicians, because they are full control of the hosts.
- **Pages show only what your role may use,** and the server refuses the rest.
- **A change counts at once,** in open sessions too, and ends a console that is open. It needs an authenticator code and raises an alert.

**Several clusters** (docs/install.md, "Several clusters or standalone machines"):

- **Each cluster and each standalone machine has its own page,** with its nodes, guests and node updates, and its own settings: a name, the connection (node agents or an API token), and how long snapshots are kept.
- **Node updates take turns,** one cluster after the other. If one fails, the next ones don't start.
- **A node update holds up only the patching of guests in its own cluster,** and the other way round.
- The host page and **Proxmox › Guests** say which cluster a guest is in. If there are two copies of a machine, the one that runs counts.

**API tokens:**

- MiniRMM tries a connection before it saves it.
- If another cluster suddenly answers at the address, MiniRMM reads and deletes nothing there, and says so.

**Fixed:**

- A node update waited without limit for a node whose agent was offline, and held up the patching of all Proxmox guests meanwhile. Now it stops after 15 minutes.
- A stopped node update that was resumed after its window had ended updated no further nodes. Now it gets a new window.

**Groundwork for tenants,** so that one server can later look after several customers: the database now knows which tenant each host, group, device and script belongs to. There is one tenant, "Default", and nothing about it shows on the pages yet.

## 0.22.1 (2026-12-27)

Patch runs say more clearly what they did, and hosts with a wrong clock are handled correctly.

**Upgrading:** upgrade the server, then roll the new agents out. The database stays as it is, so going back to 0.22.0 needs no backup.

**Patch runs:**

- A run tells hosts that it **patched** from those that were **up to date**. Until now both were "done". Older runs keep their old summary line.
- **The host page lists the last runs the host was part of,** with the result, under **Jobs and history**. A host that is up to date gets no job, so its page showed no trace of the run.
- **Approvals:** the button that approved a host is gone once the host is approved. What stays either approves more or takes the approval back. Each group shows when its next run starts.

**Fixed:**

- **After a host's clock was set back, MiniRMM ignored its package scans** until that clock had passed the old time again: for three hours, say, after a wrong time zone was corrected. The agent waited that much longer, too, before it scanned again by itself. Now it scans at once after such a change.
- Times of scans, jobs and inventories from a host with a wrong clock were off as well, such as "-10797s ago". If the clock was more than an hour behind, a release upgrade couldn't start: its precheck always looked too old.
- The warning about a clock says how far off it is in plain words ("3 hours ahead"), and when the time zone is the likely reason.
- **Windows:** the page said that a restart had most likely undone an update even if there was no restart since. It also says now that LTSC editions come without winget.

## 0.22.0 (2026-12-25)

Fewer and better alerts, an order for patching, and more on Windows: other programs, drivers and previews on a schedule, antivirus and BitLocker.

**Upgrading:** upgrade the server, then roll the new agents out. Only Windows hosts need the new agent for what is new here. Going back to 0.21 needs the backup the installer takes first (docs/install.md, Backups).

- **New alerts on Windows hosts,** once their agent is updated: no antivirus program is on, its definitions are over a week old, Defender found something it couldn't remove, or BitLocker has been suspended for a day. **Settings › Host health** turns them off.
- **New alert type "MiniRMM's own backup failed or didn't run":** alert rules that already send the certificate alerts get it by themselves. **Settings › Alerts** lists the types that no rule sends anywhere.

**Alerts:**

- MiniRMM tells you when its own backup fails or doesn't run. Until now only `systemctl` on the server showed it.
- **Maintenance times** without alerts: start one on the page of a host or device, or plan one under **Alerts › Maintenance**, once or every week. What is still wrong afterwards is reported then. Security alerts, failed patches and the like always come.
- **One alert instead of many:** say on a switch's or router's page what is behind it. When it goes down, you get one alert that names the rest. Proxmox guests are behind their node by themselves.

**Patching:**

- **Patch order:** every host has a place from 1 (first) to 9 (last) in its group, so the DNS server or the database can go last. Hosts with different places are never patched at the same time. The rolling Proxmox node update follows it too.

**Windows** (docs/install.md, "Windows hosts"):

- **Policies can install optional updates:** drivers, previews, and new versions of Windows, each with its own tick box. All are off at first.
- **Updates of other programs,** such as 7-Zip or VLC, through winget, Microsoft's package manager: by hand on the host's page, or in patch runs if the policy says so. It works for programs installed for all users, on Windows 10, 11 and Server 2025, and always installs the newest version, even a new major one: put what can't take that on the policy's list of programs to leave alone. Browsers and database servers are on it from the start. `program_updates: false` in a host's `agent.yaml` refuses it.
- **Antivirus and drive encryption** on the host's Health tab: Microsoft Defender, other antivirus programs, and BitLocker. Recovery keys are never read.

**Fixed:**

- Updates that were approved and still pending after the patch run no longer disappear from **Approvals**.
- A new group could get the number of a deleted one, and with it alert rules that were limited to that group.

## 0.21.1 (2026-12-25)

The command that enrolls Windows hosts works now, there is an agent for 32-bit Windows, and more than one Proxmox cluster on a server is handled correctly.

**Upgrading:** upgrade the server, then roll the new agents out.

- **If you have more than one Proxmox cluster:** rolling updates now cover only the one whose node agent was confirmed first, and guests of the others get no snapshots. Check the guests you mapped by hand on **Proxmox › Guests**. Snapshots that were taken of the wrong guest are deleted when they are due, as long as the node agents of their cluster stay enrolled.
- An upgrade through the dashboard leaves out the 32-bit Windows agent, because the installer of 0.21.0 and earlier doesn't know it. If you need it, run the new `install-server.sh` once on the server with `--force`.

**New:**

- The agent runs on 32-bit Windows 10 too. The command on **Hosts › Enroll** is the same: the installer picks the right agent.
- `install-server.sh` takes the list of agents from the signed release. So later upgrades from the dashboard bring agents for new platforms along, and going back to an older release works.

**Fixed:**

- **The Windows command on Hosts › Enroll never worked, in any release up to 0.21.0.** The installer stopped with an error at its own signature check, before it installed anything. Upgrade the server first, or install by hand (docs/install.md, "Install by hand"). A failed try left folders named `-121665` and `121666` where PowerShell was open, and `minirmm-install-…` in Program Files; delete them. The command now also runs in the project's tests, on a real Windows.
- **Several Proxmox clusters on one server were treated as one.** If both had a guest with the same number, the snapshot before patching could be taken of the wrong one, and hosts kept losing their guest. MiniRMM now works with one cluster, the one whose node agent was confirmed first, and only watches the others. Several standalone machines without a cluster had the same problem; MiniRMM works with all of them (docs/install.md, "Several clusters or standalone machines").
- Right before a snapshot through a node agent, MiniRMM checks once more that the guest is that host.
- During a rolling node update, hosts could lose their guest for some minutes, and with it the snapshot before patching (node agents only).
- A snapshot that somebody deleted in Proxmox kept MiniRMM from deleting any other on that node (node agents only). Deleting the snapshot of a release upgrade was tried again every hour, though it was gone.
- After a node was enrolled again, rolling updates didn't start and snapshots waited for the old agent, until that one was revoked.

## 0.21.0 (2026-12-25)

Fixes from a sixth audit of the whole code (docs/security-audit.md), and a server that looks after thousands of agents on small hardware.

**Upgrading:** upgrade the server, then roll the new agents out. The first start converts the database: seconds for a few dozen hosts, minutes for thousands. Going back to 0.20 needs the backup the installer takes first (docs/install.md, Backups).

**What changes for you:**

- **Old history is deleted once a day.** Finished jobs, runs and release upgrades after 90 days, audit entries after 365. To keep them longer, set `history_days` and `audit_days` in `server.yaml` and restart the server within a day of the upgrade; the first clean-up comes after that. Only the three newest agent versions per platform are kept.
- **Installations are never cut off.** The 60-minute limit on patch jobs could stop apt in the middle, and so could restarting the agent. Now the package manager always finishes. The next patch first repairs what an interrupted one left, and a reboot waits for a running installation.
- **Many alerts at once** come as one message per channel instead of hundreds.
- On Windows, the installer works in `Program Files` instead of the `TEMP` folder. Take the new command from the Enroll page.

**Many hosts** (how many a server handles: docs/install.md, "How many hosts a server handles"):

- Check-ins are collected in memory and written every few minutes, which takes nearly all the load off the disk. Stopping or restarting the server loses nothing. After a crash or power cut a host's last values can be five minutes old, and its graphs may lack the last fifteen.
- Long lists of hosts come in pages. Pages, scripts and agent downloads are sent compressed.
- Graphs take a tenth of the space, and the vulnerability check compares hosts that are alike only once.

**Fixed:**

- A rolling Proxmox node update could restart a node whose guests were still running, if Proxmox answered incompletely. It stops now, and the agent checks once more right before the restart.
- An agent whose job result the server refused never checked in again.
- A program left running in the background by a script or an update could freeze the agent.
- Agent updates failed on lines slower than about 1 Mbit/s.
- One alert channel that didn't answer delayed all others. An ntfy server behind a redirect counted as delivered though nothing arrived.
- Many unreachable devices delayed the checks of the others.
- **Stop run** waited for Proxmox, and a click at the wrong moment was forgotten.
- Two clicks at the same moment could queue a job twice, and a check for new releases could undo a setting changed meanwhile.
- **Sync now** works when Proxmox data comes from the node agents.
- `minirmm-server` commands take `-config` in any place, and refuse a file that doesn't exist. Until now both could silently lead to the installed server.

**Security:**

- Wrong authenticator codes sent at the same moment could get past the limit. Wrong passwords now also count per user, whatever address they come from.
- What one agent can send is limited, so a hacked host can't fill the disk or flood you with alerts.
- User names that differ only in upper and lower case can no longer be two accounts.

## 0.20.0 (2026-12-24)

**Upgrading:** upgrade the server, then roll the new agents out: containers need agents from this version.

- **Containers** (Hosts › Containers, and a tab on hosts with Docker). Agents list what Docker runs, read-only. Turn the check on and the server asks the registries once a day whether a newer image is out for each container's tag. The weekly report says how many are outdated.
- **Update a Docker Compose project** with a button and an authenticator code. The host pulls the images of the services that run and recreates what changed. Services you stopped stay stopped, nothing changes unless every image could be pulled, and the job fails if a service doesn't stay up. `container_updates: false` in a host's `agent.yaml` refuses it there.

**Security**, from a fifth audit of the whole code (docs/security-audit.md):

- Changing alert settings, channels or rules needs an authenticator code, and the channels used until then are told of the change.
- An agent rollout keeps to the version its canary ran, even when a newer release is imported meanwhile. If every canary is offline, it waits for **Continue** instead of going on.
- A monitored website can't redirect the server to an address further inside your network. If a check fails with that message, add the inner address as a website of its own.
- Wrong authenticator codes in one session no longer lock the admin out of logging in.
- A change is carried out to its end, with its audit entry and alert, even if the browser hangs up.

## 0.19.0 (2026-12-24)

**Upgrading:** upgrade the server, then roll the new agents out: known vulnerabilities need agents from this version. Coming from 0.18.2 or older, run this release's `install-server.sh` yourself instead of upgrading from the dashboard.

- **Known vulnerabilities** (Hosts › Vulnerabilities, off until you turn it on). Which CVEs affect which Debian and Ubuntu hosts, whether an update or a restart fixes them, and which are known to be used in real attacks. The server downloads the lists Debian, Ubuntu and CISA publish and compares them itself: nothing about your hosts is sent. An alert tells of an exploited one found on a host.
- **Websites and certificates** (Devices › Add website): is the page up, with the status and text you expect, and is its certificate valid and not about to expire. `tls://host:port` watches the certificate of a mail or other server.
- Agents send their inventory again right after patching, not only once a day.
- A device that refuses SNMP is explained better: the setting may not have reached it from its controller (UniFi, Omada).
- Fixed: versions such as `1.0-1` and `1.0+dfsg-1` were compared in the wrong order. It mattered only for policies that accept newer versions than approved.

## 0.18.3 (2026-12-22)

A security release: fixes from a fourth audit of the whole code (docs/security-audit.md). **Upgrade the server soon**; that alone closes the first two points for agents of any version. Then roll the new agents out.

**Upgrading:** if you can, run this release's `install-server.sh` yourself instead of upgrading from the dashboard: a dashboard upgrade still uses the old installer this once.

**What changes for you:**

- Making a setup or reset link, deleting an admin, changing the tunnel settings and changing a host's transport now need an authenticator code and raise an alert ("Admin account, tunnel or transport changed").
- Agents on the Cloudflare tunnel no longer follow "Allow on all hosts" for consoles and scripts. Run `minirmm-agent console on` or `minirmm-agent scripts on` on those hosts to keep them.
- `transport: lan` in `agent.yaml` now wins over the dashboard.
- Changing the address of the Proxmox API, a mail, ntfy or webhook channel or an SNMP device asks for its secret again.
- `install-server.sh` refuses to go back to an older version without `--force`.

**Fixed:**

- A stolen or unattended admin session could make a new admin, or point agents at another server that could run scripts on them as root.
- `install-server.sh` could be made to hand a system folder to the server's own account, if that account was already taken over.
- Releases are built with Go 1.26.12, for its fixes in TLS, certificate checks and HTTP. They were built with 1.26.0.
- Anyone who could reach the login page could write very large entries to the audit log.
- Setup links now end when the admin who made them is deleted or reset.
- The agent follows no redirects, which could have carried its Cloudflare Access secret to another host.

## 0.18.2 (2026-12-20)

**Upgrading:** run this release's `install-server.sh` on the server once (it takes a backup first); that also sets up upgrades from the dashboard for the releases after it. Then roll the new agents out.

- **Upgrade the server from the dashboard.** The daily GitHub check now also notes new server releases, and Updates › Agent updates offers to upgrade, with an authenticator code. The server only asks: a root-side service (`minirmm-upgrade.path` and `.service`, set up by `install-server.sh`) checks the release's signature, refuses anything not newer, takes a backup and upgrades. See docs/install.md, Installing the server. To set it up, upgrade to this release with `install-server.sh` once.

## 0.18.1 (2026-12-20)

**Upgrading from 0.18.0:** run the new `install-server.sh` on the server (it keeps your settings and takes a backup first), then roll the new agents out. The server-side block works as soon as the server is upgraded; the agent on the server's machine adds its own once it's updated.

- The dashboard never opens a remote console or runs a saved script on the machine running the MiniRMM server, whatever the settings say. Root there is root over MiniRMM itself: its certificate authority, secret key, admin accounts and audit log. The server recognises its own machine by its machine ID, and the agent there refuses consoles and scripts on its own when it finds the server installed (`/etc/minirmm/server.yaml` or `/usr/local/bin/minirmm-server`).
- `install-server.sh` no longer copies the server binary into the agent download folder.

## 0.18.0 (2026-12-20)

The first release built, signed and published on GitHub. MiniRMM is still young software with one main user: take backups, and read [SECURITY.md](https://github.com/Sentinel-Communications/MiniRMM-Open/blob/main/SECURITY.md) and the [security audits](https://github.com/Sentinel-Communications/MiniRMM-Open/blob/main/docs/security-audit.md).

**Install:** download `install-server.sh` (any Debian 12/13 or Ubuntu 24.04/26.04 machine) or `proxmox-lxc.sh` (on a Proxmox VE node) below, read it, and run it as root. Both check this release's signature before using anything from it.

**Upgrading from 0.17:** import the new agents (the server's GitHub fetch, or `release import`) and roll them out. Agents on 0.16 or older must update to 0.17.0-alpha.1 first: they don't trust this release's key yet.

New since 0.17.0-alpha.1:

- **One-line server installer:** `install-server.sh` downloads a release, checks its signature, asks once for the server's names and addresses, and starts the server with a setup link for the first admin. Run again, it upgrades with a backup first.
- **Proxmox container script:** `proxmox-lxc.sh` creates an unprivileged Debian 13 container on a Proxmox node and installs the server in it.
- The server is also built for arm64.
- Releases sign `SHA256SUMS` itself (`SHA256SUMS.sig`), which covers the server binaries and the installers.
- `minirmm-release sign-sums` and `verify-sums`.

## 0.17.0-alpha.1 (2026-12-20)

The first version whose source was published, under the AGPL-3.0. It was not released on GitHub.

- **Several trusted release keys.** Agents, the server and both installers accept a release signed by any of up to 8 keys. That makes room for releases signed on GitHub and a backup key, next to your own. `release_pubkey` in `server.yaml` takes a list.
- **Signed releases from GitHub Actions:** each release is built and tested on GitHub, waits for the maintainer's approval, is signed and published with SHA256SUMS and build provenance.
- The dashboard footer links to the source code of the running version (AGPL section 13). `make SOURCE_URL=…` points it at a fork.
- The Go module path is now `github.com/sentinel-communications/minirmm-open`.
- `make export-public` exports a tree with a check for private details; `make licenses` writes `THIRD_PARTY_LICENSES`.
- Security audit 3 (see docs/security-audit.md): the server now limits the length of names in agents' health and hardware reports.
- Fixed: tests depended on the operating system of the machine running them, and one failed when it ran across a quarter hour.

**Upgrading from 0.16:** agents on 0.16 trust only the key their release was signed with. Update them to this version, signed with that key, before installing any release signed with another key.

## 0.16.0-alpha.2 (2026-12-18)

- Every page reworked in the style of the hosts list and host page: clearer menus with tabs, and setup cards where something isn't configured yet.
- No inline styles or scripts anywhere, so the content security policy stays strict (with a test).

## 0.16.0-alpha.1 (2026-12-18)

- **Host health:** limits and alerts for every disk, memory, load, failed services and disk health (SMART), with 30-day graphs, per host or for all hosts.
- **Inventory:** hardware, serial numbers and installed software of every host, searchable across hosts.
- **Saved scripts:** shell and PowerShell scripts run on many hosts at once, with their own on/off switch and an authenticator code per run.

## 0.15.0 alphas (2026-12-16)

- **Remote console:** a terminal in the browser on Linux (root or another account) and Windows (PowerShell) hosts, over the LAN or the tunnel. Off by default and allowed per host or on all hosts; any host can refuse locally. Each session needs a fresh authenticator code, is recorded, raises an alert and has a time limit.
- A new hosts list with search, filters and a "needs attention" view, and a new host page layout.
- Standalone Proxmox machines are shown apart from the cluster.

## 0.14.0-alpha.1 (2026-12-16)

- **Devices without an agent:** ping and SNMP (v2c and v3) checks of switches, UPS units, NAS boxes, printers and custom OIDs, with graphs and alerts. The server never sends SNMP SET.

## 0.13.0 alphas (2026-12-14 to 2026-12-15)

- **Windows agent:** runs as a service on Windows 10 1803+, Windows 11 and Windows Server 2019+; self-updates from signed releases; installs with `install.ps1`.
- Scans Windows Update by channel (security, other, optional, Defender definitions), installs approved updates through the Windows Update API, and restarts only when MiniRMM says so.
- Sets Windows Update to "download, don't install" and restores the original settings on uninstall. Notices updates that Windows rolled back after a restart.
- Proxmox nodes can be patched in place, with nothing moved or restarted, when node reboots are set to "never".
- The dashboard works on phones and tablets.

## 0.12 (2026-12-13)

- **Release upgrades:** Debian to its next release and Ubuntu LTS to the next LTS, one host at a time, after a read-only precheck and a Proxmox snapshot, confirmed by typing the hostname.
- A second full security audit, with fixes.
- "Upgrade available" shows only once the next release is out.

## Before 0.12 (2026-12-12 to 2026-12-13)

Built as eleven milestones:

1. Server and agent, internal certificate authority with name constraints, enrollment and mutual TLS check-in, `install.sh` with tokens for many hosts.
2. Admin login with TOTP and recovery codes, setup links, the Cloudflare tunnel transport, revocation and the audit log.
3. Package scanning with apt, dnf and apk.
4. Scan, patch and reboot jobs for one host or many.
5. Groups, patch policies, schedules, approvals and patch runs.
6. Alerts by ntfy and email.
7. Proxmox snapshots before patching.
8. Proxmox node agents, the Cluster page and rolling node updates.
9. Signed agent self-update with rollback, staged rollouts, protocol checks, encrypted backups.
10. The first full security audit, with fixes.
11. The notification manager: named channels, webhooks and rules.
