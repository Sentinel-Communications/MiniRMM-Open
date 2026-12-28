# Installing MiniRMM

## Installing the server

The server runs on Debian 12 or 13, or Ubuntu 24.04 or 26.04, on amd64 or arm64, with systemd. Two scripts come with every release, and both check the release's signed `SHA256SUMS` against keys built into them before they use anything they download:

- **`proxmox-lxc.sh`** runs on a Proxmox VE node. It downloads Proxmox's Debian 13 template if needed, creates an unprivileged container (1 CPU, 512 MB, 8 GB disk, nesting on, started at boot), installs curl and openssl in it, and runs `install-server.sh` there. Options: `--vmid`, `--hostname`, `--storage`, `--bridge`, `--vlan`, `--ip 192.168.1.20/24 --gw 192.168.1.1` (default DHCP: give it a fixed lease), `--dns`, `--cores`, `--memory`, `--disk`, `--version`.
- **`install-server.sh`** installs or upgrades the server on the machine it runs on.

A first install:
1. checks the system, downloads the release and checks the signature and checksums;
2. asks once for the server's DNS names and IP addresses (the defaults are this machine's), which go into the certificate and limit the certificate authority. They can't be changed later without re-enrolling every agent;
3. writes `/etc/minirmm/server.yaml`, creates the `minirmm` user, installs the binary to `/usr/local/bin` and the systemd units, and allows pings for device monitoring;
4. starts the server, imports the agents for the download page, and prints the dashboard address, the CA fingerprint and a one-time setup link for the first admin.

Run it again to **upgrade**: it shows the installed and new versions, takes an encrypted backup (or refuses without one, unless you pass `--no-backup`), replaces the binary, restarts the server, checks the dashboard answers, and imports the new agents. The config is never changed by an upgrade.

**Upgrading from the dashboard** (installs from 0.18.2 on): turn on the GitHub check (Updates › Agent updates, "Fetch releases from GitHub"). When it finds a newer server release, the "MiniRMM server" card offers to upgrade, with an authenticator code. The server itself can't do this: it runs as the unprivileged, sandboxed `minirmm` user. It only writes the version you chose to `/var/lib/minirmm/upgrade-request`. Root's `minirmm-upgrade.path` unit sees that and runs `minirmm-upgrade.service`, which runs the copy of `install-server.sh` the last install kept in `/usr/local/lib/minirmm/`. That treats the request as untrusted: it takes a plain version number and nothing else, refuses anything not newer than the installed server, downloads that release from GitHub, checks its signature against the keys built into the script, takes an encrypted backup (an upgrade from the dashboard never skips it) and upgrades as above. It reports to `/var/lib/minirmm-upgrade/status`, which only root writes; the card shows the result, and `journalctl -u minirmm-upgrade` the whole run. To turn it off: `systemctl disable --now minirmm-upgrade.path`.

Options: `--version X.Y.Z` (default: the latest release), `--yes` (no questions), `--dns`, `--ip`, `--admin-port`, `--agent-port`, `--backup-recipient age1...` (turns the nightly backup on), `--no-start`, `--base-url` (a mirror), `--force` (another OS, or reinstall the same version).

**From your own build:** `make dist`, then `sudo sh deploy/install-server.sh --dist dist`. A build without release keys (`make dist` without `SIGNED` or `RELEASE_KEY`) is checked against `SHA256SUMS` only, and the script says so. Builds with keys must be signed first (`make sign`).

**Checking a download by hand:** `sha256sum -c SHA256SUMS`, and `minirmm-release verify-sums -pub release-public.pub SHA256SUMS` for its signature (`deploy/release-public.pub` and `deploy/release-backup.pub` in the repository are the official keys).

## How many hosts a server handles

| Hosts | Memory of the server | One processor core | Written to disk | Database |
|---|---|---|---|---|
| 1,000 | 100 MB | 1% | 0.05 MB/s | 0.2 GB |
| 5,000 | 370 MB | 6% | 0.25 MB/s | 1.2 GB |
| 5,000, all with remote consoles allowed | 660 MB | 9% | 0.25 MB/s | 1.2 GB |
| 10,000 | 670 MB | 9% | 0.5 MB/s | 2.4 GB |

Measured with simulated agents on one core of an Intel i5-8500T (2018): a check-in a minute, 600 installed packages and a month of graphs per host. Memory is the most it used, the rest is the average. Your jobs, scripts and vulnerability findings come on top.

- **Memory is the limit on a small machine.** Every agent keeps a connection open. Count 50 MB plus 60 KB per host, or 120 KB if remote consoles are allowed on it, which takes a second connection. The system and the disk cache need about as much again.
- **The processor** is hardly busy: a check-in is answered in less than a thousandth of a second. When the server starts, all agents connect again within a minute, which takes about three times as much as usual. With 10,000 hosts most pages of the dashboard take under half a second, Approvals about a second and a search through all software three.
- **The disk** gets little to write, because check-ins are collected in memory and written every 5 minutes, and the graphs every 15. A normal stop or restart writes everything first. After a crash or a power cut, a host's last values can be 5 minutes old and its graphs may lack the last 15; jobs, alerts, approvals, settings and the audit log are always written at once.

With hundreds of hosts, raise the **batch size** of policies and of agent rollouts (5 at once by default, 100 at most), or a run won't get through its window.

# Installing MiniRMM agents

`install.sh` is the one supported way to install the agent. It needs only `curl` and `sha256sum` on the host, and works on Debian, Ubuntu, RHEL-family and Alpine. Nothing in MiniRMM depends on Ansible or any other tool.

Each installer run does the following:

1. Downloads the agent binary for the host's architecture from the MiniRMM server, over HTTPS with the server's key pinned (`curl --pinnedpubkey`).
2. Checks the binary against `SHA256SUMS`, fetched over the same pinned connection. Release signature checks are added in milestone 9.
3. Installs it as `/usr/local/bin/minirmm-agent`.
4. Enrolls with the server, using the CA fingerprint so the agent trusts only your server from its first connection.
5. Starts the service: systemd, or OpenRC on Alpine.

## One host

1. On the dashboard, open **Hosts › Enroll**.
2. Create a token with **Uses 1**.
3. As root on the host, run the one-liner the page shows.

If the host has no `curl` or `openssl`, install them first:

| Distro | Command |
| --- | --- |
| Debian / Ubuntu (minimal LXC templates often lack curl) | `apt-get update -qq && apt-get install -y -qq curl openssl` |
| Alpine | `apk add -q curl openssl` |
| RHEL / Rocky / Alma / Fedora | preinstalled |

### What the installer checks

- Every download uses the pinned server key (or public TLS for a GitHub base URL).
- The binary must match `SHA256SUMS`.
- **Release signature** (signed builds, from milestone 9): the binary's `.manifest.json` must verify against the release public key that `make dist` wrote into `install.sh`, and the binary must match the manifest's SHA-256 and size. A missing or bad signature stops the install. This needs `openssl` 3 (ed25519).
- `--skip-signature` installs on the checksum alone, with a warning. Use it only where `openssl` 3 can't be installed.
  - **OpenSSL 1.1.1 is too old.** It lists ed25519 but can't verify signatures the way the installer needs (`pkeyutl -rawin`, added in 3.0). That means Debian 11, Ubuntu 20.04, RHEL 8 and Alpine 3.16 or older. The installer tests openssl on a known signature first and stops with "can't verify ed25519 signatures" and the version it found. Upgrade the host, or use `--skip-signature`: then only the pinned download and the `SHA256SUMS` check protect the binary, not the offline release key. Run `openssl version` to check.
  - Installers from before Dec 13, 2026 reported an old openssl as "release signature check FAILED … not signed by this installation's release key". A genuinely bad signature now also prints openssl's own error.
- A development build (`make dist` without `RELEASE_KEY`) has no key in `install.sh` and is checked against `SHA256SUMS` only.

## Many hosts: SSH loop (no extra software)

You need root SSH access to each host by key (`ssh root@host` without a password prompt).

1. On **Hosts › Enroll**, create a **bulk token**: set **Uses** to the number of hosts (or 0 for unlimited) and pick a short expiry.
2. Put the hosts in `hosts.txt` on your workstation, one IP or name per line. For the first deployment's range:
   ```bash
   printf '192.168.1.%s\n' $(seq 200 240) > hosts.txt
   ```
   Remove the MiniRMM server LXC's own address if it falls in the range, and any hosts you don't want managed.
3. Copy the **SSH loop** **Hosts › Enroll** shows and run it in **bash** on your workstation (`read -s -p` differs in zsh). It looks like this, with your server's values filled in:
   ```bash
   read -rs -p 'Enrollment token: ' MINIRMM_ENROLL_TOKEN; echo
   for host in $(cat hosts.txt); do
     echo "== $host"
     printf '%s\n' "$MINIRMM_ENROLL_TOKEN" | ssh -o BatchMode=yes -o ConnectTimeout=5 root@"$host" \
       'read -r MINIRMM_ENROLL_TOKEN; export MINIRMM_ENROLL_TOKEN; if [ -f /var/lib/minirmm-agent/identity.json ]; then echo already enrolled; exit 0; fi; { command -v curl && command -v openssl; } >/dev/null 2>&1 || { apt-get update -qq && apt-get install -y -qq curl openssl; } 2>/dev/null || apk add -q curl openssl; curl -fsSk --pinnedpubkey "sha256//..." https://SERVER:8443/dl/install.sh | sh -s -- --base-url https://SERVER:8443/dl --pin "sha256//..." --server SERVER:8444 --ca-fp ...'
   done
   ```
4. Check **Hosts**: every enrolled host appears within a minute.
5. Expire the bulk token on **Hosts › Enroll**.

How the loop handles the token and re-runs:
- **The token isn't exposed.** It's read without echo and sent to each host on stdin, so it never appears in your shell history, on the remote command line, or in a process list.
- **Already-enrolled hosts are skipped,** so the loop can be re-run after fixing unreachable hosts without using up token uses.
- **Unreachable hosts fail fast.** `ConnectTimeout=5` and `BatchMode=yes` stop the loop from hanging on a dead host or a password prompt. Their `==` header shows an SSH error, and the loop moves on.

## Windows hosts (alpha)

The Windows agent is being built in steps. 0.13.0-alpha.6 has every step of the plan:
- **Step 1:** the agent installs as a Windows service, enrolls, checks in and reports its facts, and the dashboard can restart the host.
- **Self-update:** later versions are pushed from **Updates › Agent updates**, like on Linux.
- **Step 2:** the agent scans Windows Update (read-only) and the host page lists the pending updates by channel (see below).
- **Step 3:** patch jobs, approvals and patch runs install Windows updates (see below), and the agent sets Windows Update to "download, don't install".
- **Step 4:** the one-line installer (`install.ps1`) and a PowerShell remoting loop, both on **Hosts › Enroll**.
- **Precautions for a machine you rely on:** snapshot it first, and enroll it into a group of its own with no patch schedule. Its failing patch jobs would otherwise count towards a run's failure threshold, and you may get "scan failed" alerts until step 2.

**Install, one host:** create a token on the **Hosts › Enroll** page. It shows a Windows one-liner; run it in an elevated PowerShell ("Run as administrator"). It looks like this:
```powershell
curl.exe -fsSk --pinnedpubkey "sha256//PIN" -o "$env:ProgramFiles\minirmm-install.ps1" https://SERVER:8443/dl/install.ps1; powershell -NoProfile -ExecutionPolicy Bypass -File "$env:ProgramFiles\minirmm-install.ps1" -BaseUrl https://SERVER:8443/dl -Pin "sha256//PIN" -Server SERVER:8444 -CaFp FINGERPRINT -Token TOKEN
```
- **Needs:** Windows 10 1803 or later, or Windows Server 2019 or later, which have `curl.exe`. 64-bit and 32-bit Windows both work; the installer picks the agent.
  - **"The server doesn't offer the agent for 32-bit Windows":** a server upgraded from the dashboard from 0.21.0 or earlier lacks that one file. Run the release's `install-server.sh` once more on the server, with `--force`.
- **Servers before 0.21.1:** this command stops with an error at its signature check and installs nothing (a bug). Upgrade the server first, or install by hand (below).
- **Why `Program Files`:** only administrators can change files there, so no other program can swap the script or the agent before it runs. The installer deletes its downloads and itself when it is done.
- **Every download is pinned** to the server's key, as on Linux.
  - **Why `curl.exe`, not `Invoke-WebRequest`:** in Windows PowerShell 5.1, `Invoke-WebRequest` fails with "The underlying connection was closed". It offers only old TLS versions by default, and even forced to TLS 1.2 it failed on the first test machine. `curl.exe` uses Windows' own TLS settings, which include TLS 1.3.
- **What `install.ps1` checks** before it runs anything it downloaded:
  - the agent's SHA-256 against `SHA256SUMS`;
  - the release signature (Ed25519) of its manifest, and that the manifest matches the binary and says `windows/amd64` (`windows/386` on 32-bit Windows). .NET Framework has no Ed25519, so the script has its own checker in PowerShell. It tests itself on an RFC 8032 test vector first, and refuses to install if that test fails. `-SkipSignature` installs on the checksum alone.
- **What it does:** enrolls, then installs and starts the **MiniRMM Agent** service.
  - **The service:** the agent is copied to `C:\Program Files\MiniRMM\minirmm-agent.exe`. The service runs as LocalSystem, starts automatically (delayed), and is restarted after a failure.
  - **Re-running it** on an installed host replaces the service and re-enrolls, which creates a new host on the dashboard.
- **Restricted PowerShell:** if PowerShell is in Constrained Language Mode, the installer refuses, because the agent couldn't use Windows Update there.

**Install, many hosts:** **Hosts › Enroll** also shows a PowerShell remoting loop (`Invoke-Command`, over WinRM).
- **Where to run it:** in PowerShell on a machine that reaches the hosts over WinRM (domain-joined hosts, or hosts listed in TrustedHosts). Put the hostnames in `hosts.txt`.
- **The token:** the loop asks for it without echoing it and passes it to each host as an argument, so it never appears on a command line.
- **Re-running it:** hosts that are already enrolled are skipped, so it is safe to run again.

**Install by hand** (what `install.ps1` does), in an elevated PowerShell:
1. Download the agent with `curl.exe -k -o "$env:ProgramFiles\minirmm-agent.exe" https://SERVER:8443/dl/minirmm-agent-windows-amd64.exe` (on 32-bit Windows `minirmm-agent-windows-386.exe`), and compare `(Get-FileHash "$env:ProgramFiles\minirmm-agent.exe").Hash` with `SHA256SUMS`.
2. Enroll: `& "$env:ProgramFiles\minirmm-agent.exe" enroll --server SERVER:8444 --ca-fp FINGERPRINT --token TOKEN`.
3. Install the service: `& "$env:ProgramFiles\minirmm-agent.exe" service install`. It copies the agent to `C:\Program Files\MiniRMM`; delete the downloaded file.

**Patching:** the same patch jobs, approvals and runs as on Linux.
- **What gets installed:**
  - **Scope `security`:** the security channel.
  - **Scope `all`:** security and update.
  - **Optional updates** (drivers, previews, new versions of Windows): with **Patch all + optional updates** on the host page, or **Approve all + optional** on the approvals page. In patch runs only the kinds you tick on the policy's page, under **Also on Windows** (agents 0.22 and later, which tell the kinds apart).
  - **Never:** Defender definitions, which Windows installs itself. They are listed, but never approved or installed by MiniRMM, and their frequent changes don't make an approval "changed".
- **Exact updates only:** the agent searches again, checks the patch limits, then downloads and installs exactly those update IDs, and accepts their license terms.
  - An approval names each update's revision. If Microsoft re-releases an update, the run stops with "needs re-approval" and installs nothing.
- **Restarts:** the agent never restarts Windows during a patch job. The output says when Windows needs a restart, and the host shows "reboot required". Restart with a reboot job, or let a patch run do it.
- **Longer timeouts on Windows:** patch jobs get 4 hours (a cumulative update can be 4.8 GB); after a restart, the agent and server wait 45 minutes for the host to come back.

**Other programs** (agents 0.22 and later): programs that Windows Update doesn't know, such as 7-Zip or VLC, are updated with winget, Microsoft's package manager.
- **Which ones:** programs that winget knows and that are installed for all users. Those of a single user, apps from the Store, and programs whose publisher only wants them updated by name aren't found.
- **Where:** Windows 10, 11 and Server 2025 come with winget, except for the LTSC editions. Elsewhere the host page says that it is missing. Microsoft doesn't support winget for SYSTEM, the account the agent runs as. It works (each release is tested with it on Windows Server 2025), but a new version of winget could change that.
- **By hand:** tick them on the host page and click **Update ticked programs**, or choose **Update programs** for many hosts at once. The job fails if one of them can't be updated.
- **In patch runs:** tick **Other programs, with winget** on the policy's page, under **Also on Windows**. The list of programs to leave alone starts with browsers and others that keep themselves up to date, and with the database servers MariaDB, MongoDB, MySQL and SQL Server. Here a program that can't be updated doesn't fail the host; the run names it and the reason.
- **New major versions:** winget always installs the newest version, even if that is from 7 to 9. Put what can't take that on the policy's list of programs to leave alone.
- **Approvals:** the approval of a program also holds for versions newer than the one you saw, because the publisher often removes the old installer.
- **What an installer may do:** close its program if that is open. One that hangs is never stopped: after 30 minutes the job leaves it running and updates no further program.
- **Not counted** as pending updates. The list is about a day old at most, and new after every scan you start.
- **Connections:** winget gets its list from Microsoft (about 5 MB, older versions of winget about 25 MB) and each installer from its publisher, and compares the installer with the checksum in the list.
- **To refuse this on a host:** set `program_updates: false` in its `agent.yaml` and restart the agent. Then it doesn't look for them either.

**Windows Update control:** when the agent starts, it sets Windows Update to **download, don't install**, so Windows never installs updates or restarts on its own:
- **What it changes:** the local policy values `NoAutoUpdate=0`, `AUOptions=3` and `NoAutoRebootWithLoggedOnUsers=1` under `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`.
  - The values that were there before are saved in `state\windows-update-original.json`.
  - `minirmm-agent service uninstall` puts them back.
- **If they change later:** for example when a domain Group Policy rewrites them, the agent doesn't change them back. The host page shows a warning under **Windows Update**, and the alert **Windows Update settings overridden (Group Policy)** goes out once per host and change.
- **To leave Windows Update alone:** set `windows_update_control: false` in `agent.yaml` before the agent first starts. Only someone on the host can change this.
- **On a host that already ran an earlier agent:** the agent applies the values the first time 0.13.0-alpha.4 starts.

**IP addresses:** the host shows its IPv4 addresses and its stable IPv6 ones. IPv6 privacy addresses (temporary ones Windows creates daily) and deprecated ones are left out.

**Where things are:**
- `C:\ProgramData\MiniRMM\agent.yaml`: the config.
- `C:\ProgramData\MiniRMM\state\`: identity, key and job journal.
- `C:\ProgramData\MiniRMM\agent.log`: the log (10 MB, then `agent.log.1`).
- **Permissions:** the folder is readable only by SYSTEM and Administrators, and owned by Administrators. If someone else created `C:\ProgramData\MiniRMM` beforehand, the agent refuses to use it: any user can create folders in ProgramData.

**Commands:** `minirmm-agent service status | start | stop | uninstall`; `minirmm-agent status`; `minirmm-agent facts`.

**What a scan shows:** the agent asks Windows Update which updates aren't installed yet, through its API. It downloads and installs nothing.
- **Channels:**
  - **security:** security and critical updates, which include the monthly cumulative update;
  - **update:** other Microsoft updates, such as .NET or servicing stack updates;
  - **optional:** drivers, preview updates and feature updates (new versions of Windows);
  - **definitions:** Defender's virus definitions.
- **Pending** counts security and update. Optional updates are counted apart, and definitions are only listed, because Windows installs them itself.
- **Hidden updates** (hidden in Windows Update) show as **Held back**.
- **Windows Update:** warnings if the host gets its updates from WSUS, or if Group Policy or MDM (Intune) defers, pauses or configures Windows Update.
- **Updates that didn't stick** also show there (security and other updates, not drivers):
  - An update that needs a restart counts as installed before that restart. If Windows can't finish it, it undoes the update while starting, and the update is simply pending again. The host page then says "Windows undid it during the restart", with the build Windows is on.
  - The agent notices from its own record of what it installed, and from Windows' update history, which also gives the date and error code of a failed attempt.
  - **Error 0x8007139F** (wrong state) often follows an update that was left unfinished or undone: restart Windows and try again. If it fails again, run `DISM /Online /Cleanup-Image /RestoreHealth` in an elevated prompt.
- **Reboot:** "required" when Windows Update or Component Based Servicing has a restart pending.
- **Restricted PowerShell:** if PowerShell runs in Constrained Language Mode (AppLocker, WDAC), the scan fails and says so. The Windows Update API isn't reachable from it.

**Updates from the dashboard:**
- **Releasing:** `make dist RELEASE_KEY=…` signs `minirmm-agent-windows-amd64.exe` and `minirmm-agent-windows-386.exe` with the other agents, and `release import` and the GitHub fetch take them as `windows/amd64` and `windows/386`. A host is offered only releases for its own platform.
- **On the host:** the agent downloads the new version, checks its signature and runs it once (`version`). Then:
  1. It keeps the old program as `minirmm-agent.exe.prev`, moves the running file aside (`minirmm-agent.exe.old-…`, since Windows won't overwrite a running program) and puts the new one in place.
  2. It starts the update guard (the old program, detached from the service). The guard restarts the service.
  3. If the new version doesn't check in within 5 minutes, the guard puts the old program back and restarts the service again.
  - The guard logs to `C:\ProgramData\MiniRMM\state\update-guard.log`. The moved-aside files are deleted the next time the agent starts.

**Remove:** `& "C:\Program Files\MiniRMM\minirmm-agent.exe" service uninstall`. Then delete `C:\Program Files\MiniRMM` and `C:\ProgramData\MiniRMM`, and revoke the host in the dashboard.

**What the host shows:**
- **Defender, other antivirus programs and BitLocker:** on the **Health** tab, see [Host health](#host-health).
- **OS:** the Windows edition and version, for example "Windows 11 Pro 24H2". Windows 11 still calls itself "Windows 10" in the registry, and the agent corrects that.
- **Build:** shown in place of the kernel, with the update revision (`10.0.26100.2605`). It goes up with each cumulative update.
- **Load:** Windows has no load average, so the column shows a dash.
- **SMBIOS UUID:** read from the firmware table in the byte order Linux and Proxmox use, so a Proxmox VM maps to its guest.
- **Restart:** the dashboard's restart gives a 30-second notice to anyone logged on.

## Proxmox nodes

Install the same way. Then, **only** on nodes that MiniRMM may put into maintenance, evacuate and patch, set this in the node's `/etc/minirmm/agent.yaml` and restart the agent:

```yaml
pve_host_jobs: true
```

The server cannot change this setting; that is deliberate. Without it, the node still reports the cluster (the **Proxmox › Cluster** page works), but it refuses every node job. The cluster's page then says which nodes refuse, with the command that turns node jobs on (agents before 0.24.1 don't tell). A rolling update stops at its first step, before anything is updated, if any of its nodes refuses.

**Confirm each node agent on the Cluster page.** An agent reports its role itself, so a compromised guest could claim to be a node too. A new node agent is listed under **Node agents waiting for confirmation**, with the node name it reports and its address. Its cluster facts are not used, and rolling updates leave it out, until you click **Confirm as node**. If an agent stops reporting the node role, its confirmation is dropped. Node agents that existed before the upgrade to milestone 10 were confirmed by the upgrade.

### Several clusters or standalone machines

One server works with any number of Proxmox clusters and standalone machines. MiniRMM finds out by itself which confirmed node agents belong together: each cluster becomes one entry, and so does each standalone machine. With more than one, **Proxmox › Cluster** lists them. Each has a page of its own, and settings:
- **Name in MiniRMM.** Standalone machines are often all called "pve", so give them names that tell them apart.
- **Node updates:** whether the runs of the node policy include this cluster. This is on for new ones. **Start rolling update** on the cluster's page works either way.
- **Connection:** through the node agents, or with an API token (see [Proxmox snapshots](#proxmox-snapshots)). Every cluster has its own.
- **How long snapshots are kept.**

VM numbers repeat in every cluster. MiniRMM looks a number up only within its cluster, so guests, hosts and snapshots are never mixed up.

**After an upgrade from 0.22 or older:** those versions worked with one cluster per server and only watched the others. The one they worked with keeps its settings, and its node updates stay on. **For everything else, node updates are off** until you turn them on, so nothing starts to restart by itself. Hosts that are guests there are matched at once, and get snapshots where their policy wants them.

**A node policy run with several clusters** updates one after the other: by the patch order of their nodes, then by name. The one where the MiniRMM server runs goes last. All of them share the policy's window; those whose turn hasn't come when it ends are left for next time. If an update fails, the ones after it don't start. There is one exception: if the first node of a cluster doesn't pass its precheck, nothing was changed there, and the next cluster's update begins.

**Two copies of a machine,** for example one on another Proxmox for emergencies: the host is the one that runs. If both run, map it by hand.

Node agents before 0.21.1 don't say which cluster they are in. Two clusters with the same name and the same node names can be told apart only when their agents are updated.

### The Cluster page

Every node agent reports the cluster as its node sees it every 5 minutes:
- quorum and votes;
- nodes, with HA maintenance;
- each guest's configured memory and migration blockers (`cpu: host` across different CPUs, PCI/USB passthrough, ISOs on node-local storage, local disks);
- kernels (running, and the one the next boot uses, pinned or newest);
- the repository setup and subscription;
- ZFS and Ceph health.

The cluster's page under **Proxmox › Cluster** shows all of this, plus what a rolling update would decide for each node right now. **Precheck all nodes** fetches fresh facts. **Enter / Exit maintenance** puts one node into HA maintenance by hand.

### Rolling node update

Set it up under **Updates › Policies › Proxmox nodes**. Until you save that policy, node runs are never scheduled; **Start rolling update** works at any time. Choose:
- the schedule and window;
- reboot: if required (a different kernel at next boot), always or never (never: patch in place, see below);
- guests that cannot be live-migrated: shut them down for the reboot, or stop the run;
- guests with local disks: shut down, migrate with the disks, or stop the run;
- whether non-HA guests move back afterwards;
- guided mode: a click on **Continue** after every step.

Two choices only apply to small clusters: allowing automatic runs on 2 nodes without a QDevice, and confirming once that a standalone node may take its guests down.

Nodes are updated one at a time, by their patch order, then by name. The node running the MiniRMM server's container goes last; the server finds it by its own MAC address. Each node goes through these steps:

1. **Precheck.** The run stops before touching anything unless all of these hold:
   - one PVE major version across nodes;
   - every node online, and none already in maintenance;
   - the cluster stays quorate with this node gone;
   - the other nodes have enough memory for the guests, counted by their configured maximum;
   - targets have room on the same storage for disks that are copied;
   - no guest is locked;
   - health no worse than at the start of the run;
   - every node accepts node jobs (checked before the first node).
2. **HA maintenance**, when HA resources exist. Proxmox moves the HA guests.
3. **Move the other guests off.** VMs are live-migrated and containers restart-migrated; guests are shut down where the policy says so. The MiniRMM server's own container moves first, and the server is down while it moves; the agent keeps the result until the server is back.
4. **Ceph `noout`**, when Ceph is present.
5. **Patch** with `apt-get dist-upgrade`.
6. **Reboot.** Then wait (up to 30 minutes) until:
   - the node is back;
   - quorum holds;
   - every Ceph PG is active+clean;
   - no Ceph or ZFS problem exists that was not there when the run started.

   Long-standing warnings, such as a pool without an application tag, do not hold the run up.
7. **Undo.** Unset `noout`, leave maintenance, start the guests MiniRMM shut down, and move non-HA guests back if the policy says so.

**Patch in place (reboot "never").** Nothing is planned for the node going down, so a run is only: precheck, `apt-get dist-upgrade` with the guests still running, then the health check. There is no HA maintenance, no guest move or shutdown, no Ceph `noout`, and the guest choices above don't apply. The precheck still needs every node online, quorum, no locked guests and health no worse than at the start; it skips the checks about the node going down (quorum without it, standalone and 2-node confirmations). Running VMs keep their current QEMU and the node keeps its kernel until you restart it yourself; the host shows "reboot required" meanwhile.

Any failure stops the run and sends the "Rolling node run stopped" alert, saying what the node was left in (for example maintenance or `noout`). After fixing the cause, **Resume** on the run page retries the step that failed. If the window is over by then, the run gets a new one.

The run also stops if the agent of the node whose turn it is stays offline and doesn't take its job for 15 minutes. The job is cancelled, so the node doesn't start it later by itself.

**Locking:**
- While a cluster's nodes are updated, patch runs hold back the hosts that are guests there. Guests of other clusters are patched as usual.
- A node run waits to start a node while a patch run is patching guests of the same cluster, or virtual machines that aren't matched to any guest: they could be there. Mark those that aren't on your Proxmox as **not a Proxmox guest**.
- Node agents get no agent update while either kind of run is going on in their cluster.

**Not automated:**
- Major upgrades (for example PVE 8 to 9): mixed major versions stop the run.
- `pvecm expected 1` on a 2-node cluster.

### Snapshots through node agents

Without an API token, the node agents report the guests (for mapping) and take the snapshots before guest patching (`pve-snapshot` jobs on the node that hosts the guest). That is how a cluster starts out once you have confirmed its node agents; you can change it in the cluster's settings. Retention deletes old `minirmm-*` snapshots through the same agents, where they were taken. One that you already deleted in Proxmox counts as deleted. This way needs `pve_host_jobs: true` on the nodes and has no vzdump fallback.

## Optional: Ansible

If you already use Ansible, `deploy/contrib/ansible/agent.yml` runs the same `install.sh` on every host in an inventory that isn't enrolled yet. It is an unsupported example: not tested in CI, and nothing depends on it. The command and variables are in the playbook's header.

## Package scans

Agents scan for updates when they start and then every 6 hours (`scan_interval` in `server.yaml`, 15 minutes to 7 days), and when you press **Scan now** on a host page. A scan refreshes the package lists, simulates a full upgrade, and checks whether a reboot is needed:

| Manager | Pending updates | Security flag | Reboot needed |
| --- | --- | --- | --- |
| apt (Debian, Ubuntu, Proxmox) | `apt-get -s dist-upgrade` (no lock taken) | origin `Debian-Security` or a `*-security` suite | `/run/reboot-required`, else a newer kernel in `/lib/modules`; `needrestart -b` if installed (also lists services to restart) |
| dnf (RHEL, Rocky, Alma, Fedora; dnf 4 and 5) | `dnf check-update` | `dnf updateinfo list --security` | `needs-restarting -r` (install `dnf-utils` on RHEL 8/9), else the kernel check |
| apk (Alpine) | `apk version -l '<'` | not available on Alpine | newer kernel in `/lib/modules` |

In containers the kernel belongs to the Proxmox node, so kernel checks are skipped. If another update holds the package manager lock (for example `unattended-upgrades`), the refresh waits up to 10 minutes. A failed scan keeps the previous list and shows the error on the host page; mirror problems during the refresh are shown as warnings. To see what the agent would report, run `minirmm-agent scan` on the host.

## Patching and rebooting

On a host's page, **Patch security updates**, **Patch all updates**, **Reboot if required** and **Reboot now** queue a job; the agent runs it at its next check-in (every 60 seconds by default). On **Hosts**, tick hosts and pick an action to run it on all of them; hosts that are revoked, Proxmox VE nodes (for patch and reboot) or already have the same job open are skipped and listed. Every queued job is in the audit log.

What a patch job does on the host:

1. It takes the upgrades from the agent's **own latest scan** (security only, or all). It never takes package names from the server, and patches nothing if the latest scan failed or is missing.
2. It refreshes the package lists and **simulates** upgrading exactly those packages.
3. It checks the simulation: upgrades must be pending in the scan, new packages are allowed only as dependencies (a new kernel for `linux-image-amd64`, say), and anything that would **remove, downgrade or reinstall** a package stops the job as `needs-reapproval` with nothing installed.
4. It repairs what an interrupted installation left behind (`dpkg --configure -a`), then installs non-interactively (apt: `--force-confdef --force-confold` keeps your changed config files, `--no-remove`; dnf and apk: `-y`/`--no-interactive`), waiting up to 10 minutes for the package manager lock.
5. It scans again and reports, so the host page is current.

**An installation is never cut off.** A patch job ends after 4 hours, or after an hour without any output, and restarting the agent ends it too, but the package manager then still finishes what it began. Scans may take 15 minutes.

**Reboot if required** uses the same check as the scan and does nothing if no reboot is needed. A reboot waits up to 10 minutes for an installation that is running, also one you started yourself, and then refuses. Before a reboot the agent records it in its journal; it reports the job done when it starts again on a new boot, so a job delivered twice never reboots twice. If the host does not come back, the server marks the job failed after 25 minutes (55 on Windows). Proxmox VE nodes refuse patch and reboot jobs: they are patched through the node rollout, which moves guests off first.

**Jobs** lists every job with its status, who started it and how long it took; a running job's page shows its output live. Jobs that haven't started can be cancelled (if the agent already had it, it may still run, and its result replaces the cancellation).

To try a patch by hand, run `minirmm-agent patch --scope security` on the host: it scans, simulates and checks the limits, and prints what it would do without installing anything. `--apply` installs.

## Scheduled patching: groups, policies, approvals

Every host is in one **group**, and every group has one **patch policy** (**Updates › Policies**). New hosts join the group their enrollment token names, or the default group. Move hosts on **Hosts** (tick them, pick **Move to group…** and the group) or on a host's page. Proxmox VE nodes stay in the built-in Proxmox nodes group; they are patched by the rolling node update, never by a guest policy.

A policy sets:

- **When**: days of the week and a start time in an IANA time zone (empty: the server's). Days left empty means manual runs only; **Scheduled runs on** unticked pauses the schedule. **Run now** starts a run at once either way. A time skipped by a daylight-saving change runs at the first time after it.
- **Window length**: hosts not started by its end are skipped (and listed as such). A host that is offline when its turn comes waits for the rest of the window.
- **Approval mode**:
  - `approve` (the default): nothing installs until approved on **Updates › Approvals**.
  - `auto-security`: the security upgrades in the host's scan (plus any new packages they pull in) install without an approval; other updates wait for one.
  - `auto`: everything in the policy's scope (all, or security only) installs.
- **Batch size** (hosts patched at once), **failure threshold** (after that many failed hosts, no more start; the run ends as `stopped`), **reboot** after patching (if required, always, never).
- **Accept newer versions**: see below.
- **Also on Windows**: which optional updates (drivers, previews, new versions of Windows) and whether other programs are installed too, all off at first. In `auto` they install whatever the scope; in the other modes they wait for an approval. See [Windows hosts](#windows-hosts-alpha).

**Patch order:** hosts that others need, such as the DNS server or the database, can go first or last. Every host has a place from 1 (first) to 9 (last), normally 5. Set it on the host's **Agent and network** tab, or for many at once on **Hosts**; the policy's page shows the resulting order.

- Hosts with different places are never patched or restarted at the same time. A run goes on to the next place when nobody in the current one is being worked on.
- A host that is off, locked or busy doesn't hold up the others. If it can start later within the window, it is next.
- A failed host doesn't hold them up either, until the failure threshold stops the run.
- The rolling node update follows the order too. The node with the MiniRMM server stays last.
- A run keeps the order it was started with.

**Updates › Approvals** lists the hosts in `approve` and `auto-security` groups whose updates need a decision, with the packages. Each group says when its next run starts. **Approve all**, **Approve security** and **Reject** record the exact transaction the host's latest scan simulated (names, architectures, versions, new packages). An approved host stays in the list until it is patched, with only the buttons that would still change something: more to approve, or **Reject** to take the approval back. At the window the agent installs only what was approved:

- An approved package no longer pending (installed by hand meanwhile) is skipped.
- Anything else in the simulation, an approved package at a different version, or a removal, downgrade or reinstall stops the host as **needs re-approval**, with nothing installed. That doesn't count as a failure. The host shows up on Approvals again. Mirrors drop old versions, so expect this in `approve` mode when approvals sit for a while.
- With **Accept newer versions** on, a newer version of an approved package installs (an older one never does).

A rejection holds until the host's package list changes. An approval made from a page that has gone stale (the host scanned again while you looked) is refused; reload and review again.

While a host is in a running run it checks in every 5 seconds instead of every 60. **Updates › Patch runs** shows each run and every host's state (pending, patching, rebooting, patched, up to date, failed, skipped, waiting for approval, needs re-approval) with links to its jobs. A host that is **up to date** has nothing to install, so it gets no job. The last runs a host was part of are also on its page, under **Jobs and history**. **Stop** skips the hosts not started; hosts being patched or rebooted finish first. Each run, policy change, group change and approval is in the audit log.

## Agents through a Cloudflare tunnel

For guests that cannot reach the server's LAN address (or as a fallback for those that sometimes cannot), agents can reach the server through a Cloudflare tunnel. The dashboard stays on the LAN.

**How it is secured:** `cloudflared` on the server LXC forwards a public hostname to a listener on `127.0.0.1` that serves only `/api/agent/*`. A Cloudflare Access application on that hostname admits only requests with a service token. The server then checks the signed `Cf-Access-Jwt-Assertion` header Cloudflare adds (signature, AUD tag, issuer, expiry), so another process on the server cannot use the listener directly. The agent still needs its own agent token on every call; revocation works the same as on the LAN.

1. In Cloudflare Zero Trust:
   - Create a **service token** (Access › Service auth). Note the client ID and secret.
   - Create a **self-hosted Access application** for a hostname such as `rmm.example.com`, with a policy whose action is **Service Auth** and that includes that service token. Note the application's **AUD tag**.
2. On the server LXC, install `cloudflared`, create a tunnel, and route the hostname to `http://localhost:8080`.
3. In `/etc/minirmm/server.yaml`:
   ```yaml
   tunnel_listen: 127.0.0.1:8080
   tunnel_access_team_domain: <team>.cloudflareaccess.com
   tunnel_access_aud: <AUD tag>
   ```
   Restart: `systemctl restart minirmm-server`. The log line `tunnel listener enabled` shows the settings.
4. In the dashboard, **Settings › Tunnel**: tick *Send tunnel settings to agents*, enter the public URL, the client ID, the client secret and your authenticator code, and save. The secret is stored encrypted with `secret.key` and never shown again.
5. Agents get the settings on their next check-in. Agents installed since milestone 2 default to `auto`: LAN first, the tunnel when the LAN path fails at the network level, back to the LAN within 15 minutes of it working again. Each host page shows the path of the last check-in. To force a path for one host, use **Transport** on its host page.

**Hosts that can only reach the tunnel** (for example a VPS) enroll through it. Create an enrollment token, then on the host:

```bash
export MINIRMM_TUNNEL_CLIENT_SECRET='<client secret>'   # kept out of ps and history
minirmm-agent enroll --transport tunnel --tunnel-url https://rmm.example.com \
  --tunnel-client-id '<client id>' --ca-fp <CA fingerprint> --token <token>
```

The CA fingerprint is still checked: the server's root certificate in the enrollment answer must match it.

**What agents trust over the tunnel.** On the LAN an agent checks the server's own certificate. Over the tunnel Cloudflare ends the encrypted connection, so the agent can only check a public certificate: whoever controls the hostname could answer in the server's place. So:

- "Allow on all hosts" for consoles and scripts doesn't count for an agent that is on the tunnel. To allow them there, run `minirmm-agent console on` or `minirmm-agent scripts on` on the host and restart the agent.
- `transport: lan` in a host's `agent.yaml` keeps it off the tunnel, whatever the dashboard says.
- Changing the tunnel settings or a host's transport needs an authenticator code and raises an alert.
- Patch, reboot and agent update jobs still work over the tunnel, within the limits each agent sets: signed agent updates only, and no new software through patches.

**Rotating the service token:** create a new token in Cloudflare and add it to the Access policy, enter it under Settings, wait until every tunnel agent has checked in (Settings shows how many use the tunnel), then remove the old token. An agent that has a stale token gets a 403 from Cloudflare and keeps retrying on the LAN in `auto` mode.

**Turning it off:** untick *Send tunnel settings to agents*; agents drop the pushed settings on their next check-in. Remove `tunnel_listen` to close the listener.

## Users and roles

Under **Settings › Users**, a server admin adds people and chooses what each may do:

| | Server admin | Manager | Technician | Viewer |
| --- | --- | --- | --- | --- |
| See hosts, updates, jobs, alerts and reports | yes | yes | yes | yes |
| Scan, approve, patch, reboot, update containers | yes | yes | yes | no |
| Remote consoles; scripts and their output | yes | if ticked | if ticked | no |
| Enroll and remove hosts; groups, policies, devices, maintenance, Proxmox | yes | yes | no | no |
| Release upgrades, Proxmox node updates | yes | yes | no | no |
| Audit log | yes | yes | no | no |
| Users, alert settings, agent updates, server upgrade and other server settings | yes | no | no | no |

- **Consoles and scripts are full control of every host.** Tick them only for people you would give the root password.
- **To change a role,** open the user. It takes your authenticator code, raises an alert, and counts at once: a console that is open ends within seconds.
- With several [tenants](#tenants), a role counts at one of them, or at every one. Somebody can have several: technician at every tenant, say, and manager at one. Where both apply, the one for the single tenant counts.
- You can't change your own role, and one server admin always stays.
- Pages show only what your role may use.
- Accounts from before 0.23.0 are server admins.

**Accounts:**

- The first server admin is created with the one-time link the server logs at start (or `minirmm-server admin setup-link`).
- Everybody sets up an authenticator app (TOTP) at their first login and gets 10 single-use recovery codes. New codes can be made under your user name › *New recovery codes* (needs a current authenticator code).
- **Settings › Users** makes one-time links (24 hours) for new users and password resets. A reset link removes the user's authenticator and recovery codes when used.
- Locked out with no recovery codes: on the server, `sudo -u minirmm minirmm-server admin reset NAME` prints a new password, removes TOTP and ends the user's sessions. The role stays. `minirmm-server admin add-user NAME` makes a server admin.
- Thirty wrong passwords in an hour lock the user name, but not for addresses that user logged in from before: guessing can't lock you out where you usually work.
- Five wrong authenticator codes in a minute, or twenty in an hour, lock that step for the user; the server logs a warning, since it means someone has the password. Wrong codes entered while logged in are counted for that session only: logging out and in again helps.

## Tenants

One server can look after the machines of several customers or companies and keep them apart. Each is a **tenant** with its own hosts, devices, groups, policies, approvals, scripts, maintenance times, Proxmox clusters, alerts and reports. With one tenant, nothing about this shows.

**So far, tenants are for your own staff.** Don't give logins to customers yet: the dashboard is still one address for all, and a manager can have the server check addresses inside your network.

**To begin:** under **Settings › Tenants**, a server admin adds the second one, with an authenticator code. Everything there is now stays with the first tenant, "Default", which you can rename. Then:

- **Enroll hosts:** the page asks for which tenant. The enrollment token decides where a host belongs, so use each tenant's own command.
- **Move a host** that is enrolled already: on its page, under **Agent and network**. Its jobs, inventory, alerts, console recordings and audit entries go along. It starts in the new tenant's default group, without approvals. It can't move during a run, or while it has an open job, console or release upgrade. Proxmox nodes stay with their cluster.
- **Give people their roles** under **Settings › Users**, at one tenant or at every one ([Users and roles](#users-and-roles)). Somebody who has a role at one tenant sees nothing of the others.

**On the pages:** who may see several tenants gets a choice at the top of every list, all or one. With all, each entry says whose it is. A page about one host, group or device shows and offers only what belongs to the same tenant. Anything new asks for whom it is. A script or a maintenance time for selected hosts works within one tenant.

**Alerts:** a tenant's alerts go by the server's settings, and the messages begin with its name: "[Acme] Patch failed on web1". Or give it **its own settings** under **Settings › Alerts**: channels, rules, quiet hours and weekly report. They start without channels and rules, and the server's no longer count for its alerts, so nothing is sent twice. Alerts about MiniRMM itself, such as its backup or changed users, always go by the server's. The weekly report is one per tenant.

**Your Proxmox cluster with a customer's VMs on it:** the cluster belongs to one tenant, usually yours. On its settings page, under **Hosts of other tenants**, you open it to others:

- MiniRMM doesn't match such a host by itself, because a host could claim to be somebody else's VM. Its page says which guest it looks like, and a server admin confirms that.
- **With snapshots:** the host's policies may then take snapshots on the cluster before patching. Its backups there (the vzdump fallback) are not possible.
- When a node is down, its guests' alerts wait, across tenants too. The tenant's own people see "its Proxmox node", not its name.

**Deleting a tenant** deletes everything it has, console recordings included. It must have no enrolled hosts left. The audit log keeps its entries for server admins.

**The same for all tenants:** vulnerability data, agent updates, limits for host health, and whether consoles and scripts are on.

## Proxmox snapshots

MiniRMM can snapshot each guest before patching it. Snapshots are off by default and turned on per policy. MiniRMM takes them through the agents on the Proxmox nodes ([how](#snapshots-through-node-agents)) or with an API token. Each cluster and standalone machine has its own setting.

### API token

On any Proxmox node, as root, create a user, a role with only what MiniRMM needs, and a token:

```bash
pveum role add MiniRMM --privs "VM.Audit VM.Snapshot"
pveum user add minirmm@pve --comment "MiniRMM"
pveum aclmod / --users minirmm@pve --roles MiniRMM
pveum user token add minirmm@pve rmm --privsep 0
```

The last command prints the token's secret once. `VM.Audit` lists the guests and reads their configs (UUID, MACs, locks), and `VM.Snapshot` takes and deletes snapshots. MiniRMM calls nothing that needs more. If you add `Sys.Audit`, MiniRMM can also read the cluster's name; without it, the entry is called like the address until you name it.

**Privilege separation.** `--privsep 0` makes the token use its user's rights. A token created in the web UI has "Privilege Separation" ticked by default. Such a token gets only rights granted to both the token and its user, so granting the role to the user alone leaves it with none. Proxmox then shows it no guests and reports no error. Either create the token without privilege separation, or grant the role to the token as well:

```bash
pveum aclmod / --tokens 'minirmm@pve!rmm' --roles MiniRMM
```

Check what the token may do with `pveum user token permissions minirmm@pve rmm --path /vms`. **Test connection** in MiniRMM asks Proxmox the same and names anything missing. If a policy uses the vzdump fallback, also allow backups to that storage (here `pbs`):

```bash
pveum role add MiniRMMBackup --privs "VM.Backup Datastore.AllocateSpace"
pveum aclmod /vms --users minirmm@pve --roles MiniRMMBackup
pveum aclmod /storage/pbs --users minirmm@pve --roles MiniRMMBackup
```

With a privilege-separated token, run the two `aclmod` lines again with `--tokens 'minirmm@pve!rmm'` in place of `--users minirmm@pve`.

Proxmox uses a self-signed certificate. Get its fingerprint on the node the URL points to:

```bash
pvenode cert info
```

Use the fingerprint of the certificate the web interface serves: `pveproxy-ssl.pem` if the node has a custom certificate, otherwise `pve-ssl.pem`. You can also find it in the web UI under the node → System → Certificates.

Under **Settings › Proxmox › Add a cluster with an API token**, enter (for a cluster with node agents, use the settings on its page):
- the URL of any of its nodes (`https://pve1.lan:8006`);
- the token ID (`minirmm@pve!rmm`);
- the secret;
- the fingerprint.

Then press **Connect**. MiniRMM tries the connection before it saves anything. If the fingerprint is wrong, the error shows the one the server presents, so you can compare the two. The secret is stored encrypted with `secret.key`.

MiniRMM remembers which cluster answered. If another one answers at that address later, MiniRMM reads nothing, deletes nothing there, and shows the problem on **Proxmox › Guests** and in the cluster's settings. If it is the same cluster with a new root certificate, enter the token's secret again.

### Mapping hosts to guests

Every 10 minutes, and on **Sync now** on **Proxmox › Guests**, MiniRMM reads the guests of every cluster. It matches each host by SMBIOS UUID (VMs), then by MAC address (containers, and VMs without a match).

A host that matches several guests, or two hosts that match one guest (clones with the same MAC or UUID), is not guessed. It is listed with a note, and you map it by hand on **Proxmox › Guests**. Use **not a Proxmox guest** for hosts that aren't on your Proxmox: they are patched without snapshots.

A mapped guest that migrates to another node is followed automatically.

### What a run does

With **Snapshot each guest before patching it** ticked in a policy, each host's turn in a run starts with a snapshot:
- named `minirmm-YYYYMMDD-HHMM`;
- without RAM state;
- with a description naming the run.

The patch starts once the snapshot task has finished.

- **A guest locked by a backup or migration:** tried again 2 minutes later, as long as the window lasts.
- **No snapshot is possible:** storage without snapshot support (including containers with mount points on such storage), a host that is not mapped, Proxmox not set up, or a failed snapshot. The policy's fallback decides:
  - **skip the host** (the default);
  - **patch it without a snapshot**;
  - **back it up with vzdump first**, to the storage you name.

  A failed snapshot or backup also raises the "Snapshot failed" alert.
- **Retention:**
  - After a successful patch, MiniRMM keeps the newest N of its own snapshots of that guest (default 2).
  - Separately, any MiniRMM snapshot older than the age in the cluster's settings (default 7 days) is deleted, even if that leaves a guest with none.
  - Snapshots not named `minirmm-*` are never touched.
- **Restoring** is done in Proxmox: the host page links to the guest, then Snapshots → Rollback.

## Release upgrades

A host can be moved to the next release of its distribution from the dashboard: Debian one release at a time (11 → 12 → 13), Ubuntu LTS to the next LTS (22.04 → 24.04 → 26.04). Hosts whose next release is out get an **upgrade available** tag on the Hosts page (a release that is still in testing, such as Debian 14 today, gets none: the list of released targets is in `internal/api/release.go` and is updated with MiniRMM); open the host, then **Release upgrade** (`/hosts/<id>/release`).

**What it needs:**
- agent 0.12.0 or later on the host;
- the host is a mapped Proxmox guest and Proxmox is set up (API token or node agents): a snapshot is taken first and **there is no fallback**. A host whose storage cannot snapshot, or that is not a guest, is upgraded by hand;
- not a Proxmox node (their major upgrades follow Proxmox's own checklist), and not the MiniRMM server's own host;
- one release upgrade at a time across the fleet.

**Steps:**
1. **Run precheck.** It refreshes and scans, then simulates the upgrade against the new release's package lists in a temporary apt directory; nothing on the host changes. It reports pass, warn or fail for: fully patched, no held packages, no reboot pending, dpkg healthy, the target released (Debian: the archive calls it `stable`; Ubuntu: `do-release-upgrade -c` offers it, which for LTS happens at the .1 point release), free space (5 GiB on `/`, or twice the download; 300 MiB on `/boot` for VMs), the dry run (download size and the packages it **removes**), and a plan for every apt source.
2. **Review and start** within an hour of the precheck: type the host's name, and tick that you reviewed the removals if there are any. The server takes the snapshot `minirmm-relup-YYYYMMDD-HHMM`; if that fails, nothing else happens.
3. The agent checks everything again. If the plan changed since your precheck (other removals, other sources), it stops with **needs recheck** before changing anything.
4. **Debian:** `/etc/apt` sources are backed up to `/var/lib/minirmm-agent/relup/<job>/etc-apt`, then switched to the new codename (one-line and deb822 files; `-updates`, `-security`, `-backports`). Third-party sources move too if the vendor publishes the new release, are kept if their suite names no release (`stable`), and otherwise are **disabled** with a `# minirmm-release-upgrade:` comment so you can turn them back on later. Then `apt-get update`, `upgrade --without-new-pkgs` and `full-upgrade`, keeping your local config files (`--force-confold`). A failed step gets one `dpkg --configure -a` / `apt-get -f install` and one retry. **Ubuntu:** `do-release-upgrade -f DistUpgradeViewNonInteractive`.
5. The upgrade runs in its own systemd unit, `minirmm-relup-<job>` (`journalctl -u minirmm-relup-<job>` on the host), so an agent restart does not stop it; the job page shows its log live. When it is done the host reboots, and the agent reports the new release, failed systemd units and obsolete packages (listed, not removed).

**Results:** done; done with warnings (failed units, obsolete packages or disabled sources); failed; needs recheck. Alerts: "Release upgrade failed" (urgent) and "Release upgrade finished". While an upgrade runs, patch runs skip the host, other jobs wait, and the host is not reported offline.

**Rolling back** is restoring the snapshot in Proxmox (the page links to the guest). Release-upgrade snapshots have their own retention: kept 7 days after a successful upgrade (Settings → Proxmox), and after a failed one **until you press Clear** on the host's Release upgrade page. The patch snapshot rules never delete them.

**Turning it off on a host:** add `release_upgrades: false` to `/etc/minirmm/agent.yaml` and restart the agent. The server cannot change this.

## Alerts

Changing alert settings, channels or rules needs an authenticator code. The channels that got the alert "Admin account, tunnel, transport or alert settings changed" before the change are told of it, even one that is being deleted.

With several [tenants](#tenants), each can have settings of its own. What follows holds for those too.

Set up under **Settings › Alerts** (`/settings/alerts`), then press **Send test to ntfy** and **Send test email**.

- **ntfy:** server URL (default `https://ntfy.sh`), topic and an optional access token for a self-hosted server. On the public ntfy.sh anyone who knows the topic can read it, so use a long random topic or your own server. Messages carry an **Open** button that links to the host, job or run.
- **Email:** SMTP host, port, STARTTLS (587) or TLS (465), username, password, From and To. "None" (no TLS) is accepted only for a relay on the server itself (localhost).
- The ntfy token and SMTP password are stored encrypted with `secret.key`.
- **What goes where:** one row per alert type with an ntfy and an email box. An alert with no channel ticked is still kept on the **Alerts** page.
- **Quiet hours:** alerts that are not urgent are held and sent when quiet hours end. Urgent ones (failed patch, run stopped at its threshold, failed agent update, failed release upgrade) always go out at once.
- **Grouping:** the first alert goes out at once. Repeats of the same alert for the same host within the window (default 60 minutes) are sent as one message with a count when the window ends.
- **Many at once:** when more than 10 alerts of one kind are due on a channel at the same time, say because a site is down, they come as one message. After 10 separate messages of one kind, the rest is collected and comes as one message at the end of the hour, those of high priority every 5 minutes. Urgent alerts and JSON webhooks don't wait. The **Alerts** page shows every one.
- **Fewer alerts:** those about a host's or device's state can wait during [maintenance](#maintenance-times), or while [something in front of it](#one-alert-instead-of-many) is down.
- **Offline:** a host is reported offline after 3 missed check-ins and again when it is back. Nothing is sent while it has an open reboot, agent-update or release-upgrade job, or during the first 3 check-in intervals after the server starts. If it comes back before a held offline alert was sent, neither message goes out.
- **Weekly report:** by email, on the day and hour you pick (default Monday 08:00).
- The **Dashboard URL** sets the links in messages, if the default (the first DNS name or IP and the admin port) is not what you open in a browser.
- **MiniRMM's own backup:** an alert when one fails, or when none has worked for the usual time plus 6 hours, and an all-clear. Set how often it runs under **Settings › Alerts** (default: every day; 0 turns the check off). It needs a backup key in `server.yaml` ([Backups](#backups)). If the server itself is gone, it can't tell you.
- **Not sent anywhere:** the settings page lists the alert types that no rule sends to a channel. Rules with chosen types don't pick up new ones by themselves.
- Alert history is kept for 90 days ([how long everything is kept](#what-is-kept-and-how-long)).

### Maintenance times

While you work on something, its alerts can wait: **Maintenance** on the page of a host or device starts a time without them, for 1 to 24 hours. Under **Alerts › Maintenance** you can plan one, once or every week, for everything or for chosen groups, hosts and devices. **End now** ends it early.

- **What waits:** offline, host health, device down, limits, restarts and UPS. What is still wrong when the time is over is reported then; what was solved meanwhile isn't.
- **What always comes:** consoles, scripts, changes of admins and settings, certificates, failed patches and updates, vulnerabilities, and MiniRMM's own backup. So nobody can hide what they do on a host with a maintenance time.
- It also covers what is behind the chosen things (next section): the guests of a Proxmox node, for example.
- It only holds back alerts. Checks go on, and patch runs aren't affected.

### One alert instead of many

When a switch goes down, you want one alert for the switch, not one for each host behind it. Say so on the switch's page: **Edit › What is behind it**, either everything or chosen groups, hosts and devices. Proxmox guests are behind their node by themselves.

- The alert about the switch names what is behind it. The others wait, and **Alerts › Maintenance** shows why.
- If it isn't clear yet whether the switch is down, MiniRMM checks it at once, and the other alerts wait for that, 5 minutes at most.
- Once the switch is back, the rest has 10 minutes to come back too. What is still missing then is reported.
- What still answered several minutes after the switch went silent doesn't depend on it, and gets its own alert. So a dead management port hides nothing.
- An alert only waits if everyone who would get it also gets the one about the switch.
- With several tenants, "everything" is everything of the same tenant.
- Only one device can have everything behind it: your router, for example.

## Monitoring devices (ping and SNMP)

The **Devices** page watches things that can't run an agent: switches, routers, access points, UPS units, NAS boxes, printers and anything else that answers ping or SNMP. The server does the checks itself, so it must be able to reach the device: allow ping (ICMP) and UDP port 161 from the server. MiniRMM only reads from devices and never sends an SNMP SET.

**Allow pings on the server.** Linux decides which users may send pings, and unprivileged containers start with none. `install-server.sh` sets it when needed. To do it by hand, as root:

```bash
echo "net.ipv4.ping_group_range = 0 65534" > /etc/sysctl.d/60-minirmm-ping.conf && sysctl -p /etc/sysctl.d/60-minirmm-ping.conf
```

Until then, devices checked only by ping show **unknown** with the reason, and no alert goes out.

**Add a device:** **Devices › Add device**. Saving runs a check at once and says what answered.
- **Kind** decides what SNMP reads:
  - **Network:** every port's state, speed, traffic and errors.
  - **UPS:** mains or battery, charge, time left and load, from the standard UPS tables or APC's and CyberPower's own.
  - **NAS or server:** CPU, memory, disks and ports, from the standard host tables (and net-snmp's).
  - **Printer:** toner, ink, waste containers, paper and page count.
  - **Something else:** ports, plus your own OIDs. Every kind can have up to 20 of those, with a unit, a factor and a limit.
- **SNMP version:** use version 3 with authentication and encryption where the device has it. Version 2c sends its community unencrypted: make it read-only, and let the device accept only the server's address. Communities and passwords are stored encrypted with `secret.key` and never shown again.
- **Ports:** after the first check, tick the ports that should always be up on the device's page. Only those raise an alert, and only their traffic is kept for graphs.

**What is behind it:** if other things can only be reached through the device, tick them there. Then you get one alert when it goes down, not one for each of them ([One alert instead of many](#one-alert-instead-of-many)).

**When a device counts as down:** when neither ping nor SNMP answers for 3 checks in a row (changeable). If ping answers but SNMP doesn't, that is a problem, not an outage.

**Alerts** (routed in **Settings › Alerts**, like all others):

| Alert | Priority | When |
|---|---|---|
| Device down (and back up) | high | see above |
| UPS on battery or battery low (and over) | urgent, so also in quiet hours | at once |
| Device limit crossed, port down or SNMP silent (and resolved) | high | after two checks in a row |
| Device restarted | default | its uptime went back |

If your alert rules were saved before 0.14, add these types to a rule: a rule with chosen types doesn't pick up new ones. The Devices page warns while no rule sends **Device down**.

**History:** graphs for 24 hours, 7 days and 30 days, from averages and peaks per 15 minutes for the last day and per 2 hours before that.


**If SNMP doesn't answer but ping does,** the device's page says why:

- *Nothing is listening on the SNMP port:* SNMP is off in the device. With UniFi, SNMP is set in the UniFi Network application for all devices at once and then sent to each: check that it is saved there, that the device shows as up to date and not "Getting ready" or "Pending", and restart the switch if need be.
- *No answer to SNMP:* the community or user is wrong, or a firewall or the device itself doesn't allow this server's address (UDP port 161).

**Websites and certificates:** **Devices › Add website** opens an address from the server and checks the status, optionally a text on the page, and the certificate: an alert some days before it expires (21 by default), when it has, and when browsers wouldn't accept it. `tls://mail.example.com:993` checks only a certificate, of any service that starts with TLS. Tick the box for your own certificate authority if it isn't a public one.

## Known vulnerabilities

**Hosts › Vulnerabilities** shows which hosts have packages with known vulnerabilities (CVEs), and what fixes them. Turn it on there. It needs agents 0.19 or later, which say what each package was built from.

- **Where the lists come from:** `security-tracker.debian.org`, `security-metadata.canonical.com` (Ubuntu) and `www.cisa.gov` (vulnerabilities known to be used in attacks). The server fetches whole files once a day, only those that changed, and compares them itself. Nothing about your hosts leaves it. If the server's internet access is filtered, allow these three over HTTPS.
- **Covered:** Debian 11 to 13 and Ubuntu 22.04, 24.04 and 26.04, everything installed with the package manager. A fix the distribution backported counts as fixed.
- **Not covered:** Windows (see its pending security updates), other distributions, Proxmox's own packages and kernel, and software installed another way (containers, language packages, downloads).
- **What to do:** *update the host* means a fixed package exists; *restart the host* means the fixed kernel is installed but not running; *needs Ubuntu Pro* means the fix is only in Ubuntu's paid (free for few machines) repositories; *no fix yet* is normal for many minor ones, and nothing you can patch.
- **Severity** is Ubuntu's rating where it has one, for Debian hosts too, since Debian doesn't publish any. Those Debian calls unimportant and Ubuntu negligible are left out.
- **Alert:** "Vulnerability known to be exploited found on a host", once per CVE.
- Fixed ones disappear when the host's next inventory comes, right after patching. The rest is compared again within the hour.

## Containers

Hosts with Docker (agents 0.20 and later) list their containers under **Hosts › Containers** and on a tab of the host's page. The agent reads the list from Docker's local socket and changes nothing. Root's Podman works too; containers of other accounts (rootless) aren't seen.

**Newer images.** Turn on **Check once a day** on that page. The server asks the registries which image each tag points to now and compares it with what runs.

- **What registries learn:** the server's address and the image names, as when Docker pulls. No image is downloaded.
- **Which are asked:** Docker Hub, GitHub, LinuxServer, Quay, Google, Kubernetes, Microsoft, Amazon's public one, GitLab and Codeberg, and those you add. Others are not, because image names come from the hosts and shouldn't make the server connect anywhere. Private images, which need a login, can't be checked. At most 300 lookups a day are made for one host.
- **Tags:** a container is compared with the tag it was started with. One on `postgres:16.2` isn't told of 16.4; one on `postgres:16` is.
- The **weekly report** has the number of containers with a newer image. There is no separate alert.

**Updating.** A Docker Compose project has an **Update** button, which needs an authenticator code. On the host, as root, it does what `docker compose pull` and `docker compose up -d` do, for the services that are running:

- Services you stopped stay stopped, unless one that runs depends on them.
- If an image can't be pulled, or Compose would leave a variable blank, nothing is changed. Put variables in the project's `.env` file.
- Changes made to the Compose files since the last start are applied too.
- Afterwards it watches the containers for 45 seconds; one that isn't running or keeps restarting fails the job.
- Old images stay on the host, so you can go back. `docker image prune` removes them.
- **Not possible** for containers started without Compose, for projects whose files aren't on the host (Portainer keeps its own), and when any account may write to the Compose files, their folders, `.env`, or files named by `include`, `extends` or `env_file` (paths with variables aren't checked). A file that belongs to another account is allowed: that account can then decide what root starts, so keep it as trusted as root.

There is no snapshot before it: back up an app's data first when a new version may change it. To refuse updates on a host, set `container_updates: false` in its `agent.yaml` and restart the agent.

## Remote console

A terminal on a host, in the browser: a root shell on Linux, PowerShell as SYSTEM on Windows. It works over the LAN and the Cloudflare tunnel, without SSH or an open port on the host.

**Know what you turn on.** On hosts that allow it, whoever controls the MiniRMM server gets full control of the host. On a Proxmox node, that includes every guest on it.

Agents need 0.15.0-alpha.2 or later. In **Settings › Remote console**:

1. Tick **Allow remote consoles**.
2. Tick **Allow on all hosts** for every host, Proxmox nodes and later additions included. Hosts follow within a minute, or once their agent is updated. Leave it unticked to choose hosts one by one, as below.
3. Enter an authenticator code and save.

**One host at a time.** A host's own config comes before the server's setting. On the host:

| Command | Effect |
|---|---|
| `minirmm-agent console on` | Allowed here, even without "all hosts" |
| `minirmm-agent console off` | Refused here, whatever the server says |
| `minirmm-agent console auto` | Follow the server (the default) |
| `minirmm-agent console status` | Show which |

**If the MiniRMM server runs on one of your Proxmox nodes,** root on that node, or on another node of its cluster, can get into the server's container or VM. The dashboard refuses consoles and scripts on the server's own machine, but not on its node. To close that way in, run `minirmm-agent console off` and `minirmm-agent scripts off` on those nodes.

**For a host nobody should reach this way, use `console off`.** A hacked server could tick "all hosts" by itself; it can't override `off`.

Run them as root, or in an elevated PowerShell on Windows as `& "$env:ProgramFiles\MiniRMM\minirmm-agent.exe" console on`. With `on` or `auto`, `--user NAME` picks another Linux account than root. Then restart the agent: `systemctl restart minirmm-agent`, `rc-service minirmm-agent restart` on Alpine, `Restart-Service minirmm-agent` on Windows.

Then open the host's page, type a fresh authenticator code and click **Open console**. A code works once, so right after logging in, wait for the next one.

**Safeguards.** The code for each session is always needed. The others are on by default and can be changed in the settings: recording (90 days, 20 MiB each), an alert for every console, an end after 15 minutes without input, and after 4 hours in any case. Add **Remote console opened** and **Remote console settings changed** to an alert rule: rules with chosen types don't pick up new ones.

**Recordings** hold what the terminal showed, not what was typed, so a password typed at a hidden prompt isn't in them. A secret you print, with `cat` for example, is. They can be played or downloaded under **Settings › Remote console** (past sessions), and are part of the encrypted backups, which grow with them.

**Good to know**
- Windows needs Windows 10 1809, Server 2019 or later.
- A session ends when you close the page, log out, or the agent or server restarts. To keep long work going, use `tmux` or `screen`.
- An agent update waits while a console is open on that host.
- **Going back to an agent older than 0.15:** remove `remote_console` from the host's `agent.yaml` first. Older agents refuse settings they don't know and won't start.

## Host health

Agents 0.16 and later report every disk, the number of CPUs, failed services and, on physical Linux machines with `smartctl` (package `smartmontools`; Proxmox VE has it), disk health every 6 hours. Older agents are checked for their main disk and memory only.

In **Settings › Host health** set the limits (defaults: disks 90% full, memory 95% and load 2.0 per CPU for 15 minutes, failed services after 5 minutes, failing disks at once). Load is not checked in containers, which see their host's load, or on Windows. Add **Host limit crossed** to an alert rule; the all-clear comes with it. The host page's **Health** tab has the graphs (30 days). To ignore a failed service on one host, list it on that host's **Agent and network** tab.

**Windows** (agents 0.22 and later): the **Health** tab also shows Microsoft Defender, other antivirus programs and the encryption of the drives. It is read about once an hour, every 10 minutes while something is wrong. Recovery keys are never read. There is an alert when

- no antivirus program has been on for 15 minutes, or Defender doesn't check files as they are used;
- the virus definitions are more than a week old;
- Defender found something it couldn't remove;
- BitLocker has been suspended for a day: the drive is encrypted, but its key is open to anyone who has the disk;
- the antivirus couldn't be checked for a day;
- the Windows drive isn't encrypted. This one is off at first.

Windows Server doesn't know which other antivirus programs are installed. If you use one there and have turned Defender off, MiniRMM reports that no antivirus is on: add `antivirus` to what that host ignores (**Agent and network** tab). `bitlocker` works the same way.

**Clock:** the host's page and the list of hosts say when a host's clock is off by more than 30 seconds, compared with the server's. MiniRMM shows the times of its scans and jobs by the server's clock. If the host shows the right time and is still off by whole hours, its time zone is wrong: agents report the time in UTC. A Windows VM whose zone was never set runs on Pacific time, for example. Set the zone first and the time after that; on Windows both are under **Settings › Time & language › Date & time** (**Sync now**).

## Inventory

Agents 0.16 and later send their hardware (maker, model, serial, BIOS, CPU, memory, disks) and installed software once a day; **Refresh** on a host's **Inventory** tab asks for it now. **Inventory** in the menu searches all hosts by software name, version, publisher, serial, model or CPU. In virtual machines the maker, model and serial are the virtual machine's; containers report none.

## Saved scripts

Scripts are written once under **Scripts** and run on many hosts: shell (`/bin/sh`) as root on Linux, Windows PowerShell as SYSTEM on Windows, with a timeout of at most an hour. Each run needs an authenticator code, is in the audit log, and gives each host a job with its output.

**Who may run them** works like the console. In **Settings › Scripts** turn on **Allow saved scripts to run**, and **Allow on all hosts** for every host, or leave that off and allow hosts one by one. On a host, as root (elevated PowerShell on Windows), then restart the agent:

```bash
minirmm-agent scripts on
```

`scripts off` refuses scripts there whatever the server says, `scripts auto` follows the server again, and `scripts status` shows the setting. Changes to the settings need a code and raise an alert. Add **Script run started** and **Script settings changed** to an alert rule.

To run one: open the script, tick the hosts (those that can't run it say why), enter a code and press **Run**; or select hosts on the Hosts page and choose **Run script…**. Exit code 0 counts as done, anything else as failed.

## Upgrading agents

Agents from 0.6.0 on update themselves through signed releases, started by you from the dashboard. Agents from before 0.6.0 (their version is a git hash or `dev`) cannot: re-run the install one-liner on each of them **once**, with a fresh token. It re-enrolls under the same agent ID and restarts the service. The **Updates › Agent updates** page lists them as "predates self-update". A job an agent cannot run finishes as `unsupported`, and its page says the agent needs updating.

### The release key

Releases are signed with an ed25519 key. The public half is built into every agent and the server (`deploy/release.pub`). The private half stays on your build machine, never on the MiniRMM server. Agents refuse any update not signed with it. Create your own once, before building the agents you install:

```bash
go run ./cmd/minirmm-release keygen -key ~/minirmm-release.key -pub deploy/release.pub
```

Back the private key up. Without it, and without a second trusted key (below), you cannot sign updates, and every agent would need the install one-liner again with a build carrying a new key. `release_pubkey` in `server.yaml` overrides the server's built-in key, which is only needed if you build the server without it.

**Several trusted keys (0.17 and later).** Agents, the server and both installers can trust more than one key. A release signed by any of them is accepted. Use this for a backup key kept offline, or to move to a new key without reinstalling:

```bash
make dist RELEASE_PUB="deploy/release.pub deploy/backup.pub" RELEASE_KEY=~/minirmm-release.key
```

- `RELEASE_PUB` names one or more key files; each may hold several keys, one per line. At most 8 keys.
- `release_pubkey` in `server.yaml` takes one key, several separated by commas, or a YAML list.
- `minirmm-release verify -pub FILE` accepts a file with several keys.

**Agents learn a new key only through an update signed by a key they already trust.** To move to a new key:
1. Release a build that trusts both keys, signed with the old key.
2. Once every agent runs it, sign later releases with the new key.

Agents before 0.17 trust exactly one key; they take the first step like any other update.

### Releasing an update

1. Bump `VERSION` (semver: agents only move to a higher version).
2. Build and sign: `make dist RELEASE_KEY=~/minirmm-release.key`. This writes `minirmm-agent-linux-*.manifest.json` and `.sig` next to each agent. The manifest holds the version, platform, protocol, SHA-256 and size; the signature covers it.
3. Import the release, either way:
   - on the server: `sudo -u minirmm minirmm-server release import /path/to/dist`;
   - in the dashboard: **Updates › Agent updates › Import a release**, with the binary, manifest and signature for each platform.

   The server checks the signature before storing anything.
4. Also copy the new agents, `install.sh` and `SHA256SUMS` into the server's `dl/` folder (under `data_dir`), so new installs get the new version.
   The three newest versions of each platform are kept. Older ones are deleted once a day, unless a rollout or an open job still needs them.
5. Start the update:
   - **Start rollout** on Agent updates (recommended; see below);
   - **Update agent** on a host's page, under **Agent and network**;
   - select hosts on **Hosts** and pick "Update agent";
   - or **Update N outdated agents** on Agent updates (everything at once, no canary).

   Hosts in a running patch run are skipped until it ends, and runs don't start patching a host while its agent updates.

### Rollouts and the update policy

**Updates › Agent updates › Update policy** sets how a rollout runs:

| Setting | Default | Meaning |
| --- | --- | --- |
| Trigger | manual | **automatic** starts a rollout in the window whenever an agent is behind the newest release |
| Days, start time, time zone | Sunday 02:00 | the window for automatic rollouts (2 hours) |
| Canary group | none | the group updated first; with none, the first batch is the canary |
| Soak | 24 hours | automatic rollouts wait this long after the canary; manual ones wait for **Continue** on the run page |
| Batch size | 5 | how many agents update at once |
| Failure threshold | 2 | failures or rollbacks that stop the rollout |

A rollout (shown under **Updates › Patch runs**):
1. Updates the canary. A canary that fails or rolls back stops the rollout.
2. Soaks. If every canary is offline, the rollout waits for **Continue** instead, and an alert says so.
3. Updates the other guests in batches. A slot frees when an agent checks in on the new version. A rollback counts as a failure.
4. Updates the Proxmox node agents last, one at a time, never during a rolling node update or a busy guest patch run.

A rollout keeps to the version it started with. A release imported meanwhile waits for the next rollout.

Offline agents get their update when they come back, for up to 7 days. Then the rollout closes and skips them. **Stop** on the run page ends a rollout: agents already updating finish, and the rest are skipped. You get an alert when a rollout finishes or stops.

The MiniRMM server's own agent (recognised like the server's guest in a rolling node update) is never part of a rollout: update it from its host page when you choose.

### Fetching releases from GitHub

Off by default. Under **Updates › Agent updates › Fetch releases from GitHub**, tick **Check daily** and name the repository (`owner/name`). Once a day the server reads its five latest releases (no drafts or prereleases) and imports agent builds it doesn't have yet. The assets must be named as `make dist` writes them: `minirmm-agent-linux-amd64` with `.manifest.json` and `.sig`. Every build goes through the same signature check as an upload, so nothing that your release key didn't sign is stored. **Check now** checks at once. Importing never updates an agent: start a rollout, or set the policy to automatic.

### Protocol versions

Agents and server speak a numbered protocol. A server serves its own protocol and the one before it in full.
- **Older agents** still check in. They are marked **update required** on Hosts and on their host page, and you get one alert per agent. They receive only agent updates; any other job waits until they are updated.
- **Newer agents** than the server are refused, and log "upgrade the server first".

So upgrade the server first, then the agents. The update path itself (the update job, the download, the signature headers) never changes incompatibly, so every released agent can always be updated.

### What happens on the host

1. The agent downloads the binary, checks the signature against its built-in key, and checks the platform, the version (higher than its own) and the SHA-256. It then runs `minirmm-agent.new version` to see that it starts at all.
2. It keeps the running binary as `minirmm-agent.prev` next to it and puts the new one in place.
3. It starts an **update guard** from the *previous* binary, outside the service (a transient systemd unit, or a detached process under OpenRC). The guard restarts the service.
4. The new agent confirms after its first successful check-in, and the job finishes `done` ("updated from X to Y").
5. If it hasn't confirmed within 5 minutes, the guard puts the previous binary back and restarts the service. The job finishes `failed` with `rolled-back: …`.

`journalctl -u 'minirmm-agent-update-guard-*'` shows the guard on systemd hosts.

**Withdraw** on Agent updates stops a release from being offered; agents already on it stay on it. Releases can't be replaced: fix a bad one by releasing a higher version.

## What is kept, and how long

Once a day the server deletes old history:

| What | Kept | Setting in `server.yaml` |
|---|---|---|
| Finished jobs with their output, patch runs, script runs, release upgrades, used approvals | 90 days | `history_days` (at least 7) |
| Audit log | 365 days | `audit_days` (at least 30; 0 keeps it for good) |
| Alerts | 90 days | |
| Recordings of consoles | 90 days | Settings › Remote console |
| Graphs of hosts and devices | 30 days | |
| Agent releases | the newest 3 versions per platform | |
| Backups | the newest 14 | `backup_keep` |

Every host keeps its last 10 jobs, however old they are, and every group its last run. Nothing that is still running or waiting is deleted. A change in `server.yaml` applies once the server is restarted (`systemctl restart minirmm-server`).

## Backups

`minirmm-server backup` writes one encrypted backup with:
- a consistent copy of the database (`VACUUM INTO`, safe while the server runs);
- `pki/` (including the CA keys);
- `secret.key`.

When a backup fails or doesn't run, there is an [alert](#alerts).

The backup is a `.tar.gz` encrypted with [age](https://age-encryption.org) to a public key whose secret half is **not** on the server. A stolen backup, or a stolen copy of the server, can't be read without it.

1. **Off the server** (your workstation or password manager machine), create the key pair. Use either:
   ```bash
   minirmm-server backup keygen > minirmm-backup.key
   ```
   or `age-keygen -o minirmm-backup.key`. Keep this file safe and off the server. Without it, backups can't be restored.
2. Put its public key (the `# public key: age1…` line) in `/etc/minirmm/server.yaml`:
   ```yaml
   backup_recipient: age1...
   #backup_dir: /var/lib/minirmm/backups   # default
   #backup_keep: 14                        # default
   ```
3. Turn on the nightly timer (03:30, installed by `deploy/install-server.sh`) and run one now:
   ```bash
   systemctl enable --now minirmm-backup.timer
   systemctl start minirmm-backup.service && journalctl -u minirmm-backup -n 5
   ```
4. Copy the backups off the server regularly, for example with `rsync` from your backup host. Proxmox backups of the whole LXC also contain these files, unencrypted inside the container: protect them the same way.

**Restore** on a new server LXC (install the same or a newer MiniRMM version first, but don't start it):
```bash
minirmm-server backup decrypt -identity minirmm-backup.key -o restore.tar.gz minirmm-backup-YYYYMMDD-HHMMSS.tar.gz.age
# or: age -d -i minirmm-backup.key -o restore.tar.gz minirmm-backup-....tar.gz.age
tar xzf restore.tar.gz -C /var/lib/minirmm
chown -R minirmm:minirmm /var/lib/minirmm
systemctl start minirmm-server
```
Restore `/etc/minirmm/server.yaml` from your own copy: it isn't in the backup. Agents reconnect by themselves, because the CA and keys are the same. Use the same IP or DNS name, which the server certificate and agents expect.

**Going back to an older version** needs the backup from right before the upgrade, because the new version has converted the database. Do it in this order, or the newer version converts the restored database again:
1. Run the older release's `install-server.sh` with `--force`. It may end with "the server did not answer", since the older version can't use the converted database.
2. Stop the server and move `minirmm.db`, `minirmm.db-wal` and `minirmm.db-shm` out of `/var/lib/minirmm`.
3. Restore that backup as above. What happened since then is lost.

## Re-enrolling and removing

- **Re-enroll** (for example after a certificate expired): run the one-liner again with a new token. The agent keeps its ID and history if it still has its identity (`/var/lib/minirmm-agent/identity.json`) and was not revoked: it proves who it is with its old agent token. An enrollment token alone never takes over an existing agent ID. Agents built before milestone 10 do not send that proof, so re-running the one-liner on them gives a new agent ID; revoke the old entry.
- **Remove an agent:**
  1. Revoke it on its host page.
  2. On the host, run `systemctl disable --now minirmm-agent` (or `rc-service minirmm-agent stop; rc-update del minirmm-agent` on Alpine).
  3. Delete `/usr/local/bin/minirmm-agent`, `/etc/minirmm/agent.yaml` and `/var/lib/minirmm-agent/`.
