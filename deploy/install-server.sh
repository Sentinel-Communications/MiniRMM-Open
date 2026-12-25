#!/bin/sh
# Install or upgrade the MiniRMM server.
#
# From a release, on Debian 12/13 or Ubuntu 24.04/26.04 (amd64 or arm64):
#
#   curl -fsSLO https://github.com/Sentinel-Communications/MiniRMM-Open/releases/latest/download/install-server.sh
#   less install-server.sh          # read it first
#   sudo sh install-server.sh
#
# or in one line: curl -fsSL <same URL> | sudo sh
#
# It downloads the release, checks SHA256SUMS against the release keys built
# into this script (GitHub alone is not trusted), asks once for the server's
# name and addresses, writes /etc/minirmm/server.yaml, installs the systemd
# units, starts the server and prints the setup link for the first admin.
#
# Run it again to upgrade: it shows both versions, takes a backup, replaces
# the binary, restarts, checks the server answers, and refreshes the agent
# downloads. The config is never touched on an upgrade.
#
# From a build of the repository: make dist && sudo sh deploy/install-server.sh --dist dist
#
# Options:
#   --version X.Y.Z        install this release (default: the latest)
#   --dist DIR             use a local build (make dist) instead of downloading
#   --base-url URL         download from here instead of GitHub (a mirror)
#   --yes                  don't ask: take the defaults and go
#   --dns NAME[,NAME]      DNS names for the server certificate
#   --ip IP[,IP]           IP addresses for the server certificate (default: this machine's)
#   --admin-port N         dashboard port (default 8443)
#   --agent-port N         agent port (default 8444)
#   --backup-recipient KEY age public key for encrypted nightly backups
#   --no-backup            upgrade without a backup when none is configured
#   --no-start             install but don't start (first install only)
#   --force                allow another OS, reinstall the same version, or
#                          go back to an older one
#   --from-dashboard       (used by minirmm-upgrade.service) upgrade to the
#                          version an admin chose in the dashboard
set -eu

# The trusted release keys (base64 ed25519, comma-separated). Filled in by
# `make dist`; empty in a development copy, which only installs a local build.
RELEASE_PUB=""
REPO_URL="https://github.com/Sentinel-Communications/MiniRMM-Open"

# MINIRMM_INSTALL_ROOT is for the tests: every path goes under it, and
# nothing is done to the system (no users, services or sysctl).
R="${MINIRMM_INSTALL_ROOT:-}"
CONF="$R/etc/minirmm/server.yaml"
BIN="$R/usr/local/bin/minirmm-server"
DATA="$R/var/lib/minirmm"
UNITS="$R/etc/systemd/system"
# Upgrades from the dashboard: the root-owned copy of this script that
# minirmm-upgrade.service runs, the request the server writes, and the
# status only root writes (the server reads it).
HELPER="$R/usr/local/lib/minirmm/install-server.sh"
REQUEST="$DATA/upgrade-request"
STATUS_DIR="$R/var/lib/minirmm-upgrade"

VERSION="" DIST="${DIST:-}" BASE_URL="" YES="" DNS="" IPS="" ADMIN_PORT=8443 AGENT_PORT=8444
RECIPIENT="" NO_BACKUP="" NO_START="" FORCE="" DASH="" DONE=""

say() { printf '%s\n' "$*"; }
die() {
	printf 'install-server.sh: %s\n' "$*" >&2
	if [ -n "$DASH" ] && [ -z "$DONE" ]; then
		DONE=1
		status failed "$*"
	fi
	exit 1
}
# status STATE MESSAGE: what the dashboard shows of an upgrade it asked for.
status() {
	[ -d "$STATUS_DIR" ] || return 0
	printf 'state=%s\nversion=%s\ntime=%s\nmessage=%s\n' "$1" "$VERSION" "$(date +%s)" "$(printf '%s' "$2" | tr '\n' ' ')" >"$STATUS_DIR/status.new" &&
		mv -f "$STATUS_DIR/status.new" "$STATUS_DIR/status"
}
usage() {
	sed -n '2,/^set -eu/p' "$0" 2>/dev/null | sed '$d; s/^# \{0,1\}//' >&2 || true
	exit 2
}

while [ $# -gt 0 ]; do
	case "$1" in
	--version) VERSION="${2:-}"; shift ;;
	--dist) DIST="${2:-}"; shift ;;
	--base-url) BASE_URL="${2:-}"; shift ;;
	--yes | -y) YES=1 ;;
	--dns) DNS="${2:-}"; shift ;;
	--ip) IPS="${2:-}"; shift ;;
	--admin-port) ADMIN_PORT="${2:-}"; shift ;;
	--agent-port) AGENT_PORT="${2:-}"; shift ;;
	--backup-recipient) RECIPIENT="${2:-}"; shift ;;
	--no-backup) NO_BACKUP=1 ;;
	--no-start) NO_START=1 ;;
	--force) FORCE=1 ;;
	--from-dashboard) DASH=1 ;;
	-h | --help) usage ;;
	*) die "unknown option $1 (--help lists them)" ;;
	esac
	shift
done

# --- an upgrade asked for in the dashboard ---

# The request is written by the server's (unprivileged) user, so it is read
# as untrusted: a plain file, a version number and nothing else, newer than
# the installed server. The release itself is checked like any other.
if [ -n "$DASH" ]; then
	[ -n "$R" ] || [ "$(id -u)" -eq 0 ] || die "run this as root"
	if [ -L "$REQUEST" ]; then
		rm -f "$REQUEST"
		die "the upgrade request is not a plain file; ignored"
	fi
	[ -f "$REQUEST" ] || exit 0
	VERSION=$(head -c 64 "$REQUEST" | tr -d ' \r\n')
	rm -f "$REQUEST"
	printf '%s' "$VERSION" | grep -Eq '^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$' || {
		VERSION=""
		die "the upgrade request is not a version number"
	}
	YES=1 NO_BACKUP="" NO_START="" FORCE=""
	trap '[ -n "$DONE" ] || status failed "the upgrade stopped before it finished: see journalctl -u minirmm-upgrade"' EXIT
	status running "upgrading to $VERSION"
	[ -f "$CONF" ] && [ -x "$BIN" ] || die "no MiniRMM server is installed here"
	CUR=$("$BIN" version 2>/dev/null | sed 's/^minirmm-server //')
	[ "$CUR" != "$VERSION" ] && [ "$(printf '%s\n%s\n' "$CUR" "$VERSION" | sort -V | tail -n 1)" = "$VERSION" ] ||
		die "$VERSION is not newer than the installed $CUR"
fi

# --- checks ---

[ -n "$R" ] || [ "$(id -u)" -eq 0 ] || die "run this as root (sudo sh install-server.sh)"
[ -n "$R" ] || [ -d /run/systemd/system ] || die "systemd is required"
case "$VERSION" in "" | [0-9]*.[0-9]*.[0-9]*) ;; *) die "--version takes a version like 0.17.0" ;; esac
case "$ADMIN_PORT$AGENT_PORT" in *[!0-9]*) die "ports are numbers" ;; esac
[ "$ADMIN_PORT" != "$AGENT_PORT" ] || die "the dashboard and agent ports must differ"
case "$RECIPIENT" in "" | age1*) ;; *) die "--backup-recipient takes an age public key (age1...)" ;; esac
case "$DNS$IPS" in *[!A-Za-z0-9.,:-]*) die "--dns and --ip take names and addresses separated by commas" ;; esac

case "$(uname -m)" in
x86_64 | amd64) ARCH=amd64 ;;
aarch64 | arm64) ARCH=arm64 ;;
*) die "this machine is $(uname -m); the server is built for amd64 and arm64" ;;
esac

OS=unknown
if [ -r /etc/os-release ]; then
	OS=$(. /etc/os-release && printf '%s %s' "$ID" "$VERSION_ID")
fi
case "$OS" in
"debian 12" | "debian 13" | "ubuntu 24.04" | "ubuntu 26.04") ;;
*) [ -n "$FORCE" ] || die "this is $OS; supported: Debian 12 or 13, Ubuntu 24.04 or 26.04 (--force to try anyway)" ;;
esac

need() { command -v "$1" >/dev/null 2>&1; }
missing=""
for t in sha256sum base64; do need "$t" || missing="$missing $t"; done
[ -n "$DIST" ] || need curl || missing="$missing curl"
[ -z "$RELEASE_PUB" ] || need openssl || missing="$missing openssl"
if [ -n "$missing" ]; then
	if [ -z "$R" ] && need apt-get; then
		say "Installing what this needs:$missing"
		pkgs=$(printf '%s' "$missing" | sed 's/sha256sum\|base64/coreutils/g')
		DEBIAN_FRONTEND=noninteractive apt-get install -y -q $pkgs ca-certificates >/dev/null || die "could not install$missing"
	else
		die "missing:$missing"
	fi
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"; [ -z "$DASH" ] || [ -n "$DONE" ] || status failed "the upgrade stopped before it finished: see journalctl -u minirmm-upgrade"' EXIT
trap 'exit 1' INT TERM

# ask QUESTION DEFAULT: the answer, or the default with --yes or no terminal.
ask() {
	if [ -n "$YES" ] || ! { : </dev/tty; } 2>/dev/null; then
		printf '%s' "$2"
		return
	fi
	printf '%s [%s]: ' "$1" "$2" >/dev/tty
	read -r a </dev/tty || a=""
	printf '%s' "${a:-$2}"
}

confirm() {
	[ -n "$YES" ] && return 0
	{ : </dev/tty; } 2>/dev/null || die "$1? Pass --yes to go ahead without a terminal"
	printf '%s [y/N]: ' "$1" >/dev/tty
	read -r a </dev/tty || a=""
	case "$a" in y | Y | yes | Yes) return 0 ;; esac
	die "stopped; nothing was changed"
}

# sys runs a command that changes the system; the tests only list them.
sys() {
	if [ -n "$R" ]; then
		say "[test] $*" >>"$R/commands.log"
		return 0
	fi
	"$@"
}

# in_data COMMAND...: change something in $DATA as its owner. The server's
# account can put a symlink anywhere in there: root must not follow one
# (its chown or copy would land wherever the link points).
in_data() {
	if [ -n "$R" ] && [ -z "${MINIRMM_INSTALL_USER:-}" ]; then
		"$@"
	else
		(cd / && runuser -u "${MINIRMM_INSTALL_USER:-minirmm}" -- "$@")
	fi
}

# put SRC DST: copy a file into $DATA, owned by minirmm, readable by all.
# The source comes on stdin: only root can read the download folder.
put() {
	in_data sh -c 'umask 022 && rm -f "$1.new" && cat >"$1.new" && mv -f "$1.new" "$1"' put "$2" <"$1" ||
		die "could not write $2"
}

# --- the release files ---

SERVER="minirmm-server-linux-$ARCH"

# fetch FILE...: download them from the release.
fetch() {
	for f in "$@"; do
		curl -fsSL --proto '=https,file' --retry 3 -o "$SRC/$f" "$BASE_URL/$f" || die "could not download $f"
	done
}

if [ -n "$DIST" ]; then
	[ -f "$DIST/$SERVER" ] || die "$DIST/$SERVER missing: run 'make dist' first"
	SRC="$DIST"
	say "Installing from $DIST"
else
	if [ -z "$BASE_URL" ]; then
		if [ -n "$VERSION" ]; then
			BASE_URL="$REPO_URL/releases/download/v$VERSION"
		else
			BASE_URL="$REPO_URL/releases/latest/download"
		fi
	fi
	[ -n "$RELEASE_PUB" ] || die "this copy of install-server.sh has no release keys: download it from the release page, or use --dist with a local build"
	SRC="$TMP/release"
	mkdir "$SRC"
	say "Downloading from $BASE_URL"
	fetch SHA256SUMS SHA256SUMS.sig
fi

# ed_pem KEY FILE writes a base64 ed25519 key as a PEM public key.
ed_pem() {
	{ printf '\060\052\060\005\006\003\053\145\160\003\041\000'; printf '%s' "$1" | base64 -d; } >"$2.der" || return 1
	[ "$(wc -c <"$2.der" | tr -d ' ')" = 44 ] || return 1
	{ echo "-----BEGIN PUBLIC KEY-----"; base64 <"$2.der" | tr -d '\n'; echo; echo "-----END PUBLIC KEY-----"; } >"$2"
}
ed_verify() { openssl pkeyutl -verify -pubin -inkey "$1" -rawin -in "$2" -sigfile "$3" >"$TMP/openssl.err" 2>&1; }

if [ -z "$RELEASE_PUB" ]; then
	say "Development copy without release keys: files checked against SHA256SUMS only"
else
	# The RFC 8032 test vector first, so an openssl that can't check
	# ed25519 is reported as that, not as a bad signature.
	ed_pem 'PUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw=' "$TMP/vec.pem" || die "base64 failed"
	printf 'r' >"$TMP/vec.msg"
	printf '%s' 'kqAJqfDUyrhyDoILX2QlQKKye1QWUD+Ps3YiI+vbadoIWsHkPhWZbkWPNhPQ8R2MOHsurrQwKu6wDSkWErsMAA==' | base64 -d >"$TMP/vec.sig"
	ed_verify "$TMP/vec.pem" "$TMP/vec.msg" "$TMP/vec.sig" ||
		die "this machine's openssl ($(openssl version 2>/dev/null)) can't check ed25519 signatures: OpenSSL 3.0 or later is needed"
	[ -f "$SRC/SHA256SUMS.sig" ] || die "SHA256SUMS.sig is missing: a signed release always has it (make sign for a local build)"
	tr -d ' \n\r' <"$SRC/SHA256SUMS.sig" | base64 -d >"$TMP/sums.sig" 2>/dev/null || die "malformed SHA256SUMS.sig"
	{ printf 'MiniRMM SHA256SUMS v1\n'; cat "$SRC/SHA256SUMS"; } >"$TMP/sums.msg"
	ok="" n=0
	for k in $(printf '%s' "$RELEASE_PUB" | tr ',' ' '); do
		n=$((n + 1))
		ed_pem "$k" "$TMP/key$n.pem" || die "release key $n in this script is malformed"
		if ed_verify "$TMP/key$n.pem" "$TMP/sums.msg" "$TMP/sums.sig"; then
			ok=1
			break
		fi
	done
	[ -n "$ok" ] || die "SIGNATURE CHECK FAILED: SHA256SUMS is not signed by any of this script's $n release key(s). Nothing was installed."
	say "Release signature OK"
fi
# The agents are the ones the release lists. This copy of the script may be
# older than the release (upgrades from the dashboard) or newer (going back).
AGENTS=$(awk '{sub(/^\*/, "", $2)} $2 ~ /^minirmm-agent-[a-z0-9-]+(\.exe)?$/ {print $2}' "$SRC/SHA256SUMS")
[ -n "$AGENTS" ] || die "SHA256SUMS lists no agents"
# DOWNLOADS is what the server offers agents (its download folder).
DOWNLOADS="install.sh install.ps1"
for a in $AGENTS; do DOWNLOADS="$DOWNLOADS $a $a.manifest.json $a.sig"; done
if [ -z "$DIST" ]; then
	# shellcheck disable=SC2086
	fetch "$SERVER" $DOWNLOADS
	# This script, for upgrades from the dashboard (releases since 0.18.0).
	curl -fsSL --proto '=https,file' --retry 3 -o "$SRC/install-server.sh" "$BASE_URL/install-server.sh" 2>/dev/null || rm -f "$SRC/install-server.sh"
fi
CHECK="$SERVER install.sh install.ps1 $AGENTS"
[ ! -f "$SRC/install-server.sh" ] || CHECK="$CHECK install-server.sh"
for f in $CHECK; do
	want=$(awk -v n="$f" '$2 == n || $2 == "*"n {print $1}' "$SRC/SHA256SUMS")
	[ -n "$want" ] || die "$f is not listed in SHA256SUMS"
	[ "$(sha256sum "$SRC/$f" | cut -d' ' -f1)" = "$want" ] || die "checksum mismatch for $f"
done
chmod 0755 "$SRC/$SERVER"
NEW=$("$SRC/$SERVER" version | sed 's/^minirmm-server //')
# A signed release is genuine, but it may be an old one that a mirror or
# someone in between passes off as the one asked for.
[ -z "$VERSION" ] || [ "$NEW" = "$VERSION" ] || die "the release for $VERSION holds server $NEW"
OLD=""
[ -x "$BIN" ] && OLD=$("$BIN" version 2>/dev/null | sed 's/^minirmm-server //') || true
if [ -n "$OLD" ] && [ "$OLD" != "$NEW" ] && [ -z "$DIST" ] && [ -z "$FORCE" ] &&
	[ "$(printf '%s\n%s\n' "$OLD" "$NEW" | sed 's/-/~/' | sort -V | tail -n 1)" = "$OLD" ]; then
	die "$NEW is older than the installed $OLD: going back can break the database (--force to do it anyway)"
fi

# --- shared steps ---

unit() { cat >"$TMP/$1" && install -m 0644 "$TMP/$1" "$UNITS/$1"; }

install_files() {
	if [ -z "$R" ] && ! id minirmm >/dev/null 2>&1; then
		useradd --system --home-dir /var/lib/minirmm --no-create-home --shell /usr/sbin/nologin minirmm
		say "Created the minirmm user"
	fi
	mkdir -p "$R/etc/minirmm" "$R/usr/local/bin" "$UNITS"
	# $DATA's parent is root's, so $DATA itself can't be swapped for a link.
	install -d -m 0750 "$DATA"
	[ -n "$R" ] || chown -h minirmm:minirmm "$DATA"
	# -h: were dl a link, only the link itself would change hands.
	[ -n "$R" ] || [ ! -d "$DATA/dl" ] || chown -h minirmm:minirmm "$DATA/dl"
	in_data mkdir -p "$DATA/dl" && in_data chmod 0755 "$DATA/dl" || die "could not create $DATA/dl"
	install -m 0755 "$SRC/$SERVER" "$BIN.new"
	mv -f "$BIN.new" "$BIN"
	unit minirmm-server.service <<'UNIT'
[Unit]
Description=MiniRMM server
Documentation=https://github.com/Sentinel-Communications/MiniRMM-Open
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=minirmm
Group=minirmm
ExecStart=/usr/local/bin/minirmm-server serve -config /etc/minirmm/server.yaml
Restart=on-failure
RestartSec=5
UMask=0027

# /var/lib/minirmm (database, PKI, secret.key, downloads) is the only
# writable path; /etc/minirmm stays read-only to the service.
StateDirectory=minirmm
StateDirectoryMode=0750

# Hardening
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
CapabilityBoundingSet=
AmbientCapabilities=

[Install]
WantedBy=multi-user.target
UNIT
	unit minirmm-backup.service <<'UNIT'
[Unit]
Description=MiniRMM encrypted backup
Documentation=https://github.com/Sentinel-Communications/MiniRMM-Open
# Runs next to the live server: VACUUM INTO takes a consistent copy.

[Service]
Type=oneshot
ExecStart=/usr/local/bin/minirmm-server backup -config /etc/minirmm/server.yaml
User=minirmm
Group=minirmm
UMask=0027

# Same sandbox as the server: /var/lib/minirmm (the default backup_dir is
# /var/lib/minirmm/backups) is the only writable path. A backup_dir
# elsewhere needs ReadWritePaths= in a drop-in.
StateDirectory=minirmm
StateDirectoryMode=0750

# Hardening
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
CapabilityBoundingSet=
AmbientCapabilities=

UNIT
	unit minirmm-backup.timer <<'UNIT'
[Unit]
Description=Nightly MiniRMM encrypted backup

[Timer]
OnCalendar=*-*-* 03:30
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
UNIT
	install_helper
	sys systemctl daemon-reload
	[ ! -f "$HELPER" ] || sys systemctl enable --now minirmm-upgrade.path
	# The agent downloads, with their signatures and manifests (agents
	# check those) and the checksums install.sh checks.
	for f in $DOWNLOADS SHA256SUMS; do put "$SRC/$f" "$DATA/dl/$f"; done
	# Going back to a release without one of the newer agents: its server
	# doesn't know that platform, and would stop importing there.
	for m in "$DATA"/dl/minirmm-agent-*.manifest.json; do
		a="${m%.manifest.json}"
		case " $DOWNLOADS " in
		*" ${a##*/} "*) ;;
		*) in_data rm -f "$a" "$m" "$a.sig" || : ;;
		esac
	done
	[ ! -f "$SRC/SHA256SUMS.sig" ] || put "$SRC/SHA256SUMS.sig" "$DATA/dl/SHA256SUMS.sig"
}

# install_helper keeps a root-owned copy of this release's install-server.sh
# for upgrades from the dashboard, if it has release keys to check with.
install_helper() {
	h="$SRC/install-server.sh"
	if [ ! -f "$h" ] || ! grep -q '^RELEASE_PUB="[A-Za-z0-9+/=]' "$h"; then
		say "Note: upgrades from the dashboard need a signed release's install-server.sh; this install has none"
		return 0
	fi
	mkdir -p "$(dirname "$HELPER")"
	install -d -m 0755 "$STATUS_DIR"
	install -m 0755 "$h" "$HELPER.new"
	mv -f "$HELPER.new" "$HELPER"
	unit minirmm-upgrade.path <<'UNIT'
[Unit]
Description=MiniRMM server upgrades asked for in the dashboard
Documentation=https://github.com/Sentinel-Communications/MiniRMM-Open

# The server (user minirmm) writes the version an admin chose here; it can't
# replace itself. minirmm-upgrade.service, run as root, does the upgrade.
[Path]
PathExists=/var/lib/minirmm/upgrade-request

[Install]
WantedBy=multi-user.target
UNIT
	unit minirmm-upgrade.service <<'UNIT'
[Unit]
Description=MiniRMM server upgrade asked for in the dashboard
Documentation=https://github.com/Sentinel-Communications/MiniRMM-Open

# Runs the root-owned copy of install-server.sh that the last install left.
# It takes only a version number from the request, downloads that release
# from GitHub, checks its signature against the keys built into the script,
# refuses anything not newer than the installed server, takes a backup and
# upgrades. Progress goes to /var/lib/minirmm-upgrade/status (root's, which
# the server can only read).
[Service]
Type=oneshot
ExecStart=/bin/sh /usr/local/lib/minirmm/install-server.sh --from-dashboard
TimeoutStartSec=30min
PrivateTmp=yes
UNIT
}

# allow_ping lets the minirmm user send pings for device monitoring
# (Linux's ping sockets, often off in unprivileged containers).
allow_ping() {
	[ -z "$R" ] || return 0
	gid=$(id -g minirmm)
	# shellcheck disable=SC2046
	set -- $(cat /proc/sys/net/ipv4/ping_group_range 2>/dev/null || echo "1 0")
	if [ "$gid" -lt "$1" ] || [ "$gid" -gt "$2" ]; then
		echo "net.ipv4.ping_group_range = 0 65534" >/etc/sysctl.d/60-minirmm-ping.conf
		sysctl -q -p /etc/sysctl.d/60-minirmm-ping.conf 2>/dev/null ||
			say "Note: pings for device monitoring could not be allowed; devices can still be checked by SNMP"
	fi
}

as_minirmm() { (cd / && sys runuser -u minirmm -- "$BIN" "$@" -config /etc/minirmm/server.yaml); }

port_of() { sed -n "s/^$1: *\"*[^:\"]*:\([0-9][0-9]*\)\"* *$/\1/p" "$CONF" | head -n 1; }

# answers PORT: wait for the dashboard to answer. The first start of a new
# version may have to convert a large database, so up to 15 minutes, but not
# for a server that keeps stopping.
answers() {
	[ -z "$R" ] || return 0
	i=0
	while [ $i -lt 900 ]; do
		curl -fsk -o /dev/null "https://127.0.0.1:$1/login" && return 0
		n=$(systemctl show -p NRestarts --value minirmm-server 2>/dev/null || true)
		[ "${n:-0}" -lt 3 ] || return 1
		[ $i -ne 30 ] || say "Still waiting: the server may be converting its database"
		i=$((i + 1))
		sleep 1
	done
	return 1
}

import_agents() {
	if as_minirmm release import /var/lib/minirmm/dl >"$TMP/import.log" 2>&1; then
		sed 's/^/  /' "$TMP/import.log"
	else
		sed 's/^/  /' "$TMP/import.log" >&2
		say "Note: the agents could not be imported; run 'sudo -u minirmm minirmm-server release import /var/lib/minirmm/dl' later" >&2
	fi
}

# --- upgrade ---

if [ -f "$CONF" ] && [ -n "$OLD" ]; then
	if [ "$OLD" = "$NEW" ] && [ -z "$FORCE" ]; then
		say "MiniRMM server $OLD is already installed (--force to reinstall it)."
		exit 0
	fi
	say "Installed: $OLD"
	say "This release: $NEW"
	confirm "Upgrade the MiniRMM server from $OLD to $NEW"
	if grep -q '^backup_recipient: *age1' "$CONF"; then
		say "Taking a backup"
		as_minirmm backup || die "the backup failed; nothing was changed"
	elif [ -z "$NO_BACKUP" ]; then
		die "no encrypted backup is configured (backup_recipient in $CONF). Set one up (docs/install.md, Backups), or pass --no-backup to upgrade without one"
	else
		say "Upgrading without a backup (--no-backup)"
	fi
	install_files
	allow_ping
	sys systemctl restart minirmm-server
	port=$(port_of admin_listen)
	answers "${port:-8443}" || die "the server did not answer after the restart: see journalctl -u minirmm-server"
	import_agents
	say ""
	say "Upgraded to MiniRMM server $NEW. Roll the new agents out from the dashboard: Updates > Agent updates."
	if [ -n "$DASH" ]; then
		DONE=1
		status ok "upgraded from $OLD to $NEW"
	fi
	exit 0
fi

# --- first install ---

[ -z "$DASH" ] || die "no MiniRMM server is installed here"
[ ! -f "$CONF" ] || die "$CONF exists but no server binary does: install by hand (README), or move the config away"

FQDN=$(hostname -f 2>/dev/null || hostname)
case "$FQDN" in *.*) ;; *) FQDN="" ;; esac
DETECTED=$({ hostname -I 2>/dev/null || ip -4 -o addr show 2>/dev/null | awk '{sub("/.*", "", $4); print $4}'; } |
	tr ' ' '\n' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | grep -v '^127\.' | paste -sd, - || true)
say ""
say "The server's certificate names the addresses agents and browsers use. The"
say "certificate authority created on the first start is limited to these names"
say "and the networks around these addresses, and that can't be changed later."
[ -n "$DNS" ] || DNS=$(ask "DNS name(s) for the server, comma-separated (blank for none)" "$FQDN")
[ -n "$IPS" ] || IPS=$(ask "IP address(es) for the server" "$DETECTED")
case "$DNS$IPS" in *[!A-Za-z0-9.,:-]*) die "names and addresses only, separated by commas" ;; esac
[ -n "$DNS$IPS" ] || die "the server needs at least one DNS name or IP address"

list() { printf '%s' "$1" | tr ',' '\n' | sed '/^$/d; s/.*/"&"/' | paste -sd, -; }
{
	say "# MiniRMM server configuration, written by install-server.sh."
	say "# Every setting is explained in the example config and docs/install.md:"
	say "# $REPO_URL/blob/main/deploy/server.yaml.example"
	say "data_dir: /var/lib/minirmm"
	say "admin_listen: \":$ADMIN_PORT\""
	say "agent_listen: \":$AGENT_PORT\""
	say "hostname: $(hostname -s 2>/dev/null || hostname)"
	[ -z "$DNS" ] || say "dns_names: [$(list "$DNS")]"
	[ -z "$IPS" ] || say "ips: [$(list "$IPS")]"
	say "# Name constraints of the certificate authority: set on the first start and"
	say "# fixed after that. Left out, they are the names above and the /24 around"
	say "# each address."
	say "# ca_permitted_dns: []"
	say "# ca_permitted_nets: []"
	if [ -n "$RECIPIENT" ]; then
		say "backup_recipient: $RECIPIENT"
	else
		say "# Encrypted backups: an age public key whose secret key lives OFF this"
		say "# server (minirmm-server backup keygen), then enable minirmm-backup.timer."
		say "# backup_recipient: age1..."
	fi
} >"$TMP/server.yaml"

say ""
say "Configuration:"
sed -n '/^[a-z]/s/^/  /p' "$TMP/server.yaml"
confirm "Install MiniRMM server $NEW with these settings"

install_files
if [ -n "$R" ]; then
	install -m 0640 "$TMP/server.yaml" "$CONF"
else
	install -m 0640 -o root -g minirmm "$TMP/server.yaml" "$CONF"
fi
allow_ping
[ -z "$RECIPIENT" ] || sys systemctl enable --now minirmm-backup.timer

if [ -n "$NO_START" ]; then
	say ""
	say "Installed MiniRMM server $NEW. Start it with: systemctl enable --now minirmm-server"
	exit 0
fi
sys systemctl enable --now minirmm-server
answers "$ADMIN_PORT" || die "the server did not start: see journalctl -u minirmm-server"
import_agents
host=$(printf '%s' "${DNS:-$IPS}" | cut -d, -f1)
FP=$(as_minirmm fingerprint 2>/dev/null || true)
LINK=$(as_minirmm admin setup-link 2>/dev/null || true)
say ""
say "MiniRMM server $NEW is running."
say "  Dashboard:   https://$host:$ADMIN_PORT/"
say "  First admin: ${LINK:-see: sudo -u minirmm minirmm-server admin setup-link}"
if [ -n "$FP" ]; then
	printf '%s\n' "$FP" | sed 's/^/  /'
else
	say "  CA fingerprint: see: sudo -u minirmm minirmm-server fingerprint"
fi
say ""
say "Open the setup link (once, within 24 hours), check that the browser shows the"
say "same fingerprint, and choose your username, password and authenticator."
[ -n "$RECIPIENT" ] || say "Then set up encrypted backups: docs/install.md, Backups."
