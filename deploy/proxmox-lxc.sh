#!/bin/sh
# Create a small Debian 13 container for the MiniRMM server on a Proxmox VE
# node, and install the server in it. Run as root on the node:
#
#   curl -fsSLO https://github.com/Sentinel-Communications/MiniRMM-Open/releases/latest/download/proxmox-lxc.sh
#   less proxmox-lxc.sh             # read it first
#   sh proxmox-lxc.sh
#
# It checks the release's signed SHA256SUMS before using anything from it,
# creates an unprivileged container (1 CPU, 512 MB, 8 GB disk by default)
# from Proxmox's Debian 13 template, and runs install-server.sh inside it.
# It prints the dashboard address and the setup link for the first admin.
#
# Options:
#   --vmid N              container ID (default: the next free one)
#   --hostname NAME       container name (default: minirmm)
#   --storage NAME        storage for the disk (default: local-lvm, else the first that holds containers)
#   --template-storage N  storage for the Debian template (default: local)
#   --bridge NAME         network bridge (default: vmbr0)
#   --vlan N              VLAN tag
#   --ip CIDR             static address, e.g. 192.168.1.20/24 (default: DHCP)
#   --gw IP               gateway, with --ip
#   --dns NAME            DNS name of the server, for its certificate
#   --cores N --memory MB --disk GB
#   --version X.Y.Z       install this release (default: the latest)
#   --base-url URL        download from here instead of GitHub (a mirror)
#   --yes                 don't ask
set -eu

# The trusted release keys (base64 ed25519, comma-separated). Filled in by
# `make dist`; a copy without them refuses to run.
RELEASE_PUB=""
REPO_URL="https://github.com/Sentinel-Communications/MiniRMM-Open"

VMID="" NAME=minirmm STORAGE="" TSTORAGE=local BRIDGE=vmbr0 VLAN="" IP=dhcp GW="" DNS=""
CORES=1 MEMORY=512 DISK=8 VERSION="" BASE_URL="" YES=""

say() { printf '%s\n' "$*"; }
die() {
	printf 'proxmox-lxc.sh: %s\n' "$*" >&2
	exit 1
}
usage() {
	sed -n '2,/^set -eu/p' "$0" 2>/dev/null | sed '$d; s/^# \{0,1\}//' >&2 || true
	exit 2
}

while [ $# -gt 0 ]; do
	case "$1" in
	--vmid) VMID="${2:-}"; shift ;;
	--hostname) NAME="${2:-}"; shift ;;
	--storage) STORAGE="${2:-}"; shift ;;
	--template-storage) TSTORAGE="${2:-}"; shift ;;
	--bridge) BRIDGE="${2:-}"; shift ;;
	--vlan) VLAN="${2:-}"; shift ;;
	--ip) IP="${2:-}"; shift ;;
	--gw) GW="${2:-}"; shift ;;
	--dns) DNS="${2:-}"; shift ;;
	--cores) CORES="${2:-}"; shift ;;
	--memory) MEMORY="${2:-}"; shift ;;
	--disk) DISK="${2:-}"; shift ;;
	--version) VERSION="${2:-}"; shift ;;
	--base-url) BASE_URL="${2:-}"; shift ;;
	--yes | -y) YES=1 ;;
	-h | --help) usage ;;
	*) die "unknown option $1 (--help lists them)" ;;
	esac
	shift
done

# --- checks ---

[ -n "${MINIRMM_LXC_TEST:-}" ] || [ "$(id -u)" -eq 0 ] || die "run this as root on a Proxmox VE node"
for t in pct pveam pvesh pvesm; do
	command -v "$t" >/dev/null 2>&1 || die "$t not found: run this on a Proxmox VE node"
done
for t in curl openssl sha256sum base64; do
	command -v "$t" >/dev/null 2>&1 || die "$t is needed"
done
case "$VMID$CORES$MEMORY$DISK$VLAN" in *[!0-9]*) die "--vmid, --cores, --memory, --disk and --vlan take numbers" ;; esac
case "$NAME" in "" | -* | *[!A-Za-z0-9-]*) die "--hostname takes letters, digits and dashes" ;; esac
case "$STORAGE$TSTORAGE$BRIDGE" in *[!A-Za-z0-9_.-]*) die "storage and bridge names are letters, digits, dots, dashes and underscores" ;; esac
case "$IP" in dhcp | [0-9]*.[0-9]*.[0-9]*.[0-9]*/[0-9]*) ;; *) die "--ip takes dhcp or an address with its prefix, like 192.168.1.20/24" ;; esac
case "$GW$DNS" in *[!A-Za-z0-9.,:-]*) die "--gw and --dns take addresses and names" ;; esac
[ -z "$GW" ] || [ "$IP" != dhcp ] || die "--gw goes with --ip"
case "$VERSION" in "" | [0-9]*.[0-9]*.[0-9]*) ;; *) die "--version takes a version like 0.17.0" ;; esac
[ -n "$RELEASE_PUB" ] || die "this copy of proxmox-lxc.sh has no release keys: download it from the release page"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

confirm() {
	[ -n "$YES" ] && return 0
	{ : </dev/tty; } 2>/dev/null || die "$1? Pass --yes to go ahead without a terminal"
	printf '%s [y/N]: ' "$1" >/dev/tty
	read -r a </dev/tty || a=""
	case "$a" in y | Y | yes | Yes) return 0 ;; esac
	die "stopped; nothing was created"
}

# --- the installer, checked against the release keys ---

if [ -z "$BASE_URL" ]; then
	if [ -n "$VERSION" ]; then
		BASE_URL="$REPO_URL/releases/download/v$VERSION"
	else
		BASE_URL="$REPO_URL/releases/latest/download"
	fi
fi
say "Downloading the installer from $BASE_URL"
for f in SHA256SUMS SHA256SUMS.sig install-server.sh; do
	curl -fsSL --proto '=https,file' --retry 3 -o "$TMP/$f" "$BASE_URL/$f" || die "could not download $f"
done

ed_pem() {
	{ printf '\060\052\060\005\006\003\053\145\160\003\041\000'; printf '%s' "$1" | base64 -d; } >"$2.der" || return 1
	[ "$(wc -c <"$2.der" | tr -d ' ')" = 44 ] || return 1
	{ echo "-----BEGIN PUBLIC KEY-----"; base64 <"$2.der" | tr -d '\n'; echo; echo "-----END PUBLIC KEY-----"; } >"$2"
}
ed_verify() { openssl pkeyutl -verify -pubin -inkey "$1" -rawin -in "$2" -sigfile "$3" >"$TMP/openssl.err" 2>&1; }

ed_pem 'PUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw=' "$TMP/vec.pem" || die "base64 failed"
printf 'r' >"$TMP/vec.msg"
printf '%s' 'kqAJqfDUyrhyDoILX2QlQKKye1QWUD+Ps3YiI+vbadoIWsHkPhWZbkWPNhPQ8R2MOHsurrQwKu6wDSkWErsMAA==' | base64 -d >"$TMP/vec.sig"
ed_verify "$TMP/vec.pem" "$TMP/vec.msg" "$TMP/vec.sig" || die "this node's openssl can't check ed25519 signatures"
tr -d ' \n\r' <"$TMP/SHA256SUMS.sig" | base64 -d >"$TMP/sums.sig" 2>/dev/null || die "malformed SHA256SUMS.sig"
{ printf 'MiniRMM SHA256SUMS v1\n'; cat "$TMP/SHA256SUMS"; } >"$TMP/sums.msg"
ok="" n=0
for k in $(printf '%s' "$RELEASE_PUB" | tr ',' ' '); do
	n=$((n + 1))
	ed_pem "$k" "$TMP/key$n.pem" || die "release key $n in this script is malformed"
	if ed_verify "$TMP/key$n.pem" "$TMP/sums.msg" "$TMP/sums.sig"; then
		ok=1
		break
	fi
done
[ -n "$ok" ] || die "SIGNATURE CHECK FAILED: SHA256SUMS is not signed by any of this script's $n release key(s). Nothing was created."
want=$(awk '$2 == "install-server.sh" || $2 == "*install-server.sh" {print $1}' "$TMP/SHA256SUMS")
[ -n "$want" ] && [ "$(sha256sum "$TMP/install-server.sh" | cut -d' ' -f1)" = "$want" ] ||
	die "install-server.sh doesn't match the signed SHA256SUMS"
say "Release signature OK"

# --- the container's settings ---

[ -n "$VMID" ] || VMID=$(pvesh get /cluster/nextid) || die "could not get a free container ID"
if pct status "$VMID" >/dev/null 2>&1 || ls /etc/pve/nodes/*/qemu-server/"$VMID".conf /etc/pve/nodes/*/lxc/"$VMID".conf >/dev/null 2>&1; then
	die "ID $VMID is already in use (--vmid to choose another)"
fi

if [ -z "$STORAGE" ]; then
	list=$(pvesm status --content rootdir 2>/dev/null | awk 'NR > 1 && $3 == "active" {print $1}')
	if printf '%s\n' "$list" | grep -qx local-lvm; then
		STORAGE=local-lvm
	else
		STORAGE=$(printf '%s\n' "$list" | head -n 1)
	fi
	[ -n "$STORAGE" ] || die "no active storage holds containers (--storage to name one)"
fi

say "Looking for the Debian 13 template"
pveam update >/dev/null 2>&1 || say "Note: the template list could not be updated; using the one this node has"
TEMPLATE=$(pveam available --section system 2>/dev/null |
	awk '$2 ~ /^debian-13-standard_[0-9.-]+_amd64\.tar\.(zst|xz|gz)$/ {print $2}' | sort -V | tail -n 1)
[ -n "$TEMPLATE" ] || die "no Debian 13 template is offered (pveam available --section system)"

NET="name=eth0,bridge=$BRIDGE,ip=$IP"
[ -z "$GW" ] || NET="$NET,gw=$GW"
[ -z "$VLAN" ] || NET="$NET,tag=$VLAN"

say ""
say "Container $VMID ($NAME):"
say "  Debian 13 ($TEMPLATE), unprivileged, started at boot"
say "  $CORES CPU, $MEMORY MB memory, $DISK GB disk on $STORAGE"
say "  network: $NET"
[ -z "$DNS" ] || say "  server name: $DNS"
say "  then: install-server.sh${VERSION:+ --version $VERSION} inside it"
if [ "$IP" = dhcp ] && [ -z "$DNS" ]; then
	say "  Note: with DHCP and no --dns, give the container a fixed lease: agents find"
	say "  the server by its address, and the certificate is made for it."
fi
confirm "Create it and install the MiniRMM server"

# --- create and install ---

if ! pveam list "$TSTORAGE" 2>/dev/null | grep -q "$TEMPLATE"; then
	say "Downloading $TEMPLATE to $TSTORAGE"
	pveam download "$TSTORAGE" "$TEMPLATE" >/dev/null || die "could not download the template"
fi

say "Creating container $VMID"
pct create "$VMID" "$TSTORAGE:vztmpl/$TEMPLATE" --hostname "$NAME" --cores "$CORES" --memory "$MEMORY" --swap 512 \
	--rootfs "$STORAGE:$DISK" --net0 "$NET" --unprivileged 1 --features nesting=1 --onboot 1 --ostype debian \
	--description "MiniRMM server (created by proxmox-lxc.sh)" >/dev/null || die "pct create failed"
pct start "$VMID" || die "the container did not start (pct start $VMID)"

say "Waiting for the network"
i=0
until pct exec "$VMID" -- sh -c 'ip -4 route | grep -q default && getent hosts github.com >/dev/null' 2>/dev/null; do
	i=$((i + 1))
	[ $i -lt 60 ] || die "container $VMID has no network after a minute: check the bridge and DHCP, then run install-server.sh in it"
	sleep 1
done

say "Installing curl and openssl in the container"
pct exec "$VMID" -- sh -c 'DEBIAN_FRONTEND=noninteractive apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q curl openssl ca-certificates >/dev/null' ||
	die "apt-get failed in container $VMID"

pct push "$VMID" "$TMP/install-server.sh" /root/install-server.sh --perms 0755 || die "could not copy the installer into the container"
set -- --yes
[ -z "$VERSION" ] || set -- "$@" --version "$VERSION"
[ "$BASE_URL" = "$REPO_URL/releases/latest/download" ] || [ "$BASE_URL" = "$REPO_URL/releases/download/v$VERSION" ] ||
	set -- "$@" --base-url "$BASE_URL"
[ -z "$DNS" ] || set -- "$@" --dns "$DNS"
[ "$IP" = dhcp ] || set -- "$@" --ip "${IP%/*}"
say "Running install-server.sh in container $VMID"
say ""
pct exec "$VMID" -- sh /root/install-server.sh "$@" || die "the installer failed in container $VMID: pct enter $VMID to look"
say ""
say "Container $VMID ($NAME) is ready. To upgrade the server later, download the newest"
say "install-server.sh into it (pct enter $VMID) and run it again."
