#!/bin/sh
# MiniRMM agent installer.
#
# From the MiniRMM server (the Enroll page gives the full command):
#   curl -fsSk --pinnedpubkey 'sha256//PIN' https://SERVER:8443/dl/install.sh | sh -s -- \
#     --base-url https://SERVER:8443/dl --pin 'sha256//PIN' \
#     --server SERVER:8444 --ca-fp SHA256 --token mre_...
#
# Every download uses the same pinned key, and the binary is checked against
# SHA256SUMS before it is installed. Without --pin, --base-url must be an
# https URL with a publicly trusted certificate (for example GitHub releases).
#
# Release signature: `make dist` writes the release public key below. When it
# is set, the binary's signed manifest (.manifest.json, .sig) must verify
# with that key and match the binary, or nothing is installed. This needs
# openssl 3 (ed25519); --skip-signature installs on the checksum alone.
#
# Works with POSIX sh on Debian/Ubuntu, RHEL-family (systemd) and Alpine (OpenRC).
set -eu

BASE_URL=""
PIN=""
SERVER=""
CA_FP=""
TOKEN="${MINIRMM_ENROLL_TOKEN:-}"
BIN=/usr/local/bin/minirmm-agent
SKIP_SIG=""
# Filled in by `make dist`: the trusted base64 ed25519 public keys, separated
# by commas (a release signed by any of them passes); empty in a dev build.
RELEASE_PUB=""

die() { echo "minirmm install: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
	case "$1" in
		--base-url) BASE_URL="$2"; shift 2 ;;
		--pin) PIN="$2"; shift 2 ;;
		--server) SERVER="$2"; shift 2 ;;
		--ca-fp) CA_FP="$2"; shift 2 ;;
		--token) TOKEN="$2"; shift 2 ;;
		--skip-signature) SKIP_SIG=1; shift ;;
		*) die "unknown option $1" ;;
	esac
done

[ "$(id -u)" -eq 0 ] || die "run as root"
[ -n "$BASE_URL" ] || die "--base-url is required"
[ -n "$SERVER" ] || die "--server is required"
[ -n "$CA_FP" ] || die "--ca-fp is required"
[ -n "$TOKEN" ] || die "--token is required (or set MINIRMM_ENROLL_TOKEN)"
case "$BASE_URL" in https://*) ;; *) die "--base-url must be https" ;; esac
command -v curl >/dev/null 2>&1 || die "curl is required (apt-get install curl / dnf install curl / apk add curl)"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"

case "$(uname -m)" in
	x86_64|amd64) ARCH=amd64 ;;
	aarch64|arm64) ARCH=arm64 ;;
	*) die "unsupported architecture $(uname -m)" ;;
esac
NAME="minirmm-agent-linux-$ARCH"

fetch() { # url dest
	if [ -n "$PIN" ]; then
		# -k disables CA checks only because the pin replaces them: curl
		# still refuses any server whose key does not match the pin.
		curl -fsSk --proto =https --pinnedpubkey "$PIN" -o "$2" "$1"
	else
		curl -fsS --proto =https -o "$2" "$1"
	fi
}

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

echo "Downloading $NAME"
fetch "$BASE_URL/SHA256SUMS" "$TMP/SHA256SUMS" || die "could not download SHA256SUMS"
fetch "$BASE_URL/$NAME" "$TMP/$NAME" || die "could not download $NAME"
WANT=$(awk -v n="$NAME" '$2 == n || $2 == "*"n {print $1}' "$TMP/SHA256SUMS")
[ -n "$WANT" ] || die "$NAME is not listed in SHA256SUMS"
GOT=$(sha256sum "$TMP/$NAME" | awk '{print $1}')
[ "$WANT" = "$GOT" ] || die "checksum mismatch for $NAME"

# ed_pem KEY OUT writes a raw base64 ed25519 public key as the PEM
# SubjectPublicKeyInfo openssl wants: a fixed 12-byte DER prefix plus the key.
ed_pem() {
	{ printf '\060\052\060\005\006\003\053\145\160\003\041\000'; printf '%s' "$1" | base64 -d; } > "$2.der" ||
		return 1
	[ "$(wc -c < "$2.der" | tr -d ' ')" = 44 ] || return 1
	{ echo "-----BEGIN PUBLIC KEY-----"; base64 < "$2.der" | tr -d '\n'; echo; echo "-----END PUBLIC KEY-----"; } > "$2"
}

# ed_verify PEM MSG SIG: openssl's exit status; its messages go to $TMP/openssl.err.
# -rawin needs OpenSSL 3.0 or later: 1.1.1 lists ed25519 but can't verify
# this way, so openssl_can_verify tests it first.
ed_verify() {
	openssl pkeyutl -verify -pubin -inkey "$1" -rawin -in "$2" -sigfile "$3" > "$TMP/openssl.err" 2>&1
}

# openssl_can_verify checks the RFC 8032 test vector 2 (message "r"), so a
# missing or too-old openssl is reported as that, not as a bad signature.
openssl_can_verify() {
	command -v openssl >/dev/null 2>&1 || return 1
	ed_pem 'PUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw=' "$TMP/vec.pem" || return 1
	printf 'r' > "$TMP/vec.msg"
	printf '%s' 'kqAJqfDUyrhyDoILX2QlQKKye1QWUD+Ps3YiI+vbadoIWsHkPhWZbkWPNhPQ8R2MOHsurrQwKu6wDSkWErsMAA==' | base64 -d > "$TMP/vec.sig" || return 1
	ed_verify "$TMP/vec.pem" "$TMP/vec.msg" "$TMP/vec.sig"
}

# verify_release checks the signed manifest against the release keys and
# the binary.
verify_release() {
	tr -d ' \n\r' < "$TMP/$NAME.sig" | base64 -d > "$TMP/sig.bin" 2>/dev/null || die "malformed signature for $NAME"
	OK="" N=0
	for K in $(printf '%s' "$RELEASE_PUB" | tr ',' ' '); do
		N=$((N + 1))
		ed_pem "$K" "$TMP/pub$N.pem" || die "bad release key $N in install.sh"
		if ed_verify "$TMP/pub$N.pem" "$TMP/$NAME.manifest.json" "$TMP/sig.bin"; then
			OK=1
			break
		fi
	done
	if [ -z "$OK" ]; then
		sed 's/^/  openssl: /' "$TMP/openssl.err" >&2
		die "release signature check FAILED for $NAME: its manifest is not signed by this installation's release key (tried $N)"
	fi
	MSHA=$(sed -n 's/.*"sha256": *"\([0-9a-f]*\)".*/\1/p' "$TMP/$NAME.manifest.json")
	MSIZE=$(sed -n 's/.*"size": *\([0-9]*\).*/\1/p' "$TMP/$NAME.manifest.json")
	MVER=$(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' "$TMP/$NAME.manifest.json")
	[ "$MSHA" = "$GOT" ] || die "$NAME does not match its signed manifest"
	[ "$MSIZE" = "$(wc -c < "$TMP/$NAME" | tr -d ' ')" ] || die "$NAME size does not match its signed manifest"
	echo "Release signature OK ($MVER)"
}

if [ -z "$RELEASE_PUB" ]; then
	echo "Development build without a release key: checked against SHA256SUMS only"
elif [ -n "$SKIP_SIG" ]; then
	echo "WARNING: --skip-signature given: checked against SHA256SUMS only" >&2
else
	command -v base64 >/dev/null 2>&1 || die "base64 is required for the signature check"
	if ! command -v openssl >/dev/null 2>&1; then
		die "openssl 3 is needed to check the release signature (apt-get install openssl / dnf install openssl / apk add openssl), or pass --skip-signature"
	fi
	if ! openssl_can_verify; then
		die "this host's openssl ($(openssl version 2>/dev/null)) can't verify ed25519 signatures: OpenSSL 3.0 or later is needed (Debian 12+, Ubuntu 22.04+, RHEL 9+, Alpine 3.17+). Upgrade it, or pass --skip-signature to install on the SHA256SUMS check alone"
	fi
	# A signed build always ships its signature: a missing one is an error,
	# not a reason to skip the check.
	fetch "$BASE_URL/$NAME.manifest.json" "$TMP/$NAME.manifest.json" || die "could not download $NAME.manifest.json (the release signature)"
	fetch "$BASE_URL/$NAME.sig" "$TMP/$NAME.sig" || die "could not download $NAME.sig (the release signature)"
	verify_release
fi

install -m 0755 "$TMP/$NAME" "$BIN.new"
mv -f "$BIN.new" "$BIN"
echo "Installed $($BIN version)"

echo "Enrolling with $SERVER"
FORCE=""
[ -f /var/lib/minirmm-agent/identity.json ] && FORCE="--force"
MINIRMM_ENROLL_TOKEN="$TOKEN" "$BIN" enroll --server "$SERVER" --ca-fp "$CA_FP" $FORCE

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
	cat > /etc/systemd/system/minirmm-agent.service <<'UNIT'
[Unit]
Description=MiniRMM agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/minirmm-agent run -config /etc/minirmm/agent.yaml
Restart=always
RestartSec=10
TimeoutStopSec=90
KillMode=mixed

[Install]
WantedBy=multi-user.target
UNIT
	systemctl daemon-reload
	systemctl enable minirmm-agent >/dev/null 2>&1
	systemctl restart minirmm-agent
	echo "Started minirmm-agent (systemd). Logs: journalctl -u minirmm-agent"
elif command -v rc-service >/dev/null 2>&1; then
	cat > /etc/init.d/minirmm-agent <<'RC'
#!/sbin/openrc-run
name="minirmm-agent"
description="MiniRMM agent"
command="/usr/local/bin/minirmm-agent"
command_args="run -config /etc/minirmm/agent.yaml"
command_background=true
pidfile="/run/${RC_SVCNAME}.pid"
output_log="/var/log/minirmm-agent.log"
error_log="/var/log/minirmm-agent.log"
supervisor=supervise-daemon
respawn_delay=10
respawn_max=0
depend() {
	need net
	after firewall
}
RC
	chmod 0755 /etc/init.d/minirmm-agent
	rc-update add minirmm-agent default >/dev/null 2>&1
	rc-service minirmm-agent restart
	echo "Started minirmm-agent (OpenRC). Logs: /var/log/minirmm-agent.log"
else
	echo "No systemd or OpenRC found: start '$BIN run' yourself." >&2
fi
