#!/bin/sh
# Install or upgrade the MiniRMM server on Debian. Run as root from the repo
# after `make dist`:
#
#   sudo deploy/install-server.sh
#
# It creates the minirmm user and directories, installs the binary, the
# systemd unit and (if absent) /etc/minirmm/server.yaml, and puts the agent
# binaries and install.sh into the download directory. It does not start the
# service; the last lines say how.
set -eu

DIST="${DIST:-dist}"
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
[ -f "$DIST/minirmm-server-linux-amd64" ] || { echo "$DIST/minirmm-server-linux-amd64 missing: run 'make dist' first" >&2; exit 1; }

if ! id minirmm >/dev/null 2>&1; then
	useradd --system --home-dir /var/lib/minirmm --no-create-home --shell /usr/sbin/nologin minirmm
	echo "created user minirmm"
fi

install -d -m 0755 -o root -g root /etc/minirmm
install -d -m 0750 -o minirmm -g minirmm /var/lib/minirmm
install -d -m 0755 -o minirmm -g minirmm /var/lib/minirmm/dl

install -m 0755 "$DIST/minirmm-server-linux-amd64" /usr/local/bin/minirmm-server.new
mv -f /usr/local/bin/minirmm-server.new /usr/local/bin/minirmm-server

if [ ! -f /etc/minirmm/server.yaml ]; then
	install -m 0640 -o root -g minirmm deploy/server.yaml.example /etc/minirmm/server.yaml
	echo "wrote /etc/minirmm/server.yaml: review it BEFORE the first start (the CA's name constraints are fixed then)"
fi

for f in "$DIST"/minirmm-agent-linux-* "$DIST"/minirmm-agent-windows-* "$DIST/install.sh" "$DIST/install.ps1" "$DIST/SHA256SUMS"; do
	install -m 0644 -o minirmm -g minirmm "$f" /var/lib/minirmm/dl/
done

install -m 0644 deploy/systemd/minirmm-server.service /etc/systemd/system/minirmm-server.service
install -m 0644 deploy/systemd/minirmm-backup.service /etc/systemd/system/minirmm-backup.service
install -m 0644 deploy/systemd/minirmm-backup.timer /etc/systemd/system/minirmm-backup.timer
systemctl daemon-reload

# Device monitoring pings through Linux's ping sockets, which need no
# privileges but may be turned off (they are in unprivileged containers).
# This lets users send pings and nothing else.
gid=$(id -g minirmm)
range=$(cat /proc/sys/net/ipv4/ping_group_range 2>/dev/null || echo "1 0")
# shellcheck disable=SC2086
set -- $range
if [ "$gid" -lt "$1" ] || [ "$gid" -gt "$2" ]; then
	echo "net.ipv4.ping_group_range = 0 65534" > /etc/sysctl.d/60-minirmm-ping.conf
	if sysctl -q -p /etc/sysctl.d/60-minirmm-ping.conf; then
		echo "allowed pings for device monitoring (/etc/sysctl.d/60-minirmm-ping.conf)"
	else
		echo "could not allow pings: device monitoring can use SNMP only (docs/install.md, Monitoring devices)" >&2
	fi
fi

echo
echo "Installed $(/usr/local/bin/minirmm-server version)."
echo "Next:"
echo "  systemctl enable --now minirmm-server"
echo "  journalctl -u minirmm-server        # note the CA fingerprint"
echo "  journalctl -u minirmm-server | grep setup   # one-time link to create the first admin"
echo "Backups (docs/install.md): create a key pair OFF the server with 'minirmm-server backup keygen',"
echo "  set backup_recipient in /etc/minirmm/server.yaml, then: systemctl enable --now minirmm-backup.timer"
