#!/usr/bin/env bash
# Install (or remove) the Claude Guard systemd timer.
#
#   sudo ./install-timer.sh              # install and start a daily scan
#   sudo ./install-timer.sh --uninstall  # remove it again
#
# The timer runs as root so the scan can read firewall rules and unit state.
# It needs no key, no account and no network.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UNIT_DIR=/etc/systemd/system
OLD_KEY=/etc/claude-guard/env      # copied here by versions that used the API

[ "$(id -u)" -eq 0 ] || { echo "Run me with sudo."; exit 1; }

if [ "${1:-}" = "--uninstall" ]; then
    systemctl disable --now claude-guard.timer 2>/dev/null || true
    rm -f "$UNIT_DIR/claude-guard.service" "$UNIT_DIR/claude-guard.timer"
    systemctl daemon-reload
    echo "Timer removed. Past reports in /var/lib/claude-guard were left in place."
    exit 0
fi

[ -x /usr/bin/python3 ] || { echo "No /usr/bin/python3 -- install python3 first."; exit 1; }

cat > "$UNIT_DIR/claude-guard.service" <<UNIT
[Unit]
Description=Claude Guard security scan

[Service]
Type=oneshot
ExecStart=$SCRIPT_DIR/scan.sh
# The scan only reads system state; it never applies a fix on its own.
ProtectHome=read-only
NoNewPrivileges=no
UNIT

cat > "$UNIT_DIR/claude-guard.timer" <<'UNIT'
[Unit]
Description=Run Claude Guard daily

[Timer]
OnCalendar=daily
RandomizedDelaySec=30m
# Catch up after the laptop has been off or asleep.
Persistent=true

[Install]
WantedBy=timers.target
UNIT

# So the installing user -- and nobody else -- can read their own reports.
OWNER_GROUP="$(id -gn "${SUDO_USER:-root}")"
install -d -m 0750 -o root -g "$OWNER_GROUP" /var/lib/claude-guard
chmod 0640 /var/lib/claude-guard/*.json 2>/dev/null || true
chgrp "$OWNER_GROUP" /var/lib/claude-guard/*.json 2>/dev/null || true
echo "Reports in /var/lib/claude-guard are readable by root and group $OWNER_GROUP only."

systemctl daemon-reload
systemctl enable --now claude-guard.timer
echo
echo "Installed. Next run:"
systemctl list-timers claude-guard.timer --no-pager | sed -n '1,2p'
echo
echo "  Run one now:      sudo systemctl start claude-guard.service"
echo "  See the output:   journalctl -u claude-guard.service -n 30 --no-pager"
echo "  Latest report:    sudo cat /var/lib/claude-guard/latest.json"
if [ -f "$OLD_KEY" ]; then
    echo
    echo "An API key from an older version is still in $OLD_KEY. Nothing uses it any more."
    echo "You can delete that file, and revoke the key if you use it for nothing else."
fi
