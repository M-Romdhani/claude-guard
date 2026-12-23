#!/bin/bash -p
# Install (or remove) the Claude Guard systemd timer.
#
#   sudo ./install-timer.sh              # install and start a daily scan
#   sudo ./install-timer.sh --uninstall  # remove it again
#
# The timer runs as root so the scan can read firewall rules and unit state.
# It needs no key, no account and no network.
#
# What root runs every day must not be something your own account can edit, or
# any program you start could edit it too. So this copies the scan to a folder
# only root can change, points the timer at the copy, and checks both before it
# switches the timer on. The copy is a snapshot: run this again after an update.
set -euo pipefail

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
LIB_DIR=/usr/libexec/claude-guard-timer
UNIT_DIR=/etc/systemd/system
OLD_KEY=/etc/claude-guard/env      # copied here by versions that used the API

# Everything the scheduled scan loads, and nothing else. A test keeps this in
# step with what guard.py imports.
FILES=(guard.py engine.py collectors.py facts.py rules.py knowledge.py checker.py report.py)

[ "$(id -u)" -eq 0 ] || { echo "Run me with sudo."; exit 1; }

if [ "${1:-}" = "--uninstall" ]; then
    systemctl disable --now claude-guard.timer 2>/dev/null || true
    rm -f "$UNIT_DIR/claude-guard.service" "$UNIT_DIR/claude-guard.timer"
    rm -rf "$LIB_DIR"
    systemctl daemon-reload
    echo "Timer and its copy of the scan removed. Past reports in /var/lib/claude-guard were left in place."
    exit 0
fi

STAGE=""
DONE=no
# However this script ends early, no half-made or older timer stays behind.
clean_up() {
    [ -z "$STAGE" ] || rm -rf "$STAGE"
    [ "$DONE" = no ] || return 0
    systemctl disable --now claude-guard.timer 2>/dev/null || true
    rm -f "$UNIT_DIR/claude-guard.service" "$UNIT_DIR/claude-guard.timer"
    rm -rf "$LIB_DIR"
    systemctl daemon-reload || true
    echo "Not installed. The daily scan is off until this script succeeds." >&2
}
fail() { echo "FAILED: $1" >&2; exit 1; }

[ -x /usr/bin/python3 ] || { echo "No /usr/bin/python3 -- install python3 first."; exit 1; }
for f in scan.sh "${FILES[@]}"; do
    # A link could make root copy some other file into a folder everyone can read.
    if [ ! -f "$SCRIPT_DIR/$f" ] || [ -L "$SCRIPT_DIR/$f" ]; then
        echo "$SCRIPT_DIR/$f is missing or is a link. Get a fresh copy: git checkout -- $f"
        exit 1
    fi
done

# Older units go first: they ran the scan straight from this folder. Removing
# them also means a unit that is a link is never written through.
trap clean_up EXIT
systemctl disable --now claude-guard.timer 2>/dev/null || true
rm -f "$UNIT_DIR/claude-guard.service" "$UNIT_DIR/claude-guard.timer"

# Built beside the final place and moved in whole, so nothing from an earlier
# install stays behind.
[ -d /usr/libexec ] || install -d -m 755 -o root -g root /usr/libexec
STAGE="$(mktemp -d "$LIB_DIR.XXXXXX")"
install -m 755 -o root -g root "$SCRIPT_DIR/scan.sh" "$STAGE/scan.sh"
for f in "${FILES[@]}"; do
    install -m 644 -o root -g root "$SCRIPT_DIR/$f" "$STAGE/$f"
done
chmod 755 "$STAGE"
rm -rf "$LIB_DIR"
mv -T "$STAGE" "$LIB_DIR"

# Verify, don't assume.
"$LIB_DIR/scan.sh" --check || fail "accounts other than root could change what the timer runs."

cat > "$UNIT_DIR/claude-guard.service" <<UNIT
[Unit]
Description=Claude Guard security scan

[Service]
Type=oneshot
ExecStart=$LIB_DIR/scan.sh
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
chmod 644 "$UNIT_DIR/claude-guard.service" "$UNIT_DIR/claude-guard.timer"
systemctl daemon-reload

# Ask systemd what it would really run. A file of your own in
# claude-guard.service.d, or a unit in a place that wins over this one, could
# still point somewhere else.
WILL_RUN="$(systemctl show claude-guard.service -p ExecStart --value)"
case "$WILL_RUN" in
    *"path="*"path="*) fail "systemd would run more than the scan. See: systemctl cat claude-guard.service" ;;
    *"path=$LIB_DIR/scan.sh ;"*) ;;
    *) fail "systemd would not run $LIB_DIR/scan.sh. See: systemctl cat claude-guard.service" ;;
esac

# So the installing user -- and nobody else -- can read their own reports. The
# leading 2 gives new reports the folder's group; without it each new one would
# belong to root's group and the app could not open it.
OWNER_GROUP="$(id -gn "${SUDO_USER:-root}")"
install -d -m 2750 -o root -g "$OWNER_GROUP" /var/lib/claude-guard
chmod 0640 /var/lib/claude-guard/*.json 2>/dev/null || true
chgrp "$OWNER_GROUP" /var/lib/claude-guard/*.json 2>/dev/null || true

systemctl enable --now claude-guard.timer
DONE=yes
echo
echo "Installed. The scan runs from $LIB_DIR, which only root can change."
echo "Reports in /var/lib/claude-guard are readable by root and group $OWNER_GROUP only."
echo "Next run:"
systemctl list-timers claude-guard.timer --no-pager | sed -n '1,2p'
echo
echo "  Run one now:      sudo systemctl start claude-guard.service"
echo "  See the output:   journalctl -u claude-guard.service -n 30 --no-pager"
echo "  Latest report:    /var/lib/claude-guard/latest.json"
echo "  After an update:  run this again, so the daily scan gets it too"
DROPINS="$(systemctl show claude-guard.service -p DropInPaths --value)"
if [ -n "$DROPINS" ]; then
    echo
    echo "You have settings of your own for this service: $DROPINS"
    echo "They still apply. Check that nothing in them runs a file from your home folder."
fi
if [ -f "$OLD_KEY" ]; then
    echo
    echo "An API key from an older version is still in $OLD_KEY. Nothing uses it any more."
    echo "You can delete that file, and revoke the key if you use it for nothing else."
fi
