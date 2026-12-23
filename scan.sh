#!/usr/bin/env bash
# Scheduled Claude Guard scan, run by claude-guard.service.
#
# Stores the report under /var/lib/claude-guard and raises a desktop
# notification on every logged-in graphical session if anything needs attention,
# or if the scan could not check everything: a guard that has gone blind must say
# so instead of looking quiet.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON=/usr/bin/python3       # standard library only, so no virtualenv
STATE_DIR="/var/lib/claude-guard"
REPORT="$STATE_DIR/latest.json"

# Reports describe open ports, sudo membership, LAN neighbours and logins --
# recon material for anyone else with a local account. Readable by root and the
# owning group only; install-timer.sh sets that group to the installing user so
# the app can still read its own history without a password prompt.
mkdir -p "$STATE_DIR"
chmod 0750 "$STATE_DIR"
umask 0027

if ! "$PYTHON" "$SCRIPT_DIR/guard.py" --json > "$STATE_DIR/.tmp.json" 2>"$STATE_DIR/last-run.log"; then
    echo "scan failed -- see $STATE_DIR/last-run.log" >&2
    exit 1
fi
mv "$STATE_DIR/.tmp.json" "$REPORT"
cp "$REPORT" "$STATE_DIR/report-$(date +%Y%m%d-%H%M%S).json"
# Keep the 30 most recent reports so you can see drift over time.
ls -1t "$STATE_DIR"/report-*.json 2>/dev/null | tail -n +31 | xargs -r rm -f

read -r COUNT GAPS OVERALL <<<"$("$PYTHON" - "$REPORT" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
bad = [f for f in d.get("findings", []) if f.get("severity") in ("critical", "high", "medium")]
gaps = [c for c in d.get("checks", []) if c.get("state") == "unknown" and c.get("essential")]
print(len(bad), len(gaps), d.get("overall", "unknown"))
PY
)"

echo "scan complete: overall=$OVERALL, $COUNT item(s) needing attention, $GAPS check(s) not completed"
if [ "${COUNT:-0}" -gt 0 ]; then
    MESSAGE="Claude Guard: $COUNT item(s) need attention"
elif [ "$OVERALL" = "incomplete" ]; then
    MESSAGE="Claude Guard could not complete ${GAPS:-some} check(s)"
else
    exit 0
fi

# Notify each logged-in user's graphical session.
while read -r uid _rest; do
    bus="/run/user/$uid/bus"
    [ -S "$bus" ] || continue
    sudo -u "#$uid" DBUS_SESSION_BUS_ADDRESS="unix:path=$bus" \
        notify-send -u normal -i security-medium \
        "$MESSAGE" \
        "Run: sudo $PYTHON $SCRIPT_DIR/guard.py" 2>/dev/null || true
done < <(loginctl list-users --no-legend 2>/dev/null | awk '{print $1}')
