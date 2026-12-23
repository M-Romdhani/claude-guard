#!/bin/bash -p
# Scheduled Claude Guard scan, run by claude-guard.service.
#
# Stores the report under /var/lib/claude-guard and raises a desktop
# notification on every logged-in graphical session if anything needs attention,
# or if the scan could not check everything: a guard that has gone blind must say
# so instead of looking quiet.
#
# This runs as root, so install-timer.sh puts a root-owned copy of it, and of
# every file it loads, in /usr/libexec/claude-guard-timer. It refuses to run as
# root from anywhere that another account could change.
#
#   scan.sh            # scan, store the report, notify
#   scan.sh --check    # only say whether this copy is safe to run as root
set -uo pipefail

# Nothing here may depend on who called it or from which folder. -p in the first
# line does the same for bash's own start-up files.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)" || exit 1
cd /

# Standard library only. The options make Python ignore its environment
# variables (-E), packages in home folders (-s) and add-on packages (-S), so the
# only code it can load is its own and what lies next to guard.py.
PYTHON=(/usr/bin/python3 -E -s -S -B)
STATE_DIR="/var/lib/claude-guard"
REPORT="$STATE_DIR/latest.json"

# Print the first thing an account other than root could change: a folder above
# this one, this folder, or anything in it. A link counts, because what it
# points to can be somewhere else.
changeable_by_others() {
    local path="$SCRIPT_DIR" owner mode kind
    {
        while [ "$path" != / ]; do
            path="$(dirname "$path")"
            printf '%s\0' "$path"
        done
        find "$SCRIPT_DIR" -print0
    } 2>/dev/null | while IFS= read -r -d '' path; do
        read -r owner mode kind <<<"$(stat -c '%u %a %F' "$path")"
        if [ "$owner" != 0 ] || [ "$kind" = "symbolic link" ] || (( 8#${mode:-777} & 8#022 )); then
            echo "$path"
            return
        fi
    done
}

# notify TITLE TEXT -- in each logged-in user's graphical session.
notify() {
    local uid bus
    while read -r uid _; do
        bus="/run/user/$uid/bus"
        [ -S "$bus" ] || continue
        # A desktop that never answers must not hold up tomorrow's scan.
        timeout -k 5 10 sudo -u "#$uid" DBUS_SESSION_BUS_ADDRESS="unix:path=$bus" \
            notify-send -u normal -i security-medium "$1" "$2" 2>/dev/null || true
    done < <(loginctl list-users --no-legend 2>/dev/null)
}

if [ "${1:-}" = "--check" ] || [ "$(id -u)" -eq 0 ]; then
    FOUND="$(changeable_by_others)"
    if [ -n "$FOUND" ]; then
        echo "Not safe to run as root: an account other than root can change $FOUND" >&2
        echo "In your claude-guard folder, run: sudo ./install-timer.sh" >&2
        [ "${1:-}" = "--check" ] ||
            notify "Claude Guard's daily scan is off until you install it again" \
                   "In your claude-guard folder, run: sudo ./install-timer.sh"
        exit 1
    fi
    [ "${1:-}" != "--check" ] || exit 0
fi

# Reports describe open ports, sudo membership, LAN neighbours and logins --
# recon material for anyone else with a local account. Readable by root and the
# owning group only; install-timer.sh sets that group to the installing user so
# the app can still read its own history without a password prompt.
mkdir -p "$STATE_DIR"
chmod 0750 "$STATE_DIR"
umask 0027
# Left by a scan that failed, these would keep the group they had then.
rm -f "$STATE_DIR/.tmp.json" "$STATE_DIR/last-run.log"

if ! "${PYTHON[@]}" "$SCRIPT_DIR/guard.py" --json > "$STATE_DIR/.tmp.json" 2>"$STATE_DIR/last-run.log"; then
    echo "scan failed -- see $STATE_DIR/last-run.log" >&2
    exit 1
fi
mv "$STATE_DIR/.tmp.json" "$REPORT"
cp "$REPORT" "$STATE_DIR/report-$(date +%Y%m%d-%H%M%S).json"
# Keep the 30 most recent reports so you can see drift over time.
ls -1t "$STATE_DIR"/report-*.json 2>/dev/null | tail -n +31 | xargs -r rm -f

read -r COUNT GAPS OVERALL <<<"$("${PYTHON[@]}" -I - "$REPORT" <<'PY'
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

# The report is already stored where the user can read it, so the message never
# has to ask anyone to run something with sudo.
notify "$MESSAGE" "Open Claude Guard to read the report."
