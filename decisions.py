"""Remembers what you decided about each finding, across scans.

Without this the app re-lists everything after every scan and you cannot tell
"I fixed this" from "I skipped this" from "I never looked at this". For a
security tool that ambiguity is the worst failure it has: it lets someone
believe they are finished when they are not.

The rules give every finding a stable id, and that id is the key. Decisions
saved before the rules existed were keyed on what the fix does (the helper
actions it maps to), because the model reworded its titles between runs. Those
are still found: a finding with no decision under its own id is looked up by
its fix, and saving a new decision moves it to the id.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import actions

# How long after applying a fix its reappearance still counts as "applied"
# rather than "came back".
RECENT = timedelta(hours=6)

APPLIED = "applied"
IGNORED = "ignored"

STATE_FILE = (
    Path(os.environ.get("XDG_STATE_HOME") or (Path.home() / ".local" / "state"))
    / "claude-guard" / "decisions.json"
)


def key_for(finding: dict) -> str:
    """The finding's own id, or the older fix-based key for older reports."""
    if finding.get("id"):
        return "rule:" + finding["id"]
    return _fix_key(finding)


def _fix_key(finding: dict) -> str:
    cmd = (finding.get("fix_command") or "").strip()
    plan = actions.plan(cmd) if cmd else None
    if plan:
        return "|".join(f"{s.action_id}:{s.param or ''}" for s in plan)
    basis = cmd or finding.get("title", "")
    return "sha:" + hashlib.sha256(basis.encode()).hexdigest()[:16]


def _what_it_does(fix_key: str) -> frozenset:
    """An older key as a set of effects, so that "smbd nmbd" and "nmbd smbd",
    disable and mask, or an upgrade with and without a refresh are one thing."""
    if fix_key.startswith(("sha:", "rule:")):
        return frozenset({fix_key})
    steps = {("stop:" + s.split(":", 1)[1]) if s.startswith(("service-disable:", "service-mask:")) else s
             for s in fix_key.split("|")}
    return frozenset(steps - {"apt-update:"} or steps)


def _find(finding: dict, data: dict) -> str | None:
    """The key this finding's decision is stored under, if there is one."""
    key = key_for(finding)
    if key in data:
        return key
    if finding.get("id"):
        wanted = _what_it_does(_fix_key(finding))
        for old in data:
            if not old.startswith("rule:") and _what_it_does(old) == wanted:
                return old
    return None


def load() -> dict:
    try:
        data = json.loads(STATE_FILE.read_text())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _save(data: dict) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2))
    tmp.replace(STATE_FILE)


def record(finding: dict, status: str) -> None:
    data = load()
    if (old := _find(finding, data)) is not None:
        del data[old]
    data[key_for(finding)] = {
        "status": status,
        "title": finding.get("title", ""),
        "when": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    _save(data)


def forget(finding: dict) -> None:
    data = load()
    if (key := _find(finding, data)) is not None:
        del data[key]
        _save(data)


def status_of(finding: dict, data: dict | None = None) -> str | None:
    data = data if data is not None else load()
    key = _find(finding, data)
    return data[key]["status"] if key else None


def annotate(findings: list[dict]) -> dict[str, tuple[str, str]]:
    """Map finding key -> badge text for a whole report, in one read.

    A finding recorded as applied that is present again is the interesting case:
    either the fix did not hold or something switched it back on. Saying so is
    more useful than silently listing it as new.
    """
    data = load()
    now = datetime.now(timezone.utc)
    out = {}
    for f in findings:
        entry = data.get(_find(f, data) or "")
        if not entry:
            continue
        when = entry.get("when", "")
        if entry["status"] == IGNORED:
            out[key_for(f)] = ("ignored", when)
            continue
        # A fix applied minutes ago that is still reported has usually not
        # failed -- apt holds packages back, a service needs a reboot. Calling
        # that "came back" reads as an accusation and is often wrong. Only a
        # finding that returns much later has actually returned.
        try:
            age = now - datetime.fromisoformat(when)
        except ValueError:
            age = timedelta.max
        out[key_for(f)] = (("applied" if age < RECENT else "came back"), when)
    return out
