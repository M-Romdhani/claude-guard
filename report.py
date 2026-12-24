"""The report every front end reads: guard.py, app.py, scan.sh, decisions.py.

The first block of Finding and Report is the format this project always had.
The rest is what fixed rules can add: a stable id, the reason for a severity, a
public source, and which checks were answered.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

OVERALL_VALUES = ("good", "incomplete", "needs_attention", "at_risk")


@dataclass
class Finding:
    severity: str              # critical | high | medium | low | info
    title: str                 # under 70 characters
    what_it_means: str
    evidence_collector: str    # the collector whose output shows it
    evidence: str              # what in that output shows it
    fix_command: str           # one shell command, or "" when there is none
    fix_explanation: str
    id: str = ""               # stable across scans, e.g. "exposed:smb"
    why_severity: str = ""
    source: str = ""           # URL, or ""


@dataclass
class Check:
    id: str
    title: str
    state: str                 # ok | problem | note | unknown
    detail: str                # one line, readable on its own
    collectors: list = field(default_factory=list)
    essential: bool = False    # could this check have raised something worth acting on?


@dataclass
class Report:
    overall: str               # one of OVERALL_VALUES
    headline: str
    points: list
    findings: list
    checks: list = field(default_factory=list)
    ports: list = field(default_factory=list)      # every listening socket and what became of it
    engine: dict = field(default_factory=dict)
    audit: dict = field(default_factory=dict)      # what checker.py said about this report

    def as_dict(self) -> dict:
        return asdict(self)
