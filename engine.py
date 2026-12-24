"""Turns raw observations into ranked, plain-language findings by fixed rules.

    collectors.py -> facts.py -> rules.py + knowledge.py -> checker.py -> report

No model, no network, no key. The same observations always give the same report,
byte for byte, because nothing outside them is read: even the time is one of
the observations.

SECURITY NOTE -- read before changing this file.

Collected output is partly attacker-influenceable: unit descriptions, process
names, hostnames and firewall comments can all contain text chosen by someone
else. The rules match it against fixed formats and never follow it, quote it
into a command, or read anything they do not recognise as good news. A report
that the independent checker disputes is never shown as "good".
"""

from __future__ import annotations

import checker
import rules
from collectors import Observation
from report import Report


def analyse(observations: list[Observation]) -> Report:
    report = rules.judge(observations)
    payload = report.as_dict()
    payload["observations"] = [o.as_dict() for o in observations]
    problems = checker.check(payload)
    report.audit = {"ok": not problems, "problems": problems}
    if problems:
        # The rules and the checker read the same output differently. One of
        # them is wrong, and a person has to look; it must not pass as fine.
        if report.overall == "good":
            report.overall = "incomplete"
        report.headline = ("This report failed Claude Guard's own cross-check, so do not rely on it. "
                           + report.headline)
        report.points = [f"Cross-check: {p}" for p in problems[:2]] + report.points[:2]
    return report
