#!/usr/bin/env python3
"""Writes docs/rules.md from knowledge.py, so the page and the rules agree.

    python3 docs/make_rules_page.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import knowledge as k  # noqa: E402


def _source(key: str) -> str:
    return f"[{key}]({k.SOURCES[key]})" if key else "none, own judgement"


def page() -> str:
    how = k.__doc__.split("HOW SEVERITY IS SET\n\n")[1].strip().split("\n\n")
    out = ["# The rules", "",
           f"Rules version {k.RULES_VERSION}. Written by `docs/make_rules_page.py` from `knowledge.py`; "
           "do not edit by hand.", "",
           "\"Own judgement\" means no public source was found that rates it, so the reason is all there "
           "is. If you disagree with a severity, change it in `knowledge.py` and, for the second opinion, "
           "in the short table at the top of `checker.py`.", "",
           "## How severity is set", "", " ".join(how[0].split()), ""]
    out += [f"- **{line.split()[0]}**: {' '.join(line.split()[1:])}" for line in how[1].split("\n")]
    out += ["", " ".join(how[2].split()), "",
            "## Programs that can be reached from the network", "",
            "| Program | Ports | Severity | Why | Source |", "|---|---|---|---|---|"]
    order = {s: i for i, s in enumerate(reversed(k.SEVERITIES))}
    for s in sorted(k.SERVICES, key=lambda s: order[s.severity]):
        by_proto = {}
        for proto, port in sorted(s.ports):
            by_proto.setdefault(proto, []).append(port)
        ports = "; ".join(f"{p.upper()} {_ranges(n)}" for p, n in sorted(by_proto.items()))
        out.append(f"| {s.name} | {ports} | {s.severity} | {s.why} | {_source(s.source)} |")
    out += ["", "SSH moves with its settings: keys only is info, passwords is medium, passwords with root "
            "login is high, and accounts without a password is critical. Settings that could not be read "
            "count as passwords.", "",
            "A port that is on none of these lists is reported as unrecognised. These are waved through as "
            f"normal, by port number alone ({_source(k.EXPECTED_SOURCE)}): "
            + ", ".join(f"{p.upper()} {n} {what}" for (p, n), what in k.EXPECTED_PORTS.items())
            + ". UDP ports from 32768 to 60999 are counted as short-lived.", "",
            "## Everything else", "", "| Finding | Severity | Why | Source |", "|---|---|---|---|"]
    for j in k.JUDGEMENTS.values():
        out.append(f"| {j.title} | {j.severity} | {j.why} | {_source(j.source)} |")
    out += ["", "## When a machine is called good", "",
            "Only when nothing is at medium or above and every check below that could have raised such a "
            "finding was read in full. Otherwise the verdict is \"not fully checked\".", "",
            "| Check | Worst it can raise | Needed for \"good\" | Reads |", "|---|---|---|---|"]
    for c in k.CHECKS:
        out.append(f"| {c.title} | {c.worst} | {'yes' if c.essential else 'no'} | "
                   + ", ".join(f"`{n}`" for n in c.collectors) + " |")
    return "\n".join(out) + "\n"


def _ranges(ports: list) -> str:
    out, start = [], ports[0]
    for a, b in zip(ports, [*ports[1:], None]):
        if b != a + 1:
            out.append(str(start) if start == a else f"{start}-{a}")
            start = b
    return ", ".join(out)


if __name__ == "__main__":
    target = Path(__file__).with_name("rules.md")
    target.write_text(page())
    print(f"wrote {target}")
