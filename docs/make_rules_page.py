#!/usr/bin/env python3
"""Writes docs/rules.md from knowledge.py, so the page and the rules agree.

    python3 docs/make_rules_page.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import knowledge as k  # noqa: E402
import rules  # noqa: E402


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
            "These are waved through as normal by port number, unless the program behind them came from no "
            f"package ({_source(k.EXPECTED_SOURCE)}): "
            + ", ".join(f"{p.upper()} {n} {what}" for (p, n), what in k.EXPECTED_PORTS.items())
            + ". UDP ports from 32768 to 60999 are counted as short-lived.", "",
            "## Programs without an entry above", "",
            "The scan follows the port to the process, the file it runs and the package that installed the "
            "file. Nothing is guessed from a name. The first line that fits decides, and the severities are in "
            "the next table. Low needs all of this at once: it comes from the distribution, the file matches "
            "its package's checksum, only root can change it, it is not a script, and it runs under an account "
            "made for services (number 1 to 999, or 61184 to 65534). Everything else is medium. One step lower when only some addresses can reach it "
            "or the firewall could not be read.", "",
            "| Where it came from | What the report says |", "|---|---|"]
    out += [f"| {kind} | {text} |" for kind, text in rules._WHAT_IT_IS.items()]
    out += ["| unseen | The port is listed as unrecognised, because the program belongs to another account and "
            "the scan ran without administrator rights. |", "",
            "## Everything else", "", "| Finding | Severity | Why | Source |", "|---|---|---|---|"]
    for j in k.JUDGEMENTS.values():
        out.append(f"| {j.title} | {j.severity} | {j.why} | {_source(j.source)} |")
    out += ["", "## When a machine is called good", "",
            "Only when nothing is at medium or above and every check below that could have raised such a "
            "finding was read in full. Otherwise the verdict is \"not fully checked\". One exception: a scan "
            "without administrator rights cannot see which files other accounts' programs run from. It says so, "
            "and that alone does not change the verdict.", "",
            "| Check | Worst it can raise | Needed for \"good\" | Reads |", "|---|---|---|---|"]
    for c in k.CHECKS:
        out.append(f"| {c.title} | {c.worst} | {_needed(c)} | "
                   + ", ".join(f"`{n}`" for n in c.collectors) + " |")
    return "\n".join(out) + "\n"


def _needed(c) -> str:
    if c.id == "programs":
        return "in a full scan"
    return "yes" if c.essential else f"no: {c.optional}" if c.optional else "no"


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
