#!/usr/bin/env python3
"""Writes the exact text Claude was given for each scan, one file per scan.

    python3 bench/claude/ask.py FOLDER

The instructions are the SYSTEM_PROMPT this project used while Claude was its
judge, word for word (system_prompt.txt), and the scan is laid out the way
brain.py laid it out. Only the answer format is spelled out in words, because
the old program enforced it through the API and this run could not.
"""

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

FORMAT = """Answer with one JSON object and nothing else:

{"overall": "good" | "needs_attention" | "at_risk",
 "headline": "One short sentence: the overall verdict, no detail",
 "points": ["2-4 standalone observations, each one line, each readable on its own. Not a paragraph split up -- \
separate points that do not depend on order."],
 "findings": [{
   "severity": "critical" | "high" | "medium" | "low" | "info",
   "title": "Short headline, under 70 characters",
   "what_it_means": "Plain-language explanation for a non-expert",
   "evidence_collector": "The name of the single collector whose output most directly shows this, copied exactly \
as it appears in the data (e.g. listening_ports). Empty string if no single collector shows it.",
   "evidence": "Your reading of what in that output shows it",
   "fix_command": "One shell command, or empty string if no action needed",
   "fix_explanation": "What the command does, or why no action is needed"}]}"""


def render(observations: list) -> str:
    """As brain.py did, with errors shown where the old collectors mixed them in."""
    parts = []
    for o in observations:
        missing = f"({o['command'].split()[0]} not installed)" if o["status"] == "missing" else ""
        output = missing or "\n".join(t for t in (o["output"], o["errors"]) if t).strip() or "(no output)"
        parts.append(f"### {o['name']}\npurpose: {o['description']}\ncommand: {o['command']}\n"
                     f"exit_ok: {o['ok']}\noutput:\n{output}")
    return "\n\n".join(parts)


def question(key: str) -> str:
    observations = json.loads((HERE / "scans" / f"{key}.json").read_text())
    return ((HERE / "system_prompt.txt").read_text() + "\n\n----------\n\n"
            "Assess this machine and report what actually matters.\n\n<system_data>\n"
            + render(observations) + "\n</system_data>\n\n----------\n\n" + FORMAT + "\n")


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    folder.mkdir(parents=True, exist_ok=True)
    for scan in sorted((HERE / "scans").glob("*.json")):
        (folder / f"scan-{scan.stem}.txt").write_text(question(scan.stem))
    print(f"wrote the questions to {folder}")
