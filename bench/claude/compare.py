#!/usr/bin/env python3
"""Replays the comparison with Claude from saved files. No key, no network.

    python3 bench/claude/compare.py            # print the tables
    python3 bench/claude/compare.py --write    # and put them into README.md

Claude's answers are in answers/, the rules' first answers in each folder of
scans, and matching.json says by hand which finding belongs to which problem.
Only "rules now" is worked out here, by running today's rules on the scans.
"""

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))

import engine  # noqa: E402
from collectors import Observation  # noqa: E402

LEVELS = ["info", "low", "medium", "high", "critical"]
START, END = "<!-- tables: written by compare.py -->", "<!-- end of tables -->"


def load(name: str):
    return json.loads((HERE / name).read_text())


def rules_now(key: str) -> dict:
    report = engine.analyse([Observation(**o) for o in load(str(next(HERE.glob(f"*/{key}.json"))))])
    if report.audit["problems"]:
        raise SystemExit(f"scan {key}: the checker objects: {report.audit['problems']}")
    return {f.id: f.severity for f in report.findings}


def worst(levels) -> str:
    return max(levels, key=LEVELS.index, default="")


def said(findings: dict, wanted: list) -> str:
    """The highest severity among the findings that name this problem, or ""."""
    return worst(s for id, s in findings.items() if any(id.startswith(w) for w in wanted))


def made_up(match: dict) -> list:
    right, first = load("right_answers.json"), load("scans/rules_first_answer.json")
    out = ["| Scan | On the list | Claude, 1st time | Claude, 2nd time | Rules, before | Rules, now |",
           "|---|---|---|---|---|---|"]
    totals, both, same = [0] * 5, 0, 0
    extras: dict[str, list] = {}
    for key, answer in right.items():
        listed = answer["right"]
        row, seen = [len(listed)], []
        for run in ("1", "2"):
            findings = load(f"answers/{key}-{run}.json")["findings"]
            ids = match["claude"][f"{key}-{run}"]
            seen.append({i: f["severity"] for i, f in zip(ids, findings) if not i.startswith("+")})
            row.append(len(set(listed) & set(seen[-1])))
            for i in ids:
                if i.startswith("+"):
                    extras.setdefault(i[1:], []).append(key)
        before, now = dict(first[key]["findings"]), rules_now(key)
        named = set(now) | {old for old, new in match["renamed"].items() if new in now}
        row += [len(set(listed) & set(before)), len(set(listed) & named)]
        both += len(set(seen[0]) & set(seen[1]))
        same += sum(seen[0][i] == seen[1][i] for i in set(seen[0]) & set(seen[1]))
        totals = [a + b for a, b in zip(totals, row)]
        out.append(f"| {key} {answer['machine']} | " + " | ".join(map(str, row)) + " |")
    out.append("| **All ten** | " + " | ".join(f"**{t}**" for t in totals) + " |")
    out += ["", f"Of the {both} problems Claude named both times, it gave {same} the same severity twice and "
                f"{both - same} a different one. The rules give the same answer every time.", "",
            "True, not on the list, and noticed by Claude:", "",
            "| What | In scans | Do the rules say it now? |", "|---|---|---|"]
    for what, keys in extras.items():
        now = match["extras_now"].get(what)
        found = now and all(any(i.startswith(now) for i in rules_now(key)) for key in set(keys))
        out.append(f"| {what} | {', '.join(dict.fromkeys(keys))} | "
                   + ("yes" if found else "in a full scan with the new list of start-up services" if now else "no, on purpose")
                   + " |")
    return out


def fresh(match: dict, folder: str) -> tuple[list, dict]:
    truth, first = load(f"{folder}/truth.json"), load(f"{folder}/rules_first_answer.json")
    asked = any(f"{key}-1" in match["claude"] for key in truth)
    out = ["| Scan | Problem, as its author wrote it | Author |" + (" Claude |" if asked else "") + " Rules, first | Rules, now |",
           "|---|---|---|" + ("---|" if asked else "") + "---|---|"]
    count = dict.fromkeys(("problems", "claude", "first", "now", "claude false", "first false", "now false"), 0)
    alarms = []
    for key, t in truth.items():
        before, now = dict(first[key]["findings"]), rules_now(key)
        wanted = match["rules"][key]
        known = [w for group in wanted for w in group] + match["also"].get(key, [])
        for name, findings in (("first", before), ("now", now)):
            for i, s in findings.items():
                if s in LEVELS[2:] and not any(i.startswith(w) for w in known):
                    count[f"{name} false"] += 1
                    alarms.append(f"{key}, rules {name}: `{i}` ({s})")
        claude = {}
        if asked:
            for i, f in zip(match["claude"][f"{key}-1"], load(f"answers/{key}-1.json")["findings"]):
                claude[i] = worst([claude.get(i, "info"), f["severity"]])
                if i.startswith("+") and f["severity"] in LEVELS[2:]:
                    count["claude false"] += 1
        for n, p in enumerate(t["problems"], 1):
            cells = [claude.get(str(n), "")] if asked else []
            cells += [said(before, wanted[n - 1]), said(now, wanted[n - 1])]
            count["problems"] += 1
            for name, cell in zip(("claude", "first", "now") if asked else ("first", "now"), cells):
                count[name] += bool(cell)
            what = p["what"] if len(p["what"]) < 130 else p["what"][:127].rsplit(" ", 1)[0] + " ..."
            out.append(f"| {key} | {what} | {p['severity']} | " + " | ".join(c or "**missed**" for c in cells) + " |")
        if not t["problems"]:
            out.append(f"| {key} | none: this computer is in good order | | " + "| " * asked + "| |")
    line = f"Of {count['problems']} problems, " + (f"Claude named {count['claude']} and " if asked else "") \
        + f"the rules named {count['first']} at first and name {count['now']} now."
    out += ["", line, "", "Alarms of medium or more that are not on the author's list: "
            + (f"Claude {count['claude false']}, " if asked else "")
            + f"rules at first {count['first false']}, rules now {count['now false']}."]
    out += [f"- {a}" for a in alarms]
    return out, count


def tables() -> str:
    match = load("matching.json")
    parts = [["### Ten scans made with this project's own simulator", "", *made_up(match)],
             ["### Four scans the rules had never seen (author 1)", "", *fresh(match, "fresh")[0]],
             ["### Four more, after the rules had learned from those (author 2)", "",
              *fresh(match, "fresh2")[0]]]
    return "\n\n".join("\n".join(p) for p in parts)


if __name__ == "__main__":
    text = tables()
    print(text)
    if sys.argv[1:] == ["--write"]:
        page = (HERE / "README.md").read_text()
        head, rest = page.split(START)
        (HERE / "README.md").write_text(head + START + "\n\n" + text + "\n\n" + END + rest.split(END)[1])
