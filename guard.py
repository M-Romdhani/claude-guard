#!/usr/bin/env python3
"""Claude Guard -- a security advisor for ordinary Linux desktops.

    python3 guard.py                 # scan and explain (never changes anything)
    python3 guard.py --json          # machine-readable output
    python3 guard.py --apply         # additionally offer fixes, one confirmation each
    python3 guard.py --why           # also show the reason and source for each severity
    python3 guard.py --full          # fuller data (firewall rules, SSH settings); asks for your password

Design: deterministic collectors gather facts, fixed rules judge them, a
separate checker re-reads the result, and a human approves every change.
Nothing is sent anywhere, and no key or account is needed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import engine
from collectors import Observation, collect_all
from report import Report

BOLD, DIM, RESET = "\033[1m", "\033[2m", "\033[0m"
COLOUR = {
    "critical": "\033[91m", "high": "\033[91m", "medium": "\033[93m",
    "low": "\033[94m", "info": "\033[90m",
}
BADGE = {"good": "\033[92mGOOD\033[0m", "incomplete": "\033[93mNOT FULLY CHECKED\033[0m",
         "needs_attention": "\033[93mNEEDS ATTENTION\033[0m", "at_risk": "\033[91mAT RISK\033[0m"}
MARK = {"ok": "\033[92mok\033[0m     ", "problem": "\033[93mproblem\033[0m",
        "note": "\033[90mnote\033[0m   ", "unknown": "\033[93mnot read\033[0m"}

# Installed by helper/install-helper.sh and owned by root. Asking it to read what
# only root can read is why nobody needs to start this file with sudo: a file
# your own account can edit is a file any program you run can edit.
HELPER = "/usr/libexec/claude-guard-helper"

# Commands we refuse to run under --apply no matter where they came from. Every
# command the rules can suggest is a constant, so nothing should ever match;
# this is the belt-and-braces check on that.
FORBIDDEN = [
    (re.compile(r"\brm\s+(-\w*\s+)*-\w*[rf]", re.I), "deletes files recursively/forcibly"),
    (re.compile(r"\b(mkfs|fdisk|parted)\b", re.I), "formats or repartitions disks"),
    (re.compile(r"\bdd\b.*\bof=/dev/", re.I), "writes directly to a device"),
    (re.compile(r"(curl|wget)[^|;&]*[|]\s*(sudo\s+)?(ba)?sh", re.I), "pipes a download into a shell"),
    (re.compile(r"\bufw\s+disable\b", re.I), "disables the firewall"),
    (re.compile(r"\bchmod\s+(-\w+\s+)*777\b", re.I), "makes files world-writable"),
    (re.compile(r">\s*/etc/(passwd|shadow|sudoers)", re.I), "overwrites a critical auth file"),
    (re.compile(r":\(\)\s*\{.*\};:", re.I), "is a fork bomb"),
]


def veto(command: str) -> str | None:
    for pattern, reason in FORBIDDEN:
        if pattern.search(command):
            return reason
    return None


def print_report(report: Report, why: bool = False) -> None:
    print(f"\n{BOLD}Claude Guard{RESET}  ->  {BADGE.get(report.overall, report.overall)}\n")
    print(f"{report.headline}\n")
    for point in report.points:
        print(f"  - {point}")
    print()

    for i, f in enumerate(report.findings, 1):
        tint = COLOUR.get(f.severity, "")
        print(f"{tint}{BOLD}[{f.severity.upper()}]{RESET} {BOLD}{i}. {f.title}{RESET}")
        print(f"   {f.what_it_means}")
        print(f"   {DIM}evidence: {f.evidence}{RESET}")
        if why:
            print(f"   {DIM}why {f.severity}: {f.why_severity}{RESET}")
            if f.source:
                print(f"   {DIM}source: {f.source}{RESET}")
        if f.fix_command:
            print(f"   {BOLD}fix:{RESET} {f.fix_command}")
        if f.fix_explanation:
            print(f"   {DIM}{f.fix_explanation}{RESET}")
        print()

    print(f"{BOLD}What was checked{RESET}")
    for c in report.checks:
        print(f"  {MARK.get(c.state, c.state)}  {c.detail}")
    if any(c.state == "unknown" for c in report.checks):
        print(f"\n  {DIM}'not read' means just that, not that it is fine. "
              f"python3 guard.py --full can read more.{RESET}")
    if report.engine.get("old_helper"):
        print(f"\n  {DIM}The installed helper is older than this copy and collects less. "
              f"Update it: sudo helper/install-helper.sh{RESET}")
    print()


def offer_fixes(report: Report) -> None:
    """The approval gate. Nothing here runs without the user typing 'yes'."""
    actionable = [f for f in report.findings if f.fix_command.strip()]
    if not actionable:
        print(f"{DIM}Nothing to apply.{RESET}")
        return

    print(f"{BOLD}--- Proposed fixes ({len(actionable)}) ---{RESET}")
    print(f"{DIM}Each one needs an explicit 'yes'. Anything else skips it.{RESET}\n")

    for f in actionable:
        reason = veto(f.fix_command)
        if reason:
            print(f"{COLOUR['high']}REFUSED{RESET} {f.title}")
            print(f"   {DIM}proposed: {f.fix_command}{RESET}")
            print(f"   Blocked because it {reason}. Not offered.\n")
            continue

        print(f"{BOLD}{f.title}{RESET}  [{f.severity}]")
        print(f"   $ {f.fix_command}")
        print(f"   {DIM}{f.fix_explanation}{RESET}")
        try:
            answer = input("   Run it? type 'yes' to confirm: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print("\nStopped.")
            return

        if answer != "yes":
            print(f"   {DIM}skipped{RESET}\n")
            continue

        # Runs in the user's own shell, so sudo prompts them for their password.
        # Claude Guard never holds or supplies credentials.
        result = subprocess.run(f.fix_command, shell=True)
        status = "ok" if result.returncode == 0 else f"exit {result.returncode}"
        print(f"   {DIM}-> {status}{RESET}\n")


def collect_with_helper() -> str:
    """The root-only reads, through the polkit helper. Judging stays here."""
    if not os.path.exists(HELPER):
        raise OSError("the helper is not installed; run: sudo helper/install-helper.sh")
    try:
        proc = subprocess.run(["pkexec", HELPER, "collect"], stdout=subprocess.PIPE, text=True)
    except FileNotFoundError:
        raise OSError("pkexec is not installed") from None
    if proc.returncode != 0:
        raise OSError(f"the helper was not allowed to run, or failed (exit {proc.returncode})")
    return proc.stdout


def read_observations(raw: str) -> list[Observation]:
    """Collector output from the helper, or from a saved report."""
    data = json.loads(raw)
    if isinstance(data, dict):
        data = data["observations"]
    if not isinstance(data, list) or not data:
        raise ValueError("there is no collector output in it")
    return [Observation(**o) for o in data]


def main() -> int:
    parser = argparse.ArgumentParser(description="Explain what actually matters about this machine's security.")
    parser.add_argument("--json", action="store_true", help="print the report as JSON and exit")
    parser.add_argument("--why", action="store_true", help="show the reason and source for each severity")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--full", action="store_true",
                        help="also read what only root can (firewall rules, SSH settings), through "
                             "the installed helper; your desktop asks for your password")
    source.add_argument("--observations", metavar="PATH",
                        help="judge collector output from PATH ('-' for stdin) instead of collecting. "
                             "Takes the privileged helper's output, or a saved report")
    parser.add_argument("--apply", action="store_true",
                        help="after reporting, offer each fix with a separate confirmation")
    args = parser.parse_args()

    if args.observations or args.full:
        try:
            if args.full:
                raw = collect_with_helper()
            elif args.observations == "-":
                raw = sys.stdin.read()
            else:
                raw = Path(args.observations).read_text()
            observations = read_observations(raw)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            print(f"Scan failed: could not read the collected output ({exc}).", file=sys.stderr)
            return 1
        print(f"{DIM}Using {len(observations)} pre-collected observations...{RESET}", file=sys.stderr)
    else:
        print(f"{DIM}Collecting system state (read-only)...{RESET}", file=sys.stderr)

        def progress(i, total, name):
            # Parsed by the GUI; harmless noise in a terminal.
            print(f"@@PROGRESS {i}/{total} {name}", file=sys.stderr, flush=True)

        observations = collect_all(on_progress=progress)

    print("@@PHASE judging", file=sys.stderr, flush=True)
    report = engine.analyse(observations)

    if args.json:
        # The observations ride along so a UI can show a finding's evidence as
        # the collector's real output rather than a description of it, and so
        # checker.py can check a saved report on its own.
        payload = report.as_dict()
        payload["observations"] = [o.as_dict() for o in observations]
        print(json.dumps(payload, indent=2))
        return 0

    print_report(report, why=args.why)
    if args.apply:
        offer_fixes(report)
    elif any(f.fix_command for f in report.findings):
        print(f"{DIM}Read-only run. Re-run with --apply to be offered these fixes one by one.{RESET}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
