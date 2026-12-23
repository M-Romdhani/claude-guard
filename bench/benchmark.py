#!/usr/bin/env python3
"""How often is the engine right, and what do the traps cost a simpler script?

    python3 bench/benchmark.py [machines] [seed]        # default 4000, about 20 s

Every machine comes from bench/simulate.py, so the right answer is known. The
comparison is a short script of the kind people write by hand: it reads the
same commands and looks for the obvious words. It is NOT a comparison with
Claude, which was not run: that needs a key and real money, and the old
prompt's answers have no agreed right answer to score against.
"""

from __future__ import annotations

import random
import re
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import engine  # noqa: E402
from bench import simulate as sim  # noqa: E402

# What the simple script can say, so the comparison is on questions it tries.
SHARED = ("firewall-off", "exposed", "security-updates", "restart")


def simple_script(obs: list) -> set:
    text = {o.name: o.output for o in obs}
    out = set()
    if "ufw.service" not in text["active_services"]:            # "is the ufw service running?"
        out.add("firewall-off")
    for line in text["listening_ports"].split("\n")[1:]:        # "anything not on 127.0.0.1?"
        parts = line.split()
        if len(parts) > 4 and "127.0.0.1" not in parts[4]:
            known = sim.PROGRAMS.get((parts[0], int(parts[4].rsplit(":", 1)[1])))
            if known:
                out.add(f"exposed:{known[1]}")
    if re.search(r"-security", text["upgradable"]):
        out.add("security-updates")
    if "restart required" in text["reboot_required"]:
        out.add("restart")
    return out


def shared(ids) -> set:
    return {i for i in ids if i.split(":")[0] in SHARED}


def work(job: tuple) -> Counter:
    seed, count = job
    rng, c = random.Random(seed), Counter()
    for _ in range(count):
        state = sim.draw(rng)
        obs, truth = sim.observations(state), sim.truth(state)
        start = time.perf_counter()
        report = engine.analyse(obs)
        c["ns"] += int((time.perf_counter() - start) * 1e9)
        got = {f.id: f.severity for f in report.findings}
        c["machines"] += 1
        c["findings"] += len(truth)
        c["missed"] += len(set(truth) - set(got))
        c["false"] += len(set(got) - set(truth))
        c["severity"] += sum(got[i] != truth[i] for i in set(got) & set(truth))
        c["disputed"] += bool(report.audit["problems"])
        c["wrong machines"] += got != truth
        c["verdict " + report.overall] += 1
        want, simple = shared(truth), shared(simple_script(obs))
        c["shared"] += len(want)
        c["simple missed"] += len(want - simple)
        c["simple false"] += len(simple - want)
        c["simple wrong machines"] += simple != want
        c["simple missed firewall"] += "firewall-off" in want - simple
        c["simple false exposed"] += sum(i.startswith("exposed") for i in simple - want)
    return c


def main() -> int:
    machines = int(sys.argv[1]) if len(sys.argv) > 1 else 4000
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    parts = 8
    total = Counter()
    with ProcessPoolExecutor(max_workers=4) as pool:
        for c in pool.map(work, [(seed * 1000 + i, machines // parts) for i in range(parts)]):
            total += c
    n = total["machines"]
    print(f"{n} invented machines, {total['findings']} true findings (seed {seed})")
    print(f"  engine: {total['missed']} missed, {total['false']} false, {total['severity']} wrong severity, "
          f"{total['wrong machines']} machines not fully right")
    print(f"  checker: {total['disputed']} reports disputed")
    print(f"  time: {total['ns'] / n / 1e6:.2f} ms per report, rules and checker together")
    print("  verdicts: " + ", ".join(f"{k[8:]} {v}" for k, v in sorted(total.items()) if k.startswith("verdict")))
    print(f"simple script, on the {total['shared']} findings it tries to make:")
    print(f"  {total['simple missed']} missed, {total['simple false']} false, "
          f"{total['simple wrong machines']} of {n} machines not fully right")
    print(f"  firewall off but called on: {total['simple missed firewall']}; "
          f"services called exposed that nobody can reach: {total['simple false exposed']}")
    return 1 if total["wrong machines"] or total["disputed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
