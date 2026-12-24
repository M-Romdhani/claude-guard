#!/usr/bin/env python3
"""Where does it get slow or give up?   python3 bench/stress.py   (about 40 s)

Sizes far beyond a desktop, then output made to be as slow as possible to read.
"""

from __future__ import annotations

import sys
import time
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import engine  # noqa: E402
from bench import simulate as sim  # noqa: E402
from bench.simulate import Listener, Rule, State  # noqa: E402


def ports(n: int) -> State:
    return State(firewall="off", listeners=[
        Listener("tcp", 1025 + i, "any", "node", kind="stranger") for i in range(n)])


def firewall(n: int, m: int) -> State:
    return State(listeners=[Listener("tcp", 1025 + i, "any", "node", kind="stranger") for i in range(m)],
                 rules=[Rule("ALLOW" if i % 2 else "DENY", [(1025 + i % 5000,) * 2], "tcp",
                             f"10.{i // 256 % 256}.{i % 256}.0/24") for i in range(n)])


def updates(n: int) -> State:
    return State(updates=[(f"package-{i}", "security") for i in range(n)])


def swap(name: str, text: str) -> list:
    return [replace(o, output=text) if o.name == name else o for o in sim.observations(State())]


CASES = {
    "typical desktop": lambda: sim.observations(State(updates=[("vim", "normal")] * 20)),
    "1,000 open ports": lambda: sim.observations(ports(1000)),
    "10,000 open ports": lambda: sim.observations(ports(10_000)),
    "1,000 firewall rules, 100 ports": lambda: sim.observations(firewall(1000, 100)),
    "3,000 firewall rules, 1,000 ports": lambda: sim.observations(firewall(3000, 1000)),
    "300 rules for every port, 50 ports": lambda: sim.observations(State(
        listeners=ports(50).listeners, rules=[Rule("ALLOW" if i % 2 else "DENY", [], "", f"10.0.{i % 256}.{i // 256}")
                                              for i in range(300)])),
    "2,500 pending updates": lambda: sim.observations(updates(2500)),
    "200,000 spaces in one firewall line": lambda: swap(
        "firewall_rules", "Status: active\nDefault: deny (incoming)\nTo Action From\n-- ------ ----\n" + " " * 200_000 + "x"),
    "100 firewall lines of 2,000 characters": lambda: swap(
        "firewall_rules", "Status: active\nDefault: deny (incoming)\nTo Action From\n-- ------ ----\n"
        + "\n".join(["a " * 990 + "ALLOW IN x"] * 100)),
    "100 port lines of brackets": lambda: swap(
        "listening_ports", "\n".join(['tcp LISTEN 0 0 0.0.0.0:80 0.0.0.0:* ' + '("' * 900] * 100)),
    "100 update lines of dots": lambda: swap("upgradable", "\n".join(["a" + "." * 1900 + "/"] * 100)),
}


def run(name: str) -> tuple:
    obs = CASES[name]()
    start = time.perf_counter()
    report = engine.analyse(obs)
    return name, time.perf_counter() - start, report.overall, len(report.audit["problems"])


def main() -> int:
    disputed = 0
    print(f"{'case':<42} {'seconds':>8}  verdict")
    with ProcessPoolExecutor(max_workers=3) as pool:
        for name, seconds, overall, problems in pool.map(run, CASES):
            disputed += problems
            print(f"{name:<42} {seconds:>8.3f}  {overall}{'  DISPUTED' if problems else ''}", flush=True)
    return 1 if disputed else 0


if __name__ == "__main__":
    raise SystemExit(main())
