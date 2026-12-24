"""Promises the README makes about the whole project."""

import ast
import csv
import importlib.machinery
import importlib.util
import re
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

import actions  # noqa: E402
import checker  # noqa: E402
import guard  # noqa: E402
import knowledge as k  # noqa: E402
from bench import simulate as sim  # noqa: E402
from docs import make_rules_page  # noqa: E402
import engine  # noqa: E402


class NothingLeavesThisComputer(unittest.TestCase):
    def test_no_network_code_and_no_packages_to_install(self):
        known = {p.stem for p in HERE.glob("*.py")} | {"gi"}
        for path in [*HERE.glob("*.py"), HERE / "helper" / "claude-guard-helper"]:
            for node in ast.walk(ast.parse(path.read_text())):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                    [node.module or ""] if isinstance(node, ast.ImportFrom) else []
                for name in (n.split(".")[0] for n in names):
                    with self.subTest(file=path.name, module=name):
                        self.assertTrue(name in known or name in sys.stdlib_module_names)
                        self.assertNotIn(name, {"urllib", "http", "ssl", "ftplib", "smtplib", "asyncio", "requests"})
                        # The checker uses it for one thing: turning an address into bytes.
                        self.assertTrue(name != "socket" or path.name == "checker.py")
        source = (HERE / "checker.py").read_text()
        self.assertEqual(set(re.findall(r"socket\.(\w+)", source)), {"inet_pton", "AF_INET", "AF_INET6"})


class Commands(unittest.TestCase):
    def test_every_command_the_rules_can_give_is_known_and_harmless(self):
        import random
        rng, seen = random.Random(11), set()
        for _ in range(600):
            for f in engine.analyse(sim.observations(sim.draw(rng))).findings:
                seen.add(f.fix_command)
        self.assertGreater(len(seen), 12)
        for command in seen | checker.COMMANDS:
            self.assertIsNone(guard.veto(command), command)

    def test_the_common_fixes_can_still_be_applied_from_the_app(self):
        for command in ("sudo ufw enable", "sudo apt update && sudo apt upgrade", "sudo apt update",
                        "sudo systemctl reboot", "sudo systemctl disable --now smbd nmbd",
                        "sudo systemctl disable --now cups-browsed"):
            self.assertIsNotNone(actions.plan(command), command)

    def test_the_app_and_the_helper_allow_the_same_units(self):
        path = str(HERE / "helper" / "claude-guard-helper")
        loader = importlib.machinery.SourceFileLoader("helper_script", path)
        module = importlib.util.module_from_spec(importlib.util.spec_from_loader("helper_script", loader))
        dont = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        try:
            loader.exec_module(module)
        finally:
            sys.dont_write_bytecode = dont
        self.assertEqual(module.UNIT_ALLOWLIST, actions.UNIT_ALLOWLIST)


class Tables(unittest.TestCase):
    def test_every_severity_has_a_reason(self):
        for x in [*k.SERVICES, *k.JUDGEMENTS.values()]:
            self.assertGreater(len(x.why), 20, x)
            self.assertIn(x.severity, k.SEVERITIES)
            self.assertTrue(x.source == "" or x.source in k.SOURCES, x.source)

    def test_no_port_is_both_normal_and_judged(self):
        judged = [p for s in k.SERVICES for p in s.ports]
        self.assertEqual(len(judged), len(set(judged)))
        self.assertFalse(set(judged) & set(k.EXPECTED_PORTS) or set(judged) & set(k.DESKTOP_APPS))

    def test_the_rules_page_is_up_to_date(self):
        self.assertEqual((HERE / "docs" / "rules.md").read_text(), make_rules_page.page(),
                         "run: python3 docs/make_rules_page.py")

    @unittest.skipUnless(Path("/usr/share/distro-info/ubuntu.csv").is_file(), "needs distro-info-data")
    def test_support_dates_match_debians_own_list(self):
        for name, column in (("ubuntu", "eol"), ("debian", "eol-lts")):
            with open(f"/usr/share/distro-info/{name}.csv", newline="") as handle:
                for row in csv.DictReader(handle):
                    if row["series"] in k.SUPPORT_ENDS:
                        with self.subTest(row["series"]):
                            self.assertEqual(k.SUPPORT_ENDS[row["series"]], row.get(column) or row["eol"])
                            if row["series"] in checker.LAST_SUPPORTED:
                                self.assertEqual(checker.LAST_SUPPORTED[row["series"]],
                                                 k.SUPPORT_ENDS[row["series"]][:7])


if __name__ == "__main__":
    unittest.main()
