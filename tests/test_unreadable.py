"""Fine, bad and "could not read" must stay three different answers.

Every collector is broken in every way it can break. Whatever happens, the
report must not call the machine good, must not crash, and must keep every
finding that did not depend on the broken output.
"""

import random
import sys
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import engine  # noqa: E402
import knowledge as k  # noqa: E402
from bench import simulate as sim  # noqa: E402
from collectors import COLLECTORS, Observation  # noqa: E402

BREAKS = {
    "not installed": lambda o: replace(o, output="", ok=False, status="missing", exit_code=None, errors="x"),
    "timed out": lambda o: replace(o, output="", ok=False, status="timeout", exit_code=None),
    "denied": lambda o: replace(o, output="", ok=False, exit_code=1, errors="Permission denied"),
    "failed": lambda o: replace(o, output="", ok=False, exit_code=3, errors="something else"),
    "failed halfway": lambda o: replace(o, ok=False, exit_code=3, errors="lost connection"),
    "not collected": lambda o: None,
    "cut": lambda o: replace(o, output=o.output[:len(o.output) // 2], truncated=True),
    "garbage": lambda o: replace(o, output="\ufffd\ufffd<html>502 Bad Gateway</html>"),
    "another language": lambda o: replace(o, output="État : actif", errors="Aucun fichier ou dossier de ce type",
                                          exit_code=1, ok=False),
    "empty": lambda o: replace(o, output="", exit_code=0, ok=True, errors=""),
}
# Without these, no answer changes. ssh_settings and addresses only refine a
# finding, and firewall_rules has a second source when the settings are readable.
OPTIONAL = {"kernel", "lan_neighbours", "sudo_group", "recent_logins", "ssh_settings", "addresses",
            "reboot_packages", "firewall_rules", "firewall_config", "active_services"}
# Healthy output of this one IS empty.
EMPTY_IS_FINE = {"dpkg_health"}


def broken(obs: list, name: str, how: str) -> list:
    out = [BREAKS[how](o) if o.name == name else o for o in obs]
    return [o for o in out if o is not None]


class EveryCollectorEveryWay(unittest.TestCase):
    def test_never_good_when_something_that_matters_is_unread(self):
        clean = sim.observations(sim.State())
        self.assertEqual(engine.analyse(clean).overall, "good")
        for name in COLLECTORS:
            for how in BREAKS:
                if how == "empty" and name in EMPTY_IS_FINE or how == "cut" and name in EMPTY_IS_FINE:
                    continue
                with self.subTest(collector=name, how=how):
                    report = engine.analyse(broken(clean, name, how))
                    self.assertEqual(report.audit["problems"], [])
                    if name not in OPTIONAL:
                        self.assertNotEqual(report.overall, "good")
                        # Either it says "not read", or the emptiness itself is the
                        # problem (no settings at all means automatic updates are off).
                        self.assertTrue(report.findings or any(
                            c.state == "unknown" for c in report.checks))

    def test_no_firewall_answer_at_all_is_not_good(self):
        clean = sim.observations(sim.State())
        report = engine.analyse(broken(broken(clean, "firewall_rules", "denied"), "firewall_config", "denied"))
        self.assertEqual(report.overall, "incomplete")

    def test_a_break_elsewhere_loses_no_finding(self):
        needs = {c.id: set(c.collectors) for c in k.CHECKS}
        needs["auto-updates"] |= {"active_services"}
        shared = {"listening_ports", "firewall_rules", "firewall_config", "enabled_services",
                  "active_services", "clock", "addresses", "ssh_settings"}
        rng = random.Random(3)
        for n in range(120):
            obs = sim.observations(sim.draw(rng))
            before = {f.id for f in engine.analyse(obs).findings}
            name = rng.choice([c for c in COLLECTORS if c not in shared])
            how = rng.choice(list(BREAKS))
            after = {f.id for f in engine.analyse(broken(obs, name, how)).findings}
            own = {"upgradable": {"security-updates", "other-updates", "update-list-old"},
                   "apt_freshness": {"update-list-old", "auto-updates-stuck"}, "reboot_required": {"restart"},
                   "reboot_packages": set(), "dpkg_health": {"broken-packages"},
                   "auto_updates": {"auto-updates-off", "auto-updates-stuck"}, "os_release": {"support-ended"},
                   "sudo_group": {"several-admins", "remote-login-admin"},
                   "recent_logins": {"remote-login-public", "remote-login-admin", "remote-login-tunnel"}}
            lost = before - after - own.get(name, set())
            self.assertEqual(lost, set(), f"machine {n}: breaking {name} ({how}) lost {lost}")

    def test_the_check_that_needs_it_says_not_read(self):
        clean = sim.observations(sim.State())
        for name, check in [("clock", "support"), ("os_release", "support"), ("listening_ports", "network"),
                            ("enabled_services", "next-start"), ("enabled_services", "auto-updates"),
                            ("upgradable", "updates"), ("apt_freshness", "updates"),
                            ("auto_updates", "auto-updates"), ("reboot_required", "restart"),
                            ("dpkg_health", "packages"), ("sudo_group", "admins"), ("recent_logins", "logins")]:
            for how in ("not installed", "timed out", "denied", "not collected", "garbage"):
                if how == "garbage" and name == "dpkg_health":
                    continue             # any text from it is a problem to report
                with self.subTest(collector=name, how=how):
                    states = {c.id: c.state for c in engine.analyse(broken(clean, name, how)).checks}
                    self.assertEqual(states[check], "unknown")

    def test_without_the_list_of_running_services_nothing_is_assumed_to_run(self):
        waiting = sim.observations(sim.State(firewall="off", waiting=["smb"]))
        for how in BREAKS:
            ids = [f.id for f in engine.analyse(broken(waiting, "active_services", how)).findings]
            self.assertIn("next-start:smb", ids, how)

    def test_two_different_answers_from_one_collector_are_no_answer(self):
        clean = sim.observations(sim.State())
        ports = next(o for o in clean if o.name == "listening_ports")
        report = engine.analyse([*clean, replace(ports, output=ports.output + "\nx")])
        self.assertEqual(report.overall, "incomplete")

    def test_nothing_at_all(self):
        report = engine.analyse([])
        self.assertEqual(report.overall, "incomplete")
        self.assertEqual({c.state for c in report.checks}, {"unknown"})


class OlderHelper(unittest.TestCase):
    """What a helper installed before this version sends."""

    def older(self) -> list:
        def o(name, command, output, ok=True):
            return Observation(name, "", command, output, ok)
        return [
            o("listening_ports", "ss -tuln", "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
              "tcp   LISTEN 0      50           0.0.0.0:445       0.0.0.0:*"),
            o("firewall_service", "systemctl is-active ufw", "active"),
            o("firewall_rules", "ufw status verbose", "Status: inactive"),
            o("dpkg_health", "dpkg -C", "(no output)"),
            o("upgradable", "apt list --upgradable", "WARNING: apt does not have a stable CLI interface. "
              "Use with caution in scripts.\n\nListing...\nopenssl/noble-security 3.0-2 amd64 "
              "[upgradable from: 3.0-1]\n... [truncated, 9000 chars total]"),
            o("reboot_required", "cat /var/run/reboot-required",
              "cat: /var/run/reboot-required: No such file or directory", False),
            o("enabled_services", "systemctl list-unit-files --type=service --state=enabled",
              "smbd.service enabled enabled\nssh.service enabled enabled"),
        ]

    def test_still_understood_and_never_good(self):
        report = engine.analyse(self.older())
        ids = {f.id for f in report.findings}
        self.assertLessEqual({"firewall-off", "exposed:smb", "security-updates", "next-start:ssh"}, ids)
        self.assertTrue(report.engine["old_helper"])
        self.assertEqual(report.audit["problems"], [])

    def test_french_output_from_an_older_helper_is_unread_not_fine(self):
        obs = [replace(o, output="cat: /var/run/reboot-required: Aucun fichier ou dossier de ce type")
               if o.name == "reboot_required" else
               replace(o, output="En train de lister...\nopenssl/noble-security 3.0-2 amd64 "
                                 "[pouvant être mis à jour depuis : 3.0-1]") if o.name == "upgradable" else o
               for o in self.older()]
        states = {c.id: c.state for c in engine.analyse(obs).checks}
        self.assertEqual((states["restart"], states["updates"]), ("unknown", "unknown"))


if __name__ == "__main__":
    unittest.main()
