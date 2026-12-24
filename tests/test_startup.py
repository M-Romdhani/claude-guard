"""What starts by itself: the collector on made-up folders, and what the rules make of it."""

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import checker  # noqa: E402
import collectors  # noqa: E402
import engine  # noqa: E402
import rules  # noqa: E402
from bench import simulate as sim  # noqa: E402
from bench.simulate import State  # noqa: E402


class Folders(unittest.TestCase):
    def setUp(self):
        self.root = Path(os.path.realpath(tempfile.mkdtemp()))
        self.addCleanup(shutil.rmtree, self.root)
        self.etc, self.lib = self.root / "etc", self.root / "lib"
        for folder in (self.etc / "multi-user.target.wants", self.lib, self.root / "dpkg" / "info"):
            folder.mkdir(parents=True)

    def unit(self, folder: Path, name: str, text: str, enabled: str = "multi-user.target.wants") -> Path:
        path = folder / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(text)
        if enabled:
            (self.etc / enabled).mkdir(exist_ok=True)
            (self.etc / enabled / name).symlink_to(path)
        return path

    def packaged(self, *paths) -> None:
        (self.root / "dpkg" / "info" / "demo.list").write_text("".join(f"{p}\n" for p in paths))

    def rows(self, loose: tuple = ()) -> list:
        """The collector's rows, in a world where only `loose` can be changed by med."""
        with mock.patch.object(collectors, "_who_could_change", lambda p: "med" if p in map(str, loose) else "root"):
            o = collectors.startup_files(self.root / "dpkg", (str(self.etc), str(self.lib)))
        self.assertEqual((o.status, o.exit_code), ("ran", 0))
        return [json.loads(line) for line in o.output.split("\n")]

    def test_ordinary_services_are_only_counted(self):
        self.packaged(self.unit(self.lib, "a.service", "[Service]\nExecStart=/usr/sbin/a\n"))
        self.assertEqual(self.rows(), [{"ordinary": 1}])

    def test_a_service_of_no_package(self):
        path = self.unit(self.etc, "b.service", "[Service]\nUser=web\nExecStart=-/usr/sbin/b --token s3cret\n")
        self.assertEqual(self.rows(), [
            {"unit": "b.service", "file": str(path), "package": "", "account": "web", "runs": ["/usr/sbin/b"],
             "changeable_by": "root", "changeable": ""}, {"ordinary": 0}])

    def test_what_a_timer_or_socket_starts_counts_too(self):
        self.unit(self.etc, "scan.service", "[Service]\nExecStart=/x\n", enabled="")
        self.unit(self.etc, "other.service", "[Service]\nExecStart=/y\n", enabled="")
        self.unit(self.etc, "scan.timer", "[Timer]\nOnCalendar=daily\n", "timers.target.wants")
        self.unit(self.etc, "x.timer", "[Timer]\nUnit=other.service\n", "timers.target.wants")
        self.assertEqual([r.get("unit") for r in self.rows()], ["other.service", "scan.service", None])

    def test_the_file_root_runs_can_be_changed(self):
        script = self.root / "scan.sh"
        script.write_text("#!/bin/sh\n")
        for line in (str(script), f"/bin/bash {script}", f"/usr/bin/env -i /bin/sh {script}"):
            with self.subTest(line):
                script.chmod(0o755 if "env" in line else 0o644)
                self.packaged(self.unit(self.etc, "c.service", f"[Service]\nExecStart={line}\n",
                                        enabled="" if (self.etc / "c.service").exists() else "multi-user.target.wants"))
                row = self.rows(loose=(script,))[0]
                self.assertEqual((row["unit"], row["changeable_by"], row["changeable"], row["package"]),
                                 ("c.service", "med", str(script), "demo"))

    def test_a_settings_file_is_not_a_program(self):
        settings = self.root / "c.conf"
        settings.write_text("x")
        settings.chmod(0o644)
        self.packaged(self.unit(self.etc, "d.service", f"[Service]\nExecStart=/usr/sbin/d {settings}\n"))
        self.assertEqual(self.rows(loose=(settings,)), [{"ordinary": 1}])

    def test_a_later_file_can_replace_the_command(self):
        self.packaged(self.unit(self.lib, "e.service", "[Service]\nExecStart=/usr/sbin/e\n"))
        loose = self.root / "own"
        loose.write_text("x")
        drop_in = self.unit(self.etc / "e.service.d", "own.conf", f"[Service]\nExecStart=\nExecStart={loose}\n", enabled="")
        self.assertEqual(self.rows(loose=(loose,))[0]["runs"], [str(loose)])
        self.assertEqual(self.rows(loose=(drop_in,))[0]["changeable"], str(drop_in))

    def test_a_template_is_found(self):
        self.packaged(self.unit(self.lib, "getty@.service", "[Service]\nExecStart=/sbin/getty %I\n", enabled=""))
        (self.etc / "multi-user.target.wants" / "getty@tty1.service").symlink_to(self.lib / "getty@.service")
        self.assertEqual(self.rows(), [{"ordinary": 1}])


def report_for(*rows, whole: bool = True):
    obs = sim.observations(State())
    o = next(o for o in obs if o.name == "startup_files")
    o.output = "\n".join([json.dumps(r) if isinstance(r, dict) else r for r in rows] + ['{"ordinary": 3}'] * whole)
    return engine.analyse(obs)


def row(**more) -> dict:
    return {"unit": "tool.service", "file": "/etc/systemd/system/tool.service", "account": "root",
            "runs": ["/usr/local/bin/tool"], "changeable_by": "root", "changeable": "", "package": "", **more}


class Judging(unittest.TestCase):
    def found(self, report) -> dict:
        self.assertEqual(report.audit["problems"], [])
        return {f.id: f.severity for f in report.findings}

    def test_a_service_added_by_hand_is_only_listed(self):
        report = report_for(row())
        self.assertEqual(self.found(report), {"startup-by-hand": "info"})
        self.assertEqual(report.overall, "good")

    def test_root_running_what_a_person_can_edit(self):
        loose = {"changeable_by": "med", "changeable": "/usr/local/bin/tool", "package": "tool"}
        self.assertEqual(self.found(report_for(row(**loose))), {"startup-editable:tool.service": "medium"})
        # The same file, run by that person's own account, gives nobody anything new.
        self.assertEqual(self.found(report_for(row(**loose, account="med"))), {})
        # The unit file itself is another matter: it can name any account.
        unit = {**loose, "account": "med", "changeable": "/etc/systemd/system/tool.service"}
        self.assertEqual(self.found(report_for(row(**unit))), {"startup-editable:tool.service": "medium"})

    def test_one_file_is_reported_once(self):
        # A service behind an open port, started at boot, from a file med can change.
        obs = sim.observations(State(listeners=[
            sim.Listener("tcp", 3000, "local", "node", kind="stranger", origin="personal", trouble="editable")]))
        port = next(json.loads(o.output) for o in obs if o.name == "port_programs")
        o = next(o for o in obs if o.name == "startup_files")
        same = row(runs=[port["file"]], changeable_by="med", changeable=port["file"], package="x")
        other = {**same, "unit": "b.service", "changeable": "/home/med/b", "runs": ["/home/med/b"]}
        o.output = "\n".join(json.dumps(r) for r in (same, other, {"ordinary": 1}))
        report = engine.analyse(obs)
        self.assertEqual({i: s for i, s in self.found(report).items() if "editable" in i},
                         {"editable-by-user:tcp/3000": "medium", "startup-editable:b.service": "medium"})

    def test_this_projects_own_old_timer_would_have_been_found(self):
        old = row(unit="claude-guard.service", runs=["/home/med/claude-guard/scan.sh"], changeable_by="med",
                  changeable="/home/med/claude-guard/scan.sh")
        self.assertIn("startup-editable:claude-guard.service", self.found(report_for(old)))

    def test_a_disguised_name(self):
        self.assertEqual(self.found(report_for(row(unit="systemd-netwrkd.service"))),
                         {"startup-lookalike:systemd-netwrkd.service": "medium"})
        self.assertEqual(self.found(report_for(row(unit="systemd-netwrkd.service", package="x", changeable_by="unknown"))), {})
        self.assertEqual(self.found(report_for(row(unit="systemd-netlinkd.service"))),
                         {"startup-lookalike:systemd-netlinkd.service": "medium"})
        for name, words in (("systemd-netlinkd", "systemd has no such part"), ("systemd-netwrkd", "almost systemd-networkd")):
            self.assertIn(words, report_for(row(unit=f"{name}.service")).findings[0].what_it_means)
        for name in ("systemd-networkd", "ollama", "sshd", "redis", "claude-guard", "tailscaled", "nvidia-persistenced"):
            self.assertEqual(rules._twin(name + ".service"), "", name)

    def test_letters_apart(self):
        for a, b, n in (("abc", "abc", 0), ("abc", "abd", 1), ("abc", "ab", 1), ("abc", "acb", 1), ("", "ab", 2),
                        ("systemd-netwrkd", "systemd-networkd", 1), ("kitten", "sitting", 3)):
            self.assertEqual((rules._edits(a, b), rules._edits(b, a)), (n, n))

    def test_a_list_without_its_end_is_not_trusted(self):
        for report in (report_for(whole=False), report_for("null"), report_for('{"unit": 5}'),
                       report_for({"ordinary": True}, whole=False), report_for(row(extra=1))):
            self.assertEqual((report.overall, report.audit["problems"]), ("incomplete", []))

    def test_names_stay_data(self):
        report = report_for(row(unit="x;reboot.service", file="/etc/\u001b[2J", changeable_by="a\nb",
                                changeable="/etc/\u001b[2J"))
        text = json.dumps({**report.as_dict(), "observations": []})
        self.assertNotIn("x;reboot", text)
        self.assertNotIn("u001b", text)

    def test_the_checker_objects_when_it_is_left_out(self):
        obs = sim.observations(State(startup=[("backup.service", "editable")]))
        payload = {**engine.analyse(obs).as_dict(), "observations": [o.as_dict() for o in obs]}
        self.assertEqual(checker.check(payload), [])
        payload["findings"] = [f for f in payload["findings"] if not f["id"].startswith("startup-editable")]
        self.assertNotEqual(checker.check(payload), [])


if __name__ == "__main__":
    unittest.main()
