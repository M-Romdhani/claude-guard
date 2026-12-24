"""The daily scan runs as root, so nothing it runs may be editable by anyone else.

The first class needs no special rights. The second runs the real installer, so
it needs root, and is skipped without it. It works in a mount namespace of its
own: the installer's folders are empty temporary ones there and systemctl is a
stand-in, so the computer running the tests is not changed.
"""

import ast
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
LIB_DIR = "/usr/libexec/claude-guard-timer"


def loaded_by(module: str, seen: set | None = None) -> set:
    """Every file of ours that this one imports, directly or not."""
    seen = set() if seen is None else seen
    seen.add(module)
    for node in ast.walk(ast.parse((HERE / module).read_text())):
        names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
            [node.module or ""] if isinstance(node, ast.ImportFrom) else []
        for name in (n.split(".")[0] + ".py" for n in names):
            if (HERE / name).exists() and name not in seen:
                loaded_by(name, seen)
    return seen


class WhatTheTimerRuns(unittest.TestCase):
    def setUp(self):
        self.installer = (HERE / "install-timer.sh").read_text()
        self.scan = (HERE / "scan.sh").read_text()

    def test_the_unit_runs_the_installed_copy(self):
        unit = re.search(r"claude-guard\.service\" <<UNIT\n(.*?)\nUNIT\n", self.installer, re.S).group(1)
        self.assertIn(f"\nLIB_DIR={LIB_DIR}\n", self.installer)
        self.assertEqual(re.findall(r"^Exec\w*=.*", unit, re.M), ["ExecStart=$LIB_DIR/scan.sh"])
        self.assertNotIn("SCRIPT_DIR", unit)
        self.assertNotIn("Environment", unit)

    def test_the_copy_holds_everything_the_scan_loads_and_nothing_else(self):
        copied = re.search(r"^FILES=\((.*?)\)", self.installer, re.M).group(1).split()
        self.assertEqual(sorted(copied), sorted(loaded_by("guard.py")))
        self.assertEqual(set(re.findall(r"\$SCRIPT_DIR/([\w.]+)", self.scan)), {"guard.py"})

    def test_a_copy_that_others_can_change_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:        # /tmp is open to everyone
            shutil.copy(HERE / "scan.sh", folder)
            result = subprocess.run([f"{folder}/scan.sh", "--check"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("sudo ./install-timer.sh", result.stderr)

    def test_python_loads_nothing_from_the_caller(self):
        options = re.search(r"^PYTHON=\((.*?)\)", self.scan, re.M).group(1).split()
        with tempfile.TemporaryDirectory() as folder:
            home = Path(folder)
            version = subprocess.run([options[0], "-c", "import sys; print('%d.%d' % sys.version_info[:2])"],
                                     capture_output=True, text=True).stdout.strip()
            packages = home / ".local" / "lib" / f"python{version}" / "site-packages"
            packages.mkdir(parents=True)
            for name in ("json", "argparse", "facts", "sitecustomize", "usercustomize"):
                for place in (home, packages):
                    (place / f"{name}.py").write_text("print('PLANTED')\nraise SystemExit(9)\n")
            result = subprocess.run(
                [*options, str(HERE / "guard.py"), "--help"], cwd=home, capture_output=True, text=True,
                env={"HOME": folder, "PYTHONPATH": folder})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("PLANTED", result.stdout)

    def test_nobody_is_told_to_run_an_editable_file_as_root(self):
        """The two installers are the exception: a person starts them, once."""
        for path in [*HERE.glob("*.py"), *HERE.glob("*.sh"), HERE / "README.md", *(HERE / "docs").glob("*.md")]:
            for line in path.read_text().splitlines():
                if "don't use" not in line:
                    self.assertNotRegex(line, r"sudo\b[^`]*(python|guard\.py|scan\.sh|app\.py)", path.name)


STAND_IN = r"""#!/bin/bash
# Answers what install-timer.sh asks, from the unit files it wrote.
units=/etc/systemd/system
case "$*" in
    *"-p ExecStart "*)
        found=()
        while IFS= read -r line; do
            case "$line" in
                ExecStart=) found=() ;;
                ExecStart=*) found+=("${line#ExecStart=}") ;;
            esac
        done < <(cat $units/claude-guard.service $units/claude-guard.service.d/*.conf 2>/dev/null)
        for command in "${found[@]}"; do echo "{ path=$command ; argv[]=$command ; ignore_errors=no }"; done ;;
    *"-p DropInPaths "*) ls $units/claude-guard.service.d/*.conf 2>/dev/null ;;
    "enable --now claude-guard.timer") touch /var/lib/timer-is-on ;;
    "disable --now claude-guard.timer") rm -f /var/lib/timer-is-on ;;
esac
"""

SETUP = r"""
set -e
for folder in /usr/libexec /etc/systemd/system /var/lib; do mount -t tmpfs -o mode=755 tmpfs $folder; done
mount --bind "$WORK/systemctl" /usr/bin/systemctl
set +e
cd "$WORK/project"
# What systemd would do with the installed unit.
start() { "$(sed -n 's/^ExecStart=//p' /etc/systemd/system/claude-guard.service)"; }
state() { [ -e /var/lib/timer-is-on ] && echo TIMER-ON || echo TIMER-OFF; }
"""


@unittest.skipUnless(os.geteuid() == 0 and shutil.which("unshare"), "runs the real installer, so it needs root")
class TheRealInstaller(unittest.TestCase):
    OWNER = 23456          # stands for the user whose folder this is

    def setUp(self):
        self.work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.work)
        self.work.chmod(0o755)
        project = self.work / "project"
        project.mkdir()
        for f in [*HERE.glob("*.py"), *HERE.glob("*.sh")]:
            shutil.copy(f, project)
        for path in [project, *project.iterdir()]:
            os.chown(path, self.OWNER, self.OWNER)
        (self.work / "systemctl").write_text(STAND_IN)
        (self.work / "systemctl").chmod(0o755)

    def run_there(self, script: str) -> str:
        result = subprocess.run(["unshare", "--mount", "bash", "-c", SETUP + script],
                                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "WORK": str(self.work)},
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, timeout=60)
        return result.stdout

    def test_a_later_edit_in_the_folder_does_not_reach_what_root_runs(self):
        out = self.run_there(r"""
            ./install-timer.sh >/dev/null; state
            for f in *.py; do echo "print('EDITED')" >> $f; done
            sed -i '2i echo EDITED' scan.sh
            start; echo "exit $?"
            cat /var/lib/claude-guard/last-run.log /var/lib/claude-guard/latest.json""")
        self.assertIn("TIMER-ON", out)
        self.assertIn("scan complete", out)
        self.assertIn("exit 0", out)
        self.assertNotIn("EDITED", out)

    def test_only_root_can_change_any_of_it(self):
        out = self.run_there(rf"""
            ./install-timer.sh >/dev/null
            find {LIB_DIR} -printf '%U %m %y %p\n'""")
        lines = out.split("\n")[:-1]
        self.assertEqual(len(lines), 10, out)
        for line in lines:
            self.assertRegex(line, r"^0 (755|644) [df] ")

    def test_it_replaces_an_older_timer_even_through_a_link(self):
        out = self.run_there(rf"""
            echo "ExecStart=$PWD/scan.sh" > old-unit
            ln -s "$PWD/old-unit" /etc/systemd/system/claude-guard.service
            mkdir {LIB_DIR}; touch {LIB_DIR}/left-behind.py
            ./install-timer.sh >/dev/null; state
            cat old-unit; stat -c '%F' /etc/systemd/system/claude-guard.service
            sed -n '/^ExecStart/p' /etc/systemd/system/claude-guard.service; ls {LIB_DIR}""")
        self.assertIn(f"TIMER-ON\nExecStart={self.work}/project/scan.sh\nregular file\n"
                      f"ExecStart={LIB_DIR}/scan.sh\n", out)
        self.assertNotIn("left-behind", out)

    def test_an_older_timer_stops_and_says_what_to_do(self):
        out = self.run_there(r"""
            mkdir -p /etc/systemd/system; echo "ExecStart=$PWD/scan.sh" > /etc/systemd/system/claude-guard.service
            start; echo "exit $?"; ls /var/lib""")
        self.assertIn("sudo ./install-timer.sh\nexit 1\n", out)
        self.assertNotIn("claude-guard", out.split("exit 1\n")[1])

    def test_it_stays_off_when_something_is_wrong(self):
        folder = "/etc/systemd/system/claude-guard.service.d"
        for name, before in {
            "an open folder above": "chmod g+w /usr/libexec",
            "a folder above with another owner": f"chown {self.OWNER} /usr/libexec",
            "settings that run another file": f"mkdir {folder}; printf '[Service]\\nExecStart=\\nExecStart=%s\\n' $PWD/scan.sh > {folder}/mine.conf",
            "settings that run a second file": f"mkdir {folder}; printf '[Service]\\nExecStart=%s\\n' $PWD/scan.sh > {folder}/mine.conf",
            "a link among the files": "ln -sf /etc/shadow report.py",
            "a missing file": "rm facts.py",
        }.items():
            with self.subTest(name):
                self.setUp()
                out = self.run_there(before + r"""
                    ./install-timer.sh; echo "exit $?"; state; ls /usr/libexec /etc/systemd/system""")
                self.assertIn("exit 1\nTIMER-OFF\n", out)
                self.assertNotIn("claude-guard-timer", out.split("TIMER-OFF")[1])
                self.assertNotIn("claude-guard.timer", out.split("TIMER-OFF")[1])

    def test_new_reports_can_be_read_by_the_user_and_nobody_else(self):
        out = self.run_there(r"""
            mkdir /var/lib/claude-guard; touch /var/lib/claude-guard/.tmp.json    # from a scan that failed
            SUDO_USER=nobody ./install-timer.sh >/dev/null; start >/dev/null
            stat -c '%U %G %a %n' /var/lib/claude-guard /var/lib/claude-guard/*.json""")
        group = subprocess.run(["id", "-gn", "nobody"], capture_output=True, text=True).stdout.strip()
        self.assertIn(f"root {group} 2750 /var/lib/claude-guard\n", out)
        self.assertEqual(out.count(f"root {group} 640 /var/lib/claude-guard/"), 2, out)

    def test_uninstall_leaves_only_the_reports(self):
        out = self.run_there(r"""
            ./install-timer.sh >/dev/null; start >/dev/null; ./install-timer.sh --uninstall; state
            ls -A /usr/libexec /etc/systemd/system; ls /var/lib/claude-guard""")
        self.assertIn("TIMER-OFF\n/etc/systemd/system:\n\n/usr/libexec:\n", out)
        self.assertIn("latest.json", out)


if __name__ == "__main__":
    unittest.main()
