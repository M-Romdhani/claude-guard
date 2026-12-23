"""The commands themselves: read-only, in one language, and honest about failure."""

import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import collectors  # noqa: E402


def run(*argv):
    with mock.patch.dict(collectors.COLLECTORS, {"probe": ("", list(argv))}):
        return collectors.run_one("probe")


class Running(unittest.TestCase):
    def test_output_exit_code_and_errors_are_kept_apart(self):
        o = run("sh", "-c", "echo out; echo err >&2; exit 3")
        self.assertEqual((o.output, o.errors, o.exit_code, o.ok, o.status), ("out", "err", 3, False, "ran"))

    def test_the_users_language_and_path_are_not_passed_on(self):
        with mock.patch.dict(os.environ, {"LC_ALL": "fr_FR.UTF-8", "LANGUAGE": "fr", "PATH": "/nowhere"}):
            o = run("sh", "-c", "echo $LC_ALL $LANGUAGE $PATH")
        self.assertEqual(o.output, "C /usr/sbin:/usr/bin:/sbin:/bin")

    def test_a_bad_byte_does_not_stop_the_scan(self):
        self.assertEqual(run("printf", r"a\377b").output, "a\ufffdb")

    def test_missing_is_not_empty(self):
        o = run("no-such-command-here")
        self.assertEqual((o.status, o.ok, o.output), ("missing", False, ""))

    def test_a_cut_is_recorded(self):
        with mock.patch.object(collectors, "MAX_OUTPUT_CHARS", 10):
            o = run("echo", "0123456789abcdef")
        self.assertEqual((o.output, o.truncated), ("0123456789", True))

    def test_every_collector_answers_here(self):
        for o in collectors.collect_all():
            self.assertIn(o.status, ("ran", "missing", "timeout", "failed"), o.name)


class ReadOnly(unittest.TestCase):
    def test_no_command_can_change_anything(self):
        allowed = {
            "date": {"-u", "+%s"}, "uname": {"-r"}, "ip": {"-brief", "address", "show", "neigh"},
            "ss": {"-tulnp"}, "ufw": {"status", "verbose"}, "sshd": {"-T"}, "dpkg": {"-C"},
            "apt": {"list", "--upgradable"}, "apt-config": {"dump", "APT::Periodic"},
            "getent": {"group", "sudo"}, "last": {"-i", "-n", "20"},
            "systemctl": {"list-unit-files", "list-units", "--type=service,socket,timer",
                          "--type=service,socket", "--state=enabled", "--state=active", "--no-pager",
                          "--no-legend", "--plain"},
        }
        for name, (_, argv) in collectors.COLLECTORS.items():
            if argv[0] in ("cat", "stat"):
                continue
            self.assertLessEqual(set(argv[1:]), allowed[argv[0]], name)

    def test_it_stands_alone(self):
        # The polkit helper imports this one file, as root, from its own folder.
        source = Path(collectors.__file__).read_text()
        for module in ("facts", "rules", "knowledge", "engine", "report", "checker", "actions"):
            self.assertNotRegex(source, rf"(?m)^\s*(import|from) {module}\b")


if __name__ == "__main__":
    unittest.main()
