"""Decisions saved before the rules existed must still be found."""

import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import decisions  # noqa: E402

SMB = {"id": "exposed:smb", "title": "File sharing (Samba) can be reached from the network",
       "fix_command": "sudo systemctl disable --now smbd nmbd"}
UPDATES = {"id": "security-updates", "title": "3 security updates are waiting",
           "fix_command": "sudo apt update && sudo apt upgrade"}
FIREWALL = {"id": "firewall-off", "title": "The firewall is off", "fix_command": "sudo ufw enable"}
STRANGER = {"id": "unknown-programs:tcp/4444", "title": "1 unrecognised port", "fix_command": ""}


class Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.file = Path(folder.name) / "claude-guard" / "decisions.json"
        patch = mock.patch.object(decisions, "STATE_FILE", self.file)
        patch.start()
        self.addCleanup(patch.stop)

    def saved_earlier(self, key, status="ignored", days=3):
        when = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
        self.file.parent.mkdir(parents=True, exist_ok=True)
        self.file.write_text(json.dumps({key: {"status": status, "title": "worded by a model", "when": when}}))


class FromBefore(Base):
    """The keys on the left are what the previous version wrote."""

    def test_found_by_what_the_fix_does(self):
        for key, finding in [
            ("service-disable:smbd|service-disable:nmbd", SMB),
            ("service-disable:nmbd|service-disable:smbd", SMB),
            ("service-mask:smbd|service-mask:nmbd", SMB),
            ("apt-update:|apt-upgrade:", UPDATES),
            ("apt-upgrade:", UPDATES),
            ("ufw-enable:", FIREWALL),
        ]:
            with self.subTest(key=key):
                self.saved_earlier(key)
                self.assertEqual(decisions.status_of(finding), "ignored")
                self.assertEqual(decisions.annotate([finding])[decisions.key_for(finding)][0], "ignored")

    def test_a_different_fix_does_not_match(self):
        self.saved_earlier("service-disable:smbd")
        self.assertIsNone(decisions.status_of(SMB))
        self.saved_earlier("apt-update:")
        self.assertIsNone(decisions.status_of(UPDATES))
        self.saved_earlier("sha:0123456789abcdef")
        self.assertIsNone(decisions.status_of(STRANGER))

    def test_a_new_decision_replaces_the_old_one(self):
        self.saved_earlier("ufw-enable:")
        decisions.record(FIREWALL, decisions.APPLIED)
        self.assertEqual(list(decisions.load()), ["rule:firewall-off"])

    def test_stop_ignoring_removes_the_old_one(self):
        self.saved_earlier("ufw-enable:")
        decisions.forget(FIREWALL)
        self.assertEqual(decisions.load(), {})


class Now(Base):
    def test_the_id_is_the_key_whatever_the_title_says(self):
        decisions.record(UPDATES, decisions.IGNORED)
        self.assertEqual(decisions.status_of(dict(UPDATES, title="7 security updates are waiting")), "ignored")

    def test_another_unknown_port_is_another_decision(self):
        decisions.record(STRANGER, decisions.IGNORED)
        self.assertIsNone(decisions.status_of(dict(STRANGER, id="unknown-programs:tcp/4444,tcp/5555")))

    def test_applied_long_ago_and_back(self):
        self.saved_earlier("rule:firewall-off", "applied")
        self.assertEqual(decisions.annotate([FIREWALL])["rule:firewall-off"][0], "came back")

    def test_reports_from_before_keep_their_own_keys(self):
        old = {"title": "Firewall is disabled", "fix_command": "sudo ufw enable"}
        self.assertEqual(decisions.key_for(old), "ufw-enable:")

    def test_a_damaged_file_is_an_empty_one(self):
        self.file.parent.mkdir(parents=True)
        for text in ("", "[]", "{"):
            self.file.write_text(text)
            self.assertEqual(decisions.load(), {})


if __name__ == "__main__":
    unittest.main()
