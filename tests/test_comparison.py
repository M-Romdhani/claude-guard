"""The saved comparison with Claude can be replayed, and its page says what the replay says."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from bench.claude import ask, compare  # noqa: E402


class Comparison(unittest.TestCase):
    def test_the_page_is_up_to_date(self):
        # compare.py also stops when the checker objects to today's report on any saved scan.
        page = (ROOT / "bench" / "claude" / "README.md").read_text()
        self.assertEqual(page.split(compare.START)[1].split(compare.END)[0].strip(), compare.tables(),
                         "run: python3 bench/claude/compare.py --write")

    def test_every_finding_of_claude_is_matched(self):
        match = compare.load("matching.json")
        answers = sorted((ROOT / "bench" / "claude" / "answers").glob("*.json"))
        self.assertEqual([a.stem for a in answers], sorted(match["claude"]))
        for a in answers:
            self.assertEqual(len(json.loads(a.read_text())["findings"]), len(match["claude"][a.stem]), a.stem)

    def test_the_questions_hold_nothing_but_the_old_prompt_and_the_scan(self):
        prompt = (ROOT / "bench" / "claude" / "system_prompt.txt").read_text()
        for key in ("01", "14"):
            text = ask.question(key)
            self.assertTrue(text.startswith(prompt))
            for word in ("right_answers", "truth.json", "rules.py", "firewall-off"):
                self.assertNotIn(word, text)

    def test_the_saved_scans_cannot_be_written_over(self):
        script = ROOT / "bench" / "claude" / "make_scans.py"
        for where in ([], [str(script.parent / "scans")]):
            self.assertNotEqual(subprocess.run([sys.executable, script, *where], capture_output=True).returncode, 0)
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(subprocess.run([sys.executable, script, folder], capture_output=True).returncode, 0)


if __name__ == "__main__":
    unittest.main()
