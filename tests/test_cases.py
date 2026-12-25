"""Rerun every stored case. The saved conclusion must be exactly what the tool says today."""
import json
import unittest
from pathlib import Path

from nettrace.conclude import conclude, score
from nettrace.detect import analyse
from nettrace.logs import Logs

CASES = sorted(p for p in (Path(__file__).parent.parent / "cases").iterdir() if (p / "logs").is_dir())


class Cases(unittest.TestCase):
    def test_conclusions_can_be_repeated(self):
        for case in CASES:
            with self.subTest(case.name):
                logs = Logs(case / "logs")
                self.assertEqual(json.loads(json.dumps(conclude(analyse(logs), logs.meta))), json.loads((case / "conclusion.json").read_text()))

    def test_no_recording_or_malware_is_stored(self):
        bad = [p for p in Path(__file__).parent.parent.glob("cases/**/*") if p.suffix in {".pcap", ".pcapng", ".zip", ".exe", ".dll", ".pdf"}]
        self.assertEqual(bad, [])

    def test_practice_cases_name_the_right_computer(self):
        for case in CASES:
            if json.loads((case / "case.json").read_text())["role"] != "development":
                continue
            with self.subTest(case.name):
                s = score(json.loads((case / "conclusion.json").read_text()), json.loads((case / "answers.json").read_text()))
                self.assertEqual(s["wrongly_called_infected"], [])
                self.assertEqual([r for r in s["rows"] if r["what"] in ("infected computer", "control server") and r["result"] != "found"], [])
