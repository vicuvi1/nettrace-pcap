"""The documentation shows real output: every console block is run again and compared.

    python3 tests/test_docs.py --write     put the current output into the pages
"""
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from nettrace.site import totals  # noqa: E402

PAGES = ["README.md", "docs/EXAMPLES.md"]
BLOCK = re.compile(r"```console\n\$ (.*)\n((?:.*\n)*?)```")


def run(cmd: str) -> str:
    return subprocess.run(["bash", "-c", cmd], cwd=ROOT, capture_output=True, text=True).stdout


class Documentation(unittest.TestCase):
    maxDiff = None

    def test_console_blocks_print_what_they_show(self):
        for page in PAGES:
            for cmd, shown in BLOCK.findall((ROOT / page).read_text()):
                with self.subTest(page=page, cmd=cmd):
                    self.assertTrue(shown)
                    self.assertEqual(run(cmd), shown, "run: python3 tests/test_docs.py --write")

    def test_links_and_pictures_exist(self):
        for page in [*ROOT.glob("*.md"), *(ROOT / "docs").glob("*.md")]:
            text = re.sub(r"^```.*?^```", "", page.read_text(), flags=re.M | re.S)
            for t in re.findall(r"\]\(([^)\s]+)\)", text) + re.findall(r'(?:src|srcset)="([^"]+)"', text):
                path, _, anchor = t.partition("#")
                if "://" in t:
                    continue
                target = (page.parent / path).resolve() if path else page
                with self.subTest(page=page.name, link=t):
                    self.assertTrue(target.exists())
                    if anchor:
                        heads = [re.sub(r"[^\w\- ]", "", h.lower()).replace(" ", "-") for h in re.findall(r"^#+ (.*)$", target.read_text(), re.M)]
                        self.assertIn(anchor, heads)

    def test_headline_numbers_match_the_stored_results(self):
        cases = sorted((ROOT / "cases").iterdir())
        role = lambda r: [c for c in cases if json.loads((c / "case.json").read_text())["role"] == r]
        held, practice = role("held back"), role("development")
        first, bare = totals(held, "first-conclusion.json"), totals(held, "first-conclusion-no-alerts.json")
        readme, method = (ROOT / "README.md").read_text(), (ROOT / "docs/METHOD.md").read_text()
        self.assertIn(f"named the infected computer in {first['right']} of {first['cases']} new cases", readme)
        self.assertIn(f"found {first['found']} of {first['total']} published answers", readme)
        self.assertIn(f"only {bare['right']} of the {bare['cases']} computers and {bare['found']} of the {bare['total']} answers", readme)
        for label, r in (("**Held back, frozen rules**", first), ("Held back, frozen rules, without Suricata", bare), ("Held back, after the fixes (not a fair test)", totals(held, "conclusion.json")),
                         ("Practice, first try", totals(practice, "first-conclusion.json")), ("Practice, after improving the rules (not a fair test)", totals(practice, "conclusion.json"))):
            self.assertIn(f"| {label} | {r['cases']} | {r['right']} | {r['found']} of {r['total']} |", method.replace("**37 of 45**", "37 of 45"))
        for name in ("bigFlows", "smallFlows"):
            c = json.loads((ROOT / f"controls/{name}.json").read_text())
            self.assertRegex(method, rf"\| {name}[^|]*\| {c['computers']} \| {c['with_alerts']['infected']} \| {c['with_alerts']['warnings']} \|")


if __name__ == "__main__":
    if "--write" in sys.argv:
        for page in PAGES:
            p = ROOT / page
            p.write_text(BLOCK.sub(lambda m: f"```console\n$ {m[1]}\n{run(m[1])}```", p.read_text()))
    else:
        unittest.main()
