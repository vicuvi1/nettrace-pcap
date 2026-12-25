"""nettrace: find the infected computer in a network recording."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

from .conclude import as_text, conclude, score
from .detect import analyse
from .extract import extract, have_docker
from .fetch import fetch
from .logs import Logs
from .report import report
from .site import build


def coloured(text: str) -> str:
    """In a terminal, use the same colours as the report: pink for strong evidence, yellow for weaker."""
    text = re.sub(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]", "?", text)  # names come from attackers and could carry terminal commands
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return text
    text = re.sub(r"^(INFECTED  .*|HIGH(?= \())", "\033[1;30;48;5;211m\\1\033[0m", text, flags=re.M)
    return re.sub(r"^MEDIUM(?= \()", "\033[1;30;48;5;221mMEDIUM\033[0m", text, flags=re.M)


def write(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="nettrace", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyse", help="read extracted logs and print a conclusion")
    a.add_argument("case", type=Path, help="a folder in cases/, or any folder made by 'extract'")
    a.add_argument("--brief", action="store_true", help="only the verdict and one line per server")
    a.add_argument("--no-alerts", action="store_true", help="ignore every Suricata alert")
    a.add_argument("--save", action="store_true", help="write conclusion.json into the case folder")
    a = sub.add_parser("extract", help="turn a recording into logs (needs Docker)")
    a.add_argument("recording", type=Path)
    a.add_argument("out", type=Path)
    a.add_argument("--rules", type=Path, help="Suricata rules file, for example emerging-all.rules")
    a = sub.add_parser("fetch", help="download a case's recording. It may contain live malware")
    a.add_argument("case", type=Path)
    a.add_argument("--to", type=Path, default=Path(".work/pcaps"))
    a = sub.add_parser("score", help="compare the saved conclusion with the published answers")
    a.add_argument("case", type=Path, nargs="+")
    a.add_argument("--first", action="store_true", help="score the first conclusion, written before the answers were opened")
    a.add_argument("--first-no-alerts", action="store_true", help="the same, but the run without any Suricata alert")
    a.add_argument("--brief", action="store_true", help="one line per case")
    a = sub.add_parser("report", help="write one offline HTML page for a case")
    a.add_argument("case", type=Path)
    a.add_argument("--to", type=Path, help="default: out/<case>.html")
    a = sub.add_parser("site", help="build the project page and every case report")
    a.add_argument("--to", type=Path, default=Path("out/site"))
    args = p.parse_args(argv)
    try:
        if args.cmd == "analyse":
            folder = args.case / "logs" if (args.case / "logs").is_dir() else args.case
            logs = Logs(folder, ids=not args.no_alerts)
            c = conclude(analyse(logs), logs.meta)
            print(coloured(as_text(c, args.brief)))
            if args.save:
                write(args.case / "conclusion.json", c)
        elif args.cmd == "extract":
            if not have_docker():
                raise RuntimeError("Docker is not running. It is needed to run Zeek and Suricata")
            m = extract(args.recording, args.out, args.rules)
            print(f"{m['recording']}: " + ", ".join(f"{k} {v}" for k, v in m["logs"].items()))
        elif args.cmd == "report":
            to = args.to or Path("out") / f"{args.case.resolve().name}.html"
            to.parent.mkdir(parents=True, exist_ok=True)
            to.write_text(report(args.case), encoding="utf-8")
            print(f"Open {to} in a browser")
        elif args.cmd == "site":
            build(Path(__file__).parent.parent, args.to)
            print(f"Open {args.to / 'index.html'} in a browser")
        elif args.cmd == "fetch":
            print(fetch(args.case, args.to))
        else:
            file = "first-conclusion-no-alerts.json" if args.first_no_alerts else "first-conclusion.json" if args.first else "conclusion.json"
            total: Counter = Counter()
            for case in args.case:
                if not (case / "answers.json").exists():
                    print(f"{case.name}: no answers were published, so it cannot be scored")
                    continue
                s = score(json.loads((case / file).read_text()), json.loads((case / "answers.json").read_text()))
                print(f"{case.name}: {s['found']} of {s['total']} found, {s['lead_only']} only as a lead, {s['missed']} missed")
                total.update(found=s["found"], total=s["total"], lead=s["lead_only"], missed=s["missed"], wrong=len(s["wrongly_called_infected"]), right=int(s["rows"][0]["result"] == "found"), cases=1)
                if args.brief:
                    continue
                for r in s["rows"]:
                    print(f"  {r['result']:<10} {r['what']:<20} {r['answer']}")
                if s["wrongly_called_infected"]:
                    print("  WRONGLY CALLED INFECTED:", ", ".join(s["wrongly_called_infected"]))
                if s["reported_but_not_in_answers"]:
                    print("  reported, but not in the answers:", ", ".join(s["reported_but_not_in_answers"]))
            if len(args.case) == 1:
                return 0
            print(f"infected computer named in {total['right']} of {total['cases']} cases, {total['wrong']} wrongly called infected")
            print(f"total: {total['found']} of {total['total']} found, {total['lead']} only as a lead, {total['missed']} missed")
    except (OSError, RuntimeError) as e:
        print(f"nettrace: {e}", file=sys.stderr)
        return 2
    return 0
