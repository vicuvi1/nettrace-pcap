"""nettrace: find the infected computer in a network recording."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from .conclude import as_text, conclude, score
from .detect import analyse
from .extract import extract, have_docker
from .fetch import fetch
from .logs import Logs


def write(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="nettrace", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyse", help="read extracted logs and print a conclusion")
    a.add_argument("case", type=Path, help="a folder in cases/, or any folder made by 'extract'")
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
    a.add_argument("--brief", action="store_true", help="one line per case")
    args = p.parse_args(argv)
    try:
        if args.cmd == "analyse":
            folder = args.case / "logs" if (args.case / "logs").is_dir() else args.case
            logs = Logs(folder, ids=not args.no_alerts)
            c = conclude(analyse(logs), logs.meta)
            print(as_text(c))
            if args.save:
                write(args.case / "conclusion.json", c)
        elif args.cmd == "extract":
            if not have_docker():
                raise RuntimeError("Docker is not running. It is needed to run Zeek and Suricata")
            m = extract(args.recording, args.out, args.rules)
            print(f"{m['recording']}: " + ", ".join(f"{k} {v}" for k, v in m["logs"].items()))
        elif args.cmd == "fetch":
            print(fetch(args.case, args.to))
        else:
            total: Counter = Counter()
            for case in args.case:
                if not (case / "answers.json").exists():
                    print(f"{case.name}: no answers were published, so it cannot be scored")
                    continue
                s = score(json.loads((case / ("first-conclusion.json" if args.first else "conclusion.json")).read_text()), json.loads((case / "answers.json").read_text()))
                print(f"{case.name}: {s['found']} of {s['total']} found, {s['lead_only']} only as a lead, {s['missed']} missed")
                total.update(found=s["found"], total=s["total"], lead=s["lead_only"], missed=s["missed"], wrong=len(s["wrongly_called_infected"]))
                if args.brief:
                    continue
                for r in s["rows"]:
                    print(f"  {r['result']:<10} {r['what']:<20} {r['answer']}")
                if s["wrongly_called_infected"]:
                    print("  WRONGLY CALLED INFECTED:", ", ".join(s["wrongly_called_infected"]))
                if s["reported_but_not_in_answers"]:
                    print("  reported, but not in the answers:", ", ".join(s["reported_but_not_in_answers"]))
            print(f"total: {total['found']} of {total['total']} found, {total['lead']} only as a lead, {total['missed']} missed, {total['wrong']} wrongly called infected")
    except (OSError, RuntimeError) as e:
        print(f"nettrace: {e}", file=sys.stderr)
        return 2
    return 0
