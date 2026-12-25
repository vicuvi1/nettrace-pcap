"""Run the tool on recordings of normal traffic, where nobody should be called infected.

    python3 tools/control.py                      check, without Suricata rules (this is what CI does)
    python3 tools/control.py --rules FILE --save  also run with Suricata rules, and save both results

Needs Docker. The recordings are the public samples of the tcpreplay project. They hold no malware
that we know of, but nobody has proved that. They were made in 2011 and 2013.
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from nettrace.conclude import conclude  # noqa: E402
from nettrace.detect import analyse  # noqa: E402
from nettrace.extract import extract, sha256  # noqa: E402
from nettrace.logs import Logs, inside  # noqa: E402

p = argparse.ArgumentParser()
p.add_argument("--rules", type=Path)
p.add_argument("--save", action="store_true")
args = p.parse_args()
work, bad = ROOT / ".work" / "ctl", False
work.mkdir(parents=True, exist_ok=True)


def count(logs):
    c = conclude(analyse(logs), logs.meta)
    return {"infected": len(c["infected"]), "warnings": len(c["findings"]), "servers": len(c["findings"]) + c["looked_at_and_not_reported"]}


for file in sorted((ROOT / "controls").glob("*.json")):
    want = json.loads(file.read_text())
    pcap = work / f"{file.stem}.pcap"
    if not pcap.exists():
        subprocess.run(["curl", "-fsSL", "--retry", "3", "-o", str(pcap), want["url"]], check=True)
    if sha256(pcap) != want["sha256"]:
        sys.exit(f"{pcap.name}: the hash does not match {file.name}")
    extract(pcap, work / file.stem, args.rules)
    logs = Logs(work / file.stem)
    got = {**want, "computers": len({c["id.orig_h"] for c in logs["conn"] if inside(c["id.orig_h"])}),
           "minutes": round((logs["conn"][-1]["ts"] - logs["conn"][0]["ts"]) / 60, 1), "without_alerts": count(Logs(work / file.stem, ids=False))}
    if args.rules:
        got["with_alerts"], got["rules_sha256"] = count(logs), logs.meta["rules_sha256"]
    r = got["with_alerts" if args.rules else "without_alerts"]
    print(f"{file.stem}: {got['computers']} computers, {got['minutes']} minutes, {r['servers']} outside servers. {r['infected']} called infected, {r['warnings']} warnings")
    if args.save:
        file.write_text(json.dumps(got, indent=1) + "\n")
    elif got != want:
        bad = True
        print(f"  DIFFERENT from {file.name}: expected {want['without_alerts']}")
sys.exit(bad)
