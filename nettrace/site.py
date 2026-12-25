"""Build the project page and all case reports into one folder. No server and no outside files needed."""
from __future__ import annotations

import json
from pathlib import Path

from .conclude import score, shown
from .report import REPO, Lanes, e, load, often, report, shell, whole


def totals(cases: list[Path], file: str) -> dict:
    out = {"found": 0, "total": 0, "right": 0, "cases": 0, "wrong": 0}
    for case in cases:
        if not (case / "answers.json").exists():
            continue
        s = score(json.loads((case / file).read_text()), json.loads((case / "answers.json").read_text()))
        out["found"] += s["found"]
        out["total"] += s["total"]
        out["cases"] += 1
        out["right"] += s["rows"][0]["result"] == "found"
        out["wrong"] += len(s["wrongly_called_infected"])
    return out


def build(root: Path, out: Path) -> None:
    (out / "cases").mkdir(parents=True, exist_ok=True)
    folders = sorted((p for p in (root / "cases").iterdir() if (p / "logs").is_dir()), reverse=True)
    held, rows = [], {"held back": "", "development": ""}
    for case in folders:
        logs, r, c, info, answers, first = load(case)
        (out / "cases" / f"{case.name}.html").write_text(report(case), encoding="utf-8")
        if info["role"] == "held back":
            held.append(case)
        s = score(first, answers) if answers else None
        v = c["infected"][0] if c["infected"] else None
        worst = max(c["findings"], key=lambda f: f["points"])
        lanes = Lanes(logs, r)
        mark = f"{s['found']} of {s['total']}" if s else "no answers published"
        rows[info["role"]] += (f'<a class="case" href="cases/{case.name}.html"><strong>{e(info["title"])}</strong><span class="r">{mark}</span>'
                               f'<span class="soft">{case.name}. {e(whole(v["name"]) if v else "nobody")} called {e(shown(worst["server"]))}: {often(worst, lanes)}.</span><span></span>{lanes.track(worst["server"], "p")}</a>')
    office = json.loads((root / "controls" / "bigFlows.json").read_text())
    show = root / "cases" / "2026-11-10"
    logs, r, c, *_ = load(show)
    lanes, v = Lanes(logs, r), c["infected"][0]
    a, b = totals(held, "first-conclusion.json"), totals(held, "first-conclusion-no-alerts.json")
    body = f"""<div class="top"><span>nettrace-pcap</span><a href="{REPO}">Code on GitHub</a></div>
<h1>This computer was hacked. Its phone bill shows it.</h1>
<p>nettrace reads a recording of network traffic and works out which computer is infected, who it talked to, where it may have started and whether data left. Every reason is shown, with an innocent explanation next to it.</p>
<p>Below is real malware, recorded on a test network in November 2026. {e(whole(v["name"]))} checked in with <mark class="high">93[.]152[.]209[.]36</mark> once a minute for two hours.</p>
{lanes.table(c)}
<p><a href="cases/2026-11-10.html">Read the full report for this case</a></p>

<h2>Tested on infections it had never seen</h2>
<p>The rules were frozen first. Then the newest recordings were downloaded and run once, and each conclusion was saved before its answers were opened.</p>
<div class="scroll"><table>
<tr><th>Result</th><th class="n">With Suricata</th><th class="n">Without</th></tr>
<tr><td>Infected computers named correctly</td><td class="n">{a["right"]} of {a["cases"]}</td><td class="n">{b["right"]} of {b["cases"]}</td></tr>
<tr><td>All published answers found</td><td class="n">{a["found"]} of {a["total"]}</td><td class="n">{b["found"]} of {b["total"]}</td></tr>
<tr><td>Computers in normal traffic called infected</td><td class="n">{office["with_alerts"]["infected"]} of {office["computers"]}</td><td class="n">{office["without_alerts"]["infected"]} of {office["computers"]}</td></tr>
</table></div>
<p>The gap between the columns is the main weakness: without Suricata's list of known attacks, the tool misses two of the six computers. The Suricata rules are from December 2026, newer than every recording, so an analyst on the day would have had less help.</p>

<h2>How it works</h2>
<div class="flow"><div><h3>1. Record to text</h3><p>Zeek and Suricata read the recording inside containers with no network access. Only text logs come out.</p></div>
<div><h3>2. Add up the reasons</h3><p>Each outside server gets points for odd behaviour, such as calling on a timer or sending a program. At 3 it is reported. At 5 the computer is called infected.</p></div>
<div><h3>3. Conclude and mark</h3><p>The conclusion is saved first. Then it is compared with answers published by someone else.</p></div></div>
<h2>The held-back cases</h2><p>The number is how many published answers the frozen rules found.</p>{rows["held back"]}
<h2>The practice cases</h2><p>The number is the first try, before the rules were improved with these cases.</p>{rows["development"]}
<h2>Run it yourself</h2><p>You need Python 3.10 or newer, and nothing else. The logs are in the project, the dangerous recordings are not.</p>
<pre>git clone {REPO}
cd nettrace-pcap
python3 -m nettrace analyse cases/2026-11-10</pre>
<footer><p>The recordings are real malware traffic, made and published by Brad Duncan at <a href="https://www.malware-traffic-analysis.net">malware-traffic-analysis.net</a>. The computers in them belong to his test networks, not to real victims.</p><p>Built with AI assistance. The font is Archivo, under the SIL Open Font License.</p></footer>"""
    (out / "index.html").write_text(shell("nettrace: find the infected computer", body), encoding="utf-8")
