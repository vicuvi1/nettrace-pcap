"""Build the project page and all case reports into one folder. No server and no outside files needed."""
from __future__ import annotations

import json
import re
from pathlib import Path

from .conclude import score, shown
from .detect import Finding
from .report import REPO, Lanes, address, by_weight, cap, e, load, report, shell, squares, units, whole

SHOW = "2026-11-10"
# The puzzle: one infected computer, six servers it contacted. What the harmless five are, in plain words.
NORMAL = {
    "edge.microsoft.com": ("the browser's own services", "That is the Edge browser talking to Microsoft. It calls in bursts, whenever the browser has something to do."),
    "ecs.office.com": ("Office settings", "Good thinking: Office does check its settings every few minutes. But the checks stop once it is done."),
    "settings-win.data.microsoft.com": ("Windows settings", "That is Windows fetching its settings. It comes in bursts, with long breaks between them."),
    "mobile.events.data.microsoft.com": ("usage reports to Microsoft", "A good guess, because it does call on a timer: about every half hour. That is why a timer alone is not proof."),
    "www.bing.com": ("web search", "That is the Bing search page. It is busy when someone is using it, and quiet when they are not."),
}
ORDER = ["settings-win.data.microsoft.com", "mobile.events.data.microsoft.com", "edge.microsoft.com", "", "ecs.office.com", "www.bing.com"]


def totals(cases: list[Path], file: str) -> dict:
    out = {"found": 0, "total": 0, "right": 0, "cases": 0, "wrong": 0}
    for case in cases:
        if not (case / "answers.json").exists():
            continue
        s = marked(case, file)
        out["found"] += s["found"]
        out["total"] += s["total"]
        out["cases"] += 1
        out["right"] += s["rows"][0]["result"] == "found"
        out["wrong"] += len(s["wrongly_called_infected"])
    return out


def marked(case: Path, file: str) -> dict:
    return score(json.loads((case / file).read_text()), json.loads((case / "answers.json").read_text()))


def puzzle(case: Path) -> str:
    logs, r, *_ = load(case)
    bad, quiet = by_weight(r)[0], {f.target: f for f in r.others}
    lanes = Lanes(logs, r)
    # The harmless rows are not findings, so give each its own row of connections here.
    names = {(s["uid"]): s.get("server_name") for s in logs["ssl"]}
    for x in logs["conn"]:
        if names.get(x["uid"]) in NORMAL:
            lanes.calls[(bad.client, names[x["uid"]])].append((x["ts"] - lanes.t0, x.get("duration") or 0))
    # Draw every contact the same way, or the style of the lines would give the answer away.
    key = (bad.client, bad.target)
    lanes.calls[key] += [(t, 0) for t in lanes.asks.pop(key)]
    beat = next(x for x in bad.reasons.values() if x.rule == "steady-calls")
    beat = re.sub(r" \(.*?\)", "", beat.text)
    yes = f"Yes. It {beat}. People do not browse like that. A remote-control program checking in does."
    rows = ""
    for i, name in enumerate(ORDER, 1):
        f: Finding = quiet[name] if name else bad
        what, no = NORMAL[name] if name else ("a remote-control program", "")
        title, why = ("Not that one", f"{no} The malware is number {ORDER.index('') + 1}: it {beat}.") if name else ("You found it", yes)
        label = f'<span>{address(name)}</span>' if name else f'<mark class="high">{address(f.target)}</mark>'
        rows += (f'<button type="button" class="lane guess" disabled data-title="{e(title)}" data-why="{e(why)}"><span class="who"><span class="no">Number {i}</span>'
                 f'<span class="yes">{label}<small>{cap(e(what))}</small></span></span>{lanes.track((f.client, f.target), "" if name else "p")}</button>')
    return (f'<h1>One of these six is malware. Which one?</h1><div class="puzzle"><p class="lead">Two hours of real traffic from one infected computer. Each row is a server it contacted, and each line is one contact. Pick a row.</p>'
            f'<div>{lanes.open()}{lanes.axis()}{rows}</div><div class="answer" tabindex="-1" aria-live="polite"><h2>The malware is number {ORDER.index("") + 1}</h2><p class="why">It {e(beat)}. The other five are Microsoft services.</p>'
            f'<p class="go"><button type="button" class="again" hidden>Try again</button><a href="cases/{case.name}.html">See the whole case</a></p></div></div></div>')


def build(root: Path, out: Path) -> None:
    (out / "cases").mkdir(parents=True, exist_ok=True)
    folders = sorted((p for p in (root / "cases").iterdir() if (p / "logs").is_dir()), reverse=True)
    held, rows = [], {"held back": "", "development": ""}
    for i, case in enumerate(folders):
        logs, r, c, info, answers, first = load(case)
        nxt = folders[(i + 1) % len(folders)].name
        around = f'<span class="links"><a href="../index.html">All cases</a><a href="{nxt}.html">Next case</a></span>'
        (out / "cases" / f"{case.name}.html").write_text(report(case, around), encoding="utf-8")
        worst, lanes = by_weight(r)[0], Lanes(logs, r)
        if info["role"] == "held back":
            held.append(case)
        if not answers:
            result = '<p>The author published no answers, so this one could not be marked.</p>'
        elif info["role"] == "held back":
            result = f'<div class="pair"><span>With</span>{squares(marked(case, "first-conclusion.json")["rows"])}<span>Without</span>{squares(marked(case, "first-conclusion-no-alerts.json")["rows"])}</div>'
        else:
            result = squares(score(first, answers)["rows"])
        rows[info["role"]] += (f'<div class="case"><div><h3><a href="cases/{case.name}.html">{e(info["title"])}</a></h3><p>{case.name}. {e(whole(r.hosts[worst.client].name or worst.client))} contacted {e(shown(worst.target))}: {lanes.often(worst)}.</p></div>'
                               f'{lanes.track((worst.client, worst.target), "p")}{result}</div>')
    office = json.loads((root / "controls" / "bigFlows.json").read_text())
    a, b = totals(held, "first-conclusion.json"), totals(held, "first-conclusion-no-alerts.json")
    _, r, _, _, answers, first = load(root / "cases" / SHOW)
    worst, all_marks = by_weight(r)[0], marked(root / "cases" / SHOW, "first-conclusion.json")
    band = f'<nav class="top"><span>nettrace-pcap</span><a href="{REPO}">Code on GitHub</a></nav>{puzzle(root / "cases" / SHOW)}'
    body = f"""<section id="results"><h2>It does this on recordings it has never seen</h2>
<p>nettrace reads a recording of network traffic and names the infected computer, the servers behind it and the reasons. The rules were frozen, then run once on newer infections. Each conclusion was saved before the published answers were opened.</p>
<p class="key"><span><span class="squares"><i class="ok"></i></span>answer found</span><span><span class="squares"><i class="half"></i></span>only listed as a lead</span><span><span class="squares"><i class="no"></i></span>missed</span><span>With and without the alerts from Suricata, a free tool that knows many attacks</span></p>
<div class="cases">{rows["held back"]}
<div class="case sums"><div><h3>All six marked cases</h3></div><p>Infected computer named: {a["right"]} of {a["cases"]} with Suricata, {b["right"]} of {b["cases"]} without.</p><div>{a["found"]} of {a["total"]} with<br>{b["found"]} of {b["total"]} without</div></div></div></section>

<section id="how"><h2>How it works</h2>
<div class="flow"><div><h3>1. Turn traffic into text</h3><p>Zeek and Suricata read the recording inside containers with no network access. Only text logs come out.</p><div class="eg"><code>{e(shown(worst.target))} port {min(worst.ports)}, {worst.reasons["remote-tool"].count} requests</code></div></div>
<div><h3>2. Add up the reasons</h3><p>One odd thing is normal. Several together are not. 3 points gets a server reported, 5 marks the computer as infected.</p><div class="eg">{units(worst.score, "p")}{" + ".join(str(x.points) for x in sorted(worst.reasons.values(), key=lambda x: -x.points))} = {worst.score} points</div></div>
<div><h3>3. Conclude, then mark</h3><p>The conclusion is saved first. Only then is it compared with answers published by someone else.</p><div class="eg">{squares(all_marks["rows"])}{all_marks["found"]} of {all_marks["total"]} found, {all_marks["lead_only"]} only as a lead</div></div></div></section>

<section id="limits"><h2>Where it fails</h2><div class="two">
<div><h3>It leans on Suricata</h3><p>Without those alerts it misses two of the six computers. The alert rules are also newer than every recording, so an analyst on the day would have had less help.</p></div>
<div><h3>It once blamed Windows Update</h3><p>Windows fetched an update from a bare address, which is also what malware does. <a href="{REPO}/blob/main/docs/EXAMPLES.md">See this and four other examples</a>.</p></div>
<div><h3>It cannot read encrypted traffic</h3><p>It sees who was called, when and how much, but not what was said.</p></div>
<div><h3>Normal traffic is hard to test fairly</h3><p>It called {office["with_alerts"]["infected"]} of {office["computers"]} computers infected in a recording of normal traffic, with {office["with_alerts"]["warnings"]} warnings. That recording was also used to tune the rules.</p></div></div></section>

<section id="practice"><h2>The practice cases</h2><p>These were used to write the rules. The squares show the first try, before the rules improved.</p><div class="cases">{rows["development"]}</div></section>

<section id="run"><h2>Run it yourself</h2><p>You need Python 3.10 or newer, and nothing else. The logs are in the project, the dangerous recordings are not.</p>
<pre>git clone {REPO}
cd nettrace-pcap
python3 -m nettrace analyse cases/{SHOW}</pre></section>
<footer><p>The recordings are real malware traffic, made and published by Brad Duncan at <a href="https://www.malware-traffic-analysis.net">malware-traffic-analysis.net</a>. The computers in them belong to his test networks, not to real victims.</p><p>Built with AI assistance. The font is Archivo, under the SIL Open Font License.</p></footer>"""
    (out / "index.html").write_text(shell("nettrace: one of these is malware", band, body, "play"), encoding="utf-8")

