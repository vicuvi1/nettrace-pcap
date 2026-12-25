"""Write one offline HTML page per case: the infected computer's itemised phone bill.

Every name, path and header in here was chosen by an attacker, so everything is escaped.
"""
from __future__ import annotations

import base64
import json
from collections import defaultdict
from datetime import datetime, timezone
from html import escape
from pathlib import Path

from .conclude import STEPS, conclude, score, shown, shown_text
from .detect import HIGH, MEDIUM, Result, analyse, size
from .logs import Logs, outside

PAGE = Path(__file__).parent / "page"
OUTSIDE = {"control server", "later control server", "download site", "download server", "hacked website", "script site", "address check"}
REPO = "https://github.com/vicuvi1/nettrace-pcap"


def e(text) -> str:
    return escape(str(text), quote=True)


def shell(title: str, body: str) -> str:
    font = base64.b64encode((PAGE / "archivo.woff2").read_bytes()).decode()
    css = "@font-face{font-family:Archivo;src:url(data:font/woff2;base64," + font + ") format('woff2');font-weight:100 900;font-stretch:62% 125%}\n" + (PAGE / "page.css").read_text()
    return ('<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f"<title>{e(title)}</title><style>{css}</style></head><body><main>{body}</main></body></html>\n")


def cap(text: str) -> str:
    return text[:1].upper() + text[1:]


def whole(name: str) -> str:
    """A computer name that does not break across lines at its hyphen."""
    return name.replace("-", "\u2011")


def often(f: dict, lanes: "Lanes") -> str:
    asks = len(lanes.asks.get(f["server"], []))
    return f"{plural(asks, 'web request')} in {plural(f['connections'], 'connection')}" if asks > f["connections"] else plural(f["connections"], "connection")


def plural(n: int, word: str) -> str:
    return f"{n:,} {word}{'' if n == 1 else 's'}"


class Lanes:
    """When each outside server was called, drawn to scale."""

    def __init__(self, logs: Logs, r: Result):
        self.t0, self.t1 = r.start, max(r.end, r.start + 1)
        uid_to = {}
        targets = {(f.client, a): f.target for f in r.findings for a in f.addresses}
        self.calls: dict[str, list[tuple[float, float]]] = defaultdict(list)
        self.asks: dict[str, list[float]] = defaultdict(list)
        for c in logs["conn"]:
            if not outside(c["id.resp_h"]):
                continue
            name = targets.get((c["id.orig_h"], c["id.resp_h"]), "")
            uid_to[c["uid"]] = name
            self.calls[name].append((c["ts"], c.get("duration") or 0))
        for h in logs["http"]:
            if uid_to.get(h["uid"]):
                self.asks[uid_to[h["uid"]]].append(h["ts"])

    def at(self, t: float) -> float:
        return round(100 * (t - self.t0) / (self.t1 - self.t0), 2)

    def track(self, name: str, css: str = "") -> str:
        bars, last = [], (-1.0, -1.0)
        for ts, dur in sorted(self.calls.get(name, [])):
            left, width = self.at(ts), round(100 * dur / (self.t1 - self.t0), 2)
            if left <= last[0] + 0.1 and left + width <= last[1]:
                continue
            last = (left, max(last[1], left + width))
            bars.append(f'<i class="{css}" style="left:{left}%;width:{min(width, 100 - left):.2f}%"></i>')
        ticks, prev = [], -1.0
        for t in sorted(self.asks.get(name, [])) if len(self.calls.get(name, [])) < 20 else []:
            if self.at(t) - prev >= 0.35:
                prev = self.at(t)
                ticks.append(f'<b style="left:{prev}%"></b>')
        return f'<div class="track" aria-hidden="true">{"".join(bars + ticks)}</div>'

    def axis(self) -> str:
        day = datetime.fromtimestamp(self.t0, timezone.utc).strftime("%-d %B %Y")
        marks = "".join(f'<span style="left:{p}%">{datetime.fromtimestamp(self.t0 + (self.t1 - self.t0) * p / 100, timezone.utc):%H:%M}</span>' for p in (0, 50, 100))
        return f'<div class="lane axis"><div class="who">{day}, UTC</div><div class="track">{marks}</div><div class="sum"></div></div>'

    def table(self, c: dict) -> str:
        rows = [self.axis()]
        for f in sorted(c["findings"], key=lambda f: (-f["points"], f["first"])):
            css, m = ("p", ' class="high"') if f["confidence"] == "high" else ("y", "")
            rows.append(f'<div class="lane"><div class="who"><mark{m}>{e(shown(f["server"]))}</mark></div>{self.track(f["server"], css)}'
                        f'<div class="sum">{plural(f["connections"], "connection")}<br>{size(f["sent"])} sent</div></div>')
        rows.append(f'<div class="lane"><div class="who">{plural(c["looked_at_and_not_reported"], "other server")}</div>{self.track("")}'
                    f'<div class="sum">{plural(len(self.calls.get("", [])), "connection")}<br>not suspicious enough</div></div>')
        return f'<div class="lanes">{"".join(rows)}</div>'


def load(case: Path) -> tuple[Logs, Result, dict, dict, dict | None, dict | None]:
    logs = Logs(case / "logs" if (case / "logs").is_dir() else case)
    r = analyse(logs)
    c = json.loads(json.dumps(conclude(r, logs.meta)))
    read = lambda n: json.loads((case / n).read_text()) if (case / n).exists() else None
    return logs, r, c, read("case.json") or {}, read("answers.json"), read("first-conclusion.json")


def bill(f: dict, first: bool) -> str:
    items = "".join(
        f'<div class="item"><div><p class="what">{e(cap(shown_text(x["what"])))}</p>'
        f'<p class="soft">{"Seen " + plural(x["times"], "time") + " in" if x["times"] > 1 else "In"} the {e(x["log"])} log, first at {e(x["at"][11:])} UTC. ATT&amp;CK {e(x["technique"])}.</p>'
        f'<p><b>Could be innocent:</b> {e(x["innocent"])}</p><p><b>Check next:</b> {e(x["next"])}</p></div><b>{x["points"]}</b></div>' for x in f["reasons"])
    files = "".join(f'<p class="hash"><b>File:</b> {e(h["path"])}, {size(h["bytes"])}<br>SHA-256 {e(h["sha256"])}</p>' for h in f["files"])
    level = "strong" if f["confidence"] == "high" else "weaker"
    m = ' class="high"' if f["confidence"] == "high" else ""
    ports = ", ".join(map(str, f["ports"])) or "none, name lookup only"
    return (f'<details{" open" if first else ""}><summary><span class="name"><mark{m}>{e(shown(f["server"]))}</mark></span><span class="pts">{plural(f["points"], "point")}</span>'
            f'<span class="soft">{plural(f["connections"], "connection")} from {e(f["first"][11:])} to {e(f["last"][11:])} UTC, port {e(ports)}. {size(f["sent"])} sent, {size(f["received"])} received.</span><span class="soft"></span></summary>'
            f'<div class="bill">{items}<div class="total"><span>Total, a {level} finding</span><span>{f["points"]}</span></div>{files}</div></details>')


def marks(c: dict, answers: dict, first: dict | None, held: bool) -> str:
    now, then = score(c, answers), score(first or c, answers)
    rows = ""
    for a, b in zip(then["rows"], now["rows"]):
        later = " (found since, after a fix)" if a["result"] != "found" and b["result"] == "found" else ""
        res = f'<mark>{e(a["result"])}</mark>' if a["result"] != "found" else "found"
        rows += f'<tr><td>{e(a["what"].capitalize())}</td><td>{e(shown(a["answer"]) if a["what"] in OUTSIDE else a["answer"])}</td><td>{res}{later}</td></tr>'
    how = ("The rules were frozen before this recording was downloaded, and this conclusion was saved before the answers were opened." if held else
           "This was a practice case. The marks are for the first conclusion, saved before the answers were opened. The rules were improved afterwards.")
    notes = "".join(f"<li>{e(shown_text(n))}</li>" for n in answers.get("corrections", []))
    return (f'<h2 id="marks">Marked against the published answers</h2><p>{then["found"]} of {then["total"]} found. {how} Answers by <a href="{e(answers["source"])}">{e(answers["author"])}</a>.</p>'
            f'<div class="scroll"><table><tr><th>Question</th><th>Published answer</th><th>Result</th></tr>{rows}</table></div>' + (f"<ul>{notes}</ul>" if notes else ""))


def report(case: Path) -> str:
    logs, r, c, info, answers, first = load(case)
    held = info.get("role") == "held back"
    title = info.get("title", case.name)
    lanes = Lanes(logs, r)
    out = [f'<div class="top"><span>Case {e(case.name)}: {e(title)}</span><a href="{REPO}">nettrace-pcap</a></div>']
    if c["infected"]:
        v = c["infected"][0]
        out.append(f'<h1>{e(whole(v["name"] or v["ip"]))} is infected</h1>')
        worst = max((f for f in c["findings"] if f["client"] == v["ip"]), key=lambda f: f["points"])
        out.append(f'<p>It called <mark class="high">{e(shown(worst["server"]))}</mark>: {often(worst, lanes)}. Strongest reason: {e(shown_text(worst["reasons"][0]["what"]))}.</p>')
        facts = [("User account", ", ".join(v["users"]) or "unknown"), ("Address", v["ip"]), ("Hardware address", v["mac"]), ("First strong sign", v["first_sign"] + " UTC")]
        out.append('<dl class="facts">' + "".join(f"<div><dt>{a}</dt><dd>{e(b)}</dd></div>" for a, b in facts) + "</dl>")
    else:
        out.append("<h1>No infected computer found</h1><p>That is not proof the network is clean. See what the tool cannot see, below.</p>")
    out.append('<h2 id="calls">Who it called, and when</h2><p>Each bar is one connection, drawn to scale. Thin dark lines are single web requests. Pink is strong evidence, yellow is weaker.</p>')
    out.append(lanes.table(c))
    if c["findings"]:
        out.append(f'<h2 id="bill">The itemised bill</h2><p>Every reason a server looks wrong adds points. {MEDIUM} points gets it reported, and {HIGH} marks the computer as infected.</p>')
        order = sorted(c["findings"], key=lambda f: (-f["points"], f["first"]))
        out += [bill(f, i == 0) for i, f in enumerate(order)]
    lead = [(ip, l) for ip, rows in c["how_it_may_have_started"].items() for l in rows]
    if lead:
        out.append("<h2>Other unknown sites just before</h2><p>These are places to look for the start. Most are normal.</p><div class=\"scroll\"><table><tr><th>Site</th><th class=\"n\">Seconds before</th><th class=\"n\">Received</th></tr>")
        out += [f'<tr><td>{e(shown(l["name"]))}</td><td class="n">{l["seconds_before"]}</td><td class="n">{size(l["down"])}</td></tr>' for _, l in lead]
        out.append("</table></div>")
    if c["infected"]:
        out.append(f'<h2>Was data taken?</h2><p>{e(c["infected"][0]["data_taken"])}</p>')
        out.append("<h2>What to do now</h2><ol>" + "".join(f"<li>{e(s)}</li>" for s in STEPS) + "</ol>")
    if answers:
        out.append(marks(c, answers, first, held))
    elif info.get("note"):
        out.append(f'<h2>Not marked</h2><p>{e(info["note"])}</p>')
    out.append(f'<h2>What this cannot see</h2><ul><li>What was inside encrypted connections. It only sees who was called, when and how much.</li>'
               '<li>Anything before or after the recording, or on another network.</li><li>An attacker who uses a well-known service such as Microsoft, Google or GitHub.</li></ul>')
    m = logs.meta
    src = f'Real malware traffic, recorded and published by <a href="{e(info["page"])}">malware-traffic-analysis.net</a>. ' if info.get("page") else ""
    stored = "The recording is not stored in this project, because it can contain live malware." if src else "Keep this page private: it shows who used this network and what they visited."
    out.append(f'<footer><p>{src}{stored}</p>'
               f'<p class="hash">Recording SHA-256 {e(m["sha256"])}</p><p>Repeat this page: <code>python3 -m nettrace report {"cases/" if src else "path/to/"}{e(case.name)}</code>. Built with AI assistance.</p></footer>')
    return shell(f"{case.name} {title}", "".join(out))
