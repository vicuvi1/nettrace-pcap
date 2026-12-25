"""Write one offline HTML page per case: the infected computer's itemised phone bill.

Every name, path and header in here was chosen by an attacker. Everything is escaped, and the
page's own security policy only allows the one script in page/page.js to run.
"""
from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
from collections import defaultdict
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from urllib.parse import quote

from .conclude import STEPS, conclude, score, shown, shown_text
from .detect import HIGH, MEDIUM, RULES, Finding, Reason, Result, analyse, size
from .logs import Logs, outside

PAGE = Path(__file__).parent / "page"
OUTSIDE = {"control server", "later control server", "download site", "download server", "hacked website", "script site", "address check"}
REPO = "https://github.com/vicuvi1/nettrace-pcap"
DOWNLOADS = ("program-by-address", "program-plain-http", "script-download", "archive-download")


def e(text) -> str:
    return escape(str(text), quote=True)


def shell(title: str, band: str, body: str, kind: str = "") -> str:
    font = base64.b64encode((PAGE / "archivo.woff2").read_bytes()).decode()
    css = "@font-face{font-family:Archivo;src:url(data:font/woff2;base64," + font + ") format('woff2');font-weight:100 900;font-stretch:62% 125%}\n" + (PAGE / "page.css").read_text()
    js = (PAGE / "page.js").read_text()
    allow = "sha256-" + base64.b64encode(hashlib.sha256(js.encode()).digest()).decode()
    return ('<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f"<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; font-src data:; script-src '{allow}'; base-uri 'none'; form-action 'none'\">"
            f'<title>{e(title)}</title><style>{css}</style></head><body><header class="band {kind}"><div class="in">{band}</div></header>'
            f'<main class="in">{body}</main><script>{js}</script></body></html>\n')


def cap(text: str) -> str:
    return text[:1].upper() + text[1:]


def whole(name: str) -> str:
    """A computer name that does not break across lines at its hyphen."""
    return name.replace("-", "\u2011")


def plural(n: int, word: str) -> str:
    return f"{n:,} {word}{'' if n == 1 else 's'}"


def clock(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%H:%M:%S")


def address(name: str) -> str:
    """An address made safe to read, which breaks across lines only after a dot."""
    return e(shown(name)).replace("[.]", "[.]<wbr>")


def mark(f: Finding) -> str:
    css = ' class="high"' if f.confidence == "high" else ""
    return f"<mark{css}>{address(f.target)}</mark>"


def units(n: int, css: str = "") -> str:
    """One small square per point, like units on a phone bill."""
    return f'<span class="units {css}" aria-hidden="true">{"<i></i>" * n}</span>'


class Lanes:
    """When each outside server was called, drawn to scale. One unit across is one second."""

    def __init__(self, logs: Logs, r: Result):
        self.t0, self.total = r.start, max(r.end - r.start, 1.0)
        targets = {(f.client, a): (f.client, f.target) for f in r.findings for a in f.addresses}
        self.calls: dict[tuple, list[tuple[float, float]]] = defaultdict(list)
        self.asks: dict[tuple, list[float]] = defaultdict(list)
        uid_to = {}
        for c in logs["conn"]:
            if outside(c["id.resp_h"]):
                key = targets.get((c["id.orig_h"], c["id.resp_h"]), ())
                uid_to[c["uid"]] = key
                self.calls[key].append((c["ts"] - self.t0, c.get("duration") or 0))
        for h in logs["http"]:
            if uid_to.get(h["uid"]):
                self.asks[uid_to[h["uid"]]].append(h["ts"] - self.t0)

    def often(self, f: Finding) -> str:
        asks = len(self.asks[(f.client, f.target)])
        return f"{plural(asks, 'web request')} in {plural(f.connections, 'connection')}" if asks > f.connections else plural(f.connections, "connection")

    def track(self, key: tuple, css: str = "") -> str:
        calls = sorted(self.calls[key])
        bars = "".join(f"M{a:.1f} 11h{min(d, self.total - a):.1f}" for a, d in calls if d > 0.05)
        starts = "".join(f"M{a:.1f} 4v14" for a, _ in calls)
        asks = "".join(f"M{t:.1f} 0v22" for t in sorted(self.asks[key])) if len(calls) < 20 else ""
        css += " dense" if len(self.asks[key]) > 200 else ""
        return (f'<svg class="track {css}" viewBox="0 0 {self.total:.1f} 22" preserveAspectRatio="none" aria-hidden="true">'
                f'<path class="bar" d="{bars}"/><path class="start" d="{starts}"/><path class="ask" d="{asks}"/></svg>')

    def axis(self) -> str:
        day = datetime.fromtimestamp(self.t0, timezone.utc).strftime("%-d %B %Y")
        spans = "".join(f"<span>{datetime.fromtimestamp(self.t0 + self.total * p, timezone.utc):%H:%M}</span>" for p in (0, .5, 1))
        return f'<div class="lane axis"><span class="who">{day}, UTC</span><span class="times">{spans}</span></div>'

    def open(self) -> str:
        return f'<div class="lanes" data-from="{self.t0:.3f}" data-total="{self.total:.1f}">'


def load(case: Path) -> tuple[Logs, Result, dict, dict, dict | None, dict | None]:
    logs = Logs(case / "logs" if (case / "logs").is_dir() else case)
    r = analyse(logs)
    c = json.loads(json.dumps(conclude(r, logs.meta)))
    read = lambda n: json.loads((case / n).read_text()) if (case / n).exists() else None
    return logs, r, c, read("case.json") or {}, read("answers.json"), read("first-conclusion.json")


def by_weight(r: Result) -> list[Finding]:
    return sorted(r.findings, key=lambda f: (-f.score, f.first))


def log_line(logs: Logs, f: Finding, x: Reason) -> str:
    """The stored log record behind a reason, with outside addresses made safe to read."""
    same = [row for row in logs[x.log] if row.get("ts") == x.ts]
    row = next((r for r in same if f.client in map(str, r.values())), same[0] if same else None)
    if not row:
        return ""
    keep = {k: v for k, v in row.items() if v not in (None, "", [], "-") and k not in ("local_orig", "local_resp", "tx_hosts", "rx_hosts")}
    names = {f.target, *f.addresses, *(str(keep[k]) for k in ("host", "server_name", "query") if k in keep), *map(str, keep.get("answers", []))}
    text = json.dumps(keep, ensure_ascii=False)
    for n in sorted(names, key=len, reverse=True):
        text = text.replace(n, shown(n))
    return f'<details class="raw"><summary>Show the log line</summary><pre>{e(text)}</pre></details>'


def bill(logs: Logs, f: Finding) -> str:
    css = "p" if f.confidence == "high" else "y"
    items = "".join(
        f'<div class="item"><div class="cost"><b>{x.points}</b>{units(x.points, css)}</div><div><p class="what">{e(cap(shown_text(x.text)))}</p>'
        f'<p><b>Could be innocent:</b> {e(RULES[x.rule][2])}</p><p><b>Check next:</b> {e(RULES[x.rule][3])}</p>'
        f'<p class="soft">{"Seen " + plural(x.count, "time") + " in" if x.count > 1 else "In"} the {e(x.log)} log, first at {clock(x.ts)} UTC. ATT&amp;CK {e(RULES[x.rule][1])}.</p>{log_line(logs, f, x)}</div></div>'
        for x in sorted(f.reasons.values(), key=lambda x: (-x.points, x.ts)))
    files = "".join(f'<p class="hash"><b>File:</b> {e(h["path"])}, {size(h["bytes"])}<br>SHA-256 {e(h["sha256"])}</p>' for h in f.hashes)
    ports = ", ".join(map(str, sorted(f.ports))) or "none, name lookup only"
    names = "" if f.addresses <= {f.target} else f" Address {e(', '.join(shown(a) for a in sorted(f.addresses)))}."
    return (f'<div class="bill"><p class="soft">{plural(f.connections, "connection")} from {clock(f.first)} to {clock(f.last)} UTC, port {e(ports)}.{names} {size(f.up)} sent, {size(f.down)} received.</p>'
            f'{items}<div class="total"><b>{f.score}</b>'
            f"<span>{'Strong: enough to call the computer infected' if f.confidence == 'high' else 'Weaker: worth checking, not proof'}</span></div>{files}</div>")


def table(logs: Logs, r: Result, lanes: Lanes) -> str:
    """The chart and the bill in one: every row opens to show its reasons."""
    many = len({f.client for f in r.findings}) > 1
    rows = []
    for i, f in enumerate(by_weight(r)):
        css, small = "p" if f.confidence == "high" else "y", f"<small>from {e(f.client)}</small>"
        rows.append(f'<details class="row"{" open" if i == 0 else ""}><summary class="lane"><span class="who">{mark(f)}{small if many else ""}</span>{lanes.track((f.client, f.target), css)}'
                    f'<span class="sum"><b>{plural(f.score, "point")}</b><br>{size(f.up)} sent</span></summary>{bill(logs, f)}</details>')
    quiet = ""
    for f in sorted(r.others, key=lambda f: (-f.score, -f.down)):
        why = "; ".join(cap(shown_text(x.text)) for x in f.reasons.values())
        note = f'<br><span class="soft">{e(why)}</span>' if why else ""
        quiet += (f'<tr><td>{e(shown(f.target))}{note}</td><td class="n">{f.connections}</td><td class="n">{size(f.up)}</td>'
                  f'<td class="n">{size(f.down)}</td><td class="n">{f.score}</td></tr>')
    rows.append(f'<details class="row"><summary class="lane"><span class="who">{plural(len(r.others), "other server")}</span>{lanes.track(())}<span class="sum"><b>under {MEDIUM} points</b><br>not reported</span></summary>'
                f'<div class="bill"><p>These were checked too. Look here for anything the tool should have reported.</p><label class="find" hidden>Search the list <input type="search" autocomplete="off" spellcheck="false"></label>'
                f'<div class="scroll tall"><table class="others"><thead><tr><th>Server</th><th class="n">Connections</th><th class="n">Sent</th><th class="n">Received</th><th class="n">Points</th></tr></thead><tbody>{quiet}</tbody></table></div></div></details>')
    return lanes.open() + lanes.axis() + "".join(rows) + "</div>"


def zoom(r: Result, lanes: Lanes) -> str:
    """Buttons for the whole recording and for the minutes around the first strong sign."""
    strong = [x.ts for f in r.findings if f.confidence == "high" for x in f.reasons.values()]
    if not strong:
        return ""
    first = min(strong)
    a = min([f.first for f in r.findings if f.first >= first - 600] + [first])
    pad = max(20.0, (first - a) * .2)
    a, b = max(0.0, a - pad - lanes.t0), min(lanes.total, first + max(60.0, 2 * pad) - lanes.t0)
    if b - a > .6 * lanes.total:
        return ""
    return (f'<div class="zoom" hidden><button type="button" aria-pressed="true" data-a="0" data-b="{lanes.total:.1f}">Whole recording</button>'
            f'<button type="button" aria-pressed="false" data-a="{a:.1f}" data-b="{b:.1f}">Zoom in on the start</button></div>')


def story(r: Result, lanes: Lanes) -> str:
    """The findings on the infected computer, in time order and in plain words."""
    ip = r.infected()[0]
    own = sorted((f for f in r.findings if f.client == ip), key=lambda f: (min(x.ts for x in f.reasons.values()), f.first))
    steps: list[tuple[float, str, str, str]] = []
    alike: dict[tuple, list[Finding]] = defaultdict(list)
    for f in own:
        alike[tuple(sorted(f.reasons))].append(f)
    done, told = set(), False
    for f in own:
        if id(f) in done:
            continue
        group = alike[tuple(sorted(f.reasons))]
        ts = min(x.ts for x in f.reasons.values())
        load = next((x for rule in DOWNLOADS for x in [f.reasons.get(rule)] if x), None)
        top = max(f.reasons.values(), key=lambda x: (x.points, -x.ts))
        if load:
            head, text, ts = f"Fetched a file from {mark(f)}", cap(shown_text(load.text)) + ".", load.ts
        elif "came-before" in f.reasons:
            head, text, ts = f"Received {size(f.down)} from {mark(f)}", "", f.first
            extra = "; ".join(shown_text(x.text) for x in f.reasons.values() if x.rule != "came-before")
            text = f"Also noticed: {e(extra)}." if extra else "Not on the tool's list of well-known sites." if not told else ""
            told = True
        else:
            head, text = f"Called {mark(f)}", f"{cap(lanes.often(f))}. Strongest reason: {e(shown_text(top.text))}."
        if load:
            text = e(text)
        if len(group) > 3:
            rest = [g for g in group if g is not f]
            done.update(id(g) for g in group)
            text += f' Then {len(rest)} more servers the same way, until {clock(max(g.last for g in rest))}.'
        steps.append((ts, "p" if f.confidence == "high" else "y", head, text))
    steps.sort(key=lambda s: s[0])
    out, last = [], None
    for ts, css, head, text in steps:
        gap = "" if last is None else f"<small>{ago(ts - last)} later</small>"
        body = f"<p>{text}</p>" if text else ""
        out.append(f'<li class="{css}"><time>{clock(ts)}{gap}</time><div><h3>{head}</h3>{body}</div></li>')
        last = ts
    live = [f for f in own if f.confidence == "high" and r.end - f.last < 120]
    text = f"The connection to {mark(live[0])} was still active." if live else "No suspicious connection was active in the last two minutes."
    out.append(f'<li><time>{clock(r.end)}<small>{ago(r.end - last)} later</small></time><div><h3>The recording stops</h3><p>{text}</p></div></li>')
    return f'<ol class="story">{"".join(out)}</ol>'


def ago(s: float) -> str:
    return "under 1 s" if s < 1 else f"{s:.0f} s" if s < 100 else f"{s / 60:.0f} min" if s < 5400 else f"{s / 3600:.1f} h"


def indicators(r: Result) -> str:
    """Every reported server and file as CSV, inside the link itself."""
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["type", "value", "confidence", "points", "first_seen_utc"])
    safe = lambda v: "'" + v if v[:1] in "=+-@\t\r" else v   # a spreadsheet would run these as formulas
    for f in by_weight(r):
        first = datetime.fromtimestamp(f.first, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        rows = {("server", f.target), *(("address", a) for a in f.addresses if a != f.target), *(("sha256", h["sha256"]) for h in f.hashes)}
        for kind, value in sorted(rows):
            w.writerow([kind, safe(value), f.confidence, f.score, first])
    return "data:text/csv;charset=utf-8," + quote(out.getvalue())


def squares(rows: list[dict]) -> str:
    """One square per published answer: found, only a lead, or missed."""
    css = {"found": "ok", "lead only": "half", "missed": "no"}
    found = sum(x["result"] == "found" for x in rows)
    cells = "".join(f'<i class="{css[x["result"]]}" title="{e(cap(x["what"]))}: {e(x["result"])}"></i>' for x in rows)
    return f'<span class="squares" role="img" aria-label="{found} of {len(rows)} answers found">{cells}</span>'


def marks(c: dict, answers: dict, first: dict | None, held: bool) -> str:
    now, then = score(c, answers), score(first or c, answers)
    rows = ""
    for a, b in zip(then["rows"], now["rows"]):
        later = "<br>found since, after a fix" if a["result"] != "found" and b["result"] == "found" else ""
        res = f'<mark>{e(a["result"])}</mark>' if a["result"] != "found" else "found"
        rows += f'<tr><td>{e(cap(a["what"]))}</td><td>{e(shown(a["answer"]) if a["what"] in OUTSIDE else a["answer"])}</td><td>{res}{later}</td></tr>'
    how = ("The rules were frozen before this recording was downloaded, and this conclusion was saved before the answers were opened." if held else
           "This was a practice case. The marks are for the first conclusion, saved before the answers were opened. The rules were improved afterwards.")
    notes = "".join(f"<li>{e(shown_text(n))}</li>" for n in answers.get("corrections", []))
    return (f'<section id="marks"><h2>Was the tool right?</h2><p>It found {then["found"]} of {then["total"]} published answers. {how} Answers by <a href="{e(answers["source"])}">{e(answers["author"])}</a>.</p>'
            f'{squares(then["rows"])}<div class="scroll"><table><tr><th>Question</th><th>Published answer</th><th>Result</th></tr>{rows}</table></div>' + (f'<ul class="soft">{notes}</ul>' if notes else "") + "</section>")


def report(case: Path, around: str = "") -> str:
    """The page for one case. `around` holds links to other cases when it is part of the project page."""
    logs, r, c, info, answers, first = load(case)
    held = info.get("role") == "held back"
    title = info.get("title", case.name)
    lanes = Lanes(logs, r)
    label = f"{e(case.name)}, {e(title)}" if title != case.name else e(case.name)
    around = around or f'<a href="{REPO}">nettrace-pcap</a>'
    band = [f'<nav class="top"><span>{label}</span>{around}</nav><div class="verdict"><div>']
    out = []
    if c["infected"]:
        v = c["infected"][0]
        worst = max((f for f in r.findings if f.client == v["ip"]), key=lambda f: f.score)
        top = max(worst.reasons.values(), key=lambda x: (x.points, -x.ts))
        more = f" {plural(len(c['infected']) - 1, 'more computer')} also reached the level for infected." if len(c["infected"]) > 1 else ""
        band.append(f'<h1>{e(whole(v["name"] or v["ip"]))} is infected</h1>')
        band.append(f'<p class="lead">It contacted {mark(worst)}: {lanes.often(worst)}. Strongest reason: {e(shown_text(top.text))}.{more}</p>')
        facts = [("User account", ", ".join(v["users"]) or "unknown"), ("Address", v["ip"]), ("Hardware address", v["mac"]), ("First strong sign", v["first_sign"][11:] + " UTC")]
        band.append('<dl class="facts">' + "".join(f"<div><dt>{a}</dt><dd>{e(b)}</dd></div>" for a, b in facts) + "</dl></div>")
        todo = "".join(f"<li>{e(s.replace(' (HIGH)', '').replace(' (MEDIUM)', ''))}</li>" for s in STEPS)
        band.append(f'<aside><h2>Do this now</h2><ol>{todo}</ol><p><a download="{e(case.name)}-indicators.csv" href="{e(indicators(r))}">Download the servers and files as CSV</a></p></aside></div>')
        out.append(f'<section id="story"><h2>What happened, in order</h2><p>Built from the log times. The yellow steps came just before the first strong sign, so they may be how it started. Coming first is not proof.</p>{story(r, lanes)}</section>')
    else:
        band.append('<h1>No infected computer found</h1><p class="lead">That is not proof the network is clean. Read what the tool cannot see, at the end.</p></div></div>')
    out.append(f'<section id="bill"><div class="head"><div><h2>The itemised bill</h2><p>Each bar is one connection, each thin line one web request, drawn to scale. Every odd thing adds points: {MEDIUM} gets a server reported, {HIGH} marks the computer as infected. Open a row to see why.</p></div>{zoom(r, lanes)}</div>')
    out.append(table(logs, r, lanes) + "</section>")
    lead = [l for rows in c["how_it_may_have_started"].values() for l in rows]
    if lead:
        out.append('<section><h2>Other unknown sites just before</h2><p>More places to look for the start. Most are normal.</p><div class="scroll"><table><tr><th>Site</th><th class="n">Before the first strong sign</th><th class="n">Received</th></tr>')
        out += [f'<tr><td>{e(shown(l["name"]))}</td><td class="n">{l["seconds_before"]} s</td><td class="n">{size(l["down"])}</td></tr>' for l in lead]
        out.append("</table></div></section>")
    if c["infected"]:
        out.append(f'<section><h2>Was data taken?</h2><p>{e(c["infected"][0]["data_taken"])}</p></section>')
    if answers:
        out.append(marks(c, answers, first, held))
    elif info.get("note"):
        out.append(f'<section><h2>Not marked</h2><p>{e(info["note"])}</p></section>')
    out.append("<section><h2>What this cannot see</h2><ul><li>What was inside encrypted connections. It only sees who was called, when and how much.</li>"
               "<li>Anything before or after the recording, or on another network.</li><li>An attacker who uses a well-known service such as Microsoft, Google or GitHub.</li></ul></section>")
    src = f'Real malware traffic, recorded and published by <a href="{e(info["page"])}">malware-traffic-analysis.net</a>. ' if info.get("page") else ""
    stored = "The recording is not stored in this project, because it can contain live malware." if src else "Keep this page private: it shows who used this network and what they visited."
    out.append(f'<footer><p>{src}{stored}</p><p class="hash">Recording SHA-256 {e(logs.meta["sha256"])}</p>'
               f'<p>Repeat this page: <code>python3 -m nettrace report {"cases/" if src else "path/to/"}{e(case.name)}</code>. Built with AI assistance.</p></footer>')
    return shell(f"{case.name} {title}", "".join(band), "".join(out), "bad" if c["infected"] else "")
