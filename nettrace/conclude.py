"""Turn the findings into a written conclusion, and compare it with published answers."""
from __future__ import annotations

import re
import textwrap

from .detect import MEDIUM, RULES, Result, size
from .logs import when

STEPS = [
    "Take the computer off the network, but leave it switched on so its memory can be saved.",
    "Block the servers with strong evidence (HIGH). Check the weaker ones (MEDIUM) first, because some can be normal sites.",
    "Search the logs for other computers that contacted the same servers.",
    "Reset the user's password from a different computer and end their open sessions.",
    "Keep a copy of the disk, then reinstall the computer. Do not try to clean it.",
]


def shown(value: str) -> str:
    """Write an address so nobody opens it by accident: evil.example becomes evil[.]example."""
    return value.replace(".", "[.]")


def conclude(r: Result, meta: dict) -> dict:
    victims = []
    for ip in r.infected():
        h, own = r.hosts[ip], [f for f in r.findings if f.client == ip]
        out = sum(f.up for f in own)
        big = [f for f in own if "big-upload" in f.reasons or "mail-or-ftp-out" in f.reasons]
        victims.append({
            "ip": ip, "mac": h.mac, "name": h.name, "users": h.users, "domain": h.domain, "learned_from": h.sources,
            "first_sign": when(min(x.ts for f in own if f.confidence == "high" for x in f.reasons.values())),
            "sent_to_suspicious_servers": out,
            "data_taken": (f"Likely: {size(sum(f.up for f in big))} went out to {', '.join(shown(f.target) for f in big)}." if big else
                           f"No large upload seen. {size(out)} went to the suspicious servers. That is enough for stolen passwords or small files, so theft is not ruled out."),
        })
    return {
        "recording": {"sha256": meta["sha256"], "from": when(r.start), "to": when(r.end)},
        "infected": victims,
        "findings": [{
            "client": f.client, "server": f.target, "addresses": sorted(f.addresses), "ports": sorted(f.ports),
            "confidence": f.confidence, "points": f.score, "first": when(f.first), "last": when(f.last),
            "connections": f.connections, "sent": f.up, "received": f.down, "files": f.hashes,
            "reasons": [{"rule": x.rule, "points": x.points, "what": x.text, "times": x.count, "log": x.log, "at": when(x.ts),
                         "technique": RULES[x.rule][1], "innocent": RULES[x.rule][2], "next": RULES[x.rule][3]}
                        for x in sorted(f.reasons.values(), key=lambda x: (-x.points, x.ts))],
        } for f in r.findings],
        "how_it_may_have_started": r.leads,
        "spread": [{**s, "ts": when(s["ts"])} for s in r.spread],
        "looked_at_and_not_reported": r.quiet,
    }


def score(c: dict, answers: dict) -> dict:
    """Mark a conclusion against answers someone else published."""
    rows = []
    for want in answers["infected"]:
        got = next((v for v in c["infected"] if v["ip"] == want["ip"]), None)
        rows.append(("infected computer", want["ip"], "found" if got else "missed"))
        for key, label in (("mac", "hardware address"), ("name", "computer name"), ("user", "user account")):
            if want.get(key):
                have = (got["users"] if key == "user" else [got[key]]) if got else []
                hit = bool(have) and want[key].lower() == (have[0] or "").lower()
                rows.append((label, want[key], "found" if hit else "missed"))
    reported = {x for f in c["findings"] for x in [f["server"], *f["addresses"]]}
    hashes = {h["sha256"] for f in c["findings"] for h in f["files"]}
    leads = {x for v in c["how_it_may_have_started"].values() for l in v for x in [l["name"], *l["addresses"]]}
    expected = set()
    for i in answers["indicators"]:
        v = i["value"].lower()
        expected.add(v)
        rows.append((i["what"], i["value"], "found" if v in reported | hashes else "lead only" if v in leads else "missed"))
    false_hosts = [v["ip"] for v in c["infected"] if v["ip"] not in {w["ip"] for w in answers["infected"]}]
    extra = [f["server"] for f in c["findings"] if not expected & {f["server"], *f["addresses"]}]
    return {"rows": [{"what": a, "answer": b, "result": x} for a, b, x in rows],
            "found": sum(x == "found" for *_, x in rows), "lead_only": sum(x == "lead only" for *_, x in rows),
            "missed": sum(x == "missed" for *_, x in rows), "total": len(rows),
            "wrongly_called_infected": false_hosts, "reported_but_not_in_answers": extra}


def as_text(c: dict, brief: bool = False) -> str:
    out = []
    if not c["infected"]:
        out += ["VERDICT  No computer reached the level for 'infected'.", ""]
    for v in c["infected"]:
        out += [f"INFECTED  {v['name'] or 'name unknown'}  ({v['ip']})",
                f"  user        {', '.join(v['users']) or 'unknown'}", f"  hardware    {v['mac']}",
                f"  first sign  {v['first_sign']} UTC", *textwrap.wrap(v["data_taken"], 88, initial_indent="  data taken  ", subsequent_indent=" " * 14), ""]
    for f in c["findings"]:
        out.append(f"{f['confidence'].upper()} ({f['points']} points)  {f['client']} -> {shown(f['server'])}  port {', '.join(map(str, f['ports']))}")
        if brief:
            continue
        out += [f"  +{x['points']}  {shown_text(x['what'])}  [{x['log']}, {x['times']}x, {x['technique']}]" for x in f["reasons"]]
        out += [f"  file  {h['sha256']}" for h in f["files"]] + [""]
    if brief:
        return "\n".join(out + ["", f"{c['looked_at_and_not_reported']} other outside servers were checked and stayed under {MEDIUM} points."])
    for ip, rows in c["how_it_may_have_started"].items():
        if rows:
            out.append(f"WHERE TO LOOK FOR THE START  unknown sites {ip} visited just before (most are normal)")
            out += [f"  {l['seconds_before']:>4} s before  {shown(l['name'])}  ({size(l['down'])} received)" for l in rows] + [""]
    for s in c["spread"]:
        out += [f"SPREAD  {s['client']} contacted {len(s['targets'])} inside computers on port {s['port']} from {s['ts']}", ""]
    out.append(f"{c['looked_at_and_not_reported']} other outside servers were checked and stayed under {MEDIUM} points.")
    if c["infected"]:
        out += ["", "WHAT TO DO NOW"] + [f"  {i}. {s}" for i, s in enumerate(STEPS, 1)]
    return "\n".join(out)


def shown_text(text: str) -> str:
    return re.sub(r"\b(?=[a-z0-9-]*[a-z])[a-z0-9-]+(\.[a-z0-9-]+)*\.(com|net|org|top|xyz|info|ru|cc|io|me|shop|site|live|icu|pro|biz|cyou|click)\b", lambda m: shown(m[0]), text)
