"""Decide which outside servers look wrong, and why.

One finding = one inside computer talking to one outside name (or bare address).
Every reason adds points. A finding needs several weak reasons or one strong one,
because single oddities are normal on a busy network.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from statistics import median

from .hosts import Host, identify
from .logs import Logs, inside, is_ip, outside

HIGH, MEDIUM = 5, 3
DELIVERY_SIZE, DELIVERY_WINDOW = 500_000, 300

# reason id: (points, ATT&CK technique, innocent explanation, next check)
RULES = {
    "alert-malware": (5, "T1071", "Rules can match harmless traffic that looks similar.", "Read the rule text and compare it with the matching packets."),
    "alert-remote": (2, "T1219", "The IT team may use this remote-control tool.", "Ask IT if the tool is approved and who was connected."),
    "alert-hunting": (1, "T1071", "Hunting rules are broad on purpose and often match normal software.", "Use it only together with other evidence."),
    "program-by-address": (5, "T1105", "Some devices and in-house tools download updates from a plain address.", "Look the file hash up on VirusTotal. Do not run the file."),
    "program-plain-http": (3, "T1105", "Older installers still download over plain HTTP.", "Look the file hash up and check who runs the site."),
    "script-download": (4, "T1059", "Administrators do download scripts, but normally from a named company server.", "Read the script text in the recording inside an isolated machine."),
    "archive-download": (2, "T1204.002", "People download zip files every day.", "Find out which link or email led to it, and check the file hash."),
    "disguised-file": (3, "T1036.008", "Badly set up web servers label files wrongly.", "Compare the real file type with the name and label."),
    "web-to-address": (1, "T1071.001", "Printers, cameras and test servers are often used by address.", "Check who owns the address."),
    "came-before": (3, "T1189", "The user may simply have downloaded something large around the same time.", "Open the browser history on the disk copy and see what was downloaded."),
    "steady-calls-named": (2, "T1071.001", "Web pages that refresh themselves do exactly this.", "Find which program on the computer opens the connection."),
    "steady-calls": (3, "T1071.001", "Chat, monitoring and update programs also call home on a timer.", "Find which program on the computer opens the connection."),
    "self-signed": (3, "T1573.002", "Home routers and in-house systems use certificates they made themselves.", "Compare the certificate with the company's own list."),
    "nameless-tls": (2, "T1573", "A few VPN and phone apps connect without a name.", "Check who owns the address and what program connects."),
    "wrong-port": (2, "T1571", "Some games, phones and VPNs use unusual ports.", "Check what service should use this port."),
    "raw-channel": (2, "T1095", "Games, remote support and calls use their own protocols.", "Look at the first bytes in Wireshark inside an isolated machine."),
    "not-web-on-web-port": (2, "T1571", "Some VPN and remote support programs do this to get through firewalls.", "Look at the first bytes in Wireshark, and find which program opened the connection."),
    "one-sided": (1, "T1095", "Sensors and logging programs also only send.", "Look at what is sent, and how often."),
    "remote-tool": (3, "T1219", "The IT team may use this remote-control tool.", "Ask IT if the tool is approved and who was connected."),
    "odd-browser-name": (2, "T1071.001", "Old or home-made programs send strange browser names.", "Search for the exact text."),
    "script-client": (1, "T1059", "Administrators and developers use scripts and command-line tools.", "Ask the user if they ran a script at this time."),
    "big-upload": (3, "T1041", "Backups, video calls and cloud storage upload a lot.", "Ask the user, and check what the server is."),
    "mail-or-ftp-out": (3, "T1048.003", "A mail program or scanner may be set up to use this server.", "Check if the login belongs to the company."),
    "address-lookup": (1, "T1016", "Some normal programs also ask for their public address.", "Check which program asked."),
    "dns-tunnel": (4, "T1071.004", "Security products and mail filters also use long, coded names.", "Look at the names and the size of the answers."),
}

WEB_PORTS = {80, 443, 8080, 8443}
TLS_PORTS = {443, 465, 587, 636, 853, 989, 990, 993, 995, 5061, 5222, 5223, 8443}
VIDEO_PORTS = {843, 1935}  # Flash video. The normal traffic recording is full of it.
ADDRESS_LOOKUP = {"api.ipify.org", "ipify.org", "ip-api.com", "ipinfo.io", "icanhazip.com", "checkip.dyndns.org", "checkip.amazonaws.com",
                  "ifconfig.me", "myexternalip.com", "api.myip.com", "ipecho.net", "ident.me", "geoplugin.net", "www.geoplugin.net",
                  "ipwho.is", "reallyfreegeoip.org", "api.ip.sb", "wtfismyip.com", "freegeoip.net", "ip.seeip.org", "geo.netsupportsoftware.com"}
REMOTE_TOOLS = (("NetSupport", "NetSupport Manager"), ("DynGate", "TeamViewer"), ("AnyDesk", "AnyDesk"), ("ScreenConnect", "ScreenConnect"),
                ("Atera", "Atera"), ("Splashtop", "Splashtop"))
SCRIPT_CLIENTS = re.compile(r"powershell|python|curl/|wget|winhttprequest|autoit|go-http-client|java/|certutil|^ureq|nim httpclient", re.I)
PROGRAM = ("application/x-dosexec", "application/x-executable", "application/x-mach-o-executable", "application/x-msi", "application/vnd.microsoft.portable-executable")
ARCHIVE = ("application/zip", "application/x-7z-compressed", "application/x-rar", "application/x-rar-compressed", "application/x-iso9660-image",
           "application/java-archive", "application/vnd.ms-cab-compressed", "application/x-ole-storage", "application/msword")
SCRIPT_NAME = re.compile(r"\.(ps1|vbs|vbe|jse|hta|bat|cmd|wsf|sct|lnk)($|\?)", re.I)

KNOWN = {line.strip() for line in (Path(__file__).parent / "known.txt").read_text().splitlines() if line.strip() and line[0] != "#"}


def known(name: str) -> bool:
    parts = name.lower().rstrip(".").split(".")
    return any(".".join(parts[i:]) in KNOWN for i in range(len(parts)))


@dataclass
class Reason:
    rule: str
    text: str
    log: str
    ts: float
    count: int = 1

    @property
    def points(self) -> int:
        return RULES[self.rule][0]


@dataclass
class Finding:
    client: str
    target: str
    addresses: set[str] = field(default_factory=set)
    ports: set[int] = field(default_factory=set)
    first: float = 0
    last: float = 0
    up: int = 0
    down: int = 0
    connections: int = 0
    reasons: dict[str, Reason] = field(default_factory=dict)
    hashes: list[dict] = field(default_factory=list)

    @property
    def score(self) -> int:
        return sum(r.points for r in self.reasons.values())

    @property
    def confidence(self) -> str:
        return "high" if self.score >= HIGH else "medium" if self.score >= MEDIUM else "low"

    def add(self, rule: str, text: str, log: str, ts: float) -> None:
        if rule in self.reasons:
            self.reasons[rule].count += 1
        else:
            self.reasons[rule] = Reason(rule, text, log, ts)


@dataclass
class Result:
    hosts: dict[str, Host]
    findings: list[Finding]      # medium and high, by time
    quiet: int                   # outside servers looked at and not reported
    leads: dict[str, list[dict]] # client -> unknown sites visited just before the first finding
    spread: list[dict]           # signs of moving to other inside computers
    start: float
    end: float
    others: list[Finding] = field(default_factory=list)  # the servers behind `quiet`

    def infected(self) -> list[str]:
        return sorted({f.client for f in self.findings if f.confidence == "high"})


def size(n: float) -> str:
    for unit in ("bytes", "KB", "MB"):
        if n < 1000:
            return f"{n:.0f} {unit}" if unit != "MB" else f"{n:.1f} MB"
        n /= 1000
    return f"{n:.1f} GB"


def steady(times: list[float]) -> tuple[float, float] | None:
    """(typical gap in seconds, share of gaps close to it) when calls come on a timer."""
    # Requests in the same burst count as one call.
    calls = [times[0]] if times else []
    for t in times[1:]:
        if t - calls[-1] > 1:
            calls.append(t)
    gaps = [b - a for a, b in zip(calls, calls[1:])]
    if len(gaps) < 8:
        return None
    typical = median(gaps)
    close = sum(abs(g - typical) <= max(1.0, typical * 0.15) for g in gaps) / len(gaps)
    return (typical, close) if typical >= 2 and close >= 0.7 else None


def analyse(logs: Logs) -> Result:
    hosts = identify(logs)
    lookup: dict[tuple[str, str], str] = {}          # (client, address) -> last name that led there
    dns_by_port: dict[tuple, str] = {}
    for d in logs["dns"]:
        q = (d.get("query") or "").lower()
        dns_by_port[(d["id.orig_h"], d["id.orig_p"], d["id.resp_p"])] = q
        for a in d.get("answers") or []:
            if is_ip(a):
                lookup[(d["id.orig_h"], a)] = q
    # Encrypted Client Hello hides the real name behind this one. The DNS lookup still shows it.
    sni = {s["uid"]: s["server_name"].lower() for s in logs["ssl"] if s.get("server_name") and not is_ip(s["server_name"]) and s["server_name"] != "cloudflare-ech.com"}
    http_host = {}
    for h in logs["http"]:
        host = (h.get("host") or "").lower().split(":")[0]
        if host and not is_ip(host):
            http_host.setdefault(h["uid"], host)
    # A web request made straight to an address stays an address, whatever DNS said earlier.
    by_address = {h["uid"] for h in logs["http"] if is_ip((h.get("host") or "").split(":")[0])}

    found: dict[tuple[str, str], Finding] = {}
    by_uid: dict[str, Finding] = {}
    by_tuple: dict[tuple, Finding] = {}
    times: dict[tuple, list[float]] = defaultdict(list)

    for c in logs["conn"]:
        client, server = c["id.orig_h"], c["id.resp_h"]
        if not (inside(client) and outside(server)):
            continue
        name = sni.get(c["uid"]) or http_host.get(c["uid"]) or ("" if c["uid"] in by_address else lookup.get((client, server), ""))
        f = found.setdefault((client, name or server), Finding(client, name or server, first=c["ts"]))
        f.first, f.last = min(f.first, c["ts"]), max(f.last, c["ts"] + (c.get("duration") or 0))
        f.addresses.add(server)
        f.ports.add(c["id.resp_p"])
        f.up += c.get("orig_bytes") or 0
        f.down += c.get("resp_bytes") or 0
        f.connections += 1
        by_uid[c["uid"]] = f
        by_tuple[(client, c["id.orig_p"], server, c["id.resp_p"])] = f
        if c.get("orig_bytes") or c.get("resp_bytes"):
            times[(client, f.target, c["id.resp_p"])].append(c["ts"])
        service, port = c.get("service") or "", c["id.resp_p"]
        if known(f.target) or c["proto"] != "tcp":
            continue
        if ("http" in service and port == 443) or ("ssl" in service and port not in TLS_PORTS):
            f.add("wrong-port", f"{'plain web traffic' if 'http' in service else 'encrypted traffic'} on port {port}", "conn", c["ts"])
        if not service and is_ip(f.target) and port == 443 and "h" in (c.get("history") or "") and min(c.get("orig_bytes") or 0, c.get("resp_bytes") or 0) > 500 and (c.get("duration") or 0) >= 60:
            f.add("not-web-on-web-port", f"something that is not web traffic on port {port}, open for {c['duration']:.0f} seconds, to an address no name was looked up for", "conn", c["ts"])
        if not service and (c.get("resp_bytes") or 0) + (c.get("orig_bytes") or 0) > 500 and "h" in (c.get("history") or "") and port not in WEB_PORTS | TLS_PORTS | VIDEO_PORTS:
            f.add("raw-channel", f"a protocol Zeek does not know on port {port}, open for {c.get('duration') or 0:.0f} seconds", "conn", c["ts"])
            if not c.get("resp_bytes") and (c.get("orig_pkts") or 0) >= 50 and (c.get("duration") or 0) >= 60:
                f.add("one-sided", f"the computer sent {c['orig_pkts']} packets and the server never sent anything back", "conn", c["ts"])
        if service in ("ftp", "smtp", "ftp-data"):
            f.add("mail-or-ftp-out", f"direct {service.split('-')[0].upper()} to an outside server", "conn", c["ts"])

    for s in logs["ssl"]:
        f = by_uid.get(s["uid"])
        if not f or known(f.target):
            continue
        if s.get("validation_status") == "self signed certificate":
            f.add("self-signed", "the server's certificate was signed by itself", "ssl", s["ts"])
        if is_ip(f.target):
            f.add("nameless-tls", "encrypted connection to a bare address, with no name looked up first", "ssl", s["ts"])

    fuids: dict[str, dict] = {}
    for h in logs["http"]:
        f = by_uid.get(h["uid"])
        if not f:
            continue
        for u in h.get("resp_fuids") or []:
            fuids[u] = h
        times[(f.client, f.target, "http", h.get("method"), (h.get("uri") or "").split("?")[0])].append(h["ts"])
        if known(f.target):
            continue
        agent, uri = h.get("user_agent") or "", h.get("uri") or ""
        if is_ip(f.target):
            f.add("web-to-address", "web requests to a bare address instead of a name", "http", h["ts"])
        for mark, tool in REMOTE_TOOLS:
            if mark.lower() in agent.lower():
                f.add("remote-tool", f"the program calls itself {agent.strip()[:60]!r} ({tool}, a remote-control tool)", "http", h["ts"])
        if re.search(r"Mozilla\s+/|MSIE [1-6]\.", agent) and "DynGate" not in agent:
            f.add("odd-browser-name", f"claims to be a browser no one uses any more: {agent[:70]!r}", "http", h["ts"])
        elif not agent or SCRIPT_CLIENTS.search(agent):
            f.add("script-client", f"the program {'gave no name' if not agent else 'calls itself ' + repr(agent[:60])}, so it was not a browser", "http", h["ts"])
        if SCRIPT_NAME.search(uri) and h.get("status_code") == 200 and (not agent or "Mozilla" not in agent or is_ip(f.target)):
            f.add("script-download", f"downloaded a script: {uri[:80]}", "http", h["ts"])

    for x in logs["files"]:
        f = by_uid.get(x.get("uid", ""))
        kind = x.get("mime_type") or ""
        if not f or x.get("is_orig") or known(f.target):
            continue
        h = fuids.get(x["fuid"], {})
        if not h:
            continue
        what = h.get("uri", "")[:80]
        if kind in PROGRAM:
            f.add("program-by-address" if is_ip(f.target) else "program-plain-http", f"downloaded a Windows program ({size(x.get('seen_bytes', 0))}): {what}", "files", x["ts"])
        elif kind in ARCHIVE:
            f.add("archive-download", f"downloaded an archive ({size(x.get('seen_bytes', 0))}): {what}", "files", x["ts"])
        else:
            continue
        if re.search(r"\.(jpe?g|png|gif|txt|css|html?|ico|pdf|dat)($|\?)", h.get("uri") or "", re.I):
            f.add("disguised-file", f"a program or archive with a harmless-looking name: {what}", "files", x["ts"])
        if x.get("sha256") and not x.get("missing_bytes"):
            f.hashes.append({"sha256": x["sha256"], "type": kind, "bytes": x.get("seen_bytes", 0), "path": what})

    names: dict[tuple[str, str], set[str]] = defaultdict(set)
    for d in logs["dns"]:
        client, q = d["id.orig_h"], (d.get("query") or "").lower()
        if q in ADDRESS_LOOKUP and inside(client):
            f = found.setdefault((client, q), Finding(client, q, first=d["ts"], last=d["ts"]))
            f.add("address-lookup", "asked a public service for its own internet address or location", "dns", d["ts"])
        parts = q.split(".")
        if inside(client) and len(parts) > 2 and not known(q) and not q.endswith((".arpa", ".local", hosts[client].domain or "\0") if client in hosts else (".arpa", ".local")):
            names[(client, ".".join(parts[-2:]))].add(q)
    for (client, base), qs in names.items():
        long = [q for q in qs if len(q) - len(base) > 40]
        if len(long) >= 20:
            first = next(d["ts"] for d in logs["dns"] if (d.get("query") or "").lower() in long)
            f = found.setdefault((client, base), Finding(client, base, first=first, last=first))
            f.add("dns-tunnel", f"{len(long)} different long names under {base}", "dns", first)

    for key, ts in times.items():
        f = found[(key[0], key[1])]
        if known(f.target) or 53 in f.ports or 123 in f.ports:
            continue
        beat = steady(sorted(ts))
        rule = "steady-calls" if is_ip(f.target) else "steady-calls-named"
        if beat and rule not in f.reasons:
            f.add(rule, f"called every {beat[0]:.0f} seconds or so ({beat[1]:.0%} of the gaps), {len(ts)} times", "http" if "http" in key else "conn", min(ts))

    for f in found.values():
        if f.up > 5_000_000 and f.up > 2 * f.down and not known(f.target) and not f.ports & {53, 123}:
            f.add("big-upload", f"sent {size(f.up)} out and got {size(f.down)} back", "conn", f.first)

    signatures: dict[tuple[int, str], Counter] = defaultdict(Counter)
    for a in logs["alerts"]:
        sig = a["alert"]["signature"]
        t = (a["src_ip"], a.get("src_port"), a["dest_ip"], a.get("dest_port"))
        f = by_tuple.get(t) or by_tuple.get((t[2], t[3], t[0], t[1]))
        if not f and a.get("dest_port") == 53:
            q = dns_by_port.get((t[0], t[1], 53))
            f = found.setdefault((t[0], q), Finding(t[0], q, first=a["ts"], last=a["ts"])) if q and inside(t[0]) else None
        if not f:
            continue
        sev = a["alert"]["severity"]
        rule = ""
        if re.match(r"(ET|ETPRO) (MALWARE|TROJAN|EXPLOIT_KIT|CNC|PHISHING|CURRENT_EVENTS|WEB_CLIENT|ATTACK_RESPONSE)", sig) and sev == 1:
            rule = "alert-malware"
        elif "REMOTE_ACCESS" in sig:
            rule = "alert-remote"
        elif re.search(r" (HUNTING|ATTACK_RESPONSE|MALWARE|DYN_DNS) ", sig) and not known(f.target):
            rule = "alert-hunting"

        if rule:
            f.add(rule, "", "alerts", a["ts"])
            signatures[(id(f), rule)][sig] += 1
            f.reasons[rule].text = "Suricata: " + "; ".join(f"{s} ({n}x)" if n > 1 else s for s, n in signatures[(id(f), rule)].most_common())

    came_before(found)
    findings = sorted((f for f in found.values() if f.score >= MEDIUM), key=lambda f: min(r.ts for r in f.reasons.values()))
    start = min((c["ts"] for c in logs["conn"]), default=0)
    end = max((c["ts"] + (c.get("duration") or 0) for c in logs["conn"]), default=0)
    return Result(hosts, findings, len(found) - len(findings), leads(found, findings), spread(logs, hosts), start, end,
                  [f for f in found.values() if f.score < MEDIUM])


def came_before(found: dict) -> None:
    """A large download from an unknown site, shortly before the first strong sign on the same computer."""
    for client in {c for c, _ in found}:
        own = [f for (c, _), f in found.items() if c == client]
        strong = [r.ts for f in own if f.confidence == "high" for r in f.reasons.values()]
        if not strong:
            continue
        for f in own:
            if f.confidence != "high" and not known(f.target) and f.down >= DELIVERY_SIZE and 0 <= min(strong) - f.first <= DELIVERY_WINDOW:
                f.add("came-before", f"sent {size(f.down)} to this computer, starting {min(strong) - f.first:.0f} seconds before the first strong sign", "conn", f.first)


def leads(found: dict, findings: list[Finding]) -> dict[str, list[dict]]:
    """Unknown sites a computer visited in the 5 minutes before its first strong finding.

    These are places to look for the start, not proof. Most are normal.
    """
    out = {}
    for client in {f.client for f in findings if f.confidence == "high"}:
        t0 = min(min(r.ts for r in f.reasons.values()) for f in findings if f.client == client and f.confidence == "high")
        rows = [f for (c, _), f in found.items() if c == client and t0 - DELIVERY_WINDOW <= f.first < t0 and not known(f.target) and not is_ip(f.target)
                and f.connections and f not in findings]
        out[client] = [{"name": f.target, "addresses": sorted(f.addresses), "seconds_before": round(t0 - f.first), "down": f.down}
                       for f in sorted(rows, key=lambda f: -f.down)]
    return out


def spread(logs: Logs, hosts: dict[str, Host]) -> list[dict]:
    reached: dict[tuple[str, int], set[str]] = defaultdict(set)
    first: dict[tuple[str, int], float] = {}
    for c in logs["conn"]:
        o, r, p = c["id.orig_h"], c["id.resp_h"], c["id.resp_p"]
        if inside(o) and inside(r) and c["proto"] == "tcp" and p in (22, 135, 139, 445, 3389, 5985, 5986) and not hosts[r].is_server and not hosts[o].is_server:
            reached[(o, p)].add(r)
            first.setdefault((o, p), c["ts"])
    return [{"client": o, "port": p, "targets": sorted(t), "ts": first[(o, p)]} for (o, p), t in sorted(reached.items()) if len(t) >= 3]
