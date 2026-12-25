"""Who is behind an inside address: hardware address, computer name and user account."""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .logs import Logs, inside


@dataclass
class Host:
    ip: str
    mac: str = ""
    name: str = ""
    users: list[str] = field(default_factory=list)
    domain: str = ""
    sources: dict[str, str] = field(default_factory=dict)  # what we learned -> which log said so
    is_server: bool = False


def identify(logs: Logs) -> dict[str, Host]:
    macs, names, users, domains = (defaultdict(Counter) for _ in range(4))
    serves: Counter = Counter()
    for c in logs["conn"]:
        o, r = c["id.orig_h"], c["id.resp_h"]
        if inside(o) and c.get("orig_l2_addr"):
            macs[o][c["orig_l2_addr"]] += 1
        if inside(r) and c.get("resp_l2_addr") and inside(o):
            macs[r][c["resp_l2_addr"]] += 1
        if inside(r) and c["id.resp_p"] in (88, 389, 3268) and c.get("resp_bytes"):
            serves[r] += 1
    for d in logs["dhcp"]:
        ip = d.get("assigned_addr") or d.get("client_addr") or d.get("requested_addr")
        if ip and inside(ip):
            if d.get("host_name"):
                names[ip][(d["host_name"].upper(), "DHCP")] += 5
            if d.get("mac"):
                macs[ip][d["mac"]] += 1
            if d.get("domain"):
                domains[ip][d["domain"].lower()] += 1
    for k in logs["kerberos"]:
        client, ip = k.get("client") or "", k["id.orig_h"]
        who, _, realm = client.partition("/")
        if who.endswith("$"):
            names[ip][(who[:-1].upper(), "Kerberos")] += 1
        elif who and k.get("success", True) is not False:
            users[ip][(who.lower(), "Kerberos")] += 1
        if "." in realm:
            domains[ip][realm.lower()] += 1
    for n in logs["ntlm"]:
        ip = n["id.orig_h"]
        if n.get("hostname"):
            names[ip][(n["hostname"].upper(), "NTLM")] += 1
        if n.get("username") and not n["username"].endswith("$"):
            users[ip][(n["username"].lower(), "NTLM")] += 1
    for q in logs["ldap_search"]:
        m = re.search(r"\(Host=([^)]+)\)", str(q.get("filter")))
        if m:
            names[q["id.orig_h"]][(m[1].upper(), "LDAP")] += 1
    out = {}
    for ip in {x for c in logs["conn"] for x in (c["id.orig_h"], c["id.resp_h"]) if inside(x)}:
        h = Host(ip, is_server=serves[ip] > 2)
        if macs[ip]:
            h.mac, h.sources["mac"] = macs[ip].most_common(1)[0][0].lower(), "Ethernet frames"
        if names[ip]:
            totals: Counter = Counter()
            for (n, _), k in names[ip].items():
                totals[n] += k
            h.name = totals.most_common(1)[0][0]
            h.sources["name"] = ", ".join(sorted({s for (n, s) in names[ip] if n == h.name}))
        if users[ip]:
            seen = Counter()
            for (u, _), k in users[ip].items():
                seen[u] += k
            h.users = [u for u, _ in seen.most_common()]
            h.sources["user"] = ", ".join(sorted({s for (_, s) in users[ip]}))
        if domains[ip]:
            h.domain = domains[ip].most_common(1)[0][0]
        out[ip] = h
    return out
