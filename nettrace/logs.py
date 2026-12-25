"""Read the logs that extract.py wrote."""
from __future__ import annotations

import gzip
import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path


class Logs:
    def __init__(self, folder: Path, ids: bool = True):
        self.folder, self.ids = Path(folder), ids
        if not (self.folder / "meta.json").exists():
            raise FileNotFoundError(f"{folder} has no meta.json. Run 'nettrace extract' first")
        self.meta = json.loads((self.folder / "meta.json").read_text())
        self._cache: dict[str, list[dict]] = {}

    def __getitem__(self, name: str) -> list[dict]:
        if name not in self._cache:
            path, rows = self.folder / f"{name}.json.gz", []
            if path.exists() and (name != "alerts" or self.ids):
                with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
                    rows = [json.loads(line) for line in f if line.strip()]
            if name == "alerts":
                for r in rows:
                    r["ts"] = datetime.strptime(r["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
            self._cache[name] = sorted(rows, key=lambda r: r.get("ts", 0))
        return self._cache[name]


def inside(ip: str) -> bool:
    """Is this an address on the local network?"""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_private and not a.is_loopback and not a.is_unspecified and not a.is_link_local and ip != "255.255.255.255"


def outside(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global and not a.is_multicast


def is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip("[]"))
        return True
    except ValueError:
        return False


def when(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
