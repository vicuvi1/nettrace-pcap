"""Download a recording named in cases/<id>/case.json and check its hash."""
from __future__ import annotations

import json
import subprocess
import zipfile
from pathlib import Path

from .extract import sha256


def fetch(case: Path, store: Path) -> Path:
    """The recording may hold live malware: it is only ever read by Zeek and Suricata, inside containers."""
    info = json.loads((case / "case.json").read_text())
    store.mkdir(parents=True, exist_ok=True)
    pcap = store / f"{case.name}.pcap"
    if not pcap.exists():
        archive = store / f"{case.name}.zip"
        subprocess.run(["curl", "-fsSL", "--retry", "3", "-o", str(archive), info["url"]], check=True)
        with zipfile.ZipFile(archive) as z:
            names = [n for n in z.namelist() if n.lower().endswith((".pcap", ".pcapng"))]
            if len(names) != 1:
                raise RuntimeError(f"expected one recording in {archive.name}, found {len(names)}")
            part = pcap.with_suffix(".part")
            with z.open(names[0], pwd=info["password"].encode()) as src, open(part, "wb") as dst:
                while block := src.read(1 << 20):
                    dst.write(block)
            part.rename(pcap)
        archive.unlink()
    got = sha256(pcap)
    if info.get("sha256") and got != info["sha256"]:
        raise RuntimeError(f"{pcap.name}: hash {got} does not match case.json")
    return pcap
