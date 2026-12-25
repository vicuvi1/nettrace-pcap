"""Turn a recording into text logs with Zeek and Suricata.

Both tools run in containers that have no network, so nothing in the recording
can reach the internet. Only text logs come out: no file is carved from the traffic.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ZEEK = "zeek/zeek@sha256:91a679525d420b6a8024379ec8acc9e2828a196d86d96f9434e2618f3c3763b0"          # 7.0.9
SURICATA = "jasonish/suricata@sha256:6f915ca62512c9859e888648765515b73b209dfa8a03a65edf1607f17e11fa51"  # 7.0.17
HERE = Path(__file__).resolve().parent
# Logs that no rule or report reads. Leaving them out keeps the stored evidence small.
SKIP = {"packet_filter", "loaded_scripts", "stats", "capture_loss", "reporter", "telemetry", "ocsp", "known_certs", "known_hosts", "known_services", "software"}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def container(image: str, work: Path, pcap: Path, *args: str, mounts=(), entrypoint: str) -> None:
    cmd = ["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", f"{os.getuid()}:{os.getgid()}",
           "-v", f"{work}:/work", "-v", f"{pcap.resolve()}:/capture.pcap:ro", "-w", "/work"]
    for src, dst in mounts:
        cmd += ["-v", f"{Path(src).resolve()}:{dst}:ro"]
    done = subprocess.run([*cmd, "--entrypoint", entrypoint, image, *args], capture_output=True, text=True)
    if done.returncode:
        raise RuntimeError(f"{entrypoint} failed: {(done.stderr or done.stdout).strip()[-600:]}")


def pack(src: Path, dst: Path) -> int:
    """Compress without a timestamp, so the same recording always gives the same bytes."""
    data = src.read_bytes()
    with open(dst, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as z:
        z.write(data)
    return data.count(b"\n")


def extract(pcap: Path, out: Path, rules: Path | None = None) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("*.json.gz"):
        old.unlink()
    meta = {"recording": pcap.name, "sha256": sha256(pcap), "bytes": pcap.stat().st_size, "zeek": ZEEK, "suricata": SURICATA if rules else None,
            "rules_sha256": sha256(rules) if rules else None, "logs": {}}
    with tempfile.TemporaryDirectory(prefix="nettrace-") as tmp:
        z, s = Path(tmp) / "zeek", Path(tmp) / "suricata"
        z.mkdir()
        s.mkdir()
        container(ZEEK, z, pcap, "-D", "-r", "/capture.pcap", "/nettrace.zeek", mounts=[(HERE / "zeek.local", "/nettrace.zeek")], entrypoint="zeek")
        for log in sorted(z.glob("*.log")):
            if log.stem not in SKIP:
                meta["logs"][log.stem] = pack(log, out / f"{log.stem}.json.gz")
        if rules:
            container(SURICATA, s, pcap, "-c", "/suricata.yaml", "-r", "/capture.pcap", "-l", "/work", "-k", "none", "-S", "/rules", "--runmode", "single",
                      mounts=[(rules, "/rules"), *((HERE / f, f"/{f}") for f in ("suricata.yaml", "classification.config", "reference.config"))], entrypoint="suricata")
            alerts = s / "alerts.log"
            keep = ("timestamp", "src_ip", "src_port", "dest_ip", "dest_port", "proto", "alert")
            with open(s / "eve.json") as src, open(alerts, "w") as dst:
                for line in src:
                    e = json.loads(line)
                    if e.get("event_type") == "alert":
                        dst.write(json.dumps({k: e.get(k) for k in keep}, sort_keys=True) + "\n")
            meta["logs"]["alerts"] = pack(alerts, out / "alerts.json.gz")
    (out / "meta.json").write_text(json.dumps(meta, indent=1) + "\n")
    return meta


def have_docker() -> bool:
    return bool(shutil.which("docker")) and subprocess.run(["docker", "info"], capture_output=True).returncode == 0
