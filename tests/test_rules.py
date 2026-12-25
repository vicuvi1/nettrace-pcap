"""Small invented logs, one behaviour each. The real recordings are tested in test_cases.py."""
import base64
import gzip
import hashlib
import json
import re
import tempfile
import unittest
from pathlib import Path

from nettrace.conclude import conclude, score, shown
from nettrace.detect import analyse, known, steady
from nettrace.logs import Logs
from nettrace.report import indicators, report

PC, WEB = "10.0.0.5", "93.184.216.34"


class Net:
    """Builds a tiny set of logs."""

    def __init__(self):
        self.rows, self.n = {}, 0

    def conn(self, ts=0.0, server=WEB, port=80, service="http", up=300, down=900, client=PC, **kw):
        self.n += 1
        uid = f"C{self.n}"
        self.add("conn", {"ts": 1e9 + ts, "uid": uid, "id.orig_h": client, "id.orig_p": 40000 + self.n, "id.resp_h": server, "id.resp_p": port,
                          "proto": "tcp", "service": service, "orig_bytes": up, "resp_bytes": down, "duration": 1.0, "history": "ShADadFf", "orig_pkts": 5, **kw})
        return uid, {"id.orig_h": client, "id.orig_p": 40000 + self.n, "id.resp_h": server, "id.resp_p": port}

    def web(self, ts=0.0, host=WEB, uri="/", agent="Mozilla/5.0 (Windows NT 10.0)", mime=None, **kw):
        uid, ids = self.conn(ts, **kw)
        row = {"ts": 1e9 + ts, "uid": uid, **ids, "host": host, "uri": uri, "method": "GET", "status_code": 200}
        if agent:
            row["user_agent"] = agent
        if mime:
            row["resp_fuids"] = [f"F{self.n}"]
            self.add("files", {"ts": 1e9 + ts, "uid": uid, "fuid": f"F{self.n}", "mime_type": mime, "seen_bytes": 1000, "sha256": "ab" * 32})
        self.add("http", row)

    def tls(self, ts=0.0, name=None, status="ok", **kw):
        uid, ids = self.conn(ts, service="ssl", **{"port": 443, **kw})
        self.add("ssl", {"ts": 1e9 + ts, "uid": uid, **ids, "validation_status": status, **({"server_name": name} if name else {})})

    def add(self, log, row):
        self.rows.setdefault(log, []).append(row)

    def save(self, folder):
        for log, rows in self.rows.items():
            with gzip.open(folder / f"{log}.json.gz", "wt") as f:
                f.writelines(json.dumps(r) + "\n" for r in rows)
        (folder / "meta.json").write_text(json.dumps({"sha256": "0" * 64}))

    def run(self):
        with tempfile.TemporaryDirectory() as d:
            self.save(Path(d))
            logs = Logs(Path(d))
            result = analyse(logs)
            return result, conclude(result, logs.meta)


class Rules(unittest.TestCase):
    def reasons(self, net):
        r, _ = net.run()
        return {x for f in r.findings for x in f.reasons}, r

    def test_normal_browsing_is_quiet(self):
        n = Net()
        for i in range(30):
            n.tls(i * 7.3 + i % 4, name=f"site{i}.example")
            n.web(i * 5, host="news.example")
        self.assertEqual(self.reasons(n)[0], set())

    def test_program_from_a_bare_address(self):
        n = Net()
        n.web(mime="application/x-dosexec", uri="/a.bin", agent="")
        names, r = self.reasons(n)
        self.assertIn("program-by-address", names)
        self.assertEqual(r.infected(), [PC])

    def test_program_from_windows_update_is_ignored(self):
        n = Net()
        n.web(host="au.download.windowsupdate.com", mime="application/x-dosexec", agent="Microsoft-Delivery-Optimization/10.1")
        self.assertEqual(self.reasons(n)[0], set())

    def test_self_signed_certificate_on_a_bare_address(self):
        n = Net()
        n.tls(status="self signed certificate", port=2917)
        names, r = self.reasons(n)
        self.assertEqual(names, {"self-signed", "nameless-tls", "wrong-port"})
        self.assertEqual(r.infected(), [PC])

    def test_one_sided_unknown_protocol(self):
        n = Net()
        n.conn(port=12132, service=None, up=9000, down=0, duration=300.0, orig_pkts=100, history="ShADa")
        self.assertEqual(self.reasons(n)[0], {"raw-channel", "one-sided"})

    def test_unknown_protocol_on_the_web_port_is_only_a_supporting_sign(self):
        n = Net()
        n.conn(port=443, service=None, up=80_000, down=9_000_000, duration=2000.0)
        n.tls(5)
        names, r = self.reasons(n)
        self.assertEqual(names, {"not-web-on-web-port", "nameless-tls"})
        self.assertEqual(r.infected(), [])

    def test_hidden_name_is_taken_from_dns(self):
        n = Net()
        n.add("dns", {"ts": 1e9, "id.orig_h": PC, "id.orig_p": 5000, "id.resp_p": 53, "query": "real-name.example", "answers": ["104.21.1.1"]})
        n.tls(1, name="cloudflare-ech.com", server="104.21.1.1", down=3_000_000)
        n.web(30, mime="application/x-dosexec", uri="/x", agent="")
        self.assertIn("real-name.example", [f["server"] for f in n.run()[1]["findings"]])

    def test_flash_video_is_ignored(self):
        n = Net()
        n.conn(port=1935, service=None, up=9000, down=900000, duration=300.0)
        self.assertEqual(self.reasons(n)[0], set())

    def test_download_before_the_first_strong_sign(self):
        n = Net()
        n.tls(0, name="fake-download.example", server="198.41.0.4", down=3_000_000)
        n.tls(1, name="small.example", server="198.41.0.5", down=4_000)
        n.web(30, mime="application/x-dosexec", uri="/x", agent="")
        _, c = n.run()
        self.assertEqual({f["server"]: f["confidence"] for f in c["findings"]}, {"fake-download.example": "medium", WEB: "high"})
        self.assertEqual([x["name"] for x in c["how_it_may_have_started"][PC]], ["small.example"])

    def test_many_long_names_look_like_a_dns_tunnel(self):
        n = Net()
        n.conn()
        for i in range(25):
            n.add("dns", {"ts": 1e9 + i, "id.orig_h": PC, "id.orig_p": 5000 + i, "id.resp_p": 53, "query": f"{i:02d}{'a1b2c3d4' * 6}.tunnel.example"})
        self.assertIn("dns-tunnel", self.reasons(n)[0])

    def test_spread_to_other_computers(self):
        n = Net()
        for i in range(4):
            n.conn(server=f"10.0.0.{20 + i}", port=445, service="smb")
        r, _ = n.run()
        self.assertEqual(len(r.spread[0]["targets"]), 4)

    def test_timer(self):
        self.assertIsNotNone(steady([i * 60 + (i % 2) * 0.5 for i in range(12)]))
        self.assertIsNone(steady([i ** 2 * 3 for i in range(12)]))
        self.assertIsNone(steady([0, 60, 120]))

    def test_known_matches_whole_names_only(self):
        self.assertTrue(known("update.microsoft.com"))
        self.assertFalse(known("evilmicrosoft.com"))
        self.assertFalse(known("microsoft.com.evil.example"))


class Report(unittest.TestCase):
    def test_text_from_an_attacker_cannot_run_in_the_report(self):
        n = Net()
        evil = "<script>alert(1)</script>"
        n.web(mime="application/x-dosexec", uri=f"/{evil}", agent=f"curl/{evil}")
        n.add("dhcp", {"ts": 1e9, "assigned_addr": PC, "host_name": evil})
        with tempfile.TemporaryDirectory() as d:
            n.save(Path(d))
            page = report(Path(d))
        self.assertNotIn(evil, page)
        self.assertEqual(page.count("<script>"), 1)
        self.assertIn("&lt;script&gt;", page)

    def test_the_page_only_allows_its_own_script(self):
        n = Net()
        n.web(mime="application/x-dosexec")
        with tempfile.TemporaryDirectory() as d:
            n.save(Path(d))
            page = report(Path(d))
        script = re.search(r"<script>(.*)</script>", page, re.S)[1]
        self.assertIn("script-src 'sha256-" + base64.b64encode(hashlib.sha256(script.encode()).digest()).decode() + "'", page)

    def test_a_file_name_cannot_become_a_spreadsheet_formula(self):
        n = Net()
        n.web(mime="application/x-dosexec", host="=cmd.example")
        r, _ = n.run()
        self.assertIn("server%2C%27%3Dcmd.example", indicators(r))


class Scoring(unittest.TestCase):
    def test_wrong_and_missing_answers_are_counted(self):
        n = Net()
        n.web(mime="application/x-dosexec", uri="/a", agent="")
        _, c = n.run()
        s = score(c, {"infected": [{"ip": "10.0.0.99", "user": "ana"}], "indicators": [{"what": "control server", "value": WEB}, {"what": "x", "value": "nope.example"}]})
        self.assertEqual((s["found"], s["missed"]), (1, 3))
        self.assertEqual(s["wrongly_called_infected"], [PC])

    def test_addresses_are_made_safe(self):
        self.assertEqual(shown("evil.example"), "evil[.]example")
