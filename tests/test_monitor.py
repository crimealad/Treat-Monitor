"""Все проверки работают без сети и не изменяют готовый пример."""
import csv
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import requests

from analysis import LEVELS, aggregate, analyze, parse_event, read_eve, risk_parts, risk_level
from services import get_scores, respond, get_reputation
from history import read_history, save_history

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "config.example.json"
CFG = json.loads(EXAMPLE.read_text(encoding="utf-8"))
SAMPLE = ROOT / CFG["snapshot"]
CVE_ID = "CVE-2021-44228"


class AnalysisTests(unittest.TestCase):
    def test_metadata_and_signature(self):
        event = parse_event({
            "timestamp": "2025-02-01T12:12:12.000000+0300",
            "src_ip": "2001:db8::1", "event_type": "alert",
            "alert": {"signature": "DEMO CVE-2021-44228",
                      "metadata": {"cve": ["CVE_2021_44228", "cve_2021_45046"]}},
        })
        self.assertEqual(event[1].hour, 9)
        self.assertEqual(event[3], {CVE_ID, "CVE-2021-45046"})

    def test_unordered_queries_and_window_boundary(self):
        # 00:30 и 01:29 попадают в одно окно, 00:30 и 01:30 уже нет.
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "eve.json"
            rows = [
                {"src_ip": "192.0.2.5", "event_type": "dns", "dns": {"type": "query"},
                 "timestamp": "2025-01-01T00:" + t + "Z"}
                for t in ["01:30", "00:30", "01:29"]
            ]
            file.write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
            events, _ = read_eve(file)
        self.assertEqual(aggregate(events, 60)[0]["dns_peak"], 2)

    def test_dns_peak_not_total(self):
        events, stats = read_eve(ROOT / CFG["log_file"])
        self.assertEqual(stats["ignored"], 1)
        rows = aggregate(events, 60)
        dns_only = [r for r in rows if r["alerts"] == 0]
        self.assertEqual(sorted(r["dns_peak"] for r in dns_only), [2, 16])
        hits = analyze(dns_only, {}, CFG)
        self.assertEqual([t["ip"] for t in hits], ["203.0.113.88"])

    def test_factor_caps(self):
        self.assertEqual(sum(risk_parts(10, 50, 80, 10, 1, 200).values()), 100)
        self.assertEqual(sum(risk_parts(10, 6, 9, 10, 1, 9).values()), 96)

    def test_repeated_cve_counted_once(self):
        frame, _ = read_eve(ROOT / CFG["log_file"])
        first = next(x for x in aggregate(frame, 60) if x["ip"] == "203.0.113.42")
        self.assertEqual(first["alerts"], 6)
        self.assertEqual(first["cves"], [CVE_ID, "CVE-2021-45046"])

    def test_level_boundaries(self):
        for score, index in [(0, 0), (19.9, 0), (20, 1), (44.9, 1),
                             (45, 2), (74.9, 2), (75, 3), (100, 3)]:
            with self.subTest(score=score):
                self.assertEqual(risk_level(score, CFG["risk_thresholds"]), LEVELS[index])

    def test_priority_without_cve(self):
        row = {"ip": "192.0.2.3", "alerts": 1, "severity": 1, "dns_peak": 0, "cves": []}
        hit = analyze([row], {}, CFG)[0]
        self.assertEqual(hit["risk_score"], 22)
        self.assertEqual(hit["risk_level"], "средний")
        self.assertIsNone(hit["cvss_max"])

    def test_unknown_dns_and_answers(self):
        row = {"src_ip": "192.0.2.8", "event_type": "dns", "timestamp": "2025-01-01T10:00:00Z"}
        with tempfile.TemporaryDirectory() as tmp, self.assertLogs(level="WARNING"):
            file = Path(tmp) / "eve.json"
            entries = [dict(row, dns=d) for d in ({"rcode": "NOERROR"}, {"type": "response"},
                                                 {"type": "request"}, {"type": "answer"})]
            file.write_text("\n".join(map(json.dumps, entries)), encoding="utf-8")
            frame, stats = read_eve(file)
        self.assertEqual((stats["ignored"], stats["dns_unknown"], stats["dns"]), (2, 1, 1))
        self.assertEqual(aggregate(frame, 60)[0]["dns_peak"], 1)
        self.assertEqual(aggregate(frame, 60, True)[0]["dns_peak"], 2)

    def test_max_cvss_and_missing_score(self):
        row = {"ip": "192.0.2.1", "alerts": 2, "dns_peak": 0, "cves": ["a", "b", "c"]}
        scores = {"a": {"score": 7.5}, "b": {"score": None}, "c": {"score": 8.0}}
        item = analyze([row], scores, CFG)[0]
        self.assertEqual(item["cvss_max"], 8.0)
        self.assertEqual(item["missing_cves"], ["b"])
        self.assertEqual(item["risk_score"], 28)

    def test_damaged_lines_do_not_remove_valid_records(self):
        with tempfile.TemporaryDirectory() as tmp, self.assertLogs(level="WARNING"):
            path = Path(tmp) / "eve.json"
            first = (ROOT / CFG["log_file"]).read_bytes().splitlines()[0]
            path.write_bytes(b"{\n\xff\n[]\n" + first + b"\n{}\n")
            events, stats = read_eve(path)
        self.assertEqual((len(events), stats["invalid"], stats["status"]), (1, 4, "partial"))


class ServiceTests(unittest.TestCase):
    @patch("services.requests.get")
    def test_one_request_per_cve(self, get):
        document = {CVE_ID: {"cvss": {"score": 8.1}}}
        get.return_value = Mock(status_code=200)
        get.return_value.json.return_value = {"result": "OK", "data": {"documents": document}}
        result = get_scores([CVE_ID, CVE_ID], CFG, SAMPLE, False)
        get.assert_called_once()
        self.assertEqual(result[CVE_ID]["score"], 8.1)
        self.assertEqual(result[CVE_ID]["source"], "vulners_api")

    @patch("services.requests.get")
    def test_offline_has_no_requests(self, get):
        result = get_scores([CVE_ID], CFG, SAMPLE, True)
        get.assert_not_called()
        self.assertEqual(result[CVE_ID]["source"], "vulners_snapshot")

    @patch("services.requests.get", return_value=Mock(status_code=429))
    def test_rate_limit(self, get):
        with self.assertLogs(level="WARNING") as log:
            scores = get_scores(CFG["watchlist"], CFG, SAMPLE, False)
        get.assert_called_once()
        self.assertIn("429", log.output[0])
        self.assertTrue(all(s["source"] == "vulners_snapshot" for s in scores.values()))

    def test_timeout_and_network_error(self):
        for error in (requests.Timeout(), requests.ConnectionError()):
            with self.subTest(error=error), patch("services.requests.get", side_effect=error):
                with self.assertLogs(level="WARNING"):
                    scores = get_scores([CVE_ID], CFG, SAMPLE, False)
                self.assertEqual(scores[CVE_ID]["score"], 10.0)
                self.assertIsNotNone(scores[CVE_ID]["api_error"])

    @patch("services.requests.get")
    def test_unknown_score_remains_null(self, get):
        get.return_value.status_code = 200
        get.return_value.json.return_value = {"result": "OK", "data": None}
        with self.assertLogs(level="WARNING"):
            record = get_scores(["CVE-2000-0000"], CFG, SAMPLE, False)["CVE-2000-0000"]
        self.assertIsNone(record["score"])
        self.assertIsNone(record["high_cvss"])

    @patch("services.requests.post")
    def test_simulated_actions_by_level(self, post):
        with self.assertLogs(level="INFO"):
            actions = [respond({"risk_level": name, "ip": "192.0.2.2", "risk_score": value}, CFG)
                       for name, value in zip(LEVELS, (5, 25, 60, 90))]
        self.assertEqual(actions[0], ["logged"])
        self.assertEqual(actions[1], ["logged", "console_warning"])
        self.assertIn("telegram_simulated", actions[2])
        self.assertNotIn("block_simulated", actions[2])
        self.assertIn("block_simulated", actions[3])
        self.assertIn("telegram_simulated", actions[3])
        post.assert_not_called()

    @patch("services.requests.post")
    def test_telegram_success_and_redaction(self, post):
        secret = secrets.token_hex()
        cfg = dict(CFG, telegram_bot_token=secret, telegram_chat_id="1")
        hit = {"risk_level": "высокий", "ip": "192.0.2.4", "risk_score": 55}
        post.return_value.status_code = 200
        post.return_value.json.return_value = {"ok": True}
        with self.assertLogs(level="WARNING") as log:
            self.assertIn("telegram_sent", respond(hit, cfg, True))
            post.side_effect = requests.Timeout(secret)
            self.assertIn("telegram_failed", respond(hit, cfg, True))
        self.assertNotIn(secret, str(log.output))


class CommandLineTests(unittest.TestCase):
    def run_offline(self, *args):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "output"
            command = [sys.executable, str(ROOT / "monitor.py"), "--offline",
                       "--config", str(EXAMPLE), "--output", str(out)]
            result = subprocess.run(command + list(args), cwd=tmp, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            for name in ("top_ips.png", "risk_levels.png", "cvss.png"):
                self.assertTrue((out / name).read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))
            self.assertGreater((out / "monitor.log").stat().st_size, 0)
            report = json.loads((out / "report.json").read_text(encoding="utf-8"))
            with (out / "report.csv").open(encoding="utf-8-sig", newline="") as file:
                rows = list(csv.DictReader(file, delimiter=";"))
            self.assertEqual([r["ip"] for r in rows], [r["ip"] for r in report["threats"]])
            page = (out / "report.html").read_text(encoding="utf-8")
            self.assertEqual(page.count("data:image/png;base64,"), 3)
            self.assertNotIn("{{report}}", page)
            self.assertEqual(read_history(out)[0][1], report)
            return report

    def test_complete_report(self):
        report = self.run_offline()
        self.assertEqual(report["summary"]["threats"], 10)
        self.assertEqual(report["summary"]["by_risk"], dict(zip(LEVELS, [2, 4, 3, 1])))
        self.assertEqual(report["threats"][0]["risk_score"], 96)

    def test_changed_thresholds(self):
        report = self.run_offline("--dns-threshold", "20", "--cvss-threshold", "9.5")
        ips = [item["ip"] for item in report["threats"]]
        self.assertNotIn("203.0.113.88", ips)
        self.assertEqual(report["threats"][0]["risk_score"], 91.5)
        self.assertEqual(report["summary"]["high_cvss_count"], 2)

    def test_missing_log_still_checks_watchlist(self):
        report = self.run_offline("--log", "missing.json", "--cvss-threshold", "7")
        self.assertEqual(report["suricata"]["status"], "read_error")
        self.assertEqual(report["summary"]["high_cvss_count"], 0)
        self.assertEqual(report["summary"]["watchlist_high"], 1)
        self.assertEqual(report["vulnerabilities"], {})
        self.assertEqual(report["threats"], [])

    def test_watchlist_stays_separate(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "log.json"
            event = {"timestamp": "2025-10-10T13:00:00Z", "src_ip": "203.0.113.42",
                     "event_type": "alert", "alert": {"severity": 1}}
            path.write_text(json.dumps(event), encoding="utf-8")
            report = self.run_offline("--log", str(path))
        self.assertEqual(report["summary"]["watchlist_high"], 1)
        self.assertEqual(report["summary"]["high_cvss_count"], 0)
        self.assertEqual(report["threats"][0]["virustotal"]["source"], "off")

    def test_menu_and_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            command = [sys.executable, str(ROOT / "monitor.py"), "--menu", "--offline",
                       "--config", str(EXAMPLE), "--output", tmp, "--format", "csv"]
            result = subprocess.run(command, input=b"1\n3\n0\n", capture_output=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(b"203.0.113.42", result.stdout)
            self.assertTrue((Path(tmp) / "report.csv").exists())
            self.assertFalse((Path(tmp) / "report.json").exists())

    def test_history_newest_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            self.assertEqual(read_history(folder), [])
            save_history(folder, {"created": "one"})
            save_history(folder, {"created": "two"})
            self.assertEqual(read_history(folder, 1), [(2, {"created": "two"})])


class VirusTotalTests(unittest.TestCase):
    def setUp(self):
        self.cfg = dict(CFG, virustotal_api_key=secrets.token_hex(), log_file=Path("custom.log"))
        self.rows = [{"ip": "8.8.8.8", "alerts": 1}, {"ip": "1.1.1.1", "alerts": 1}]

    @patch("services.requests.get")
    def test_read_vt(self, get):
        get.return_value.status_code = 200
        get.return_value.json.return_value = {
            "data": {"attributes": {"last_analysis_stats": {"malicious": 4}}}
        }
        result = get_reputation(self.rows[:1], self.cfg, True)
        self.assertEqual(result["8.8.8.8"], {"source": "api", "malicious": 4})
        self.assertEqual(get.call_args[1]["timeout"], CFG["timeout_seconds"])
        self.assertTrue(get.call_args[0][0].endswith("/ip_addresses/8.8.8.8"))

    @patch("services.requests.get")
    def test_only_opt_in_and_public_ip(self, get):
        get_reputation(self.rows, self.cfg, False)
        rows = [{"ip": ip, "alerts": 1} for ip in ("192.168.0.8", "127.0.0.1",
                                                    "192.0.2.55", "fe80::1", "224.0.0.1")]
        scores = get_reputation(rows, self.cfg, True)
        self.assertTrue(all(v["source"] == "non_public" for v in scores.values()))
        get.assert_not_called()

    @patch("services.requests.get")
    def test_vt_rate_limit(self, get):
        get.return_value.status_code = 429
        with self.assertLogs(level="WARNING"):
            result = get_reputation(self.rows, self.cfg, True)
        get.assert_called_once()
        self.assertEqual(result["1.1.1.1"]["source"], "paused")
        self.assertIsNone(result["8.8.8.8"]["malicious"])

    @patch("services.requests.get", side_effect=requests.Timeout())
    def test_vt_timeout(self, get):
        with self.assertLogs(level="WARNING"):
            result = get_reputation(self.rows, self.cfg, True)
        get.assert_called_once()
        self.assertIsNone(result["8.8.8.8"]["malicious"])

    @patch("services.requests.get")
    def test_vt_corrupted_response(self, get):
        get.return_value.status_code = 200
        get.return_value.json.return_value = {"data": {"attributes": None}}
        with self.assertLogs(level="WARNING"):
            result = get_reputation(self.rows[:1], self.cfg, True)
        self.assertEqual(result["8.8.8.8"]["source"], "unavailable")


if __name__ == "__main__":
    unittest.main()
