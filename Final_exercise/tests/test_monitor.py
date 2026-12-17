import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from dotenv import dotenv_values

from monitor import main, ROOT

FIXTURES = ROOT / "tests/fixtures"


class MonitorTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)

        # Все интеграционные тесты изолированы от сети и локального .env.
        self.get = self.start_patch(patch("requests.get"))
        self.post = self.start_patch(patch("requests.post"))
        self.start_patch(patch.dict(os.environ, {"VT_STATE_DIR": str(self.folder / "db")}, clear=True))
        self.start_patch(patch("monitor.dotenv_values", side_effect=[
            dotenv_values(ROOT / "config.example.env"), {}
        ]))

    def start_patch(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def run_monitor(self, *args):
        main(["--output", str(self.folder), *args])
        return json.loads((self.folder / "report.json").read_text(encoding="utf-8"))

    def test_basic_outputs(self):
        report = self.run_monitor("--basic")
        self.get.assert_not_called()
        self.post.assert_not_called()
        self.assertEqual(report["mode"], "basic")
        self.assertEqual(report["summary"]["matched_ips"], 4)
        top = report["findings"][0]
        self.assertEqual((top["ip"], top["alerts"]), ("146.52.78.242", 2230))
        self.assertNotIn("risk_score", top)
        self.assertIn("telegram_simulated", report["actions"])
        self.assertTrue((self.folder / "top_ips.png").read_bytes().startswith(b"\x89PNG"))
        self.assertFalse((self.folder / "risk_levels.png").exists())

    def test_basic_no_data(self):
        report = self.run_monitor("--basic", "--log", str(self.folder / "missing"))
        self.assertEqual(report["actions"], [])
        self.assertEqual(report["summary"]["status"], "no_data")

    def test_bundled_reports(self):
        report = self.run_monitor()
        self.get.assert_not_called()
        self.post.assert_not_called()
        self.assertEqual(report["virustotal"], {"mode": "snapshot", "reports_used": 4,
                                               "unchecked_ips": 271})
        self.assertEqual(report["summary"]["by_level"], {
            "критический": 0, "высокий": 7, "средний": 120, "низкий": 148
        })
        first, honey = report["suricata"]["logs"]
        self.assertEqual((first["alerts"], first["ips"], first["signatures"]), (7750, 156, 136))
        self.assertEqual((honey["alerts"], honey["dns_queries"], honey["without_timezone"]),
                         (254, 3, 257))
        self.assertEqual(report["suricata"]["invalid"], 0)
        self.assertEqual(report["summary"]["matched_ips"], 4)
        self.assertEqual(report["summary"]["threats"], 275)
        stats = {r["ip"]: r for r in report["findings"]}
        self.assertEqual(stats["54.235.163.229"]["risk_score"], 60)
        self.assertEqual(stats["8.42.77.171"]["risk_score"], 39)
        self.assertEqual(stats["54.235.163.229"]["vt_malicious"], 0)
        self.assertIsNone(stats["192.168.0.54"]["vt_malicious"])
        self.assertIn("telegram_simulated", stats["54.235.163.229"]["actions"])
        self.assertEqual(report["findings"][-1]["actions"], ["log"])
        for name in ("top_ips.png", "risk_levels.png"):
            self.assertTrue((self.folder / name).read_bytes().startswith(b"\x89PNG"))
        self.assertIn("54.235.163.229", (self.folder / "monitor.log").read_text(encoding="utf-8"))

    def test_quota_shared_by_logs(self):
        os.environ["VT_API_KEY"] = "mock"
        self.get.return_value.status_code = 404
        self.run_monitor("--live")
        ips = [call.args[0].split("/")[-1] for call in self.get.call_args_list]
        self.assertEqual(ips, ["54.235.163.229", "8.42.77.171", "66.135.38.206", "37.49.231.178"])

    def test_honeypot_alone(self):
        report = self.run_monitor("--log", str(ROOT / "data/honeypot-2018.json"))
        self.assertEqual(report["summary"]["traffic_ips"], 119)
        self.assertEqual(report["summary"]["matched_ips"], 2)
        self.assertEqual(report["findings"][0]["risk_score"], 39)

    def test_missing_second_log(self):
        path = str(ROOT / "data/honeypot-2018.json")
        report = self.run_monitor("--log", path, "--log", path, "--log", str(self.folder / "missing"))
        self.assertEqual(report["summary"]["status"], "partial")
        self.assertEqual(report["suricata"]["alerts"], 254)
        self.assertEqual(report["virustotal"]["mode"], "disabled")

    def test_correlation_on_fixtures(self):
        report = self.run_monitor("--log", str(FIXTURES / "eve.json"),
                                  "--vt-file", str(FIXTURES / "virustotal.json"))
        self.assertEqual(report["summary"]["matched_ips"], 10)
        self.assertEqual(report["summary"]["threats"], 8)
        self.assertEqual(report["virustotal"]["mode"], "file")
        self.assertTrue(report["findings"][0]["dns_burst"])

    def test_no_data(self):
        report = self.run_monitor("--log", str(self.folder / "missing"))
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["summary"]["status"], "no_data")

    def test_only_reputation(self):
        report = self.run_monitor("--log", str(self.folder / "missing"),
                                  "--vt-file", str(FIXTURES / "virustotal.json"))
        self.assertEqual(report["summary"]["matched_ips"], 0)
        self.assertEqual(report["findings"][0]["risk_score"], 35)

    def test_only_log(self):
        path = self.folder / "eve.json"
        path.write_bytes((FIXTURES / "eve.json").read_bytes() + b"bad\n")
        report = self.run_monitor("--log", str(path), "--dns-threshold", "10")
        self.assertEqual(report["suricata"]["invalid"], 1)
        self.assertEqual(report["summary"]["threats"], 5)
        self.assertIsNone(report["findings"][0]["vt_malicious"])

    def test_live_correlation(self):
        path = self.folder / "traffic.json"
        event = {"event_type": "alert", "src_ip": "8.8.8.8", "alert": {"severity": 1},
                 "timestamp": "2026-01-10T00:00:00+0300"}
        path.write_text((json.dumps(event) + "\n") * 4, encoding="utf-8")
        os.environ.update(VT_API_KEY="test-key", TELEGRAM_BOT_TOKEN="test-token",
                          TELEGRAM_CHAT_ID="test-chat")
        self.get.return_value.status_code = 200
        self.get.return_value.json.return_value = {"data": {
            "type": "ip_address", "id": event["src_ip"],
            "attributes": {"last_analysis_stats": {"malicious": 8}},
        }}
        self.post.return_value.status_code = 200
        self.post.return_value.json.return_value = {"ok": True}
        report = self.run_monitor("--log", str(path), "--live", "--telegram")
        self.get.assert_called_once_with("https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8",
                                         headers={"x-apikey": "test-key"}, timeout=8,
                                         allow_redirects=False)
        self.post.assert_called_once()
        top = report["findings"][0]
        self.assertEqual(top["risk_score"], 76)
        self.assertIn("block_simulated", top["actions"])
        self.assertIn("telegram_sent", top["actions"])
        self.assertNotIn("test-key", json.dumps(report))

    def test_live_without_key_does_not_load_snapshot(self):
        report = self.run_monitor("--live")
        self.get.assert_not_called()
        self.assertEqual(report["summary"]["status"], "partial")
        self.assertEqual(report["summary"]["matched_ips"], 0)

    def test_damaged_reputation(self):
        path = self.folder / "reports.json"
        path.write_text("{", encoding="utf-8")
        report = self.run_monitor("--vt-file", str(path))
        self.assertEqual(report["summary"]["status"], "partial")
        self.assertEqual(report["findings"][0]["risk_score"], 60)

    def test_clean_log(self):
        path = self.folder / "clean.json"
        path.write_text(json.dumps({"timestamp": "2026-01-01T10:00:00Z",
                                   "src_ip": "192.0.2.1", "event_type": "dns",
                                   "dns": {"type": "query"}}), encoding="utf-8")
        report = self.run_monitor("--log", str(path))
        self.assertEqual(report["summary"]["traffic_ips"], 1)
        self.assertEqual(report["findings"], [])

    def test_input_cannot_be_overwritten(self):
        with self.assertRaises(SystemExit) as result:
            self.run_monitor("--log", str(self.folder / "monitor.log"))
        self.assertEqual(result.exception.code, 2)
