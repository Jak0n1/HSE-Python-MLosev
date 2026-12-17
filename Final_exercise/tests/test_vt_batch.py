"""Полный проход по обоим журналам без сети и реального ожидания."""

import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

import requests
from dotenv import dotenv_values

from monitor import ROOT, main
from services import lookup
from vt_state import retry_delay


def success(ip, count=0):
    response = Mock(status_code=200)
    response.json.return_value = {"data": {"type": "ip_address", "id": ip, "attributes": {
        "last_analysis_stats": {"malicious": count}
    }}}
    return response


class BatchTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.now = 1800000000
        self.calls = []
        self.get = self.start_patch(patch("requests.get", side_effect=self.answer))
        self.start_patch(patch("vt_state.time.time", side_effect=lambda: self.now))
        self.start_patch(patch("vt_state.time.sleep", side_effect=self.advance))
        self.start_patch(patch.dict(os.environ, {"VT_API_KEY": "test-key",
                                                "VT_STATE_DIR": tmp.name}, clear=True))
        self.start_patch(patch("monitor.dotenv_values", side_effect=lambda p:
                               dotenv_values(p) if p.name == "config.example.env" else {}))

    def start_patch(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def advance(self, seconds):
        self.now += seconds

    def answer(self, url, **kwargs):
        ip = url.rsplit("/", 1)[-1]
        self.calls.append((self.now, ip))
        return success(ip)

    def batch(self, ips, **kwargs):
        self.info = {}
        return lookup(ips, "test-key", 5, None, state_dir=self.folder, progress=self.info, **kwargs)

    def run_monitor(self, *args):
        main(["--live-all", "--output", str(self.folder), *args])
        return json.loads((self.folder / "report.json").read_text(encoding="utf-8"))

    def test_all_bundled_endpoints_once(self):
        report = self.run_monitor()
        stats = report["virustotal"]["batch"]
        self.assertEqual(stats["targets"], 370)
        self.assertEqual(stats["requests"], 370)
        self.assertEqual(len({ip for _, ip in self.calls}), 370)
        self.assertEqual(stats["pending"], [])
        self.assertEqual(sum(r["fields"] == ["dest_ip"] for r in stats["checks"]), 98)
        for previous, current in zip(self.calls, self.calls[4:]):
            self.assertGreater(current[0] - previous[0], 60)
        second = self.run_monitor()
        self.assertEqual(second["virustotal"]["batch"]["cached"], 370)
        self.assertEqual(self.get.call_count, 370)

    def test_flow_ipv6_and_mapped_ipv4(self):
        path = self.folder / "traffic.json"
        pairs = [("10.0.0.5", "8.8.8.8"), ("::ffff:8.8.8.8", "2606:4700:4700::1111"),
                 ("127.0.0.1", "ff02::1"), ("::1", "fe80::a"), ("100.64.0.2", "192.0.2.1")]
        path.write_text("".join(json.dumps({"event_type": "flow", "src_ip": a, "dest_ip": b})
                                + "\n" for a, b in pairs), encoding="utf-8")
        report = self.run_monitor("--log", str(path))
        self.assertEqual({ip for _, ip in self.calls}, {"8.8.8.8", "2606:4700:4700::1111"})
        self.assertEqual(report["virustotal"]["batch"]["targets"], 2)

    def test_cancellation_and_resume(self):
        self.get.side_effect = [success("8.8.8.8"), KeyboardInterrupt()]
        self.assertEqual(self.batch(["8.8.8.8", "1.1.1.1"]), {"8.8.8.8": 0})
        self.assertEqual(self.info["stopped"], "interrupted")
        self.assertEqual(self.info["pending"], ["1.1.1.1"])
        self.get.side_effect = self.answer
        self.batch(["8.8.8.8", "1.1.1.1"])
        self.assertEqual(self.calls, [(self.now, "1.1.1.1")])

    def test_daily_and_minute_limits_across_runs(self):
        self.now = 86400 * 21000 + 86390
        start = self.now
        self.batch(["1.1.1.1", "8.8.8.8", "9.9.9.9"], per_day=3)
        self.batch(["8.8.4.4", "1.0.0.1"], per_day=3)
        self.assertEqual(self.calls[3][0], start + 11)
        self.assertEqual(self.calls[4][0], start + 61)

    def test_cooldown_and_cache_expiry(self):
        limit = Mock(status_code=429, headers={"Retry-After": "120"})
        self.get.side_effect = [limit, success("8.8.8.8", 3)]
        start = self.now
        self.assertEqual(self.batch(["8.8.8.8"]), {"8.8.8.8": 3})
        self.assertEqual(self.now, start + 120)
        self.advance(86401)
        self.get.side_effect = self.answer
        self.assertEqual(self.batch(["8.8.8.8"]), {"8.8.8.8": 0})
        self.assertEqual(self.info["cached"], 0)
        self.assertEqual(retry_delay("Thu, 01 Jan 1970 00:02:00 GMT", 0), 120)

    def test_persistent_rate_limit(self):
        self.get.side_effect = [Mock(status_code=429, headers={})] * 2
        self.batch(["1.1.1.1", "9.9.9.9"])
        self.assertEqual(self.info["requests"], 2)
        self.assertEqual(self.info["stopped"], "http_429")
        self.assertEqual(len(self.info["pending"]), 2)

    def test_no_report_and_network_error(self):
        self.get.side_effect = [Mock(status_code=404), requests.Timeout(), requests.Timeout()]
        self.assertEqual(self.batch(["1.1.1.1", "9.9.9.9"]), {})
        self.assertEqual(self.info["not_found"], ["1.1.1.1"])
        self.assertEqual(self.info["pending"], ["9.9.9.9"])
        self.get.side_effect = self.answer
        self.batch(["1.1.1.1", "9.9.9.9"])
        self.assertEqual([ip for _, ip in self.calls], ["9.9.9.9"])
