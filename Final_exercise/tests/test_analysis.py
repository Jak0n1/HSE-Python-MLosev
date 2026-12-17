import json
import unittest
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from advanced.risk import analyze, classify, score_parts
from basic.analysis import aggregate, parse_event, read_eve


class AnalysisTests(unittest.TestCase):
    def test_components_and_caps(self):
        self.assertEqual(score_parts(1, 512, 10, 8), {
            "severity": 30, "frequency": 20, "diversity": 10, "virustotal": 40
        })
        self.assertEqual(sum(score_parts(1, 5000, 60, 99).values()), 100)
        self.assertEqual(sum(score_parts(2, 52, 7, 0).values()), 39)
        self.assertEqual(sum(score_parts(3, 0, 0, None).values()), 10)
        self.assertEqual(sum(score_parts(None, 0, 0, 3).values()), 15)
        self.assertEqual([score_parts(None, n, 0, 0)["frequency"]
                          for n in (0, 1, 2, 3, 4, 511, 512)], [0, 2, 4, 4, 6, 18, 20])

    def test_strongest_priority_and_unique_rules(self):
        rows = [{"ip": "192.0.2.1", "time": datetime(2019, 1, 1), "source": "a",
                 "kind": "alert", "severity": severity, "sid": sid}
                for severity, sid in ((3, 1), (1, 2), (1, 2))]
        row = aggregate(rows, 60)["192.0.2.1"]
        self.assertEqual(row["min_severity"], 1)
        self.assertEqual(row["unique_signatures"], 2)
        self.assertEqual(row["alerts"], 3)

    def test_timezones(self):
        event = {"event_type": "alert", "src_ip": "192.0.2.1", "alert": {"severity": 2}}
        for stamp, expected in [
            ("2019-01-02T03:50:09.097718", datetime(2019, 1, 2, 3, 50, 9, 97718)),
            ("2015-03-26T18:00:38-0600", datetime(2015, 3, 27, 0, 0, 38, tzinfo=timezone.utc))
        ]:
            event["timestamp"] = stamp
            self.assertEqual(parse_event(json.dumps(event).encode())["time"], expected)

    def test_separate_unzoned_clocks(self):
        queries = [{"ip": "192.0.2.1", "time": datetime(2019, 1, 1), "source": name,
                    "kind": "dns", "severity": None, "sid": None} for name in ("a", "b")]
        queries.append(dict(queries[0], time=datetime(2019, 1, 1, tzinfo=timezone.utc)))
        stats = aggregate(queries, 60)
        self.assertEqual(stats["192.0.2.1"]["dns_peak"], 1)
        self.assertEqual(analyze(stats, {}, 2, (25, 50, 75)), [])
        self.assertEqual(analyze(stats, {}, 1, (25, 50, 75))[0]["risk_score"], 2)

    def test_level_boundaries(self):
        for points, level in [(1, "низкий"), (24, "низкий"), (25, "средний"),
                              (49, "средний"), (50, "высокий"), (74, "высокий"),
                              (75, "критический"), (100, "критический")]:
            with self.subTest(points=points):
                self.assertEqual(classify(points, (25, 50, 75)), level)

    def test_sliding_window_and_damaged_lines(self):
        # Окно пересекает границу минуты. Запрос ровно 60 секунд назад исключается.
        def dns(time, kind="request"):
            return json.dumps({"timestamp": "2026-01-01T" + time + "Z",
                               "event_type": "dns", "src_ip": "2001:0db8::1",
                               "dns": {"type": kind}}).encode()

        lines = [dns("00:01:59"), b"{", dns("00:00:59", "query"), b"\xff",
                 dns("00:01:01"), dns("00:01:02", "response"), b"null",
                 b'{"event_type":"alert","src_ip":"bad"}']
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "eve.json"
            path.write_bytes(b"\n".join(lines))
            with self.assertLogs("threat_monitor", level="WARNING"):
                rows, stats = read_eve(path)
        self.assertEqual(stats["invalid"], 4)
        self.assertEqual(stats["ignored"], 1)
        self.assertEqual(aggregate(rows, 60), {
            "2001:db8::1": {"alerts": 0, "dns_total": 3, "dns_peak": 2, "sources": ["eve.json"],
                            "min_severity": None, "unique_signatures": 0}
        })

    def test_missing_log(self):
        with TemporaryDirectory() as tmp, self.assertLogs("threat_monitor", level="WARNING"):
            rows, stats = read_eve(Path(tmp) / "missing.json")
        self.assertEqual(aggregate(rows, 60), {})
        self.assertEqual(stats["status"], "unavailable")
