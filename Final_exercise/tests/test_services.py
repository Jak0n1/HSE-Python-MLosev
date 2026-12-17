import unittest
from unittest.mock import patch, Mock

import requests

from services import lookup, respond, vt_record


def vt_data(ip, count):
    return {"data": {"type": "ip_address", "id": ip,
                     "attributes": {"last_analysis_stats": {"malicious": count}}}}


class ServicesTests(unittest.TestCase):
    def test_bad_stats(self):
        for count in [-1, "7", None, True]:
            with self.assertRaises(ValueError):
                vt_record(vt_data("8.8.8.8", count))

    @patch("services.requests.get")
    def test_quota_and_private_ips(self, get):
        good = Mock(status_code=200)
        good.json.return_value = vt_data("8.8.8.8", 0)
        get.side_effect = [good, Mock(status_code=429)]
        with self.assertLogs("threat_monitor", level="WARNING") as logs:
            result = lookup(["10.0.0.1", "8.8.8.8", "1.1.1.1", "9.9.9.9"], "key", 3, 4)
        self.assertEqual(result, {"8.8.8.8": 0})
        self.assertEqual(get.call_count, 2)
        self.assertIn("429", str(logs.output))
        self.assertEqual(get.call_args.kwargs["timeout"], 3)

    @patch("services.requests.get")
    def test_mismatched_response(self, get):
        get.return_value.status_code = 200
        get.return_value.json.return_value = vt_data("1.1.1.1", 5)
        with self.assertLogs("threat_monitor", level="WARNING"):
            self.assertEqual(lookup(["8.8.8.8"], "key", 3, 4), {})

    @patch("services.requests.get")
    def test_api_unavailable(self, get):
        for error in [requests.Timeout(), requests.ConnectionError()]:
            get.side_effect = error
            with self.assertLogs("threat_monitor", level="WARNING"):
                self.assertEqual(lookup(["8.8.8.8"], "key", 3, 4), {})

    @patch("services.requests.post")
    def test_telegram_failure_does_not_log_token(self, post):
        post.side_effect = requests.Timeout("URL includes secret-token")
        item = {"ip": "192.0.2.1", "risk_level": "критический", "risk_score": 90}
        with self.assertLogs("threat_monitor", level="WARNING") as logs:
            actions = respond(item, True, "secret-token", "chat", 3)
        self.assertNotIn("secret-token", str(logs.output))
        self.assertIn("block_simulated", actions)
        self.assertIn("telegram_failed", actions)

    @patch("services.requests.post")
    def test_telegram_success(self, post):
        post.return_value.status_code = 200
        post.return_value.json.return_value = {"ok": True}
        item = {"ip": "192.0.2.1", "risk_level": "высокий", "risk_score": 55}
        with self.assertLogs("threat_monitor", level="WARNING"):
            actions = respond(item, True, "token", "chat", 3)
        self.assertIn("telegram_sent", actions)
        self.assertNotIn("block_simulated", actions)
        self.assertIn("55", post.call_args.kwargs["json"]["text"])
