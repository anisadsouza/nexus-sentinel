import hashlib
import hmac
import json
import random
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from nexus_sentinel import alerts as alerts_module
from nexus_sentinel.alerts import AlertManager, psi
from nexus_sentinel.service import AnalysisService
from nexus_sentinel.web import DashboardApp
from tests.test_feedback_reports import _seed
from tests.test_graph import _Fetcher, _content, _infra
from tests.test_web import _run_app as _raw_run_app


def _run_app(app, method, path, payload=None):
    body = json.dumps(payload) if payload is not None else ""
    return _raw_run_app(app, path, method=method, body=body)


class AlertBasicsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.service = AnalysisService()
        self.alerts = self.service.alerts

    def test_dedupe_and_read(self) -> None:
        first = self.alerts.raise_alert("drift", "info", "t", "d", "s", "key-1")
        self.assertIsNotNone(first)
        self.assertIsNone(self.alerts.raise_alert("drift", "info", "t", "d", "s", "key-1"))
        self.assertEqual(self.alerts.unread_count(), 1)
        self.alerts.mark_read(first["id"])
        self.assertEqual(self.alerts.unread_count(), 0)

    def test_unknown_severity_becomes_info(self) -> None:
        alert = self.alerts.raise_alert("x", "panic", "t", "d", "s", "k")
        self.assertEqual(alert["severity"], "info")

    def test_watchlist_normalises_and_validates(self) -> None:
        self.assertEqual(self.alerts.watch("https://login.Kit-Host.top/x")["domain"], "kit-host.top")
        for bad in ("", "nodot", "a b.com"):
            with self.assertRaises(ValueError):
                self.alerts.watch(bad)
        self.assertTrue(self.alerts.unwatch("kit-host.top"))
        self.assertEqual(self.alerts.watchlist(), [])

    def test_psi(self) -> None:
        rng = random.Random(1)
        same_a = [rng.random() for _ in range(2000)]
        same_b = [rng.random() for _ in range(2000)]
        self.assertLess(psi(same_a, same_b), 0.05)
        shifted = [min(0.999, value * 0.3 + 0.7) for value in same_b]
        self.assertGreater(psi(same_a, shifted), 0.2)


class TriggerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fetcher = _Fetcher()
        self.service = AnalysisService(live_fetcher=self.fetcher)
        self.alerts = self.service.alerts

    def _kinds(self):
        return [alert["kind"] for alert in self.alerts.list()]

    def test_watched_site_change(self) -> None:
        url = "https://acct-review-center.icu/"
        self.alerts.watch("acct-review-center.icu")
        self.fetcher.set(url, _content(), _infra(["45.9.1.12"]))
        self.service.analyze(url)
        self.assertEqual(self._kinds(), [])  # first scan: nothing to compare
        self.service.analyze(url)
        self.assertEqual(self._kinds(), [])  # unchanged
        self.fetcher.set(url, _content(), _infra(["45.9.1.99"], cert="d" * 64))
        self.service.analyze(url)
        alert = self.alerts.list()[0]
        self.assertEqual(alert["kind"], "watch_changed")
        self.assertIn("45.9.1.99", alert["detail"])
        self.assertIn("certificate", alert["detail"])

    def test_unwatched_site_change_is_silent(self) -> None:
        url = "https://acct-review-center.icu/"
        self.fetcher.set(url, _content(), _infra(["45.9.1.12"]))
        self.service.analyze(url)
        self.fetcher.set(url, _content(), _infra(["45.9.1.99"]))
        self.service.analyze(url)
        self.assertEqual(self._kinds(), [])

    def test_confirmed_phishing_back_online(self) -> None:
        url = "https://paypal-verify-login.top/"
        self.service.feedback.add(url, "phishing", scope="domain")
        self.fetcher.set(url, _content(phishy=True), _infra(["45.9.1.10"]))
        self.service.analyze(url)
        self.service.analyze(url)  # same day: one alert only
        self.assertEqual(self._kinds(), ["confirmed_back_online"])
        self.assertEqual(self.alerts.list()[0]["severity"], "high")

    def test_campaign_alert_only_when_it_grows(self) -> None:
        _seed(self.service, self.fetcher)
        self.alerts.check_campaigns()
        self.alerts.check_campaigns()
        campaigns = [a for a in self.alerts.list() if a["kind"] == "campaign"]
        phishing = [c for c in self.service.graph.campaigns() if c["verdict"] in ("phishing_campaign", "confirmed_phishing_campaign")]
        self.assertEqual(len(campaigns), len(phishing))

    def test_feed_failure_and_missed_phishing(self) -> None:
        url = "https://github.com/some-user/repo"  # judged safe; a listing makes it a review candidate
        self.fetcher.set(url, {"status": "unavailable"}, {"status": "not_collected"})
        record = self.service.analyze(url)
        self.service.feeds.download = lambda source_url: (
            url.encode() + b"\n" if "openphish" in source_url else (_ for _ in ()).throw(OSError("timeout"))
        )
        runs = self.service.feeds.refresh()
        self.alerts.on_feed_refresh(runs)
        kinds = self._kinds()
        self.assertIn("feed_problem", kinds)
        self.assertEqual(record.classification, "safe")
        self.assertIn("possible_miss", kinds)
        self.alerts.on_feed_refresh(runs)
        self.assertEqual(len(self._kinds()), len(kinds))  # no repeats


class DriftTests(unittest.TestCase):
    def test_drift_needs_enough_scans_then_alerts(self) -> None:
        service = AnalysisService()
        alerts = service.alerts
        now = datetime.now(timezone.utc)

        def add(day, probability, count):
            for index in range(count):
                record = {"risk_engine": {"probability": probability}, "extracted_features": {"uses_https": True}}
                service.store.execute(
                    "INSERT INTO scans(url, hostname, registered_domain, analyzed_at, risk_score, classification, record_json) VALUES (?,?,?,?,?,?,?)",
                    (f"https://s{index}.test/", "s.test", "s.test", (now - timedelta(days=day, minutes=index)).isoformat(), 5, "safe", json.dumps(record)),
                )

        add(20, 0.05, 250)
        add(2, 0.05, 50)
        self.assertIsNone(alerts.check_drift())  # recent window too small
        add(3, 0.9, 250)
        result = alerts.check_drift()
        self.assertGreater(result["probability_psi"], 0.2)
        self.assertEqual([a["kind"] for a in alerts.list()], ["drift"])


class WebhookTests(unittest.TestCase):
    def test_signed_delivery(self) -> None:
        sent = []
        with patch.dict("os.environ", {"NEXUS_SENTINEL_ALERT_SECRET": "s3cret"}):
            manager = AlertManager(AnalysisService(), webhook_url="https://hooks.example/x", sender=lambda *args: sent.append(args) or True)
        alert = manager.raise_alert("drift", "info", "t", "d", "s", "k")
        manager._deliver(alert)  # run synchronously for the test
        url, payload, headers = sent[-1]
        expected = "sha256=" + hmac.new(b"s3cret", payload, hashlib.sha256).hexdigest()
        self.assertEqual(headers["X-Nexus-Signature"], expected)
        self.assertEqual(manager.store.query_one("SELECT delivered FROM alerts WHERE id = ?", (alert["id"],))["delivered"], 1)

    def test_webhook_refuses_private_and_plain_http(self) -> None:
        from nexus_sentinel.netsafe import UnsafeTargetError

        with self.assertRaises(UnsafeTargetError):
            alerts_module._post_webhook("https://127.0.0.1/hook", b"{}", {})
        with self.assertRaises(UnsafeTargetError):
            alerts_module._post_webhook("https://10.0.0.5/hook", b"{}", {})
        with self.assertRaises(UnsafeTargetError):
            alerts_module._post_webhook("http://hooks.example/x", b"{}", {})

    def test_failed_delivery_is_recorded(self) -> None:
        def boom(*_args):
            raise OSError("down")

        manager = AlertManager(AnalysisService(), webhook_url="https://hooks.example/x", sender=boom)
        alert = manager.raise_alert("drift", "info", "t", "d", "s", "k2")
        manager._deliver(alert)
        self.assertEqual(manager.store.query_one("SELECT delivered FROM alerts WHERE id = ?", (alert["id"],))["delivered"], -1)


class AlertApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.app = DashboardApp()

    def test_routes(self) -> None:
        self.app._service.alerts.raise_alert("drift", "info", "Title <b>", "d", "s", "k")
        status, _headers, body = _run_app(self.app, "GET", "/api/alerts")
        self.assertTrue(status.startswith("200"))
        data = json.loads(body)
        self.assertEqual(data["unread"], 1)
        status, _h, body = _run_app(self.app, "POST", "/api/alerts/read", {})
        self.assertEqual(json.loads(body)["unread"], 0)
        status, _h, _b = _run_app(self.app, "POST", "/api/alerts/read", {"id": "1; DROP"})
        self.assertTrue(status.startswith("400"))
        status, _h, body = _run_app(self.app, "POST", "/api/watchlist", {"domain": "kit-host.top"})
        self.assertTrue(status.startswith("201"))
        status, _h, _b = _run_app(self.app, "POST", "/api/watchlist", {"domain": "not valid"})
        self.assertTrue(status.startswith("400"))
        status, _h, body = _run_app(self.app, "POST", "/api/watchlist/remove", {"domain": "kit-host.top"})
        self.assertEqual(json.loads(body)["watchlist"], [])


if __name__ == "__main__":
    unittest.main()
