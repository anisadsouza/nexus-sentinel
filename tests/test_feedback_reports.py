import json
import unittest
from unittest.mock import patch

from nexus_sentinel import reports
from nexus_sentinel.feedback import FeedbackError
from nexus_sentinel.service import AnalysisService
from nexus_sentinel.web import DashboardApp
from tests.test_graph import _Fetcher, _content, _infra, _timestamps
from tests.test_web import _run_app

BOT = ("telegram_bot", "555000111")


def _seed(service: AnalysisService, fetcher: _Fetcher) -> None:
    fetcher.set("https://paypal-verify-login.top/", _content(tracking=[BOT], phishy=True, brands=["paypal"]), _infra(["45.9.1.10"], cert="a" * 64))
    fetcher.set("https://secure-acct-check.xyz/", _content(tracking=[BOT], brands=["paypal"]), _infra(["45.9.1.11"], cert="b" * 64))
    fetcher.set("https://acct-review-center.icu/", _content(brands=["microsoft"]), _infra(["45.9.1.12"], cert="b" * 64, ns=("ns9.other.top",)))
    with patch("nexus_sentinel.service._timestamp_now", side_effect=_timestamps(len(fetcher.responses))):
        for url in list(fetcher.responses):
            service.analyze(url)


class FeedbackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.service = AnalysisService()
        self.feedback = self.service.feedback

    def test_latest_label_wins_and_history_is_kept(self) -> None:
        first = self.feedback.add("https://shop.example/login", "phishing")
        second = self.feedback.add("https://shop.example/login", "legitimate", note="Vendor portal")
        self.assertEqual(self.feedback.lookup("https://shop.example/login")["id"], second["id"])
        self.assertFalse(self.feedback.get(first["id"])["active"])
        self.assertEqual(len(self.feedback.list(include_inactive=True)), 2)
        self.assertTrue(self.feedback.retract(second["id"]))
        self.assertIsNone(self.feedback.lookup("https://shop.example/login"))

    def test_domain_scope_applies_to_other_urls(self) -> None:
        self.feedback.add("https://www.kit-host.top/a", "phishing", scope="domain")
        self.assertEqual(self.feedback.lookup("https://kit-host.top/other/page")["label"], "phishing")

    def test_validation(self) -> None:
        for args in (("", "phishing"), ("https://a.com/", "bad-label"), ("https://a.com/", "phishing", "planet")):
            with self.assertRaises(FeedbackError):
                self.feedback.add(*args)

    def test_summary_counts_engine_errors(self) -> None:
        self.feedback.add("https://a.com/", "legitimate", record={"classification": "suspicious"})
        self.feedback.add("https://b.top/", "phishing", record={"classification": "safe"})
        self.feedback.add("https://c.top/", "phishing", record={"classification": "phishing"})
        summary = self.feedback.summary()
        self.assertEqual((summary["false_positives"], summary["false_negatives"], summary["engine_confirmed"]), (1, 1, 1))
        self.assertEqual(sorted(self.feedback.export_rows()), [("https://a.com/", 0), ("https://b.top/", 1), ("https://c.top/", 1)])


class AnalystOverrideTests(unittest.TestCase):
    def test_analyst_label_overrides_and_keeps_automatic_verdict(self) -> None:
        service = AnalysisService()
        url = "http://secure-login-update.verify-account.top/login.php"
        automatic = service.analyze(url, save=False)
        self.assertNotEqual(automatic.classification, "safe")
        service.feedback.add(url, "legitimate", note="Internal test page", analyst="alex")
        overridden = service.analyze(url, save=False)
        self.assertEqual(overridden.classification, "safe")
        self.assertLess(overridden.risk_score, 35)
        self.assertEqual(overridden.risk_engine["automatic"]["classification"], automatic.classification)
        self.assertEqual(overridden.risk_engine["analyst"]["note"], "Internal test page")


class RelationshipEvidenceTests(unittest.TestCase):
    def test_strong_link_to_confirmed_phishing_raises_a_new_scan(self) -> None:
        fetcher = _Fetcher()
        service = AnalysisService(live_fetcher=fetcher)
        _seed(service, fetcher)
        service.feedback.add("https://paypal-verify-login.top/", "phishing", scope="domain")
        # A new, otherwise quiet site reusing the same Telegram bot.
        fetcher.set("https://quiet-bakery-orders.com/", _content(tracking=[BOT]), _infra(["77.1.1.1"], cert="z" * 64, ns=("ns.quiet.example",), age=900))
        record = service.analyze("https://quiet-bakery-orders.com/", save=False)
        groups = {component["group"]: component for component in record.risk_engine["components"]}
        self.assertIn("relationships", groups)
        item = groups["relationships"]["items"][0]
        self.assertEqual(item["rule"], "linked_to_confirmed_phishing")
        self.assertEqual(item["domain"], "paypal-verify-login.top")
        self.assertIn(record.classification, {"suspicious", "phishing"})

    def test_no_relationship_evidence_without_known_phishing(self) -> None:
        fetcher = _Fetcher()
        service = AnalysisService(live_fetcher=fetcher)
        fetcher.set("https://garden-one.com/", _content(tracking=[("ga", "G-ABC123")]), _infra(["77.1.1.2"], cert="y" * 64, age=900))
        fetcher.set("https://garden-two.com/", _content(tracking=[("ga", "G-ABC123")]), _infra(["77.1.1.3"], cert="x" * 64, age=900))
        service.analyze("https://garden-one.com/")
        record = service.analyze("https://garden-two.com/", save=False)
        self.assertNotIn("relationships", [component["group"] for component in record.risk_engine["components"]])


class CampaignIntelligenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fetcher = _Fetcher()
        self.service = AnalysisService(live_fetcher=self.fetcher)
        _seed(self.service, self.fetcher)

    def test_priority_status_and_confirmation(self) -> None:
        campaign = self.service.graph.campaigns()[0]
        self.assertIn(campaign["status"], {"active", "dormant"})
        self.assertGreater(campaign["priority"], 0)
        self.assertTrue(all(reason["points"] > 0 for reason in campaign["priority_reasons"]))
        before = campaign["priority"]
        self.service.feedback.add("https://secure-acct-check.xyz/", "phishing", scope="domain")
        confirmed = self.service.graph.campaign(campaign["id"])
        self.assertEqual(confirmed["verdict"], "confirmed_phishing_campaign")
        self.assertGreater(confirmed["priority"], before)
        self.assertEqual(confirmed["analyst_confirmed"], ["secure-acct-check.xyz"])
        member = next(item for item in confirmed["members"] if item["domain"] == "secure-acct-check.xyz")
        self.assertEqual(member["analyst_label"], "phishing")

    def test_fully_cleared_campaign_has_no_priority(self) -> None:
        campaign = self.service.graph.campaigns()[0]
        for domain in campaign["domains"]:
            self.service.feedback.add(f"https://{domain}/", "legitimate", scope="domain")
        self.assertEqual(self.service.graph.campaign(campaign["id"])["priority"], 0)


class ReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fetcher = _Fetcher()
        self.app = DashboardApp(live_fetcher=self.fetcher)
        self.service = self.app._service
        _seed(self.service, self.fetcher)

    def test_domain_report_contents(self) -> None:
        self.service.feedback.add("https://paypal-verify-login.top/", "phishing", note="<script>alert(1)</script>")
        report = reports.domain_report(self.service, "paypal-verify-login.top")
        self.assertEqual(report["summary"]["verdict"], "phishing")
        self.assertIn("bot 555000111", report["indicators"]["Telegram bots"])
        self.assertTrue(report["relationships"])
        self.assertTrue(report["recommended_actions"])
        self.assertTrue(report["summary"]["campaign"])
        page = reports.to_html(report)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIsNone(reports.domain_report(self.service, "never-seen.example"))

    def test_campaign_report_and_endpoints(self) -> None:
        campaign_id = self.service.graph.campaigns()[0]["id"]
        status, _headers, body = _run_app(self.app, path=f"/api/reports/campaign/{campaign_id}")
        self.assertEqual(status, "200 OK")
        report = json.loads(body)["report"]
        self.assertEqual(report["summary"]["size"], 3)
        self.assertTrue(report["why"][0]["evidence"])
        status, headers, body = _run_app(self.app, path=f"/api/reports/campaign/{campaign_id}", query_string="format=md")
        self.assertEqual(status, "200 OK")
        self.assertIn("attachment", headers["Content-Disposition"])
        self.assertTrue(body.startswith("# Nexus Sentinel investigation report"))
        status, headers, body = _run_app(self.app, path="/reports/domain/secure-acct-check.xyz")
        self.assertEqual(status, "200 OK")
        self.assertIn("text/html", headers["Content-Type"])
        self.assertIn("Content-Security-Policy", headers)
        self.assertNotIn("<script", body)
        status, _headers, _body = _run_app(self.app, path="/api/reports/domain/missing.example")
        self.assertEqual(status, "404 Not Found")

    def test_feedback_endpoints(self) -> None:
        payload = json.dumps({"url": "https://acct-review-center.icu/", "label": "phishing", "note": "seen in mail"})
        status, _headers, body = _run_app(self.app, path="/api/feedback", method="POST", body=payload)
        self.assertEqual(status, "201 Created")
        entry = json.loads(body)["feedback"]
        self.assertIsNotNone(entry["engine_classification"])  # taken from the saved scan
        status, _headers, body = _run_app(self.app, path="/api/feedback")
        self.assertEqual(json.loads(body)["summary"]["total"], 1)
        status, headers, body = _run_app(self.app, path="/api/feedback/export.csv")
        self.assertEqual(body.splitlines(), ["URLs,Labels", "https://acct-review-center.icu/,1"])
        status, _headers, _body = _run_app(self.app, path=f"/api/feedback/{entry['id']}/retract", method="POST", body="{}")
        self.assertEqual(status, "200 OK")
        status, _headers, body = _run_app(self.app, path="/api/feedback", method="POST", body=json.dumps({"url": "x", "label": "maybe"}))
        self.assertEqual(status, "400 Bad Request")


if __name__ == "__main__":
    unittest.main()
