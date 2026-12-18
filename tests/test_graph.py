import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from nexus_sentinel.graph import evidence_weight
from nexus_sentinel.service import AnalysisService
from nexus_sentinel.store import Store
from nexus_sentinel.web import DashboardApp
from tests.test_web import _run_app

KIT_SIMHASH = "a1b2c3d4e5f60718"


def _infra(ips, ns=("ns1.cheap-dns.top",), cert="c" * 64, providers=(), age=5, mx=()):
    return {
        "status": "collected",
        "addresses": [{"ip": ip, "public": True} for ip in ips],
        "dns": {"ns": list(ns), "mx": list(mx)},
        "providers": list(providers),
        "tls": {"sha256": cert, "verified": True, "san": []},
        "registration": {"status": "found", "age_days": age, "registrar": "Cheap Registrar"},
    }


def _content(tracking=(), forms=(), simhash=None, favicon=None, phishy=False, brands=()):
    content = {
        "status": "fetched",
        "tracking_ids": [{"type": kind, "value": value} for kind, value in tracking],
        "forms": [{"action": action} for action in forms],
        "fingerprints": {"dom_simhash": simhash, "tag_count": 120 if simhash else 0, "favicon_sha256": favicon},
        "uncommon_script_hosts": [],
        "brand_keywords_detected": list(brands),
    }
    if phishy:
        content.update(
            {
                "password_field_detected": True,
                "login_form_detected": True,
                "urgency_language_detected": True,
                "form_action_external_detected": True,
                "script_findings": [{"id": "telegram_exfiltration"}],
            }
        )
    return content


class _Fetcher:
    """Returns prepared live evidence per URL (no network)."""

    def __init__(self) -> None:
        self.responses: dict[str, tuple] = {}

    def set(self, url, content, infra, final_url=None):
        self.responses[url] = (
            content,
            {"status": "fetched", "final_url": final_url or url, "redirect_chain": []},
            infra,
        )

    def __call__(self, url):
        return self.responses[url]


def _timestamps(count: int):
    start = datetime(2026, 11, 1, tzinfo=timezone.utc)
    return [(start + timedelta(days=index)).isoformat() for index in range(count)]


class EvidenceWeightTests(unittest.TestCase):
    def test_weights_follow_the_evidence_model(self) -> None:
        self.assertAlmostEqual(evidence_weight("telegram_bot", 40, False), 0.95)  # identifiers: no degree penalty
        self.assertAlmostEqual(evidence_weight("ip", 2, False), 0.40)
        self.assertAlmostEqual(evidence_weight("ip", 20, False), 0.20)  # 0.4 * sqrt(5/20)
        self.assertAlmostEqual(evidence_weight("ip", 2, True), 0.03)  # CDN / shared provider


class RelationshipGraphTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fetcher = _Fetcher()
        self.service = AnalysisService(live_fetcher=self.fetcher)
        bot = ("telegram_bot", "123456789")
        f = self.fetcher
        # Campaign: two lures share a Telegram bot, a third shares only the TLS certificate with the second.
        f.set("https://paypal-verify-login.top/", _content(tracking=[bot], phishy=True, brands=["paypal"]), _infra(["45.9.1.10"], cert="a" * 64))
        f.set("https://secure-acct-check.xyz/", _content(tracking=[bot], brands=["paypal"]), _infra(["45.9.1.11"], cert="b" * 64))
        f.set("https://acct-review-center.icu/", _content(brands=["microsoft"]), _infra(["45.9.1.12"], cert="b" * 64, ns=("ns9.other.top",)))
        # Unrelated sites that share only Cloudflare IP and name servers (must not link).
        cf = dict(ips=["104.16.1.1"], ns=("ana.ns.cloudflare.com",), providers=("cloudflare",), age=3000)
        f.set("https://bakery-example.com/", _content(), _infra(cert="d" * 64, **cf))
        f.set("https://dentist-example.com/", _content(), _infra(cert="e" * 64, **cf))
        # Same template only (weak), and same template + same favicon (linked).
        f.set("https://kit-one.top/", _content(simhash=KIT_SIMHASH), _infra(["5.5.5.1"], cert="f" * 64, ns=("a.x1.top",)))
        f.set("https://kit-two.top/", _content(simhash="a1b2c3d4e5f60719"), _infra(["5.5.5.2"], cert="g" * 64, ns=("a.x2.top",)))
        f.set("https://kit-three.top/", _content(simhash="a1b2c3d4e5f6071b", favicon="9" * 64), _infra(["5.5.5.3"], cert="h" * 64, ns=("a.x3.top",)))
        f.set("https://kit-four.top/", _content(simhash="a1b2c3d4e5f6071a", favicon="9" * 64), _infra(["5.5.5.4"], cert="i" * 64, ns=("a.x4.top",)))
        # A lone shared (non-CDN) IP is not enough to link.
        f.set("https://shop-one.example/", _content(), _infra(["77.7.7.7"], cert="j" * 64, ns=("n1.s1.example",)))
        f.set("https://shop-two.example/", _content(), _infra(["77.7.7.7"], cert="k" * 64, ns=("n1.s2.example",)))

        with patch("nexus_sentinel.service._timestamp_now", side_effect=_timestamps(len(f.responses))):
            for url in f.responses:
                self.service.analyze(url)
        self.graph = self.service.graph

    def test_evidence_based_campaign_is_found_and_explained(self) -> None:
        campaigns = self.graph.campaigns()
        phishing = [item for item in campaigns if "paypal-verify-login.top" in item["domains"]]
        self.assertEqual(len(phishing), 1)
        campaign = phishing[0]
        self.assertEqual(set(campaign["domains"]), {"paypal-verify-login.top", "secure-acct-check.xyz", "acct-review-center.icu"})
        self.assertEqual(campaign["verdict"], "phishing_campaign")
        self.assertEqual(campaign["brands"], ["microsoft", "paypal"])

        explanation = self.graph.explain("paypal-verify-login.top", "secure-acct-check.xyz")
        self.assertTrue(explanation["linked"])
        self.assertEqual(explanation["strength"], "strong")
        kinds = {item["kind"] for item in explanation["evidence"]}
        self.assertIn("telegram_bot", kinds)
        self.assertTrue(all(item["reason"] for item in explanation["evidence"]))
        self.assertIn("no single", explanation["caveat"].lower())

    def test_shared_cdn_infrastructure_does_not_link_unrelated_sites(self) -> None:
        explanation = self.graph.explain("bakery-example.com", "dentist-example.com")
        self.assertFalse(explanation["linked"])
        self.assertLess(explanation["score"], 0.1)
        self.assertTrue(all(item["commodity"] for item in explanation["evidence"]))
        self.assertEqual(self.graph.related("bakery-example.com"), [])

    def test_template_alone_needs_corroboration(self) -> None:
        template_only = self.graph.explain("kit-one.top", "kit-two.top")
        self.assertFalse(template_only["linked"])
        self.assertEqual(template_only["evidence"][0]["kind"], "dom_simhash")
        corroborated = self.graph.explain("kit-three.top", "kit-four.top")
        self.assertTrue(corroborated["linked"])
        self.assertEqual({item["kind"] for item in corroborated["evidence"]}, {"dom_simhash", "favicon"})

    def test_single_shared_ip_is_not_a_link(self) -> None:
        self.assertFalse(self.graph.explain("shop-one.example", "shop-two.example")["linked"])

    def test_private_scan_relationships_are_computed_without_saving(self) -> None:
        self.fetcher.set(
            "https://new-lure.top/",
            _content(tracking=[("telegram_bot", "123456789")]),
            _infra(["45.9.9.9"], cert="z" * 64),
        )
        before = self.service.store.count_scans()
        record = self.service.analyze("https://new-lure.top/", save=False)
        relationships = self.graph.related_for_record(record.to_dict())
        self.assertEqual(self.service.store.count_scans(), before)
        related = {item["domain"] for item in relationships["related"]}
        self.assertIn("paypal-verify-login.top", related)
        self.assertEqual(relationships["campaigns"][0]["verdict"], "phishing_campaign")

    def test_subgraph_shows_domains_and_the_evidence_that_links_them(self) -> None:
        campaign_id = next(item["id"] for item in self.graph.campaigns() if "paypal-verify-login.top" in item["domains"])
        subgraph = self.graph.subgraph(campaign_id=campaign_id)
        types = {node["type"] for node in subgraph["nodes"]}
        self.assertEqual(types, {"domain", "evidence"})
        self.assertTrue(any(node["id"].startswith("e:telegram_bot") for node in subgraph["nodes"]))
        node_ids = {node["id"] for node in subgraph["nodes"]}
        self.assertTrue(all(edge["source"] in node_ids and edge["target"] in node_ids for edge in subgraph["edges"]))
        detail = self.graph.campaign(campaign_id)
        self.assertTrue(detail["links"])
        self.assertEqual(detail["timeline"][0]["type"], "campaign_started")
        self.assertTrue(any(event["type"] == "new_target_brand" for event in detail["timeline"]))


class HistoryTests(unittest.TestCase):
    def test_infrastructure_changes_are_recorded_over_time(self) -> None:
        fetcher = _Fetcher()
        service = AnalysisService(live_fetcher=fetcher)
        url = "https://rotating-lure.com/"
        steps = [
            (_content(simhash=KIT_SIMHASH), _infra(["45.1.1.1"], cert="a" * 64)),
            (_content(simhash=KIT_SIMHASH), _infra(["45.1.1.1"], cert="a" * 64)),
            (_content(simhash=KIT_SIMHASH, phishy=True), _infra(["45.2.2.2"], cert="b" * 64, ns=("ns1.new-dns.top",))),
        ]
        with patch("nexus_sentinel.service._timestamp_now", side_effect=_timestamps(3)):
            for content, infra in steps:
                fetcher.set(url, content, infra)
                service.analyze(url)

        history = service.graph.domain_history("rotating-lure.com")
        types = [event["type"] for event in history["events"]]
        self.assertEqual(types[0], "first_seen")
        self.assertIn("ip_changed", types)
        self.assertIn("tls_certificate_changed", types)
        self.assertIn("nameserver_changed", types)
        self.assertIn("verdict_changed", types)
        ip_event = next(event for event in history["events"] if event["type"] == "ip_changed")
        self.assertEqual(ip_event["added"], ["45.2.2.2"])
        self.assertEqual(ip_event["removed"], ["45.1.1.1"])
        self.assertEqual(history["scan_count"], 3)
        self.assertEqual(len(history["values"]["ip"]), 2)

    def test_quick_scans_do_not_create_false_change_events(self) -> None:
        fetcher = _Fetcher()
        service = AnalysisService(live_fetcher=fetcher)
        fetcher.set("https://stable.top/", _content(), _infra(["45.1.1.1"]))
        service.analyze("https://stable.top/")
        service.save_records([service.build_record("https://stable.top/", save=True, live=False)])
        events = [event["type"] for event in service.graph.domain_history("stable.top")["events"]]
        self.assertNotIn("ip_changed", events)


class MigrationAndApiTests(unittest.TestCase):
    def test_existing_scans_are_backfilled_on_upgrade(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            path = Path(tmp_dir) / "old.db"
            record = {
                "url": "https://old.top/", "analyzed_at": "2026-01-01T00:00:00+00:00", "risk_score": 10,
                "classification": "safe", "extracted_features": {"registered_domain": "old.top", "hostname": "old.top"},
                "infrastructure": _infra(["45.3.3.3"]),
            }
            conn = sqlite3.connect(path)
            conn.executescript(
                "CREATE TABLE schema_version (version INTEGER NOT NULL); INSERT INTO schema_version VALUES (1);"
                "CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT NOT NULL, hostname TEXT,"
                " registered_domain TEXT, analyzed_at TEXT NOT NULL, risk_score INTEGER NOT NULL,"
                " classification TEXT NOT NULL, record_json TEXT NOT NULL);"
            )
            conn.execute(
                "INSERT INTO scans(url, hostname, registered_domain, analyzed_at, risk_score, classification, record_json) VALUES (?,?,?,?,?,?,?)",
                ("https://old.top/", "old.top", "old.top", record["analyzed_at"], 10, "safe", json.dumps(record)),
            )
            conn.commit()
            conn.close()

            store = Store(path)
            self.assertEqual(store.query_one("SELECT version FROM schema_version")["version"], 3)
            kinds = {row["kind"] for row in store.query("SELECT kind FROM observations WHERE domain = 'old.top'")}
            self.assertIn("ip", kinds)
            self.assertIn("tls_certificate", kinds)
            store.close()

    def test_graph_endpoints(self) -> None:
        app = DashboardApp()
        status, _headers, body = _run_app(app, path="/api/campaigns")
        self.assertEqual(status, "200 OK")
        self.assertIn("overview", json.loads(body))
        status, _headers, body = _run_app(app, path="/api/domains/example.com/history")
        self.assertFalse(json.loads(body)["history"]["found"])
        status, _headers, _body = _run_app(app, path="/api/campaigns/cmp_missing")
        self.assertEqual(status, "404 Not Found")
        status, _headers, body = _run_app(app, path="/api/relationships/explain", query_string="a=a.com&b=b.com")
        self.assertFalse(json.loads(body)["relationship"]["linked"])
        status, _headers, body = _run_app(app, path="/api/analyze", query_string="url=https%3A%2F%2Fexample.com")
        self.assertIn("relationships", json.loads(body))
        status, _headers, body = _run_app(app, path="/api/threatlens")
        self.assertIn("infrastructure_campaigns", json.loads(body)["threatlens"])


if __name__ == "__main__":
    unittest.main()
