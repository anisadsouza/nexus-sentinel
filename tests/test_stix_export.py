import json
import re
import unittest
import uuid

from nexus_sentinel import stix_export
from nexus_sentinel.web import DashboardApp
from tests.test_feedback_reports import _seed
from tests.test_graph import _Fetcher
from tests.test_web import _run_app

TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
REQUIRED = {
    "identity": {"name"},
    "marking-definition": {"definition_type", "definition"},
    "indicator": {"pattern", "pattern_type", "valid_from", "created", "modified"},
    "note": {"content", "object_refs", "created", "modified"},
    "campaign": {"name", "created", "modified"},
    "relationship": {"relationship_type", "source_ref", "target_ref", "created", "modified"},
    "domain-name": {"value"},
    "ipv4-addr": {"value"},
    "ipv6-addr": {"value"},
}


def check_bundle(test: unittest.TestCase, bundle: dict) -> dict[str, dict]:
    """Structural STIX 2.1 checks (no external validator needed)."""
    test.assertEqual(bundle["type"], "bundle")
    test.assertNotIn("spec_version", bundle)  # 2.1 bundles have no spec_version
    objects = {obj["id"]: obj for obj in bundle["objects"]}
    test.assertEqual(len(objects), len(bundle["objects"]), "duplicate ids")
    for obj in bundle["objects"]:
        kind, _, ident = obj["id"].partition("--")
        test.assertEqual(kind, obj["type"])
        version = uuid.UUID(ident).version
        sco = obj["type"] in ("domain-name", "ipv4-addr", "ipv6-addr")
        if obj["type"] != "marking-definition":
            test.assertEqual(version, 5 if sco else 4, obj["id"])  # STIX 2.1: v4 for SDOs/SROs, v5 for SCOs
        test.assertEqual(obj["spec_version"], "2.1")
        missing = REQUIRED[obj["type"]] - set(obj)
        test.assertFalse(missing, f"{obj['type']} missing {missing}")
        for key in ("created", "modified", "valid_from", "first_seen", "last_seen"):
            if key in obj:
                test.assertRegex(obj[key], TIMESTAMP)
        if "modified" in obj:
            test.assertGreaterEqual(obj["modified"], obj["created"])
        refs = [obj.get("created_by_ref"), obj.get("source_ref"), obj.get("target_ref")]
        refs += obj.get("object_refs", []) + obj.get("object_marking_refs", []) + obj.get("resolves_to_refs", [])
        for ref in filter(None, refs):
            test.assertIn(ref, objects, f"dangling reference {ref}")
        if obj["type"] == "indicator":
            test.assertEqual(obj["pattern_type"], "stix")
            test.assertTrue(0 <= obj["confidence"] <= 100)
    return objects


class StixExportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fetcher = _Fetcher()
        self.app = DashboardApp(live_fetcher=self.fetcher)
        self.service = self.app._service
        _seed(self.service, self.fetcher)

    def test_domain_bundle_is_valid_and_explains_itself(self) -> None:
        bundle = stix_export.domain_bundle(self.service, "paypal-verify-login.top")
        objects = check_bundle(self, bundle)
        indicators = [o for o in objects.values() if o["type"] == "indicator"]
        patterns = {o["pattern"] for o in indicators}
        self.assertIn("[domain-name:value = 'paypal-verify-login.top']", patterns)
        self.assertIn("[url:value = 'https://paypal-verify-login.top/']", patterns)
        note = next(o for o in objects.values() if o["type"] == "note")
        self.assertIn("no single", note["content"].lower())
        domain = next(o for o in objects.values() if o["type"] == "domain-name")
        self.assertEqual([objects[ref]["value"] for ref in domain["resolves_to_refs"]], ["45.9.1.10"])
        self.assertTrue(all(o["object_marking_refs"] == [stix_export.TLP["amber"]] for o in indicators))

    def test_ids_are_stable_between_exports(self) -> None:
        first = stix_export.domain_bundle(self.service, "paypal-verify-login.top")
        second = stix_export.domain_bundle(self.service, "paypal-verify-login.top")
        self.assertEqual(sorted(o["id"] for o in first["objects"]), sorted(o["id"] for o in second["objects"]))
        self.assertNotEqual(first["id"], second["id"])  # the bundle itself is a new message each time

    def test_analyst_cleared_websites_are_never_exported(self) -> None:
        self.service.feedback.add("https://paypal-verify-login.top/", "legitimate", scope="domain")
        self.assertIsNone(stix_export.domain_bundle(self.service, "paypal-verify-login.top"))
        feed = stix_export.feed_bundle(self.service, None)
        self.assertFalse(any("paypal-verify-login.top" in o.get("pattern", "") for o in feed["objects"]))

    def test_campaign_bundle_links_indicators(self) -> None:
        campaign = self.service.graph.campaigns()[0]
        bundle = stix_export.campaign_bundle(self.service, campaign["id"])
        objects = check_bundle(self, bundle)
        stix_campaign = next(o for o in objects.values() if o["type"] == "campaign")
        relationships = [o for o in objects.values() if o["type"] == "relationship"]
        self.assertTrue(relationships)
        self.assertTrue(all(r["relationship_type"] == "indicates" and r["target_ref"] == stix_campaign["id"] for r in relationships))

    def test_feed_and_confirmed_label(self) -> None:
        self.service.feedback.add("https://acct-review-center.icu/", "phishing", scope="domain")
        objects = check_bundle(self, stix_export.feed_bundle(self.service, None, tlp="green"))
        confirmed = next(o for o in objects.values() if o.get("pattern") == "[domain-name:value = 'acct-review-center.icu']")
        self.assertIn("analyst-confirmed", confirmed["labels"])
        self.assertEqual(confirmed["confidence"], 95)
        self.assertEqual(confirmed["indicator_types"], ["malicious-activity"])

    def test_pattern_quoting(self) -> None:
        self.assertEqual(stix_export.pattern_literal("https://a.example/it's\\x"), "'https://a.example/it\\'s\\\\x'")

    def test_endpoints(self) -> None:
        status, headers, body = _run_app(self.app, path="/api/stix/domain/paypal-verify-login.top")
        self.assertTrue(status.startswith("200"))
        self.assertEqual(headers["Content-Type"], "application/stix+json;version=2.1")
        self.assertIn("attachment", headers["Content-Disposition"])
        check_bundle(self, json.loads(body))
        status, _h, _b = _run_app(self.app, path="/api/stix/feed", query_string="tlp=purple")
        self.assertTrue(status.startswith("400"))
        status, _h, _b = _run_app(self.app, path="/api/stix/domain/never-seen.example")
        self.assertTrue(status.startswith("404"))
        status, _h, body = _run_app(self.app, path="/api/stix/feed", query_string="range=all")
        self.assertTrue(status.startswith("200"))
        check_bundle(self, json.loads(body))


if __name__ == "__main__":
    unittest.main()
