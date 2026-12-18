import bz2
import unittest
from datetime import datetime, timedelta, timezone

from nexus_sentinel import feeds
from nexus_sentinel.feeds import FeedManager, normalise_feed_url, parse_feed
from nexus_sentinel.service import AnalysisService

OPENPHISH = b"""https://Kit-Host.top/paypal/login.php#frag
https://kit-host.top/paypal/login.php
http://bank-verify.xyz:80/
not a url
ftp://files.example/x
https://sites.google.com/view/fake-bank
"""
PHISHTANK_CSV = (
    "phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n"
    "1,https://acct-lock.icu/review,x,2026-12-01T10:00:00+00:00,yes,2026-12-01T11:00:00+00:00,yes,Microsoft\n"
    "2,https://unverified.top/,x,2026-12-01T10:00:00+00:00,no,,yes,Other\n"
)


class FakeDownloader:
    def __init__(self, payloads):
        self.payloads = payloads  # url -> bytes or Exception

    def __call__(self, url):
        value = self.payloads[url]
        if isinstance(value, Exception):
            raise value
        return value


def _sources():
    return {
        "openphish": dict(feeds.SOURCES["openphish"]),
        "phishtank": dict(feeds.SOURCES["phishtank"], url="https://feeds.test/phishtank.csv"),
    }


class NormalisationTests(unittest.TestCase):
    def test_normalise(self):
        self.assertEqual(normalise_feed_url("HTTPS://Kit-Host.TOP:443/a?b=1#x"), "https://kit-host.top/a?b=1")
        self.assertEqual(normalise_feed_url("http://kit-host.top"), "http://kit-host.top/")
        self.assertEqual(normalise_feed_url("http://kit-host.top:8080/x"), "http://kit-host.top:8080/x")
        for bad in ("", "ftp://a.b/", "javascript:alert(1)", "https://", "https://a b.com/", "https://x.top/" + "a" * 3000):
            self.assertIsNone(normalise_feed_url(bad))

    def test_parse_dedupes_and_skips_bad_lines(self):
        entries, skipped = parse_feed("lines", OPENPHISH)
        self.assertEqual(
            sorted(entries),
            ["http://bank-verify.xyz/", "https://kit-host.top/paypal/login.php", "https://sites.google.com/view/fake-bank"],
        )
        self.assertEqual(skipped, 2)  # "not a url" and the ftp link

    def test_phishtank_only_verified(self):
        entries, skipped = parse_feed("phishtank", PHISHTANK_CSV.encode())
        self.assertEqual(list(entries), ["https://acct-lock.icu/review"])
        self.assertEqual(entries["https://acct-lock.icu/review"]["target"], "Microsoft")
        self.assertEqual(skipped, 1)
        with self.assertRaises(feeds.FeedError):
            parse_feed("phishtank", b"<html>maintenance</html>")


class FeedManagerTests(unittest.TestCase):
    def setUp(self):
        self.service = AnalysisService()
        self.payloads = {
            feeds.SOURCES["openphish"]["url"]: OPENPHISH,
            "https://feeds.test/phishtank.csv": PHISHTANK_CSV.encode(),
        }
        self.manager = FeedManager(self.service.store, downloader=FakeDownloader(self.payloads), sources=_sources())
        self.service.feeds = self.manager

    def test_refresh_records_runs_and_dedupes_across_runs(self):
        runs = self.manager.refresh()
        self.assertEqual([r["status"] for r in runs], ["ok", "ok"])
        self.manager.refresh()
        count = self.service.store.query_one("SELECT COUNT(*) AS n FROM feed_entries")["n"]
        self.assertEqual(count, 4)  # 3 OpenPhish + 1 PhishTank, no duplicates after two runs
        row = self.service.store.query_one("SELECT * FROM feed_entries WHERE source = 'phishtank'")
        self.assertEqual(row["source_time"], "2026-12-01T10:00:00+00:00")
        self.assertLessEqual(row["first_seen"], row["last_seen"])
        status = {item["source"]: item for item in self.manager.status()}
        self.assertEqual(status["openphish"]["state"], "fresh")
        self.assertEqual(status["openphish"]["listed_urls"], 3)

    def test_unavailable_or_malformed_feed_keeps_previous_data(self):
        self.manager.refresh()
        self.payloads[feeds.SOURCES["openphish"]["url"]] = OSError("connection refused")
        self.payloads["https://feeds.test/phishtank.csv"] = b"<html>error page</html>"
        runs = self.manager.refresh()
        self.assertEqual([r["status"] for r in runs], ["failed", "failed"])
        self.assertEqual(self.service.store.query_one("SELECT COUNT(*) AS n FROM feed_entries WHERE active = 1")["n"], 4)
        status = {item["source"]: item for item in self.manager.status()}
        self.assertEqual(status["openphish"]["last_status"], "failed")
        self.assertEqual(status["openphish"]["state"], "fresh")  # the last good data is still recent

    def test_truncated_feed_does_not_delist(self):
        many = "\n".join(f"https://kit{i}.top/login" for i in range(100)).encode()
        self.payloads[feeds.SOURCES["openphish"]["url"]] = many
        self.manager.refresh("openphish")
        self.payloads[feeds.SOURCES["openphish"]["url"]] = b"https://kit1.top/login\n"
        (run,) = self.manager.refresh("openphish")
        self.assertEqual(run["status"], "failed")
        self.assertIn("shrank", run["error"])
        self.assertEqual(self.service.store.query_one("SELECT COUNT(*) AS n FROM feed_entries WHERE active = 1")["n"], 100)

    def test_delisted_url_stops_counting(self):
        self.manager.refresh("openphish")
        self.assertTrue(self.manager.evidence("http://bank-verify.xyz/"))
        self.payloads[feeds.SOURCES["openphish"]["url"]] = b"https://kit-host.top/paypal/login.php\nhttps://sites.google.com/view/fake-bank\n"
        self.manager.refresh("openphish")
        self.assertEqual(self.manager.evidence("http://bank-verify.xyz/"), [])
        self.assertIn("Previously listed", self.manager.history_note("http://bank-verify.xyz/"))

    def test_stale_feed_is_not_evidence(self):
        self.manager.refresh("openphish")
        old = (datetime.now(timezone.utc) - timedelta(hours=feeds.STALE_HOURS + 1)).isoformat()
        self.service.store.execute("UPDATE feed_runs SET finished_at = ?", (old,))
        self.assertEqual(self.manager.evidence("https://kit-host.top/paypal/login.php"), [])
        self.assertEqual({item["source"]: item["state"] for item in self.manager.status()}["openphish"], "stale")

    def test_url_and_website_matches(self):
        self.manager.refresh()
        exact = self.manager.evidence("https://KIT-HOST.top/paypal/login.php")
        self.assertEqual(exact[0]["rule"], "feed_url_listed")
        self.assertIn("OpenPhish", exact[0]["reason"])
        same_site = self.manager.evidence("https://kit-host.top/other/page")
        self.assertEqual(same_site[0]["rule"], "feed_domain_listed")
        self.assertLess(same_site[0]["log_odds"], exact[0]["log_odds"])

    def test_no_false_matches_on_shared_platforms_or_lookalikes(self):
        self.manager.refresh()
        # Phishing on Google Sites must not flag the rest of Google Sites / google.com.
        self.assertEqual(self.manager.evidence("https://sites.google.com/view/my-school"), [])
        self.assertEqual(self.manager.evidence("https://www.google.com/"), [])
        self.assertTrue(self.manager.evidence("https://sites.google.com/view/fake-bank"))  # the exact URL still counts
        # Similar but different websites never match.
        self.assertEqual(self.manager.evidence("https://kit-host.top.example.com/paypal/login.php"), [])
        self.assertEqual(self.manager.evidence("https://kithost.top/paypal/login.php"), [])
        self.assertEqual(self.manager.evidence("https://kit-host.to/paypal/login.php"), [])

    def test_feed_is_evidence_not_override(self):
        self.manager.refresh()
        record = self.service.analyze("http://bank-verify.xyz/", save=False)
        groups = {c["group"]: c for c in record.risk_engine["components"]}
        self.assertIn("threat_intel", groups)
        self.assertEqual(groups["threat_intel"]["log_odds"], feeds.FEED_EVIDENCE["feed_url_listed"])
        self.assertFalse(record.risk_engine.get("floors_applied"))  # no forced verdict
        # An analyst can still clear it, and reputation still counts: a listed page on an
        # official brand domain is not automatically phishing.
        self.service.feedback.add("http://bank-verify.xyz/", "legitimate", note="Our test page")
        self.assertEqual(self.service.analyze("http://bank-verify.xyz/", save=False).classification, "safe")
        self.payloads[feeds.SOURCES["openphish"]["url"]] = OPENPHISH + b"https://www.paypal.com/signin\n"
        self.manager.refresh("openphish")
        paypal = self.service.analyze("https://www.paypal.com/signin", save=False)
        self.assertEqual(paypal.classification, "safe")
        self.assertIn("threat_intel", {c["group"] for c in paypal.risk_engine["components"]})

    def test_saved_scans_are_compared(self):
        self.service.analyze("https://kit-host.top/paypal/login.php")
        self.service.analyze("https://example.org/")
        self.manager.refresh()
        matches = self.manager.scan_matches()
        self.assertEqual([m["url"] for m in matches], ["https://kit-host.top/paypal/login.php"])
        self.assertEqual(matches[0]["sources"], ["openphish"])

    def test_bz2_size_limit(self):
        big = bz2.compress(b"https://a.top/\n" * 10)
        original = feeds.MAX_DOWNLOAD_BYTES
        feeds.MAX_DOWNLOAD_BYTES = 20
        try:
            class Response:
                def __init__(self, data):
                    self.data = data
                def read(self, n):
                    return self.data[:n]
                def __enter__(self):
                    return self
                def __exit__(self, *a):
                    return False
            from unittest.mock import patch
            with patch("urllib.request.OpenerDirector.open", return_value=Response(big)):
                with self.assertRaises(feeds.FeedError):
                    feeds._download("https://feeds.test/x.csv.bz2")
        finally:
            feeds.MAX_DOWNLOAD_BYTES = original


class TransportTests(unittest.TestCase):
    def test_feeds_only_over_https(self):
        self.assertTrue(all(source["url"].startswith("https://") for source in feeds.SOURCES.values()))
        with self.assertRaises(feeds.FeedError):
            feeds._download("http://feeds.test/list.txt")

    def test_redirect_away_from_https_refused(self):
        import urllib.request

        handler = feeds._HttpsOnlyRedirects()
        request = urllib.request.Request("https://feeds.test/list.txt")
        with self.assertRaises(feeds.FeedError):
            handler.redirect_request(request, None, 302, "Found", {}, "http://evil.test/list.txt")
        self.assertIsNotNone(handler.redirect_request(request, None, 302, "Found", {}, "https://cdn.feeds.test/list.txt"))


if __name__ == "__main__":
    unittest.main()
