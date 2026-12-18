import unittest

from nexus_sentinel.detector import analyze_url
from nexus_sentinel.domain_intel import (
    damerau_levenshtein,
    profile_domain,
    registered_domain,
)


def _techniques(hostname: str, path: str = "") -> set[tuple[str, str]]:
    return {(item.brand, item.technique) for item in profile_domain(hostname, path).impersonation}


class RegisteredDomainTests(unittest.TestCase):
    def test_registered_domain_handles_multi_label_and_hosting_suffixes(self) -> None:
        self.assertEqual(registered_domain("a.b.example.com"), "example.com")
        self.assertEqual(registered_domain("a.b.foo.co.uk"), "foo.co.uk")
        self.assertEqual(registered_domain("evil.github.io"), "evil.github.io")
        self.assertEqual(registered_domain("192.168.1.5"), "192.168.1.5")

    def test_edit_distance_counts_transpositions_once(self) -> None:
        self.assertEqual(damerau_levenshtein("paypal", "paypla"), 1)
        self.assertEqual(damerau_levenshtein("paypal", "paypal"), 0)


class ImpersonationTests(unittest.TestCase):
    def test_impersonation_techniques_are_detected(self) -> None:
        self.assertIn(("paypal", "lookalike_characters"), _techniques("paypa1.com"))
        self.assertIn(("amazon", "lookalike_characters"), _techniques("amaz0n-security.top"))
        self.assertIn(("microsoft", "lookalike_characters"), _techniques("rnicrosoft.com"))
        self.assertIn(("paypal", "homoglyph"), _techniques("xn--pypal-4ve.com"))
        self.assertIn(("paypal", "combosquatting"), _techniques("paypal-secure-login.com"))
        self.assertIn(("paypal", "brand_in_subdomain"), _techniques("paypal.com.verify.xyz"))
        self.assertIn(("paypal", "tld_swap"), _techniques("paypal.xyz"))
        self.assertIn(("steam", "typosquatting"), _techniques("steamcommunlty.com"))

    def test_official_and_unrelated_domains_are_not_flagged(self) -> None:
        for hostname in (
            "paypal.com", "login.microsoftonline.com", "groups.google.com", "example.com",
            "pineapple.com", "applebees.com", "officedepot.com", "top10.com",
        ):
            self.assertEqual(_techniques(hostname), set(), hostname)
        self.assertEqual(profile_domain("www.paypal.com").official_brand, "paypal")

    def test_numeric_ip_encodings_are_recognised(self) -> None:
        self.assertTrue(profile_domain("3232235777").is_ip)
        self.assertTrue(profile_domain("0xc0a80101").is_ip)
        self.assertFalse(profile_domain("example.com").is_ip)

    def test_impersonation_feeds_the_rule_engine_with_categories(self) -> None:
        result = analyze_url("https://paypal.com.secure-verify.top/signin")
        categories = {item["category"] for item in result.score_breakdown}
        self.assertIn("impersonation", categories)
        self.assertTrue(any("paypal impersonation" in factor for factor in result.risk_factors))
        self.assertEqual(result.extracted_features["registered_domain"], "secure-verify.top")

    def test_lookalike_domain_alone_is_at_least_suspicious(self) -> None:
        result = analyze_url("https://paypa1.com")
        self.assertIn(result.classification, {"suspicious", "phishing"})


if __name__ == "__main__":
    unittest.main()
