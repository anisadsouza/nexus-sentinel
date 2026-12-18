import math
import unittest
from unittest.mock import patch

from nexus_sentinel import risk_engine
from nexus_sentinel.adversarial import generate_cases, run_suite
from nexus_sentinel.detector import analyze_url
from nexus_sentinel.reputation import reputation_for
from nexus_sentinel.risk_model import url_model_features
from nexus_sentinel.training import (
    augment_legitimate,
    expected_calibration_error,
    split_of,
    threshold_for_fpr,
)

PARAMS = risk_engine.FusionParameters(
    intercept=0.2, url_model_weight=0.9, impersonation_weight=1.2,
    suspicious_threshold=0.7, phishing_threshold=0.93, url_model_base=0.1,
)
try:
    import numpy  # noqa: F401
    import sklearn  # noqa: F401

    HAS_SKLEARN = True
except Exception:  # missing or broken optional dependency
    HAS_SKLEARN = False


def _rule(rule, points, category, reason="reason"):
    return {"rule": rule, "points": points, "category": category, "reason": reason, "title": rule}


class FusionTests(unittest.TestCase):
    def test_components_add_up_to_the_final_log_odds(self) -> None:
        breakdown = [
            _rule("impersonation_combosquatting", 20, "impersonation"),
            _rule("password_field", 10, "content"),
            _rule("very_new_domain", 20, "infrastructure"),
            _rule("long_url", 15, "url"),  # covered by the URL model, not added again
        ]
        url_model = {"margin": 1.5, "contributions": [{"feature": "host_hyphens", "label": "Hyphens", "value": 2, "contribution": 1.4}]}
        result = risk_engine.assess(breakdown, 65, url_model, PARAMS, {"registered_domain": "x.top", "popular_rank": None, "official_brand": None, "user_content": False})
        total = result["baseline_log_odds"] + sum(component["log_odds"] for component in result["components"])
        self.assertAlmostEqual(total, result["log_odds"], places=2)
        self.assertAlmostEqual(result["probability"], 1 / (1 + math.exp(-result["log_odds"])), places=3)
        groups = {component["group"]: component for component in result["components"]}
        self.assertEqual(groups["infrastructure"]["kind"], "expert")
        self.assertEqual(groups["url_model"]["kind"], "learned")
        self.assertNotIn("long_url", [item.get("rule") for component in result["components"] for item in component["items"]])

    def test_display_score_keeps_dashboard_bands(self) -> None:
        self.assertEqual(risk_engine.display_score(0.7, 0.7, 0.93), 35)
        self.assertEqual(risk_engine.display_score(0.93, 0.7, 0.93), 70)
        self.assertLess(risk_engine.display_score(0.6999, 0.7, 0.93), 35)
        self.assertLess(risk_engine.display_score(0.9299, 0.7, 0.93), 70)
        scores = [risk_engine.display_score(p / 100, 0.7, 0.93) for p in range(101)]
        self.assertEqual(scores, sorted(scores))
        self.assertEqual(scores[-1], 100)

    def test_floor_overrides_a_low_probability(self) -> None:
        result = risk_engine.assess(
            [_rule("impersonation_homoglyph", 35, "impersonation")], 35, {"margin": -6.0, "contributions": []}, PARAMS
        )
        self.assertEqual(result["classification"], "phishing")
        self.assertGreaterEqual(result["risk_score"], 70)
        self.assertEqual(result["floors_applied"][0]["rule"], "impersonation_homoglyph")

    def test_reputation_lowers_risk_and_is_explained(self) -> None:
        url_model = {"margin": 2.0, "contributions": []}
        plain = risk_engine.assess([], 0, url_model, PARAMS, None)
        official = risk_engine.assess([], 0, url_model, PARAMS, {"registered_domain": "paypal.com", "official_brand": "paypal", "popular_rank": 300, "user_content": False})
        self.assertLess(official["probability"], plain["probability"])
        reputation = next(c for c in official["components"] if c["group"] == "reputation")
        self.assertEqual(reputation["items"][0]["rule"], "official_brand_domain")

    def test_rules_only_fallback_uses_legacy_thresholds(self) -> None:
        result = risk_engine.assess([_rule("no_https", 12, "url")], 40, None, None)
        self.assertEqual(result["engine"], "rules_only")
        self.assertEqual(result["classification"], "suspicious")
        self.assertEqual(result["risk_score"], 40)


class ReputationTests(unittest.TestCase):
    def test_platform_subdomains_do_not_inherit_popularity(self) -> None:
        self.assertIsNone(reputation_for("phish-kit.web.app")["popular_rank"])
        self.assertTrue(reputation_for("phish-kit.web.app")["user_content"])
        self.assertIsNone(reputation_for("docs.google.com")["official_brand"])  # anyone can publish there

    def test_official_and_service_subdomains(self) -> None:
        self.assertEqual(reputation_for("accounts.google.com")["official_brand"], "google")
        self.assertEqual(reputation_for("www.paypal.com")["official_brand"], "paypal")
        wiki = reputation_for("en.wikipedia.org")
        if wiki["popular_rank"] is not None:  # list shipped
            self.assertLess(wiki["popular_rank"], 1000)
            self.assertIsNone(reputation_for("random-tenant.wikipedia.org")["popular_rank"])


class FeatureInvarianceTests(unittest.TestCase):
    def test_www_scheme_and_query_do_not_change_url_model_features(self) -> None:
        base = url_model_features("https://www.example-shop.com/products/item")
        self.assertEqual(base, url_model_features("http://example-shop.com/products/item"))
        self.assertEqual(base, url_model_features("https://example-shop.com/products/item?ref=mail&utm_source=x"))

    def test_html_escaped_dataset_urls_are_normalised(self) -> None:
        self.assertEqual(
            url_model_features("http://a.top/login?x=1&amp;y=2"), url_model_features("http://a.top/login?x=1&y=2")
        )


class AdversarialSuiteTests(unittest.TestCase):
    def _classify(self, url):
        result = analyze_url(url)
        return result.classification, result.risk_score

    def test_suite_passes_with_the_fused_engine(self) -> None:
        from nexus_sentinel.ml import fusion_parameters

        if fusion_parameters() is None:
            self.skipTest("trained fused engine not available")
        results = run_suite(self._classify)
        self.assertEqual(results["failures"], [])
        self.assertGreaterEqual(results["cases"], 80)

    def test_evasion_cases_are_flagged_by_rules_alone(self) -> None:
        with patch("nexus_sentinel.detector.fusion_parameters", return_value=None), patch(
            "nexus_sentinel.detector.url_model_output", return_value=None
        ):
            flags = [case for case in generate_cases() if case.expect == "flag"]
            missed = [case.url for case in flags if analyze_url(case.url).classification == "safe"]
        # Rules alone are strict but blind to many patterns; the fused engine
        # must not depend on them for the core impersonation techniques.
        core = [url for url in missed if any(token in url for token in ("а", "о", "і", "@"))]
        self.assertEqual(core, [])


class ProtocolTests(unittest.TestCase):
    def test_split_is_by_registered_domain(self) -> None:
        self.assertEqual(split_of("https://a.evil-kit.top/x"), split_of("http://b.evil-kit.top/y?z=1"))
        self.assertEqual(split_of("https://www.example.co.uk/"), split_of("https://shop.example.co.uk/basket"))

    def test_threshold_for_fpr(self) -> None:
        legit = [i / 100 for i in range(100)]
        threshold = threshold_for_fpr(legit, 0.05)
        self.assertEqual(sum(1 for p in legit if p >= threshold), 5)

    def test_expected_calibration_error(self) -> None:
        self.assertAlmostEqual(expected_calibration_error([1, 0], [1.0, 0.0]), 0.0)
        self.assertAlmostEqual(expected_calibration_error([0, 0], [0.9, 0.9]), 0.9)

    def test_augmentation_only_adds_legitimate_rows(self) -> None:
        rows = [(f"https://www.site{i}.com/page", 0) for i in range(40)] + [("http://x.top/login", 1)]
        extra = augment_legitimate(rows)
        self.assertEqual(len(extra), 10)
        self.assertTrue(all(label == 0 for _url, label in extra))


@unittest.skipUnless(HAS_SKLEARN, "scikit-learn not installed")
class TrainingPipelineTests(unittest.TestCase):
    def test_train_engine_on_a_small_dataset(self) -> None:
        import csv
        import random
        import tempfile
        from pathlib import Path

        from nexus_sentinel.training import train_engine

        rng = random.Random(3)
        words = ["garden", "travel", "museum", "piano", "harbor", "orchard", "lantern", "meadow", "canyon", "violet"]
        rows = []
        for index in range(300):
            rows.append((f"https://www.{rng.choice(words)}{index}.com/{rng.choice(words)}/{rng.choice(words)}.html", 0))
            rows.append((f"http://secure-{rng.choice(words)}{index}-verify.top/login/{rng.randrange(10**8)}/update.php", 1))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "data.csv"
            with path.open("w", newline="") as handle:
                writer = csv.writer(handle)
                writer.writerow(["URLs", "Labels"])
                writer.writerows(rows)
            artifact, report = train_engine([path], progress=lambda _message: None)
        self.assertIn(report["model_kind"], {"logistic_regression", "gradient_boosting", "hist_gradient_boosting"})
        self.assertGreater(report["test"]["suspicious_or_worse"]["recall"], 0.9)
        self.assertLess(report["fusion"]["thresholds"]["suspicious"], report["fusion"]["thresholds"]["phishing"] + 1e-9)
        self.assertEqual(artifact["feature_names"], report["feature_names"])
        self.assertEqual(sum(split["samples"] for split in report["split_sizes"].values()), 600 + report["augmented_training_urls"])


if __name__ == "__main__":
    unittest.main()
