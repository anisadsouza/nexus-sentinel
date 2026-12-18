import json
import random
import tempfile
import unittest
from pathlib import Path

from nexus_sentinel import risk_engine, weight_learning
from nexus_sentinel.store import Store


def _record(url, domain, offset, rules):
    items = [{"rule": rule, "label": rule, "log_odds": risk_engine.EXPERT_EVIDENCE[rule][0]} for rule in rules]
    log_odds = offset + sum(item["log_odds"] for item in items)
    return {
        "url": url,
        "analyzed_at": "2026-12-18T10:00:00+00:00",
        "risk_score": 50,
        "classification": "suspicious",
        "extracted_features": {"hostname": domain, "registered_domain": domain},
        "risk_engine": {
            "engine": "fused",
            "log_odds": log_odds,
            "components": [
                {"group": "url_model", "kind": "learned", "log_odds": offset, "items": []},
                {"group": "content", "kind": "expert", "log_odds": sum(i["log_odds"] for i in items), "items": items},
            ],
        },
    }


def _review(store, url, domain, label, scope="url"):
    store.execute(
        "INSERT INTO feedback(created_at, url, domain, scope, label, engine_classification, engine_probability, analyst, note, active)"
        " VALUES ('2026-12-18T10:00:00+00:00', ?, ?, ?, ?, 'suspicious', 0.5, '', '', 1)",
        (url, domain, scope, label),
    )


class WeightLearningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "t.db")
        self.weights_path = Path(self.tmp.name) / "expert_weights.json"

    def tearDown(self):
        weight_learning._CACHE.clear()
        self.tmp.cleanup()

    def _fill(self, n=120, seed=3):
        """Reviews where a password form is much stronger evidence than its expert weight (0.35)."""
        rng = random.Random(seed)
        for i in range(n):
            domain = f"site{i}.example"
            url = f"https://{domain}/page"
            has_password = rng.random() < 0.5
            phishing = rng.random() < (0.9 if has_password else 0.15)
            rules = ["password_field"] if has_password else []
            self.store.insert_scans([_record(url, domain, -0.5, rules)])
            _review(self.store, url, domain, "phishing" if phishing else "legitimate")

    def test_not_enough_reviews(self):
        self._fill(n=10)
        with self.assertRaises(weight_learning.NotEnoughReviews):
            weight_learning.learn(self.store, path=self.weights_path)
        self.assertFalse(self.weights_path.exists())

    def test_learns_stronger_weight_and_adopts(self):
        self._fill()
        result = weight_learning.learn(self.store, path=self.weights_path)
        self.assertTrue(result["adopted"])
        self.assertGreater(result["weights"]["password_field"], risk_engine.EXPERT_EVIDENCE["password_field"][0] + 0.5)
        # Clues never seen in reviews keep the expert value.
        self.assertEqual(result["weights"]["script_keylogger"], risk_engine.EXPERT_EVIDENCE["script_keylogger"][0])
        self.assertLess(result["validation"]["learned_log_loss"], result["validation"]["expert_log_loss"])
        self.assertEqual(weight_learning.active_weights(self.weights_path)["password_field"], result["weights"]["password_field"])

    def test_website_reviews_label_scans_of_that_domain(self):
        self.store.insert_scans([_record("https://a.example/1", "a.example", 0, []), _record("https://a.example/2", "a.example", 0, [])])
        _review(self.store, "https://a.example/1", "a.example", "phishing", scope="domain")
        examples = weight_learning.collect_examples(self.store)
        self.assertEqual(sorted(e.url for e in examples), ["https://a.example/1", "https://a.example/2"])
        self.assertTrue(all(e.label == 1 for e in examples))

    def test_not_adopted_weights_are_ignored(self):
        self.weights_path.write_text(json.dumps({"adopted": False, "engine_version": risk_engine.ENGINE_VERSION, "weights": {"login_form": 3.0}}))
        self.assertIsNone(weight_learning.active_weights(self.weights_path))
        self.weights_path.write_text(json.dumps({"adopted": True, "engine_version": "old", "weights": {"login_form": 3.0}}))
        self.assertIsNone(weight_learning.active_weights(self.weights_path))

    def test_engine_uses_learned_weight_and_shows_adjustment(self):
        params = risk_engine.FusionParameters(0.0, 1.0, 1.0, 0.5, 0.9, 0.0, expert_weights={"login_form": 1.5})
        breakdown = [{"rule": "login_form", "title": "Login form detected", "points": 5, "category": "content"}]
        result = risk_engine.assess(breakdown, 5, {"margin": 0.0, "contributions": []}, params)
        content = next(c for c in result["components"] if c["group"] == "content")
        self.assertEqual(content["kind"], "learned_from_reviews")
        self.assertEqual(content["items"][0]["log_odds"], 1.5)
        self.assertEqual(content["items"][0]["expert_log_odds"], risk_engine.EXPERT_EVIDENCE["login_form"][0])


if __name__ == "__main__":
    unittest.main()
