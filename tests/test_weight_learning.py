import json
import os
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


def _review(store, url, domain, label, scope="url", active=1):
    store.execute(
        "INSERT INTO feedback(created_at, url, domain, scope, label, engine_classification, engine_probability, analyst, note, active)"
        " VALUES ('2026-12-18T10:00:00+00:00', ?, ?, ?, ?, 'suspicious', 0.5, '', '', ?)",
        (url, domain, scope, label, active),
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


    # ---- review-data quality and leakage (owner's checklist) ----

    def test_duplicate_and_conflicting_reviews(self):
        self.store.insert_scans([_record("https://b.example/x", "b.example", 0, []), _record("https://b.example/y", "b.example", 0, [])])
        _review(self.store, "https://b.example/x", "b.example", "phishing", active=0)       # retracted / superseded
        _review(self.store, "https://b.example/x", "b.example", "legitimate", scope="domain")
        _review(self.store, "https://b.example/x", "b.example", "phishing")                 # URL review wins for that URL
        examples = {e.url: e for e in weight_learning.collect_examples(self.store)}
        self.assertEqual(examples["https://b.example/x"].label, 1)
        self.assertEqual(examples["https://b.example/y"].label, 0)
        self.assertEqual(len(examples), 2)  # one example per URL, no duplicates

    def test_one_website_counts_once(self):
        for i in range(20):
            self.store.insert_scans([_record(f"https://big.example/{i}", "big.example", 0, ["password_field"])])
        _review(self.store, "https://big.example/0", "big.example", "phishing", scope="domain")
        examples = weight_learning.collect_examples(self.store)
        self.assertEqual(len(examples), 20)
        self.assertAlmostEqual(sum(e.weight for e in examples), 1.0)
        with self.assertRaises(weight_learning.NotEnoughReviews):  # 20 scans of one site are not 20 reviews
            weight_learning.learn(self.store, path=self.weights_path)

    def test_few_biased_websites_cannot_move_a_weight(self):
        self._fill(n=60)
        # 7 websites (below the 8-website minimum) with a keylogger clue, all marked safe.
        for i in range(7):
            url = f"https://biased{i}.example/"
            self.store.insert_scans([_record(url, f"biased{i}.example", 0, ["script_keylogger"])])
            _review(self.store, url, f"biased{i}.example", "legitimate")
        result = weight_learning.learn(self.store, path=self.weights_path, force=True)
        self.assertEqual(result["weights"]["script_keylogger"], risk_engine.EXPERT_EVIDENCE["script_keylogger"][0])

    def test_weights_are_bounded(self):
        # Extreme, perfectly consistent reviews: the weight stops at expert + MAX_SHIFT.
        for i in range(80):
            url = f"https://s{i}.example/"
            rules = ["login_form"] if i % 2 else []
            self.store.insert_scans([_record(url, f"s{i}.example", -3.0, rules)])
            _review(self.store, url, f"s{i}.example", "phishing" if i % 2 else "legitimate")
        result = weight_learning.learn(self.store, path=self.weights_path)
        low, high = weight_learning.bounds("login_form")
        self.assertLessEqual(result["weights"]["login_form"], high + 1e-9)
        self.assertAlmostEqual(high, risk_engine.EXPERT_EVIDENCE["login_form"][0] + weight_learning.MAX_SHIFT)
        # A hand-edited file is clamped too; non-finite values are ignored.
        self.weights_path.write_text(json.dumps({"adopted": True, "engine_version": risk_engine.ENGINE_VERSION,
                                                 "weights": {"login_form": 99.0, "password_field": float("inf"), "iframe_detected": -5}}))
        weights = weight_learning.active_weights(self.weights_path)
        self.assertEqual(weights["login_form"], high)
        self.assertNotIn("password_field", weights)
        self.assertEqual(weights["iframe_detected"], weight_learning.bounds("iframe_detected")[0])

    def test_relationship_evidence_is_not_in_the_offset(self):
        record = _record("https://r.example/", "r.example", 0.5, [])
        record["risk_engine"]["components"].append({"group": "relationships", "kind": "expert", "log_odds": 2.5, "items": []})
        record["risk_engine"]["log_odds"] += 2.5
        self.store.insert_scans([record])
        _review(self.store, "https://r.example/", "r.example", "phishing")
        (example,) = weight_learning.collect_examples(self.store)
        self.assertAlmostEqual(example.offset, 0.5)

    def test_held_out_websites_are_separate(self):
        self._fill()
        # Several scans per website, so a split by scan would leak; the split is by website.
        for i in range(30):
            self.store.insert_scans([_record(f"https://site{i}.example/other", f"site{i}.example", -0.5, [])])
        examples = weight_learning.collect_examples(self.store)
        folds = {}
        for example in examples:
            folds.setdefault(example.domain, set()).add(weight_learning._fold(example.domain))
        self.assertTrue(all(len(f) == 1 for f in folds.values()))
        weight_learning.cross_validate(examples, {r: w for r, (w, _g) in risk_engine.EXPERT_EVIDENCE.items()})  # asserts disjoint

    def test_fallback_to_expert_weights(self):
        self._fill()
        weight_learning.learn(self.store, path=self.weights_path, model_id="model-A")
        self.assertIsNotNone(weight_learning.active_weights(self.weights_path, model_id="model-A"))
        self.assertIsNone(weight_learning.active_weights(self.weights_path, model_id="model-B"))  # URL model retrained
        os.environ["NEXUS_SENTINEL_LEARNED_WEIGHTS"] = "0"
        try:
            self.assertIsNone(weight_learning.active_weights(self.weights_path, model_id="model-A"))
        finally:
            del os.environ["NEXUS_SENTINEL_LEARNED_WEIGHTS"]
        self.assertTrue(weight_learning.reset(self.weights_path))
        self.assertIsNone(weight_learning.active_weights(self.weights_path))
        self.weights_path.write_text("{not json")
        self.assertIsNone(weight_learning.active_weights(self.weights_path))
        self.assertIsNone(weight_learning.active_weights(Path(self.tmp.name) / "missing.json"))
        # With no learned weights the engine scores exactly as before.
        params = risk_engine.FusionParameters(0.0, 1.0, 1.0, 0.5, 0.9, 0.0)
        breakdown = [{"rule": "login_form", "title": "Login form", "points": 5, "category": "content"}]
        result = risk_engine.assess(breakdown, 5, {"margin": 0.0, "contributions": []}, params)
        content = next(c for c in result["components"] if c["group"] == "content")
        self.assertEqual(content["kind"], "expert")
        self.assertEqual(content["items"][0]["log_odds"], risk_engine.EXPERT_EVIDENCE["login_form"][0])


if __name__ == "__main__":
    unittest.main()
