"""Leakage-safe training and evaluation for the fused risk engine.

Protocol
--------
1. Clean the labelled data: undo HTML escaping, drop duplicates and URLs that
   appear with both labels.
2. Split by *registered domain* (hash buckets): 60% train, 20% validation,
   20% test. No domain appears in two splits, so every validation and test
   URL comes from a domain the model has never seen.
3. Fit candidate URL models on train only. Pick the model on validation
   (average precision).
4. Fit the fusion weights (URL model margin + brand impersonation) and choose
   the thresholds on validation:
       phishing   -> at most 1% of legitimate validation URLs reach it
       suspicious -> at most 5% of legitimate validation URLs reach it
5. Score the untouched test split once with the exact runtime code path
   (``risk_engine.assess``) and report it next to the old rule score.

Requires the optional ML dependencies (requirements-ml.txt).
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import math
from pathlib import Path
from typing import Iterable, Sequence

from nexus_sentinel import risk_engine
from nexus_sentinel.domain_intel import registered_domain
from nexus_sentinel.risk_model import FEATURE_NAMES, FEATURES, feature_row, normalise_url, split_url

SPLIT_SEED = "nexus-sentinel-split-v1"
SPLIT_BUCKETS = {"train": range(0, 6), "validation": range(6, 8), "test": range(8, 10)}
TARGET_FPR = {"phishing": 0.01, "suspicious": 0.05}
ADDITIVE_KINDS = {"logistic_regression", "gradient_boosting", "hist_gradient_boosting"}


# ---------------------------------------------------------------- data

def load_labelled(paths: Sequence[Path]) -> list[tuple[str, int]]:
    import pandas as pd

    frames = []
    for path in paths:
        frame = pd.read_csv(path) if path.suffix.lower() == ".csv" else pd.read_excel(path)
        if {"URLs", "Labels"}.issubset(frame.columns):
            frames.append(frame[["URLs", "Labels"]])
    if not frames:
        return []
    frame = pd.concat(frames, ignore_index=True).dropna()
    frame["URLs"] = frame["URLs"].astype(str).map(normalise_url)
    frame = frame[frame["URLs"].str.len() > 0]
    frame["Labels"] = frame["Labels"].astype(int)
    conflicts = frame.groupby("URLs")["Labels"].nunique()
    frame = frame[~frame["URLs"].isin(conflicts[conflicts > 1].index)].drop_duplicates("URLs")
    return list(zip(frame["URLs"], frame["Labels"]))


def domain_of(url: str) -> str:
    host, _path, _netloc, _ok = split_url(url)
    return registered_domain(host) or host


def split_of(url: str) -> str:
    bucket = int(hashlib.sha256(f"{SPLIT_SEED}:{domain_of(url)}".encode()).hexdigest(), 16) % 10
    for name, buckets in SPLIT_BUCKETS.items():
        if bucket in buckets:
            return name
    return "train"


def rule_inputs(url: str) -> tuple[list[dict[str, object]], int]:
    from nexus_sentinel.detector import assess_rules

    assessment = assess_rules(url)
    return list(assessment.breakdown), assessment.score


AUGMENT_SUBDOMAINS = ("docs", "blog", "shop", "store", "support", "help", "news", "en", "m", "app", "my", "portal", "mail", "careers", "developer", "status")
AUGMENT_PATHS = ("/login", "/signin", "/account", "/account/settings", "/my-account", "/password/reset", "/checkout", "/billing", "/auth/login", "/user/login")


def augmentation_enabled() -> bool:
    import os

    return os.environ.get("NEXUS_SENTINEL_AUGMENT", "1").strip() != "0"


AUGMENT_DIGIT_SUBDOMAINS = ("www2", "app2", "eu1", "us2", "shop1", "news24", "cdn1", "m2")
AUGMENT_ID_PATHS = (
    "/products/{n}", "/p/{n}", "/item/{n}", "/article/{slug}-{n}", "/news/{y}/{m}/{d}/{slug}",
    "/{y}/{m}/{slug}/", "/questions/{n}/{slug}", "/issues/{n}", "/story/{n}", "/en/{slug}-{n}.html",
    "/catalog/{slug}/{n}", "/event/{n}", "/a/{n}/{slug}",
)


def augment_legitimate(train_rows: Sequence[tuple[str, int]], share: float = 0.35) -> list[tuple[str, int]]:
    """Counter the dataset's sampling bias. Legitimate URLs in the dataset are
    almost all ``www.`` content pages with no numbers (8% have a digit in the
    path, phishing 36%), while real legitimate links often have subdomains,
    sign-in pages and numeric IDs. Copies of legitimate *training* URLs get
    one of: a common subdomain (sometimes numbered), an account/sign-in path,
    or a path with a numeric ID or date. Validation and test are never
    augmented, so reported metrics stay honest."""
    import random
    import re

    rng = random.Random(SPLIT_SEED)
    legit = [url for url, label in train_rows if label == 0]
    extra = []
    for url in rng.sample(legit, int(len(legit) * share)):
        scheme, _, rest = url.partition("://")
        host, _, path = rest.partition("/")
        host = host[4:] if host.startswith("www.") else host
        words = [word for word in re.findall(r"[a-z]{3,}", path.lower()) if word not in ("html", "php", "htm")] or ["page"]
        choice = rng.random()
        if choice < 0.3:
            label = rng.choice(AUGMENT_DIGIT_SUBDOMAINS) if rng.random() < 0.25 else rng.choice(AUGMENT_SUBDOMAINS)
            extra.append((f"{scheme}://{label}.{host}/{path}", 0))
        elif choice < 0.55:
            extra.append((f"{scheme}://{rng.choice(('www.', ''))}{host}{rng.choice(AUGMENT_PATHS)}", 0))
        else:
            template = rng.choice(AUGMENT_ID_PATHS)
            new_path = template.format(
                n=rng.randrange(10, 10**rng.choice((3, 5, 7, 9))),
                slug="-".join(rng.sample(words, min(len(words), rng.choice((1, 2, 3))))),
                y=rng.choice(range(2012, 2027)), m=f"{rng.randrange(1, 13):02d}", d=f"{rng.randrange(1, 29):02d}",
            )
            extra.append((f"{scheme}://{rng.choice(('www.', ''))}{host}{new_path}", 0))
    return extra


# ---------------------------------------------------------------- models

def _candidates():
    from sklearn.ensemble import GradientBoostingClassifier, HistGradientBoostingClassifier, RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler

    return {
        "logistic_regression": lambda: make_pipeline(StandardScaler(), LogisticRegression(C=1.0, max_iter=2000)),
        "gradient_boosting": lambda: GradientBoostingClassifier(
            n_estimators=300, max_depth=3, learning_rate=0.08, subsample=0.8, random_state=42
        ),
        "hist_gradient_boosting": lambda: HistGradientBoostingClassifier(
            max_iter=300, learning_rate=0.06, max_leaf_nodes=31, l2_regularization=1.0, random_state=42
        ),
        # Reported for comparison only: its output is not additive in log-odds.
        "random_forest": lambda: RandomForestClassifier(
            n_estimators=300, min_samples_leaf=2, random_state=42, n_jobs=-1
        ),
    }


MODEL_LABELS = {
    "logistic_regression": "LogisticRegression",
    "gradient_boosting": "GradientBoostingClassifier",
    "hist_gradient_boosting": "HistGradientBoostingClassifier",
    "random_forest": "RandomForestClassifier",
}


def model_margin(model, kind: str, matrix):
    import numpy as np

    if kind == "random_forest":
        probabilities = np.clip(model.predict_proba(matrix)[:, 1], 1e-4, 1 - 1e-4)
        return np.log(probabilities / (1 - probabilities))
    return np.asarray(model.decision_function(matrix), dtype=float)


def margin_base(model, kind: str, train_matrix) -> float:
    """Expected margin, used as the zero point of the URL model's contribution."""
    import numpy as np

    if kind == "logistic_regression":
        return float(model[-1].intercept_[0])
    return float(np.mean(model_margin(model, kind, train_matrix)))


# ---------------------------------------------------------------- metrics

def binary_metrics(labels, predicted) -> dict[str, float]:
    tp = sum(1 for y, p in zip(labels, predicted) if y == 1 and p)
    fp = sum(1 for y, p in zip(labels, predicted) if y == 0 and p)
    fn = sum(1 for y, p in zip(labels, predicted) if y == 1 and not p)
    tn = sum(1 for y, p in zip(labels, predicted) if y == 0 and not p)
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = (2 * precision * recall / (precision + recall)) if precision and recall else None
    return {
        "precision": _round(precision),
        "recall": _round(recall),
        "f1": _round(f1),
        "false_positive_rate": _round(fp / (fp + tn)) if fp + tn else None,
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
    }


def probability_metrics(labels, probabilities) -> dict[str, float]:
    from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score

    if len(set(labels)) < 2:
        return {}
    return {
        "roc_auc": _round(roc_auc_score(labels, probabilities)),
        "average_precision": _round(average_precision_score(labels, probabilities)),
        "brier": _round(brier_score_loss(labels, probabilities)),
        "ece": _round(expected_calibration_error(labels, probabilities)),
    }


def expected_calibration_error(labels, probabilities, bins: int = 10) -> float:
    total = len(labels)
    error = 0.0
    for index in range(bins):
        low, high = index / bins, (index + 1) / bins
        members = [(y, p) for y, p in zip(labels, probabilities) if (low <= p < high) or (index == bins - 1 and p == 1.0)]
        if members:
            accuracy = sum(y for y, _ in members) / len(members)
            confidence = sum(p for _, p in members) / len(members)
            error += len(members) / total * abs(accuracy - confidence)
    return error


def threshold_for_fpr(legit_probabilities, target: float) -> float:
    """Smallest threshold at which at most ``target`` of legitimate URLs score >= it."""
    ordered = sorted(legit_probabilities, reverse=True)
    allowed = int(math.floor(target * len(ordered)))
    if allowed >= len(ordered):
        return 0.0
    # The (allowed)-th highest legitimate score must fall below the threshold.
    return min(1.0, ordered[allowed] + 1e-6)


def verdict_metrics(labels, verdicts) -> dict[str, object]:
    return {
        "phishing_level": binary_metrics(labels, [v == "phishing" for v in verdicts]),
        "suspicious_or_worse": binary_metrics(labels, [v in ("phishing", "suspicious") for v in verdicts]),
    }


def _round(value) -> float | None:
    return None if value is None else round(float(value), 4)


# ---------------------------------------------------------------- engine scoring

def reputation_inputs(url: str) -> dict[str, object]:
    from nexus_sentinel.reputation import reputation_for

    host, _path, _netloc, _ok = split_url(url)
    return reputation_for(host)


class EngineScorer:
    """Scores URLs offline with the same code path as the live service."""

    def __init__(self, model, kind: str, params: risk_engine.FusionParameters) -> None:
        self.model = model
        self.kind = kind
        self.params = params

    def score(self, urls: Sequence[str], rules: Sequence[tuple[list, int]] | None = None) -> list[dict[str, object]]:
        import numpy as np

        if not urls:
            return []
        matrix = np.asarray([feature_row(url) for url in urls], dtype=float)
        margins = model_margin(self.model, self.kind, matrix)
        rules = rules or [rule_inputs(url) for url in urls]
        results = []
        for url, margin, (breakdown, rule_score) in zip(urls, margins, rules):
            results.append(
                risk_engine.assess(
                    breakdown, rule_score, {"margin": float(margin), "contributions": []}, self.params, reputation_inputs(url)
                )
            )
        return results

    def evaluate(self, urls, labels, rules=None) -> dict[str, object]:
        results = self.score(urls, rules)
        probabilities = [float(item["probability"]) for item in results]
        verdicts = [str(item["classification"]) for item in results]
        return {
            "samples": len(urls),
            "phishing_samples": int(sum(labels)),
            **verdict_metrics(labels, verdicts),
            **probability_metrics(labels, probabilities),
        }


def legacy_rule_metrics(labels, rules) -> dict[str, object]:
    verdicts = [risk_engine.legacy_classification(score) for _breakdown, score in rules]
    return verdict_metrics(labels, verdicts)


# ---------------------------------------------------------------- training

def train_engine(dataset_paths: Sequence[Path], progress=print) -> tuple[dict[str, object], dict[str, object]]:
    """Train, select, fuse, calibrate and test. Returns (artifact, report)."""
    import numpy as np
    from sklearn.linear_model import LogisticRegression

    from nexus_sentinel.domain_intel import URL_SHORTENERS

    rows = load_labelled(dataset_paths)
    if not rows:
        raise ValueError("No labelled URLs found (expected URLs and Labels columns).")
    # A shortened link says nothing about its destination, and every shortener
    # URL in the dataset is labelled phishing; they would teach a shortcut.
    shortener_rows = [row for row in rows if domain_of(row[0]) in URL_SHORTENERS]
    rows = [row for row in rows if domain_of(row[0]) not in URL_SHORTENERS]
    # Rows on a brand's own domains (google.com redirects, forms.office.com ...)
    # would teach the model to distrust the brand's real sign-in pages. Those
    # URLs are judged by reputation and live checks instead.
    official_rows = [row for row in rows if reputation_inputs(row[0])["official_brand"]]
    rows = [row for row in rows if not reputation_inputs(row[0])["official_brand"]]
    splits: dict[str, list[tuple[str, int]]] = {"train": [], "validation": [], "test": []}
    for url, label in rows:
        splits[split_of(url)].append((url, label))
    augmented = augment_legitimate(splits["train"]) if augmentation_enabled() else []
    splits["train"] += augmented
    progress(f"excluded {len(shortener_rows)} shortener and {len(official_rows)} official-brand-domain URLs; added {len(augmented)} augmented legitimate URLs to train")
    progress(f"rows={len(rows)} " + " ".join(f"{name}={len(items)}" for name, items in splits.items()))

    data = {}
    for name, items in splits.items():
        urls = [url for url, _ in items]
        data[name] = {
            "urls": urls,
            "labels": np.asarray([label for _, label in items], dtype=int),
            "matrix": np.asarray([feature_row(url) for url in urls], dtype=float),
            "rules": [rule_inputs(url) for url in urls],
        }
        data[name]["domains"] = {domain_of(url) for url in urls}
    overlap = (data["train"]["domains"] & data["test"]["domains"]) | (data["train"]["domains"] & data["validation"]["domains"])
    if overlap:  # explicit: asserts vanish under python -O
        raise RuntimeError(f"domain leakage between splits ({len(overlap)} domains)")

    # 3. candidates on train, selection on validation
    from sklearn.metrics import average_precision_score, roc_auc_score

    candidates = []
    fitted = {}
    for kind, factory in _candidates().items():
        model = factory()
        model.fit(data["train"]["matrix"], data["train"]["labels"])
        if hasattr(model, "n_jobs"):
            model.n_jobs = 1
        margins = model_margin(model, kind, data["validation"]["matrix"])
        candidates.append(
            {
                "kind": kind,
                "model_name": MODEL_LABELS[kind],
                "validation_average_precision": _round(average_precision_score(data["validation"]["labels"], margins)),
                "validation_roc_auc": _round(roc_auc_score(data["validation"]["labels"], margins)),
                "deployable": kind in ADDITIVE_KINDS,
            }
        )
        fitted[kind] = model
        progress(f"  {kind}: validation AP={candidates[-1]['validation_average_precision']} AUC={candidates[-1]['validation_roc_auc']}")
    best = max((c for c in candidates if c["deployable"]), key=lambda c: c["validation_average_precision"])
    kind = best["kind"]
    model = fitted[kind]
    base = margin_base(model, kind, data["train"]["matrix"])

    # 4. fusion on validation
    val_margin = model_margin(model, kind, data["validation"]["matrix"])
    val_imp = np.asarray([risk_engine.impersonation_points(b) / 10.0 for b, _ in data["validation"]["rules"]])
    fusion_x = np.column_stack([val_margin, val_imp])
    fusion = LogisticRegression(C=10.0, max_iter=1000).fit(fusion_x, data["validation"]["labels"])
    url_weight, imp_weight = (float(value) for value in fusion.coef_[0])
    intercept = float(fusion.intercept_[0])
    if imp_weight < 0.3:
        # Impersonation is rare in this dataset; never let it lower risk and
        # keep a minimum weight so a confirmed impersonation always counts.
        imp_weight = 0.3
    params = risk_engine.FusionParameters(intercept, url_weight, imp_weight, 0.5, 0.5, base)
    scorer = EngineScorer(model, kind, params)
    val_results = scorer.score(data["validation"]["urls"], data["validation"]["rules"])
    legit_probabilities = [r["probability"] for r, y in zip(val_results, data["validation"]["labels"]) if y == 0]
    thresholds = {name: round(threshold_for_fpr(legit_probabilities, target), 4) for name, target in TARGET_FPR.items()}
    params = risk_engine.FusionParameters(intercept, url_weight, imp_weight, thresholds["suspicious"], thresholds["phishing"], base)
    scorer = EngineScorer(model, kind, params)
    progress(f"  selected {kind}; fusion a={url_weight:.3f} b={imp_weight:.3f} c={intercept:.3f}; thresholds {thresholds}")

    # 5. evaluation
    validation_eval = scorer.evaluate(data["validation"]["urls"], list(data["validation"]["labels"]), data["validation"]["rules"])
    test_eval = scorer.evaluate(data["test"]["urls"], list(data["test"]["labels"]), data["test"]["rules"])
    legacy_test = legacy_rule_metrics(list(data["test"]["labels"]), data["test"]["rules"])
    comparison = []
    for candidate in candidates:
        test_margin = model_margin(fitted[candidate["kind"]], candidate["kind"], data["test"]["matrix"])
        candidate["test_average_precision"] = _round(average_precision_score(data["test"]["labels"], test_margin))
        candidate["test_roc_auc"] = _round(roc_auc_score(data["test"]["labels"], test_margin))
    comparison.append({"system": "Legacy rule score (35/70)", **legacy_test})
    comparison.append({"system": f"Fused engine ({MODEL_LABELS[kind]} + rules)", **{k: test_eval[k] for k in ("phishing_level", "suspicious_or_worse")}})

    test_robustness = robustness_checks(scorer, data["test"]["urls"], list(data["test"]["labels"]))
    global_features = global_feature_summary(model, kind, data["validation"]["matrix"])

    artifact = {"model": model, "kind": kind, "feature_names": list(FEATURE_NAMES), "engine_version": risk_engine.ENGINE_VERSION}
    report = {
        "engine_version": risk_engine.ENGINE_VERSION,
        "model_name": MODEL_LABELS[kind],
        "model_kind": kind,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "feature_names": list(FEATURE_NAMES),
        "protocol": {
            "split": "registered-domain hash buckets: 60% train / 20% validation / 20% test (no shared domains)",
            "split_seed": SPLIT_SEED,
            "augmentation": "35% of legitimate training URLs copied onto a common (sometimes numbered) subdomain, a sign-in/account path, or a path with a numeric ID or date (train split only)",
            "datasets": [path.name for path in dataset_paths],
            "real_legitimate_deep_links": "when data/training/legit_deep_links.csv exists: legitimate links cited in random Wikipedia articles, "
            "split by domain like every other row; domains in the Wikipedia evaluation set are excluded at download time",
            "model_selection": "average precision on validation",
            "fusion_and_thresholds": "fitted on validation; thresholds keep validation false-positive rate at "
            f"{int(TARGET_FPR['phishing'] * 100)}% (phishing) and {int(TARGET_FPR['suspicious'] * 100)}% (suspicious or worse)",
            "test": "untouched until the final report, scored with the runtime code path",
        },
        "excluded_shortener_urls": len(shortener_rows),
        "excluded_official_brand_urls": len(official_rows),
        "augmented_training_urls": len(augmented),
        "split_sizes": {name: {"samples": len(d["urls"]), "phishing": int(d["labels"].sum()), "domains": len(d["domains"])} for name, d in data.items()},
        "fusion": {
            "intercept": round(intercept, 4),
            "url_model_weight": round(url_weight, 4),
            "impersonation_weight": round(imp_weight, 4),
            "url_model_base": round(base, 4),
            "thresholds": thresholds,
            "target_false_positive_rate": TARGET_FPR,
            "expert_evidence": {rule: {"log_odds": weight, "group": group} for rule, (weight, group) in risk_engine.EXPERT_EVIDENCE.items()},
            "floors": risk_engine.FLOORS,
        },
        "candidate_models": candidates,
        "validation": validation_eval,
        "test": test_eval,
        "test_comparison": comparison,
        "robustness": test_robustness,
        "global_top_features": global_features,
        "dataset_audit": dataset_audit(rows),
    }
    return artifact, report


def robustness_checks(scorer: EngineScorer, urls: Sequence[str], labels: Sequence[int]) -> dict[str, object]:
    """Formatting changes an attacker controls for free must not flip verdicts."""
    phish = [url for url, y in zip(urls, labels) if y == 1]
    legit = [url for url, y in zip(urls, labels) if y == 0]
    checks = {
        "phishing_http_to_https": (phish, lambda u: "https://" + u[len("http://"):] if u.startswith("http://") else u, "phishing"),
        "phishing_add_www": (phish, _add_www, "phishing"),
        "legit_remove_www": (legit, _remove_www, "legit"),
    }
    output = {}
    for name, (items, transform, kind) in checks.items():
        changed = [(u, transform(u)) for u in items if transform(u) != u]
        if not changed:
            continue
        before = scorer.score([u for u, _ in changed])
        after = scorer.score([t for _, t in changed])
        flagged_before = [b["classification"] != "safe" for b in before]
        flagged_after = [a["classification"] != "safe" for a in after]
        if kind == "phishing":
            lost = sum(1 for b, a in zip(flagged_before, flagged_after) if b and not a)
            output[name] = {"urls_changed": len(changed), "detected_before": sum(flagged_before), "missed_after_change": lost}
        else:
            gained = sum(1 for b, a in zip(flagged_before, flagged_after) if a and not b)
            output[name] = {"urls_changed": len(changed), "flagged_before": sum(flagged_before), "newly_flagged_after_change": gained}
    return output


def _add_www(url: str) -> str:
    scheme, sep, rest = url.partition("://")
    if not sep or rest.startswith("www."):
        return url
    host = rest.split("/", 1)[0]
    if host.replace(".", "").isdigit() or host.count(".") != 1:
        return url
    return f"{scheme}://www.{rest}"


def _remove_www(url: str) -> str:
    scheme, sep, rest = url.partition("://")
    if sep and rest.startswith("www.") and rest.split("/", 1)[0].count(".") >= 2:
        return f"{scheme}://{rest[4:]}"
    return url


def dataset_audit(rows: Iterable[tuple[str, int]]) -> dict[str, object]:
    """Class-conditional rates of formatting signals (shortcut detection)."""
    rows = list(rows)
    audit = {}
    for label, name in ((0, "legitimate"), (1, "phishing")):
        urls = [url for url, y in rows if y == label]
        total = max(len(urls), 1)
        audit[name] = {
            "https": round(sum(u.startswith("https://") for u in urls) / total, 3),
            "www": round(sum("://www." in u for u in urls) / total, 3),
            "query_string": round(sum("?" in u for u in urls) / total, 3),
        }
    audit["note"] = "Scheme, www and the query string are excluded from the learned URL model because they separate the classes in this dataset far more than in real traffic."
    return audit


def global_feature_summary(model, kind: str, matrix) -> list[dict[str, object]]:
    import numpy as np

    if kind == "logistic_regression":
        scaler, linear = model[0], model[-1]
        strengths = np.abs(linear.coef_[0])
    else:
        strengths = getattr(model, "feature_importances_", None)
        if strengths is None:
            try:
                from sklearn.inspection import permutation_importance  # noqa: F401
            except Exception:
                return []
            explanation = explain_matrix(model, kind, matrix[:400])
            strengths = np.mean(np.abs(explanation), axis=0) if explanation is not None else None
        if strengths is None:
            return []
    top = max(float(value) for value in strengths) or 1.0
    ranked = sorted(enumerate(strengths), key=lambda item: -float(item[1]))[:8]
    return [
        {
            "feature": FEATURES[index].name,
            "label": FEATURES[index].label,
            "description": FEATURES[index].description,
            "strength": round(float(value), 4),
            "strength_pct": round(float(value) / top * 100, 1),
        }
        for index, value in ranked
    ]


def explain_matrix(model, kind: str, matrix):
    """Per-feature contributions in margin (log-odds) units, or None."""
    import numpy as np

    if kind == "logistic_regression":
        scaler, linear = model[0], model[-1]
        return (matrix - scaler.mean_) / scaler.scale_ * linear.coef_[0]
    try:
        import shap

        values = shap.TreeExplainer(model).shap_values(matrix)
    except Exception:
        return None
    values = np.asarray(values[-1] if isinstance(values, list) else values, dtype=float)
    return values[:, :, -1] if values.ndim == 3 else values
