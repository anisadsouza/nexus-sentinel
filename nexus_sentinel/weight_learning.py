"""Learn the fused engine's expert weights from analyst reviews.

The fixed weights in ``risk_engine.EXPERT_EVIDENCE`` are expert choices: the
training dataset has no page, redirect or infrastructure evidence, so they
could not be learned from it. Analyst reviews of saved scans can supply that
evidence, and this module uses them.

Method (kept deliberately conservative):

* Examples are saved scans scored by the fused engine that an analyst labelled,
  either directly (URL review) or through a whole-website review. Only the
  newest scan per URL is used, and only one active review per URL or website
  exists (a new review supersedes the old one; retracted reviews are ignored).
  A URL review wins over a website review for that URL.
* Each website counts once: its scans share a total weight of 1, so one
  website review (up to 20 scans) or many reviews on one site cannot outweigh
  other websites. All minimum counts below are counted in websites.
* Everything except the expert clues is held fixed as an offset (URL model,
  impersonation, reputation), so only the expert weights move. Relationship
  evidence is removed from the offset: it is derived from other analyst
  labels and would leak review answers into the inputs.
* The fit is a logistic regression with a Gaussian prior centred on the current
  expert weights (``PRIOR_STRENGTH``). With few reviews the weights stay close
  to the expert values; they move only as consistent evidence accumulates.
  Every weight is bounded to the expert value plus or minus ``MAX_SHIFT``
  log-odds (and never below 0, since every expert clue is a risk signal), so a
  small or biased set of reviews cannot produce extreme values.
* A clue is only updated when at least ``MIN_RULE_EXAMPLES`` reviewed websites
  show it; the rest keep the expert value.
* Adoption: 5-fold cross-validation grouped by registered domain (a website is
  never in both the fitting and the held-out part) compares log-loss with the
  expert weights and with the learned ones. Learned weights are used only if
  they are better on held-out websites.
* Fallback: the fixed expert weights are used whenever the weights file is
  missing, unreadable, not adopted, made for another engine or URL model, or
  ``NEXUS_SENTINEL_LEARNED_WEIGHTS=0`` is set. ``--reset`` switches them off.

Reviews are a biased sample (people review what looks wrong), so the result is
reported as "learned from N reviews", never as an accuracy figure.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from nexus_sentinel import risk_engine

WEIGHTS_PATH = Path(__file__).resolve().parent.parent / "data" / "models" / "expert_weights.json"
PRIOR_STRENGTH = 4.0        # precision of the prior around each expert weight
MIN_EXAMPLES = 30           # labelled scans needed before learning at all
MIN_PER_CLASS = 10          # of each label
MIN_RULE_EXAMPLES = 8       # reviewed websites that must show a clue before it moves
MAX_SHIFT = 1.5             # largest change from the expert weight, in log-odds (odds x4.5)
MAX_SCANS_PER_DOMAIN = 20   # whole-website reviews: newest scans per domain
FOLDS = 5


class NotEnoughReviews(ValueError):
    pass


@dataclass
class Example:
    url: str
    domain: str
    label: int                 # 1 = phishing
    offset: float              # log-odds from everything except expert clues and relationships
    rules: tuple[str, ...]     # expert clues present in the scan
    weight: float = 1.0        # 1 / scans from the same website, so each website counts once


def bounds(rule: str) -> tuple[float, float]:
    expert = risk_engine.EXPERT_EVIDENCE[rule][0]
    return max(0.0, expert - MAX_SHIFT), expert + MAX_SHIFT


def _clamp(rule: str, value: float) -> float:
    low, high = bounds(rule)
    return min(max(value, low), high)


def _expert_rules(engine: dict[str, object]) -> tuple[tuple[str, ...], float]:
    rules: list[str] = []
    total = 0.0
    for component in engine.get("components") or []:
        if not isinstance(component, dict) or component.get("kind") not in ("expert", "learned_from_reviews"):
            continue
        for item in component.get("items") or []:
            rule = str(item.get("rule"))
            if rule in risk_engine.EXPERT_EVIDENCE:
                rules.append(rule)
                total += float(item.get("log_odds") or 0.0)
    return tuple(sorted(set(rules))), total


def collect_examples(store) -> list[Example]:
    """Labelled scans from active analyst reviews (URL reviews win over website reviews)."""
    labels: dict[str, tuple[int, str]] = {}  # url -> (label, domain)
    domain_labels: dict[str, int] = {}
    for row in store.query("SELECT url, domain, scope, label FROM feedback WHERE active = 1 ORDER BY id"):
        value = 1 if row["label"] == "phishing" else 0
        if row["scope"] == "domain":
            domain_labels[row["domain"]] = value
        else:
            labels[row["url"]] = (value, row["domain"])

    rows: dict[str, tuple[int, dict]] = {}
    for url, (label, _domain) in labels.items():
        row = store.query_one("SELECT record_json FROM scans WHERE url = ? ORDER BY id DESC LIMIT 1", (url,))
        if row:
            rows[url] = (label, json.loads(row["record_json"]))
    for domain, label in domain_labels.items():
        for row in store.query(
            "SELECT url, record_json FROM scans WHERE registered_domain = ? ORDER BY id DESC LIMIT ?",
            (domain, MAX_SCANS_PER_DOMAIN),
        ):
            if row["url"] not in rows and row["url"] not in labels:
                rows[row["url"]] = (label, json.loads(row["record_json"]))

    examples = []
    for url, (label, record) in rows.items():
        engine = record.get("risk_engine") or {}
        if engine.get("engine") != "fused" or engine.get("log_odds") is None:
            continue
        rules, expert_total = _expert_rules(engine)
        relationships = sum(
            float(component.get("log_odds") or 0.0)
            for component in engine.get("components") or []
            if isinstance(component, dict) and component.get("group") == "relationships"
        )
        domain = (record.get("extracted_features") or {}).get("registered_domain") or url
        offset = float(engine["log_odds"]) - expert_total - relationships
        if not math.isfinite(offset):
            continue
        examples.append(Example(url, str(domain), label, offset, rules))
    per_domain: dict[str, int] = {}
    for example in examples:
        per_domain[example.domain] = per_domain.get(example.domain, 0) + 1
    for example in examples:
        example.weight = 1.0 / per_domain[example.domain]
    return examples


def _website_counts(examples: list[Example]) -> dict[str, object]:
    domains: dict[str, set[int]] = {}
    rule_sites: dict[str, set[str]] = {}
    for example in examples:
        domains.setdefault(example.domain, set()).add(example.label)
        for rule in example.rules:
            rule_sites.setdefault(rule, set()).add(example.domain)
    # A website whose scans got different answers (URL vs website review) counts for both.
    return {
        "websites": len(domains),
        "phishing": sum(1 for labels in domains.values() if 1 in labels),
        "legitimate": sum(1 for labels in domains.values() if 0 in labels),
        "rule_sites": {rule: len(sites) for rule, sites in rule_sites.items()},
    }


def _loss(examples: list[Example], weights: dict[str, float]) -> float:
    total = 0.0
    for example in examples:
        z = example.offset + sum(weights[rule] for rule in example.rules)
        p = min(max(risk_engine.sigmoid(z), 1e-9), 1 - 1e-9)
        total -= example.weight * (example.label * math.log(p) + (1 - example.label) * math.log(1 - p))
    return total / max(sum(example.weight for example in examples), 1e-9)


def fit(examples: list[Example], prior: dict[str, float], strength: float = PRIOR_STRENGTH, steps: int = 400) -> dict[str, float]:
    """MAP estimate with a Gaussian prior at ``prior``; each weight kept within ``bounds``."""
    sites = _website_counts(examples)["rule_sites"]
    free = [rule for rule, count in sites.items() if count >= MIN_RULE_EXAMPLES and rule in prior]  # type: ignore[union-attr]
    weights = dict(prior)
    if not free:
        return weights
    n = sum(example.weight for example in examples)
    for _ in range(steps):  # coordinate-wise Newton steps (small, convex problem)
        change = 0.0
        for rule in free:
            grad = strength * (weights[rule] - prior[rule]) / n
            hess = strength / n
            for example in examples:
                if rule not in example.rules:
                    continue
                p = risk_engine.sigmoid(example.offset + sum(weights[r] for r in example.rules))
                grad += example.weight * (p - example.label) / n
                hess += example.weight * p * (1 - p) / n
            new = _clamp(rule, weights[rule] - grad / hess)
            change = max(change, abs(new - weights[rule]))
            weights[rule] = new
        if change < 1e-6:
            break
    return weights


def _fold(domain: str) -> int:
    return int(hashlib.sha256(domain.encode()).hexdigest(), 16) % FOLDS


def cross_validate(examples: list[Example], prior: dict[str, float]) -> dict[str, float]:
    expert_losses, learned_losses = [], []
    for fold in range(FOLDS):
        train = [e for e in examples if _fold(e.domain) != fold]
        test = [e for e in examples if _fold(e.domain) == fold]
        if not test or not train:
            continue
        learned = fit(train, prior)
        if {e.domain for e in train} & {e.domain for e in test}:  # explicit: asserts vanish under python -O
            raise RuntimeError("website in both fit and held-out part")
        size = sum(e.weight for e in test)
        expert_losses.append(_loss(test, prior) * size)
        learned_losses.append(_loss(test, learned) * size)
    total = sum(e.weight for e in examples)
    return {
        "expert_log_loss": round(sum(expert_losses) / total, 4),
        "learned_log_loss": round(sum(learned_losses) / total, 4),
    }


def learn(store, path: Path = WEIGHTS_PATH, force: bool = False, model_id: str | None = None) -> dict[str, object]:
    """Fit, validate and (if better on held-out websites) save learned weights.

    ``model_id`` identifies the URL model the offsets came from; the weights are
    ignored after the model is retrained (see ``active_weights``)."""
    examples = collect_examples(store)
    counts = _website_counts(examples)
    websites, phishing, legitimate = counts["websites"], counts["phishing"], counts["legitimate"]
    if not force and (websites < MIN_EXAMPLES or min(phishing, legitimate) < MIN_PER_CLASS):
        raise NotEnoughReviews(
            f"Need reviewed scans from at least {MIN_EXAMPLES} websites, with {MIN_PER_CLASS} of each answer; "
            f"have {websites} websites ({phishing} phishing, {legitimate} safe)."
        )
    prior = {rule: weight for rule, (weight, _group) in risk_engine.EXPERT_EVIDENCE.items()}
    learned = fit(examples, prior)
    validation = cross_validate(examples, prior)
    adopted = validation["learned_log_loss"] < validation["expert_log_loss"]
    seen = {rule: counts["rule_sites"].get(rule, 0) for rule in prior}  # type: ignore[union-attr]
    result = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "engine_version": risk_engine.ENGINE_VERSION,
        "model_id": model_id,
        "examples": len(examples),
        "websites": websites,
        "phishing": phishing,
        "legitimate": legitimate,
        "prior_strength": PRIOR_STRENGTH,
        "min_rule_websites": MIN_RULE_EXAMPLES,
        "max_shift": MAX_SHIFT,
        "validation": validation,
        "adopted": adopted,
        "weights": {rule: round(value, 4) for rule, value in learned.items()},
        "changes": {
            rule: {"expert": prior[rule], "learned": round(learned[rule], 4), "reviewed_websites": seen[rule]}
            for rule in prior
            if abs(learned[rule] - prior[rule]) >= 0.01
        },
        "note": "Learned from analyst reviews, which are not a random sample; used only when better than the expert weights on held-out websites.",
    }
    _write_atomic(path, result)
    return result


def _write_atomic(path: Path, data: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(temporary, path)  # readers never see a half-written file
    _CACHE.clear()


def reset(path: Path = WEIGHTS_PATH) -> bool:
    """Switch learned weights off (the file is kept, marked not adopted)."""
    if not path.exists():
        return False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    data.update(adopted=False, reset_at=datetime.now(timezone.utc).isoformat())
    _write_atomic(path, data)
    return True


_CACHE: dict[str, object] = {}


def active_weights(path: Path = WEIGHTS_PATH, model_id: str | None = None) -> dict[str, float] | None:
    """Adopted learned weights for the current engine and URL model, or None
    (None means: use the fixed expert weights)."""
    if os.environ.get("NEXUS_SENTINEL_LEARNED_WEIGHTS", "1").strip() == "0":
        return None
    try:
        mtime = path.stat().st_mtime_ns
    except OSError:
        return None
    if _CACHE.get("key") != (str(path), mtime):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                data = {}
        except (OSError, ValueError):
            data = {}
        ok = data.get("adopted") is True and data.get("engine_version") == risk_engine.ENGINE_VERSION
        weights = {}
        if ok and isinstance(data.get("weights"), dict):
            for rule, value in data["weights"].items():
                if rule in risk_engine.EXPERT_EVIDENCE and isinstance(value, (int, float)) and math.isfinite(value):
                    weights[rule] = _clamp(rule, float(value))  # re-check bounds even if the file was edited
        _CACHE.update(key=(str(path), mtime), weights=weights or None, summary=data if ok else None,
                      model_id=data.get("model_id"))
    if model_id is not None and _CACHE.get("model_id") not in (None, model_id):
        return None  # learned against an older URL model: its offsets no longer apply
    return _CACHE.get("weights")  # type: ignore[return-value]


def status(path: Path = WEIGHTS_PATH) -> dict[str, object]:
    active_weights(path)
    summary = _CACHE.get("summary")
    if not summary:
        return {"active": False}
    return {
        "active": True,
        "examples": summary.get("examples"),
        "created_at": summary.get("created_at"),
        "validation": summary.get("validation"),
        "changes": summary.get("changes"),
    }
