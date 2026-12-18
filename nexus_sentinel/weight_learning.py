"""Learn the fused engine's expert weights from analyst reviews.

The fixed weights in ``risk_engine.EXPERT_EVIDENCE`` are expert choices: the
training dataset has no page, redirect or infrastructure evidence, so they
could not be learned from it. Analyst reviews of saved scans can supply that
evidence, and this module uses them.

Method (kept deliberately conservative):

* Examples are saved scans scored by the fused engine that an analyst labelled,
  either directly (URL review) or through a whole-website review. Only the
  newest scan per URL is used.
* Everything except the expert clues is held fixed as an offset (URL model,
  impersonation, reputation, relationships), so only the expert weights move.
* The fit is a logistic regression with a Gaussian prior centred on the current
  expert weights (``PRIOR_STRENGTH``). With few reviews the weights stay close
  to the expert values; they move only as consistent evidence accumulates.
  Weights stay non-negative: every expert clue is defined as a risk signal.
* A clue is only updated when at least ``MIN_RULE_EXAMPLES`` labelled scans
  show it; the rest keep the expert value.
* Adoption: cross-validation grouped by registered domain compares log-loss
  with the expert weights and with the learned ones. Learned weights are used
  only if they are better on held-out websites.

Reviews are a biased sample (people review what looks wrong), so the result is
reported as "learned from N reviews", never as an accuracy figure.
"""
from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from nexus_sentinel import risk_engine

WEIGHTS_PATH = Path(__file__).resolve().parent.parent / "data" / "models" / "expert_weights.json"
PRIOR_STRENGTH = 4.0        # precision of the prior around each expert weight
MIN_EXAMPLES = 30           # labelled scans needed before learning at all
MIN_PER_CLASS = 10          # of each label
MIN_RULE_EXAMPLES = 5       # labelled scans that must show a clue before it moves
MAX_SCANS_PER_DOMAIN = 20   # whole-website reviews: newest scans per domain
FOLDS = 5


class NotEnoughReviews(ValueError):
    pass


@dataclass
class Example:
    url: str
    domain: str
    label: int                 # 1 = phishing
    offset: float              # log-odds from everything except expert clues
    rules: tuple[str, ...]     # expert clues present in the scan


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
        domain = (record.get("extracted_features") or {}).get("registered_domain") or url
        examples.append(Example(url, str(domain), label, float(engine["log_odds"]) - expert_total, rules))
    return examples


def _loss(examples: list[Example], weights: dict[str, float]) -> float:
    total = 0.0
    for example in examples:
        z = example.offset + sum(weights[rule] for rule in example.rules)
        p = min(max(risk_engine.sigmoid(z), 1e-9), 1 - 1e-9)
        total -= example.label * math.log(p) + (1 - example.label) * math.log(1 - p)
    return total / max(len(examples), 1)


def fit(examples: list[Example], prior: dict[str, float], strength: float = PRIOR_STRENGTH, steps: int = 400) -> dict[str, float]:
    """MAP estimate with a Gaussian prior at ``prior``; weights kept >= 0."""
    counts: dict[str, int] = {}
    for example in examples:
        for rule in example.rules:
            counts[rule] = counts.get(rule, 0) + 1
    free = [rule for rule, count in counts.items() if count >= MIN_RULE_EXAMPLES]
    weights = dict(prior)
    if not free:
        return weights
    n = len(examples)
    for _ in range(steps):  # coordinate-wise Newton steps (small, convex problem)
        change = 0.0
        for rule in free:
            grad = strength * (weights[rule] - prior[rule]) / n
            hess = strength / n
            for example in examples:
                if rule not in example.rules:
                    continue
                p = risk_engine.sigmoid(example.offset + sum(weights[r] for r in example.rules))
                grad += (p - example.label) / n
                hess += p * (1 - p) / n
            new = max(0.0, weights[rule] - grad / hess)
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
        expert_losses.append(_loss(test, prior) * len(test))
        learned_losses.append(_loss(test, learned) * len(test))
    total = sum(1 for e in examples)
    return {
        "expert_log_loss": round(sum(expert_losses) / total, 4),
        "learned_log_loss": round(sum(learned_losses) / total, 4),
    }


def learn(store, path: Path = WEIGHTS_PATH, force: bool = False) -> dict[str, object]:
    """Fit, validate and (if better on held-out websites) save learned weights."""
    examples = collect_examples(store)
    phishing = sum(e.label for e in examples)
    legitimate = len(examples) - phishing
    if not force and (len(examples) < MIN_EXAMPLES or min(phishing, legitimate) < MIN_PER_CLASS):
        raise NotEnoughReviews(
            f"Need at least {MIN_EXAMPLES} reviewed scans with {MIN_PER_CLASS} of each answer; "
            f"have {len(examples)} ({phishing} phishing, {legitimate} safe)."
        )
    prior = {rule: weight for rule, (weight, _group) in risk_engine.EXPERT_EVIDENCE.items()}
    learned = fit(examples, prior)
    validation = cross_validate(examples, prior)
    adopted = validation["learned_log_loss"] < validation["expert_log_loss"]
    seen = {rule: sum(1 for e in examples if rule in e.rules) for rule in prior}
    result = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "engine_version": risk_engine.ENGINE_VERSION,
        "examples": len(examples),
        "phishing": phishing,
        "legitimate": legitimate,
        "prior_strength": PRIOR_STRENGTH,
        "min_rule_examples": MIN_RULE_EXAMPLES,
        "validation": validation,
        "adopted": adopted,
        "weights": {rule: round(value, 4) for rule, value in learned.items()},
        "changes": {
            rule: {"expert": prior[rule], "learned": round(learned[rule], 4), "reviewed_scans": seen[rule]}
            for rule in prior
            if abs(learned[rule] - prior[rule]) >= 0.01
        },
        "note": "Learned from analyst reviews, which are not a random sample; used only when better than the expert weights on held-out websites.",
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    _CACHE.clear()
    return result


_CACHE: dict[str, object] = {}


def active_weights(path: Path = WEIGHTS_PATH) -> dict[str, float] | None:
    """Adopted learned weights for the current engine version, or None."""
    try:
        mtime = path.stat().st_mtime_ns
    except FileNotFoundError:
        return None
    if _CACHE.get("key") != (str(path), mtime):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        ok = data.get("adopted") and data.get("engine_version") == risk_engine.ENGINE_VERSION
        weights = {
            rule: float(value)
            for rule, value in (data.get("weights") or {}).items()
            if rule in risk_engine.EXPERT_EVIDENCE and isinstance(value, (int, float)) and value >= 0
        } if ok else None
        _CACHE.update(key=(str(path), mtime), weights=weights or None, summary=data if ok else None)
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
