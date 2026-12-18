"""Explainable fused risk engine.

The final score adds evidence on the log-odds scale, so every part of the
score can be shown on its own:

    log-odds = intercept
             + a * (URL model margin)            learned  (train split)
             + b * (brand impersonation points)  learned  (validation split)
             + sum(expert weights of live and link-format evidence)

* The URL model only sees the hostname and path (see ``risk_model``).
* ``a``, ``b`` and the intercept are fitted on the validation split, and the
  thresholds are chosen there too. The test split is only used for the report.
* Page content, redirects, infrastructure, the scheme and the query string
  are not in the training data (or are biased there), so they use fixed,
  documented expert weights. They are not learned.
* A few findings are strong enough to set a minimum verdict ("floors").

The display score keeps the dashboard's bands: 35 = suspicious and
70 = phishing always match the calibrated thresholds.

If the trained engine is not available (no scikit-learn or no dataset), the
engine falls back to the legacy rule score and its 35/70 thresholds.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math

ENGINE_VERSION = "fused-1"

# Expert evidence: rule label -> (log-odds weight, group). Chosen by hand and
# kept small for signals that are also common on legitimate sites.
EXPERT_EVIDENCE: dict[str, tuple[float, str]] = {
    # link format (biased in the training data, so not learned)
    "no_https": (0.35, "link_format"),
    "many_query_parameters": (0.25, "link_format"),
    "at_symbol": (0.4, "link_format"),
    "url_shortener": (1.0, "link_format"),
    # page content
    "login_form": (0.25, "content"),
    "password_field": (0.35, "content"),
    "urgency_language": (0.6, "content"),
    "external_scripts": (0.05, "content"),
    "form_action_external": (1.0, "content"),
    "brand_impersonation": (0.8, "content"),
    "iframe_detected": (0.15, "content"),
    "meta_refresh": (0.4, "content"),
    "many_hidden_inputs": (0.15, "content"),
    "script_exfiltration": (3.0, "content"),
    "script_keylogger": (2.0, "content"),
    "script_credential_harvest": (2.0, "content"),
    "script_obfuscation": (0.5, "content"),
    "anti_analysis": (0.3, "content"),
    "form_to_email": (1.2, "content"),
    "sensitive_data_form": (0.6, "content"),
    # redirects
    "cross_domain_redirect": (0.5, "redirect"),
    "suspicious_redirect_chain": (0.8, "redirect"),
    "downgrade_to_http": (0.6, "redirect"),
    # infrastructure
    "very_new_domain": (1.5, "infrastructure"),
    "new_domain": (0.5, "infrastructure"),
    "invalid_certificate": (0.8, "infrastructure"),
}

# Findings that set a minimum verdict regardless of the rest of the score.
FLOORS: dict[str, str] = {
    "impersonation_homoglyph": "phishing",
    "impersonation_lookalike_characters": "phishing",
    "impersonation_typosquatting": "suspicious",
    "obfuscated_ip_host": "suspicious",
    "script_exfiltration": "phishing",
    "script_credential_harvest": "suspicious",
    "script_keylogger": "suspicious",
}

# Reputation (negative evidence). Never applied to user-content platforms.
REPUTATION_WEIGHTS = {
    "official_brand_domain": -4.0,
    "popular_top_1k": -3.0,
    "popular_top_10k": -2.5,
    "popular_top_100k": -2.0,
}

GROUP_LABELS = {
    "url_model": "URL pattern model",
    "impersonation": "Brand impersonation",
    "link_format": "Link format",
    "content": "Page content",
    "redirect": "Redirects",
    "infrastructure": "Infrastructure",
    "reputation": "Domain reputation",
    "relationships": "Links to known phishing",
    "threat_intel": "Threat-intelligence feeds",
}

# Evidence added after the first verdict (batch 5).
RELATIONSHIP_EVIDENCE = {
    "linked_to_confirmed_phishing": 2.5,  # analyst-confirmed phishing domain
    "linked_to_phishing": 1.5,  # domain the engine classified as phishing
}
RELATIONSHIP_FLOOR = "suspicious"  # a strong link to confirmed phishing is never "safe"
ANALYST_LABELS = {"phishing": "phishing", "legitimate": "safe"}
_VERDICT_ORDER = {"safe": 0, "suspicious": 1, "phishing": 2}


@dataclass(frozen=True)
class FusionParameters:
    intercept: float
    url_model_weight: float
    impersonation_weight: float
    suspicious_threshold: float
    phishing_threshold: float
    url_model_base: float  # expected margin of the URL model (SHAP base value)
    # Expert weights learned from analyst reviews (weight_learning.py); None = fixed values.
    expert_weights: "dict[str, float] | None" = field(default=None, hash=False, compare=False)

    @classmethod
    def from_report(cls, report: dict[str, object]) -> "FusionParameters | None":
        fusion = report.get("fusion") if isinstance(report, dict) else None
        if not isinstance(fusion, dict):
            return None
        try:
            return cls(
                intercept=float(fusion["intercept"]),
                url_model_weight=float(fusion["url_model_weight"]),
                impersonation_weight=float(fusion["impersonation_weight"]),
                suspicious_threshold=float(fusion["thresholds"]["suspicious"]),
                phishing_threshold=float(fusion["thresholds"]["phishing"]),
                url_model_base=float(fusion.get("url_model_base", 0.0)),
            )
        except (KeyError, TypeError, ValueError):
            return None


def sigmoid(value: float) -> float:
    if value >= 0:
        return 1.0 / (1.0 + math.exp(-value))
    exp = math.exp(value)
    return exp / (1.0 + exp)


def impersonation_points(breakdown) -> float:
    return float(sum(int(item.get("points", 0)) for item in breakdown if item.get("category") == "impersonation"))


def fused_log_odds(params: FusionParameters, url_margin: float, imp_points: float, expert_total: float = 0.0) -> float:
    return params.intercept + params.url_model_weight * url_margin + params.impersonation_weight * imp_points / 10.0 + expert_total


def display_score(probability: float, suspicious: float, phishing: float) -> int:
    """Monotone map of probability to 0-100 so that the suspicious threshold
    lands on 35 and the phishing threshold on 70 (the dashboard's bands)."""
    probability = min(max(probability, 0.0), 1.0)
    if probability < suspicious:
        value = 35.0 * probability / suspicious if suspicious > 0 else 0.0
    elif probability < phishing:
        value = 35.0 + 35.0 * (probability - suspicious) / max(phishing - suspicious, 1e-9)
    else:
        value = 70.0 + 30.0 * (probability - phishing) / max(1.0 - phishing, 1e-9)
    value = int(math.floor(value))
    # Keep bands exact after rounding.
    if probability >= phishing:
        return max(70, min(value, 100))
    if probability >= suspicious:
        return max(35, min(value, 69))
    return min(value, 34)


# No automated check is ever certain, so the displayed score never claims
# 0% or 100%. Verdict bands (35 / 70) are unaffected.
SCORE_MIN, SCORE_MAX = 1, 99


def shown_score(score: int) -> int:
    return min(max(int(score), SCORE_MIN), SCORE_MAX)


def legacy_classification(score: int) -> str:
    if score >= 70:
        return "phishing"
    if score >= 35:
        return "suspicious"
    return "safe"


def assess(
    breakdown,
    rule_score: int,
    url_model: dict[str, object] | None,
    params: FusionParameters | None,
    reputation: dict[str, object] | None = None,
) -> dict[str, object]:
    """Combine rule breakdown and URL model output into the final verdict.

    ``url_model`` is ``{"margin": float, "contributions": [{"feature", "label",
    "value", "contribution"}...]}`` where contributions are in margin units.
    """
    breakdown = list(breakdown)
    floors = _floors(breakdown)
    if params is None or not url_model or url_model.get("margin") is None:
        classification = _apply_floor(legacy_classification(rule_score), floors)
        score = rule_score
        if classification != legacy_classification(rule_score):
            score = max(score, 35 if classification == "suspicious" else 70)
        return {
            "engine": "rules_only",
            "engine_version": ENGINE_VERSION,
            "probability": None,
            "risk_score": shown_score(score),
            "classification": classification,
            "rule_score": rule_score,
            "components": [_rules_only_component(breakdown)],
            "floors_applied": [floor for floor in floors if _VERDICT_ORDER[floor["minimum"]] > _VERDICT_ORDER[legacy_classification(rule_score)]],
            "floors": floors,
            "thresholds": {"suspicious": 35, "phishing": 70, "scale": "rule points"},
            "notes": "The trained URL model is not available, so the verdict uses the rule score only.",
        }

    margin = float(url_model["margin"])
    imp_points = impersonation_points(breakdown)
    components: list[dict[str, object]] = []

    url_contribution = params.url_model_weight * (margin - params.url_model_base)
    contributions = sorted(
        (
            {
                "feature": item.get("feature"),
                "label": item.get("label"),
                "value": item.get("value"),
                "log_odds": round(params.url_model_weight * float(item.get("contribution", 0.0)), 3),
            }
            for item in url_model.get("contributions", [])
        ),
        key=lambda item: -abs(item["log_odds"]),
    )
    components.append(
        {
            "group": "url_model",
            "label": GROUP_LABELS["url_model"],
            "kind": "learned",
            "log_odds": round(url_contribution, 3),
            "items": [item for item in contributions if abs(item["log_odds"]) >= 0.05][:6],
        }
    )
    imp_items = [
        {"rule": item["rule"], "label": item.get("title") or item["rule"], "reason": item.get("reason"), "log_odds": round(params.impersonation_weight * int(item.get("points", 0)) / 10.0, 3)}
        for item in breakdown
        if item.get("category") == "impersonation"
    ]
    components.append(
        {
            "group": "impersonation",
            "label": GROUP_LABELS["impersonation"],
            "kind": "learned",
            "log_odds": round(params.impersonation_weight * imp_points / 10.0, 3),
            "items": imp_items,
        }
    )

    expert_total = 0.0
    grouped: dict[str, list[dict[str, object]]] = {}
    for item in breakdown:
        rule = str(item.get("rule"))
        if rule not in EXPERT_EVIDENCE:
            continue
        weight, group = EXPERT_EVIDENCE[rule]
        expert_weight = weight
        if params.expert_weights and rule in params.expert_weights:
            weight = params.expert_weights[rule]
        expert_total += weight
        entry = {"rule": rule, "label": item.get("title") or rule, "reason": item.get("reason"), "log_odds": weight}
        if abs(weight - expert_weight) >= 0.01:
            entry["expert_log_odds"] = expert_weight  # shows the adjustment made by reviews
        grouped.setdefault(group, []).append(entry)
    reputation_items = reputation_evidence(reputation)
    if reputation_items:
        grouped["reputation"] = reputation_items
        expert_total += sum(float(item["log_odds"]) for item in reputation_items)
    for group in ("link_format", "content", "redirect", "infrastructure", "reputation"):
        if group in grouped:
            components.append(
                {
                    "group": group,
                    "label": GROUP_LABELS[group],
                    "kind": "learned_from_reviews" if any("expert_log_odds" in item for item in grouped[group]) else "expert",
                    "log_odds": round(sum(float(item["log_odds"]) for item in grouped[group]), 3),
                    "items": grouped[group],
                }
            )

    log_odds = fused_log_odds(params, margin, imp_points, expert_total)
    probability = sigmoid(log_odds)
    classification = _classify(probability, params)
    floored = _apply_floor(classification, floors)
    score = display_score(probability, params.suspicious_threshold, params.phishing_threshold)
    if floored != classification:
        score = max(score, 35 if floored == "suspicious" else 70)
    baseline = params.intercept + params.url_model_weight * params.url_model_base
    return {
        "engine": "fused",
        "engine_version": ENGINE_VERSION,
        "probability": round(probability, 4),
        "risk_score": shown_score(score),
        "classification": floored,
        "rule_score": rule_score,
        "baseline_log_odds": round(baseline, 3),
        "log_odds": round(log_odds, 3),
        "components": components,
        "floors_applied": [floor for floor in floors if _VERDICT_ORDER[floor["minimum"]] > _VERDICT_ORDER[classification]],
        "floors": floors,
        "thresholds": {
            "suspicious": round(params.suspicious_threshold, 4),
            "phishing": round(params.phishing_threshold, 4),
            "scale": "probability",
        },
        "notes": (
            "Score = learned URL model + learned brand-impersonation weight + fixed expert weights for "
            "page, redirect, infrastructure and link-format evidence, added on the log-odds scale. "
            "Probabilities are calibrated on a balanced dataset, so they describe relative risk, not real-world prevalence."
        ),
    }


def reputation_evidence(reputation: dict[str, object] | None) -> list[dict[str, object]]:
    if not reputation:
        return []
    if reputation.get("official_brand"):
        return [{
            "rule": "official_brand_domain",
            "label": "Official brand domain",
            "reason": f"{reputation.get('registered_domain')} is an official {reputation['official_brand']} domain",
            "log_odds": REPUTATION_WEIGHTS["official_brand_domain"],
        }]
    rank = reputation.get("popular_rank")
    if isinstance(rank, int):
        key = "popular_top_1k" if rank <= 1000 else "popular_top_10k" if rank <= 10000 else "popular_top_100k"
        return [{
            "rule": key,
            "label": "Widely used domain",
            "reason": f"{reputation.get('registered_domain')} is among the most visited sites (rank {rank:,})",
            "log_odds": REPUTATION_WEIGHTS[key],
        }]
    return []


def _classify(probability: float, params: FusionParameters) -> str:
    if probability >= params.phishing_threshold:
        return "phishing"
    if probability >= params.suspicious_threshold:
        return "suspicious"
    return "safe"


def _floors(breakdown) -> list[dict[str, str]]:
    floors = []
    seen = set()
    for item in breakdown:
        rule = str(item.get("rule"))
        if rule in FLOORS and rule not in seen:
            seen.add(rule)
            floors.append({"rule": rule, "minimum": FLOORS[rule], "reason": str(item.get("reason") or rule)})
    return floors


def _apply_floor(classification: str, floors: list[dict[str, str]]) -> str:
    for floor in floors:
        if _VERDICT_ORDER[floor["minimum"]] > _VERDICT_ORDER[classification]:
            classification = floor["minimum"]
    return classification


def _rules_only_component(breakdown) -> dict[str, object]:
    return {
        "group": "rules",
        "label": "Rule score",
        "kind": "rules",
        "points": sum(int(item.get("points", 0)) for item in breakdown),
        "items": [
            {"rule": item.get("rule"), "label": item.get("title") or item.get("rule"), "reason": item.get("reason"), "points": item.get("points")}
            for item in breakdown
        ],
    }


def add_evidence(result: dict[str, object], group: str, items: list[dict[str, object]], floor: str | None = None) -> dict[str, object]:
    """Return a copy of an assessment with extra fixed-weight evidence added.

    Used for evidence that only exists after the first verdict, such as a
    strong infrastructure link to a known phishing domain.
    """
    if not items:
        return result
    updated = dict(result)
    components = [dict(component) for component in result.get("components", [])]
    total = round(sum(float(item["log_odds"]) for item in items), 3)
    components.append({"group": group, "label": GROUP_LABELS.get(group, group), "kind": "expert", "log_odds": total, "items": items})
    updated["components"] = components
    floors = list(result.get("floors") or [])
    if floor:
        floors.append({"rule": items[0]["rule"], "minimum": floor, "reason": str(items[0].get("reason") or "")})
    updated["floors"] = floors
    if result.get("engine") == "fused" and result.get("log_odds") is not None:
        thresholds = result.get("thresholds") or {}
        suspicious, phishing = float(thresholds["suspicious"]), float(thresholds["phishing"])
        log_odds = float(result["log_odds"]) + total
        probability = sigmoid(log_odds)
        base = "phishing" if probability >= phishing else "suspicious" if probability >= suspicious else "safe"
        score = display_score(probability, suspicious, phishing)
        updated.update({"log_odds": round(log_odds, 3), "probability": round(probability, 4)})
    else:
        base = legacy_classification(int(result.get("rule_score") or 0))
        score = int(result.get("rule_score") or 0)
    classification = _apply_floor(base, floors)
    if classification != base:
        score = max(score, 35 if classification == "suspicious" else 70)
    updated["classification"] = classification
    updated["risk_score"] = shown_score(score)
    updated["floors_applied"] = [floor for floor in floors if _VERDICT_ORDER[floor["minimum"]] > _VERDICT_ORDER[base]]
    return updated


def apply_analyst_verdict(result: dict[str, object], feedback: dict[str, object] | None) -> dict[str, object]:
    """An analyst's label overrides the automatic verdict. The automatic
    result is kept next to it so the decision stays auditable."""
    if not feedback or feedback.get("label") not in ANALYST_LABELS:
        return result
    updated = dict(result)
    classification = ANALYST_LABELS[str(feedback["label"])]
    score = int(result.get("risk_score") or 0)
    score = max(score, 70) if classification == "phishing" else min(score, 34)
    updated["automatic"] = {
        "classification": result.get("classification"),
        "risk_score": result.get("risk_score"),
        "probability": result.get("probability"),
    }
    updated["analyst"] = {
        "label": feedback["label"],
        "scope": feedback.get("scope"),
        "note": feedback.get("note") or "",
        "analyst": feedback.get("analyst") or "",
        "created_at": feedback.get("created_at"),
        "feedback_id": feedback.get("id"),
    }
    updated["classification"] = classification
    updated["risk_score"] = shown_score(score)
    return updated
