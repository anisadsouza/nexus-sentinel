from __future__ import annotations

from dataclasses import asdict, dataclass, field

from urllib.parse import urlparse

from nexus_sentinel.domain_intel import DomainProfile, profile_domain
from nexus_sentinel import risk_engine
from nexus_sentinel.reputation import reputation_for
from nexus_sentinel.ml import build_ml_analysis, fusion_parameters, url_model_output
from nexus_sentinel.url_features import UrlFeatures, extract_url_features


@dataclass(frozen=True)
class DetectionResult:
    risk_score: int
    classification: str
    risk_factors: tuple[str, ...]
    extracted_features: dict[str, object]
    score_breakdown: tuple[dict[str, object], ...]
    content_analysis: dict[str, object]
    redirect_analysis: dict[str, object]
    ml_analysis: dict[str, object]
    infrastructure: dict[str, object] = field(default_factory=dict)
    risk_engine: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def analyze_url(url: str) -> DetectionResult:
    return analyze_url_with_live_checks(url)


@dataclass(frozen=True)
class RuleAssessment:
    score: int
    factors: tuple[str, ...]
    breakdown: tuple[dict[str, object], ...]
    serialized_features: dict[str, object]


def assess_rules(
    url: str,
    content_analysis: dict[str, object] | None = None,
    redirect_analysis: dict[str, object] | None = None,
    infrastructure: dict[str, object] | None = None,
) -> RuleAssessment:
    """Rule evidence only (no ML). Shared by the live service and training."""
    features = extract_url_features(url)
    domain_profile = profile_domain(features.hostname, _url_path(url))
    score, factors, breakdown = _score_features(
        features,
        content_analysis if content_analysis is not None else _build_content_analysis_placeholder(),
        redirect_analysis if redirect_analysis is not None else _build_redirect_analysis_placeholder(),
        domain_profile,
        infrastructure or {},
    )
    return RuleAssessment(
        score=score,
        factors=tuple(factors),
        breakdown=tuple(breakdown),
        serialized_features=_serialize_features(features, domain_profile),
    )


def analyze_url_with_live_checks(
    url: str,
    live_fetcher=None,
) -> DetectionResult:
    content_analysis, redirect_analysis, infrastructure = _collect_live_checks(url, live_fetcher)
    rules = assess_rules(url, content_analysis, redirect_analysis, infrastructure)
    url_model = url_model_output(url)
    engine = risk_engine.assess(
        rules.breakdown, rules.score, url_model, fusion_parameters(), reputation_for(_hostname(url))
    )
    ml_analysis = build_ml_analysis(
        rules.serialized_features,
        content_analysis,
        redirect_analysis,
        url_model=url_model,
    )

    return DetectionResult(
        risk_score=int(engine["risk_score"]),
        classification=str(engine["classification"]),
        risk_factors=rules.factors,
        extracted_features=rules.serialized_features,
        score_breakdown=rules.breakdown,
        content_analysis=content_analysis,
        redirect_analysis=redirect_analysis,
        ml_analysis=ml_analysis,
        infrastructure=infrastructure,
        risk_engine=engine,
    )


def _score_features(
    features: UrlFeatures,
    content_analysis: dict[str, object],
    redirect_analysis: dict[str, object],
    domain_profile: DomainProfile | None = None,
    infrastructure: dict[str, object] | None = None,
) -> tuple[int, list[str], list[dict[str, object]]]:
    score = 0
    factors: list[str] = []
    breakdown: list[dict[str, object]] = []

    def add_rule(triggered: bool, points: int, label: str, reason: str) -> None:
        nonlocal score
        if triggered:
            score += points
            factors.append(reason)
            title, impact = _rule_explanation(label)
            breakdown.append(
                {
                    "rule": label,
                    "points": points,
                    "reason": reason,
                    "title": title,
                    "impact": impact,
                    "category": _rule_category(label),
                }
            )

    add_rule(
        features.url_length >= 100,
        15,
        "long_url",
        "URL is unusually long",
    )

    add_rule(
        features.has_at_symbol,
        20,
        "at_symbol",
        "URL contains @ symbol",
    )

    add_rule(
        not features.uses_https,
        12,
        "no_https",
        "URL does not use HTTPS",
    )

    add_rule(
        features.is_ip_hostname,
        20,
        "ip_hostname",
        "Hostname is an IP address",
    )

    add_rule(
        features.subdomain_count >= 3,
        10,
        "many_subdomains",
        "URL has many subdomains",
    )

    add_rule(
        features.hostname_hyphen_count >= 2,
        8,
        "many_hyphens",
        "Hostname uses many hyphens",
    )

    add_rule(
        features.path_depth >= 4,
        6,
        "deep_path",
        "URL path is unusually deep",
    )

    add_rule(
        features.has_encoded_characters,
        6,
        "encoded_characters",
        "URL contains encoded characters",
    )

    add_rule(
        features.has_suspicious_tld,
        10,
        "high_risk_tld",
        "URL uses a high-risk top-level domain",
    )

    if features.suspicious_keywords:
        keyword_points = min(len(features.suspicious_keywords) * 8, 24)
        keyword_reason = "Suspicious keywords found: " + ", ".join(
            features.suspicious_keywords
        )
        score += keyword_points
        factors.append(keyword_reason)
        title, impact = _rule_explanation("suspicious_keywords")
        breakdown.append(
            {
                "rule": "suspicious_keywords",
                "points": keyword_points,
                "reason": keyword_reason,
                "title": title,
                "impact": impact,
                "category": "url",
            }
        )

    add_rule(
        features.query_parameter_count >= 5,
        8,
        "many_query_parameters",
        "URL has many query parameters",
    )

    add_rule(
        bool(content_analysis.get("login_form_detected")),
        8,
        "login_form",
        "Page contains a login form",
    )

    add_rule(
        bool(content_analysis.get("password_field_detected")),
        10,
        "password_field",
        "Page asks for a password",
    )

    add_rule(
        bool(content_analysis.get("urgency_language_detected")),
        8,
        "urgency_language",
        "Page uses urgent or fear-based wording",
    )

    add_rule(
        bool(content_analysis.get("external_scripts_detected")),
        6,
        "external_scripts",
        "Page loads scripts from another site",
    )

    add_rule(
        bool(content_analysis.get("form_action_external_detected")),
        8,
        "form_action_external",
        "Login form sends data to another website",
    )

    add_rule(
        bool(content_analysis.get("brand_impersonation_clues_detected")),
        6,
        "brand_impersonation",
        "Page mentions a brand that does not match the website name",
    )

    add_rule(
        bool(content_analysis.get("iframe_detected")),
        4,
        "iframe_detected",
        "Page uses an embedded frame",
    )

    add_rule(
        bool(content_analysis.get("meta_refresh_detected")),
        5,
        "meta_refresh",
        "Page uses a meta refresh redirect",
    )

    add_rule(
        int(content_analysis.get("hidden_input_count") or 0) >= 5,
        4,
        "many_hidden_inputs",
        "Page contains many hidden form fields",
    )

    add_rule(
        bool(redirect_analysis.get("cross_domain_redirect_detected")),
        10,
        "cross_domain_redirect",
        "Link redirects to a different website",
    )

    add_rule(
        bool(redirect_analysis.get("suspicious_redirect_chain")),
        12,
        "suspicious_redirect_chain",
        "Link uses a suspicious redirect chain",
    )

    add_rule(
        bool(redirect_analysis.get("downgrade_to_http_detected")),
        8,
        "downgrade_to_http",
        "Link redirects from HTTPS to HTTP",
    )

    if domain_profile is not None:
        _add_domain_intel_rules(add_rule, features, domain_profile)
    _add_page_intel_rules(add_rule, content_analysis)
    _add_infrastructure_rules(add_rule, infrastructure or {}, domain_profile)

    return min(score, 100), factors, breakdown


# Homoglyph and lookalike-character domains are near-certain impersonation
# when the brand does not own them, so on their own they reach "suspicious".
_IMPERSONATION_POINTS = {
    "homoglyph": 35,
    "lookalike_characters": 35,
    "typosquatting": 25,
    "combosquatting": 20,
    "tld_swap": 20,
    "brand_in_subdomain": 20,
    "brand_on_free_hosting": 8,
    "brand_in_path": 6,
}


def _add_domain_intel_rules(add_rule, features: UrlFeatures, profile: DomainProfile) -> None:
    # Strongest impersonation technique wins for each brand, so stacked
    # findings about the same brand do not inflate the score.
    best_by_brand: dict[str, tuple[int, str, str]] = {}
    for finding in profile.impersonation:
        points = _IMPERSONATION_POINTS.get(finding.technique, 10)
        current = best_by_brand.get(finding.brand)
        if current is None or points > current[0]:
            best_by_brand[finding.brand] = (points, finding.technique, finding.detail)
    for brand, (points, technique, detail) in sorted(
        best_by_brand.items(), key=lambda item: -item[1][0]
    )[:2]:
        add_rule(True, points, f"impersonation_{technique}", f"Possible {brand} impersonation: {detail}")

    add_rule(
        profile.is_punycode and not profile.impersonation,
        8,
        "punycode_hostname",
        "Hostname uses internationalized (punycode) characters",
    )
    add_rule(
        profile.is_url_shortener,
        8,
        "url_shortener",
        "Link uses a URL shortener that hides the real destination",
    )
    add_rule(
        profile.uses_free_hosting and not profile.impersonation,
        4,
        "free_hosting",
        f"Site is hosted on the free platform {profile.free_hosting_suffix}",
    )
    add_rule(
        profile.is_ip and not features.is_ip_hostname,
        20,
        "obfuscated_ip_host",
        "Hostname is an IP address written in an unusual numeric form",
    )


_SCRIPT_FINDING_RULES = {
    # finding id -> (points, rule label, reason)
    "telegram_exfiltration": (25, "script_exfiltration", "Page script sends data to a Telegram bot"),
    "discord_webhook_exfiltration": (25, "script_exfiltration", "Page script sends data to a Discord webhook"),
    "keylogger": (15, "script_keylogger", "Page script records keystrokes and sends them out"),
    "credential_harvest_script": (15, "script_credential_harvest", "Page script reads the password field and sends it"),
    "packed_javascript": (6, "script_obfuscation", "Page uses packed or obfuscated JavaScript"),
    "obfuscator_identifiers": (6, "script_obfuscation", "Page uses packed or obfuscated JavaScript"),
    "eval_decoded_payload": (6, "script_obfuscation", "Page uses packed or obfuscated JavaScript"),
    "document_write_decoded": (6, "script_obfuscation", "Page uses packed or obfuscated JavaScript"),
    "disable_right_click": (3, "anti_analysis", "Page tries to block inspection (right-click or developer tools)"),
    "devtools_detection": (3, "anti_analysis", "Page tries to block inspection (right-click or developer tools)"),
}


def _add_page_intel_rules(add_rule, content: dict[str, object]) -> None:
    applied: set[str] = set()
    for finding in content.get("script_findings") or []:
        rule = _SCRIPT_FINDING_RULES.get(str(finding.get("id")))
        if rule and rule[1] not in applied:
            applied.add(rule[1])
            add_rule(True, rule[0], rule[1], rule[2])
    add_rule(bool(content.get("form_to_email")), 10, "form_to_email", "A form on the page emails its contents to someone")
    sensitive = [
        form for form in content.get("forms") or []
        if form.get("collects_card") or form.get("collects_identity")
    ]
    add_rule(bool(sensitive), 8, "sensitive_data_form", "Page asks for card or identity details")


def _add_infrastructure_rules(
    add_rule, infrastructure: dict[str, object], profile: DomainProfile | None
) -> None:
    if not infrastructure or (profile is not None and profile.official_brand):
        return
    registration = infrastructure.get("registration") or {}
    age = registration.get("age_days") if isinstance(registration, dict) else None
    if isinstance(age, int):
        add_rule(age < 30, 20, "very_new_domain", f"Domain was registered only {age} day(s) ago")
        add_rule(30 <= age < 180, 8, "new_domain", f"Domain is less than six months old ({age} days)")
    tls = infrastructure.get("tls") or {}
    if isinstance(tls, dict) and tls.get("verified") is False:
        add_rule(True, 10, "invalid_certificate", f"Security certificate failed verification ({tls.get('verification_error') or 'unknown reason'})")


def _rule_category(label: str) -> str:
    if label.startswith("impersonation_") or label in {
        "punycode_hostname",
        "brand_impersonation",
    }:
        return "impersonation"
    if label in {
        "login_form", "password_field", "urgency_language", "external_scripts",
        "form_action_external", "iframe_detected", "meta_refresh", "many_hidden_inputs",
    }:
        return "content"
    if label in {"cross_domain_redirect", "suspicious_redirect_chain", "downgrade_to_http", "url_shortener"}:
        return "redirect"
    if label.startswith("script_") or label in {"anti_analysis", "form_to_email", "sensitive_data_form"}:
        return "content"
    if label in {"very_new_domain", "new_domain", "invalid_certificate"}:
        return "infrastructure"
    return "url"


def _hostname(url: str) -> str:
    try:
        return urlparse(url if "://" in url else f"//{url}").hostname or ""
    except ValueError:
        return ""


def _url_path(url: str) -> str:
    try:
        parsed = urlparse(url if "://" in url else f"//{url}")
    except ValueError:
        return ""
    return f"{parsed.path}?{parsed.query}" if parsed.query else parsed.path


def _classify(score: int) -> str:
    if score >= 70:
        return "phishing"
    if score >= 35:
        return "suspicious"
    return "safe"


def _serialize_features(
    features: UrlFeatures, domain_profile: DomainProfile | None = None
) -> dict[str, object]:
    serialized = _base_serialized_features(features)
    if domain_profile is not None:
        serialized["has_at_symbol"] = features.has_at_symbol
        serialized["registered_domain"] = domain_profile.registered_domain
        serialized["domain_profile"] = domain_profile.to_dict()
    return serialized


def _base_serialized_features(features: UrlFeatures) -> dict[str, object]:
    return {
        "url_length": features.url_length,
        "uses_https": features.uses_https,
        "hostname": features.hostname,
        "is_ip_hostname": features.is_ip_hostname,
        "subdomain_count": features.subdomain_count,
        "hostname_hyphen_count": features.hostname_hyphen_count,
        "path_depth": features.path_depth,
        "has_encoded_characters": features.has_encoded_characters,
        "has_suspicious_tld": features.has_suspicious_tld,
        "suspicious_keywords": list(features.suspicious_keywords),
        "query_parameter_count": features.query_parameter_count,
    }


def _build_content_analysis_placeholder() -> dict[str, object]:
    return {
        "status": "not_fetched",
        "page_title": None,
        "login_form_detected": None,
        "password_field_detected": None,
        "urgency_language_detected": None,
        "external_scripts_detected": None,
        "form_action_external_detected": None,
        "brand_impersonation_clues_detected": None,
        "brand_keywords_detected": [],
        "iframe_detected": None,
        "hidden_input_count": None,
        "meta_refresh_detected": None,
        "external_link_count": None,
        "form_count": None,
        "notes": "Live webpage content analysis has not been enabled yet.",
    }


def _build_redirect_analysis_placeholder() -> dict[str, object]:
    return {
        "status": "not_fetched",
        "redirect_count": None,
        "redirect_chain": [],
        "final_url": None,
        "final_scheme": None,
        "status_code": None,
        "cross_domain_redirect_detected": None,
        "cross_domain_hops": None,
        "downgrade_to_http_detected": None,
        "suspicious_redirect_chain": None,
        "notes": "Live redirect tracing has not been enabled yet.",
    }


def _collect_live_checks(
    url: str,
    live_fetcher,
) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
    if live_fetcher is None:
        return (
            _build_content_analysis_placeholder(),
            _build_redirect_analysis_placeholder(),
            {"status": "not_collected"},
        )
    result = live_fetcher(url)
    # Older fetchers return (content, redirect); newer ones add infrastructure.
    if len(result) == 2:
        return result[0], result[1], {"status": "not_collected"}
    return result[0], result[1], result[2]


def _rule_explanation(label: str) -> tuple[str, str]:
    explanations = {
        "long_url": (
            "Very long link",
            "Long links can hide the real destination and make phishing pages harder to spot.",
        ),
        "at_symbol": (
            "@ symbol in the link",
            "Attackers can use @ to make a link look familiar while sending you somewhere else.",
        ),
        "no_https": (
            "No HTTPS",
            "Any data you type into a page without HTTPS can be intercepted, including passwords.",
        ),
        "ip_hostname": (
            "Raw IP address",
            "Legitimate brands usually use readable names, not raw server addresses.",
        ),
        "many_subdomains": (
            "Too many subdomains",
            "Extra subdomains are often used to mimic trusted brands and confuse readers.",
        ),
        "many_hyphens": (
            "Hyphen-heavy website name",
            "Attackers often stuff brand-like words into long hyphenated domains because they are cheap to register.",
        ),
        "deep_path": (
            "Unusually deep link path",
            "Overly deep paths can be used to hide suspicious pages inside messy-looking links.",
        ),
        "encoded_characters": (
            "Encoded characters in the link",
            "Encoded text can disguise what a link really points to.",
        ),
        "high_risk_tld": (
            "Unusual website ending",
            "Less familiar endings like .top or .xyz are often used by attackers because they are cheap and disposable.",
        ),
        "suspicious_keywords": (
            "Suspicious words in the link",
            "Words like login, verify, or secure are commonly used to pressure people into trusting a fake page.",
        ),
        "many_query_parameters": (
            "Too many query items",
            "Messy links with lots of query items can be used to hide tracking or disguise the real destination.",
        ),
        "login_form": (
            "Login form detected",
            "A page asking you to log in may be trying to capture your credentials.",
        ),
        "password_field": (
            "Password field detected",
            "If a suspicious page asks for your password, entering it could hand your account to an attacker.",
        ),
        "urgency_language": (
            "Urgent wording detected",
            "Phishing pages often create panic so people act before they stop to verify the link.",
        ),
        "external_scripts": (
            "Outside scripts detected",
            "Loading code from other sites can be a sign of a hastily assembled or unsafe page.",
        ),
        "form_action_external": (
            "Form sends data elsewhere",
            "A login form that sends your data to another site can be a sign of credential theft.",
        ),
        "brand_impersonation": (
            "Brand wording mismatch",
            "If the page mentions a known brand but the website name does not match, it may be impersonating that brand.",
        ),
        "iframe_detected": (
            "Embedded frame detected",
            "Embedded frames can be used to hide content from another site inside a suspicious page.",
        ),
        "meta_refresh": (
            "Meta refresh redirect",
            "Pages that auto-refresh to another location can be trying to hide where they send you.",
        ),
        "many_hidden_inputs": (
            "Many hidden form fields",
            "A page with lots of hidden form fields can be disguising what gets submitted behind the scenes.",
        ),
        "cross_domain_redirect": (
            "Redirect to another site",
            "A link that bounces you to a different site can hide the real destination until after you click.",
        ),
        "suspicious_redirect_chain": (
            "Suspicious redirect chain",
            "Multiple redirects are often used to hide where a link ends up and bypass simple checks.",
        ),
        "downgrade_to_http": (
            "Redirect downgrades security",
            "A redirect from HTTPS to HTTP drops transport protection and is unusual for a trustworthy service.",
        ),
    }
    if label.startswith("impersonation_"):
        return (
            "Brand impersonation",
            "The website name imitates a well-known brand on a domain the brand does not own, a core phishing technique.",
        )
    explanations.update(
        {
            "punycode_hostname": (
                "International characters in the name",
                "Punycode names can display letters that look identical to a trusted brand.",
            ),
            "url_shortener": (
                "Shortened link",
                "Shorteners hide the final destination until after you click.",
            ),
            "free_hosting": (
                "Free hosting platform",
                "Free website builders are cheap and disposable, so they are widely abused for phishing pages.",
            ),
            "script_exfiltration": (
                "Stolen data sent to a chat bot",
                "Phishing kits often deliver captured passwords straight to a Telegram bot or Discord webhook.",
            ),
            "script_keylogger": (
                "Keystroke capture",
                "The page records what you type and sends it before you even submit.",
            ),
            "script_credential_harvest": (
                "Password sent by script",
                "A script reads the password box and sends it elsewhere, bypassing the normal form.",
            ),
            "script_obfuscation": (
                "Hidden code",
                "Obfuscated JavaScript hides what the page really does, which is common in phishing kits.",
            ),
            "anti_analysis": (
                "Blocks inspection",
                "Disabling right-click or developer tools is a trick to stop people examining the page.",
            ),
            "form_to_email": (
                "Form emails your data",
                "A form that emails its contents is a cheap way for attackers to collect credentials.",
            ),
            "sensitive_data_form": (
                "Asks for card or identity details",
                "Requests for card numbers, CVV or identity numbers on an unverified site are high risk.",
            ),
            "very_new_domain": (
                "Brand-new domain",
                "Most phishing domains are used within days of registration, while established businesses rarely use brand-new domains.",
            ),
            "new_domain": (
                "Recently registered domain",
                "Young domains are more often used for scams than long-established ones.",
            ),
            "invalid_certificate": (
                "Certificate problem",
                "The site's security certificate could not be verified, so the connection may not be what it claims.",
            ),
            "obfuscated_ip_host": (
                "Disguised IP address",
                "Writing an IP address as one big number or in hex is a trick to hide where a link goes.",
            ),
        }
    )
    return explanations.get(
        label,
        ("Risk signal detected", "This pattern is often seen in malicious or misleading links."),
    )
