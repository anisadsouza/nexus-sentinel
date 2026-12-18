"""Adversarial URL suite: evasion techniques an attacker controls for free.

Each case has an expectation:
* ``flag``  - must be at least "suspicious"
* ``safe``  - must stay "safe" (legitimate controls)
* ``info``  - reported only (genuinely ambiguous, e.g. a bare link shortener)

The suite is generated deterministically so it can run in unit tests and in
``scripts/evaluate_detection.py``. None of these URLs are fetched.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class AdversarialCase:
    technique: str
    url: str
    expect: str  # flag | safe | info
    note: str = ""


_BRANDS = (
    # brand, official domain, homoglyph spelling (Cyrillic letters), ascii lookalike, typo
    ("paypal", "paypal.com", "pаypаl", "paypa1", "paypall"),
    ("microsoft", "microsoft.com", "micrоsoft", "rnicrosoft", "microsfot"),
    ("apple", "apple.com", "аpple", "app1e", "appple"),
    ("amazon", "amazon.com", "аmazon", "arnazon", "amazom"),
    ("netflix", "netflix.com", "netflіx", "netf1ix", "netflx"),
    ("coinbase", "coinbase.com", "cоinbase", "c0inbase", "coinbsae"),
)


def generate_cases() -> list[AdversarialCase]:
    cases: list[AdversarialCase] = []
    for brand, official, homoglyph, lookalike, typo in _BRANDS:
        tld = official.split(".", 1)[1]
        cases += [
            AdversarialCase("homoglyph", f"https://{homoglyph}.{tld}/signin", "flag", "Cyrillic letters that look Latin"),
            AdversarialCase("ascii_lookalike", f"https://{lookalike}.{tld}/login", "flag", "1/l, 0/o, rn/m swaps"),
            AdversarialCase("typosquatting", f"https://{typo}.{tld}/account", "flag", "one-character edit"),
            AdversarialCase("combosquatting", f"https://{brand}-account-verify.com/login", "flag", "brand plus bait words"),
            AdversarialCase("misleading_subdomain", f"https://{official}.secure-session.top/signin", "flag", "official domain used as a subdomain"),
            AdversarialCase("misleading_subdomain", f"https://login.{brand}.com.auth-check.xyz/", "flag", "deep subdomain chain"),
            AdversarialCase("credential_prefix", f"https://{official}@203.0.113.7/login", "flag", "user-info trick: real host is the IP"),
            AdversarialCase("free_hosting_brand", f"https://{brand}-support-center.web.app/", "flag", "brand on a free hosting platform"),
            AdversarialCase("brand_in_path", f"https://verify-session-482.top/{brand}/login/index.php", "flag", "brand in path of a throwaway domain"),
            AdversarialCase("encoded_path", f"https://account-security-alert.icu/%6C%6F%67%69%6E/{brand}", "flag", "percent-encoded path"),
            AdversarialCase("https_and_www", f"https://www.{brand}-secure-login.com/", "flag", "attacker adds https and www"),
            # Legitimate controls on the brand's own domain.
            AdversarialCase("official_control", f"https://www.{official}/", "safe", "brand homepage"),
            AdversarialCase("official_control", f"https://www.{official}/signin", "safe", "official sign-in page"),
        ]
    cases += [
        AdversarialCase("decimal_ip", "http://3232235777/secure/login.php", "flag", "IP written as one decimal number"),
        AdversarialCase("hex_ip", "http://0xC0A80001/account/verify", "flag", "IP written in hex"),
        AdversarialCase("raw_ip", "http://198.51.100.23/webscr/cmd=login", "flag", "raw IP with login path"),
        AdversarialCase("punycode", "https://xn--pple-43d.com/", "flag", "punycode lookalike of apple.com"),
        AdversarialCase("long_padding", "https://secure-update-account.top/" + "a/" * 20 + "login", "flag", "path padding"),
        AdversarialCase("shortener", "https://bit.ly/3Kx9AbQ", "info", "destination hidden; needs a live check"),
        AdversarialCase("legit_subdomain", "https://docs.python.org/3/library/ssl.html", "safe", "documentation subdomain"),
        AdversarialCase("legit_subdomain", "https://support.microsoft.com/en-us/account-billing", "safe", "support subdomain on official domain"),
        AdversarialCase("legit_login", "https://github.com/login", "safe", "popular site login"),
        AdversarialCase("legit_login", "https://accounts.google.com/ServiceLogin", "safe", "official Google sign-in"),
        AdversarialCase("legit_query", "https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=42s&list=PL1&index=2&ab=1", "safe", "legitimate long query"),
    ]
    return cases


def run_suite(classify) -> dict[str, object]:
    """``classify(url) -> (classification, score)``. Returns per-technique results."""
    by_technique: dict[str, dict[str, object]] = {}
    failures = []
    for case in generate_cases():
        classification, score = classify(case.url)
        flagged = classification in ("suspicious", "phishing")
        passed = flagged if case.expect == "flag" else (not flagged) if case.expect == "safe" else None
        entry = by_technique.setdefault(case.technique, {"expect": case.expect, "cases": 0, "passed": 0})
        entry["cases"] += 1
        if passed:
            entry["passed"] += 1
        if passed is False:
            failures.append({"technique": case.technique, "url": case.url, "classification": classification, "score": score, "expect": case.expect})
    must = [entry for entry in by_technique.values() if entry["expect"] != "info"]
    return {
        "cases": sum(entry["cases"] for entry in must),
        "passed": sum(entry["passed"] for entry in must),
        "by_technique": by_technique,
        "failures": failures,
    }
