"""URL features for the learned part of the risk engine (stdlib only).

The features are computed from the hostname and path only, after removing a
leading ``www.``. This is deliberate. The training dataset has shortcuts that
do not hold for real traffic:

* 96% of legitimate URLs start with ``www.`` (phishing: 13%),
* 97% of legitimate URLs use HTTPS (phishing: 57%; current feeds: about 96%),
* 0.4% of legitimate URLs have a query string (phishing: 23%).

A model that sees the scheme, ``www.`` or the query learns "www + https + no
query = safe", which attackers can satisfy trivially. Those signals are kept
out of the learned model and handled as small fixed-weight evidence in
``risk_engine`` instead.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from urllib.parse import unquote, urlparse

from nexus_sentinel.domain_intel import (
    BRAND_CATALOG,
    FREE_HOSTING_SUFFIXES,
    URL_SHORTENERS,
    official_brand_for,
    registered_domain,
    shannon_entropy,
)

RISKY_TLDS = frozenset(
    {
        "top", "xyz", "icu", "click", "link", "work", "shop", "ru", "tk", "ml", "ga", "cf", "gq",
        "buzz", "rest", "cam", "monster", "sbs", "cfd", "bond", "cyou", "zip", "mov", "live",
        "online", "site", "support", "info", "club", "vip", "life", "today", "win", "loan",
    }
)
PATH_KEYWORDS = (
    "login", "signin", "sign-in", "logon", "verify", "verification", "account", "secure",
    "update", "confirm", "password", "banking", "webscr", "auth", "wallet", "recover",
    "unlock", "suspend", "billing", "invoice", "payment", "validate", "credential",
)
HOST_KEYWORDS = PATH_KEYWORDS + ("support", "service", "help", "security", "official", "online")
_TOKEN = re.compile(r"[a-z0-9]+")
_RANDOM_TOKEN = re.compile(r"[a-z0-9_\-]{20,}", re.IGNORECASE)
_EMBEDDED_DOMAIN = re.compile(r"[a-z0-9-]+\.(com|net|org|co|io|de|uk|jp|br|info)(?![a-z])")
_BRAND_TOKENS = tuple(
    sorted({token for name, entry in BRAND_CATALOG.items() for token in (name, *entry["tokens"]) if len(token) >= 4})
)


@dataclass(frozen=True)
class FeatureSpec:
    name: str
    label: str
    description: str


FEATURES: tuple[FeatureSpec, ...] = (
    FeatureSpec("host_length", "Long hostname", "Long hostnames can bury a brand name among filler words."),
    FeatureSpec("subdomain_depth", "Extra subdomains", "Several subdomains in front of the real domain can mimic a trusted site."),
    FeatureSpec("host_hyphens", "Hyphens in hostname", "Hyphen-joined words (secure-login-update) are typical of throwaway phishing domains."),
    FeatureSpec("host_digits", "Digits in hostname", "Random digits in the hostname suggest a generated or disposable name."),
    FeatureSpec("domain_entropy", "Random-looking domain", "Domain names with random-looking letters are often generated automatically."),
    FeatureSpec("domain_label_length", "Domain name length", "Very long or very short registered names are unusual for real brands."),
    FeatureSpec("ip_host", "Raw IP address", "Legitimate services usually use names, not raw IP addresses."),
    FeatureSpec("userinfo_or_port", "Credentials or port in link", "An @ or unusual port in the address can hide the real destination."),
    FeatureSpec("punycode", "Encoded international name", "Punycode names can display as look-alike letters."),
    FeatureSpec("risky_tld", "Cheap or abused ending", "Some website endings are cheap and heavily used in phishing campaigns."),
    FeatureSpec("free_hosting", "Free hosting or site builder", "Free hosting lets anyone publish a page under a shared, trusted-looking domain."),
    FeatureSpec("url_shortener", "Link shortener", "Shorteners hide the final destination."),
    FeatureSpec("brand_in_host", "Brand name on unrelated domain", "A well-known brand appears in a hostname that the brand does not own."),
    FeatureSpec("brand_in_path", "Brand name in path", "A brand name in the path of an unrelated site is a common phishing pattern."),
    FeatureSpec("host_keywords", "Bait words in hostname", "Words like secure, verify or account in the hostname are social-engineering bait."),
    FeatureSpec("path_keywords", "Bait words in path", "Login, verify or update in the path often marks a fake sign-in page."),
    FeatureSpec("path_length", "Long path", "Very long paths can hide the real purpose of a link."),
    FeatureSpec("path_depth", "Deep path", "Many folders can disguise a kit uploaded to a compromised site."),
    FeatureSpec("path_digit_ratio", "Digits in path", "Paths full of numbers or IDs are typical of generated phishing links."),
    FeatureSpec("script_extension", "Script page (.php)", "Phishing kits are often single PHP or HTML files on a compromised host."),
    FeatureSpec("embedded_domain", "Another domain inside the path", "A second domain name in the path can make the link look like it belongs to that site."),
    FeatureSpec("random_token", "Random token in path", "Long random tokens are used to make each victim's link unique."),
    FeatureSpec("encoded_path", "Encoded characters", "Percent-encoding can hide words from people and filters."),
    FeatureSpec("odd_path_chars", "Unusual characters in path", "Characters like ~, @ or // in the path are uncommon on normal sites."),
)
FEATURE_NAMES = tuple(spec.name for spec in FEATURES)
FEATURE_INDEX = {spec.name: spec for spec in FEATURES}


def normalise_url(url: str) -> str:
    """Undo HTML escaping found in some datasets and trim whitespace."""
    return str(url or "").strip().replace("&amp;", "&")


def split_url(url: str) -> tuple[str, str, str, bool]:
    """Return (host without www., path, netloc, parse_ok)."""
    url = normalise_url(url)
    try:
        parsed = urlparse(url if "://" in url else f"//{url}")
        host = (parsed.hostname or "").lower().rstrip(".")
        netloc = parsed.netloc
        path = parsed.path or ""
    except ValueError:
        return "", "", "", False
    if host.startswith("www.") and host.count(".") >= 2:
        host = host[4:]
    return host, path, netloc, True


def url_model_features(url: str) -> dict[str, float]:
    host, path, netloc, ok = split_url(url)
    values = dict.fromkeys(FEATURE_NAMES, 0.0)
    if not ok or not host:
        return values
    domain = registered_domain(host) or host
    is_ip = bool(re.fullmatch(r"[\d.]+|\[?[0-9a-f:]+\]?", host)) and any(ch.isdigit() for ch in host)
    label = domain.split(".")[0] if not is_ip else ""
    subdomain = host[: -len(domain)].rstrip(".") if host.endswith(domain) and host != domain else ""
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    lowered_path = unquote(path).lower()
    path_tokens = set(_TOKEN.findall(lowered_path))
    official = official_brand_for(host)

    values["host_length"] = min(len(host) / 40.0, 3.0)
    values["subdomain_depth"] = float(len([part for part in subdomain.split(".") if part]))
    values["host_hyphens"] = float(min(host.count("-"), 8))
    values["host_digits"] = float(min(sum(ch.isdigit() for ch in host), 12)) if not is_ip else 0.0
    values["domain_entropy"] = round(shannon_entropy(label), 4) if label else 0.0
    values["domain_label_length"] = min(len(label) / 15.0, 3.0)
    values["ip_host"] = 1.0 if is_ip else 0.0
    values["userinfo_or_port"] = 1.0 if ("@" in netloc or re.search(r":\d+$", netloc)) else 0.0
    values["punycode"] = 1.0 if "xn--" in host else 0.0
    values["risky_tld"] = 1.0 if tld in RISKY_TLDS else 0.0
    values["free_hosting"] = 1.0 if any(host == s or host.endswith("." + s) for s in FREE_HOSTING_SUFFIXES) else 0.0
    values["url_shortener"] = 1.0 if domain in URL_SHORTENERS or host in URL_SHORTENERS else 0.0
    if not official:
        values["brand_in_host"] = 1.0 if any(token in host for token in _BRAND_TOKENS) else 0.0
        values["brand_in_path"] = 1.0 if any(token in path_tokens for token in _BRAND_TOKENS) else 0.0
    values["host_keywords"] = float(sum(1 for word in HOST_KEYWORDS if word in host))
    values["path_keywords"] = float(sum(1 for word in PATH_KEYWORDS if word in lowered_path))
    values["path_length"] = min(len(path) / 50.0, 4.0)
    values["path_depth"] = float(min(len([part for part in path.split("/") if part]), 10))
    values["path_digit_ratio"] = round(sum(ch.isdigit() for ch in path) / len(path), 4) if path else 0.0
    values["script_extension"] = 1.0 if re.search(r"\.(php|asp|aspx|cgi)(/|$)", lowered_path) else 0.0
    values["embedded_domain"] = 1.0 if ("http" in path_tokens or _EMBEDDED_DOMAIN.search(lowered_path)) else 0.0
    values["random_token"] = 1.0 if _RANDOM_TOKEN.search(path) else 0.0
    values["encoded_path"] = 1.0 if "%" in path else 0.0
    values["odd_path_chars"] = 1.0 if re.search(r"~|@|//", path) else 0.0
    return values


def feature_row(url: str) -> list[float]:
    values = url_model_features(url)
    return [values[name] for name in FEATURE_NAMES]
