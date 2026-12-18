"""Turn an analysis record into infrastructure *observations*.

An observation is one fact seen for one domain at one time, for example
"login-pay.top served TLS certificate 5698..." or "its forms post to
collector.example.net". Observations are the raw material for the
relationship graph, campaign clustering and historical change tracking.

Evidence model: each kind has a base weight that expresses how strongly a
*shared* value suggests the same operator, not how malicious it is.
Sharing infrastructure never proves malicious intent on its own.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

from nexus_sentinel.domain_intel import registered_domain
from nexus_sentinel.infrastructure import PROVIDER_MARKERS


@dataclass(frozen=True)
class EvidenceKind:
    weight: float
    category: str  # identifier | infrastructure | template
    label: str
    explanation: str


# Base weights (probability-like, combined with noisy-OR). Identifiers belong
# to an account, so sharing one is strong evidence of a common operator.
# Infrastructure can be shared by unrelated customers, so it is down-weighted
# further as more domains share the same value. Template and favicon are kept
# below the 0.5 link threshold so they need corroboration: unrelated
# legitimate sites often share a theme or default icon.
EVIDENCE_KINDS: dict[str, EvidenceKind] = {
    "telegram_bot": EvidenceKind(0.95, "identifier", "Same Telegram bot", "Stolen data from both sites is sent to the same Telegram bot."),
    "tracking_id": EvidenceKind(0.90, "identifier", "Same analytics ID", "Both sites report to the same analytics or advertising account."),
    "form_collector": EvidenceKind(0.85, "identifier", "Same form collector", "Forms on both sites submit to the same collection endpoint."),
    "tls_certificate": EvidenceKind(0.80, "infrastructure", "Same TLS certificate", "Both sites presented the identical certificate, so one party controls the key."),
    "landing_domain": EvidenceKind(0.70, "infrastructure", "Same landing site", "Both links redirect to the same final website."),
    "redirect_via": EvidenceKind(0.50, "infrastructure", "Same redirector", "Both links pass through the same intermediate redirect host."),
    "nameserver": EvidenceKind(0.50, "infrastructure", "Same private name server", "Both domains use the same self-hosted name server."),
    "dom_simhash": EvidenceKind(0.45, "template", "Same page template", "The pages have near-identical structure, typical of a reused phishing kit."),
    "favicon": EvidenceKind(0.45, "template", "Same site icon", "Both sites serve the identical icon file."),
    "ip": EvidenceKind(0.40, "infrastructure", "Same IP address", "Both domains resolved to the same server address."),
    "script_host": EvidenceKind(0.40, "infrastructure", "Same script source", "Both pages load scripts from the same uncommon host."),
    "mail_server": EvidenceKind(0.30, "infrastructure", "Same mail server", "Both domains route mail to the same self-hosted mail server."),
}

# Observation kinds kept only for history and campaign context (never used
# to link domains).
CONTEXT_KINDS = {"brand_target", "provider", "collected", "dom_band", "registrar"}

COMMODITY_WEIGHT = 0.03
TEMPLATE_MIN_TAGS = 30

FORM_SERVICES = (
    "formspree.io", "getform.io", "jotform.com", "typeform.com", "hsforms.com",
    "docs.google.com", "forms.gle", "basin.io", "formsubmit.co", "web3forms.com",
    "form.jotform.com", "submit-form.com", "formcarry.com", "usebasin.com",
)
MAIL_PROVIDER_MARKERS = (
    "google.com", "googlemail.com", "outlook.com", "protection.outlook.com", "zoho",
    "mimecast", "pphosted", "proofpoint", "mailgun", "sendgrid", "yandex", "icloud.com",
    "secureserver.net", "messagingengine", "emailsrvr", "titan.email", "hostinger",
)
# Providers whose IPs are shared by many unrelated customers.
SHARED_IP_PROVIDERS = {
    "cloudflare", "akamai", "fastly", "vercel", "netlify", "github-pages",
    "google-cloud", "microsoft-azure", "amazon-aws", "wix", "squarespace", "shopify",
}


@dataclass(frozen=True)
class Observation:
    domain: str
    kind: str
    value: str
    commodity: bool = False


def observations_for_record(record: dict[str, object]) -> list[Observation]:
    features = record.get("extracted_features") or {}
    domain = str(features.get("registered_domain") or features.get("hostname") or "").lower()
    if not domain:
        return []
    content = record.get("content_analysis") or {}
    redirect = record.get("redirect_analysis") or {}
    infra = record.get("infrastructure") or {}
    found: dict[tuple[str, str], bool] = {}

    def add(kind: str, value: object, commodity: bool = False) -> None:
        text = str(value or "").strip().lower()
        if text:
            key = (kind, text[:300])
            found[key] = found.get(key, False) or commodity

    providers = set(infra.get("providers") or [])
    for provider in providers:
        add("provider", provider)

    # --- infrastructure -------------------------------------------------
    if infra.get("status") in {"collected", "partial"}:
        add("collected", "infrastructure")
        shared_ip = bool(providers & SHARED_IP_PROVIDERS)
        for address in infra.get("addresses") or []:
            if isinstance(address, dict) and address.get("public"):
                add("ip", address.get("ip"), commodity=shared_ip)
        dns = infra.get("dns") or {}
        for nameserver in dns.get("ns") or []:
            add("nameserver", nameserver, commodity=_is_provider_host(nameserver))
        for mail_server in dns.get("mx") or []:
            add("mail_server", mail_server, commodity=any(marker in mail_server.lower() for marker in MAIL_PROVIDER_MARKERS))
        tls = infra.get("tls") or {}
        if isinstance(tls, dict) and tls.get("sha256"):
            # Certificates covering very many names are shared CDN certs.
            add("tls_certificate", tls["sha256"], commodity=len(tls.get("san") or []) > 50)
        registration = infra.get("registration") or {}
        if isinstance(registration, dict) and registration.get("registrar"):
            add("registrar", registration["registrar"])

    # --- page -------------------------------------------------------------
    if content.get("status") == "fetched":
        add("collected", "page")
        for tracking in content.get("tracking_ids") or []:
            if not isinstance(tracking, dict):
                continue
            kind = "telegram_bot" if tracking.get("type") == "telegram_bot" else "tracking_id"
            add(kind, f"{tracking.get('type')}:{tracking.get('value')}")
        for form in content.get("forms") or []:
            collector = _form_collector(form, domain)
            if collector:
                add("form_collector", collector)
        fingerprints = content.get("fingerprints") or {}
        if fingerprints.get("dom_simhash") and int(fingerprints.get("tag_count") or 0) >= TEMPLATE_MIN_TAGS:
            simhash_hex = str(fingerprints["dom_simhash"]).zfill(16)
            add("dom_simhash", simhash_hex)
            for band in range(4):  # LSH bands: any pair within 3 bits shares a band
                add("dom_band", f"{band}:{simhash_hex[band * 4:(band + 1) * 4]}")
        if fingerprints.get("favicon_sha256"):
            add("favicon", fingerprints["favicon_sha256"])
        for host in content.get("uncommon_script_hosts") or []:
            script_domain = registered_domain(str(host))
            if script_domain and script_domain != domain:
                add("script_host", script_domain)
        for brand in content.get("brand_keywords_detected") or []:
            add("brand_target", brand)

    profile = features.get("domain_profile") or {}
    for finding in profile.get("impersonation") or []:
        if isinstance(finding, dict) and finding.get("brand"):
            add("brand_target", finding["brand"])

    # --- redirects ----------------------------------------------------------
    if redirect.get("status") == "fetched":
        final_host = urlparse(str(redirect.get("final_url") or "")).hostname or ""
        landing = registered_domain(final_host)
        if landing and landing != domain:
            add("landing_domain", landing)
        hops = [urlparse(str(url)).hostname or "" for url in redirect.get("redirect_chain") or []]
        for hop in hops[:-1]:
            via = registered_domain(hop)
            if via and via not in {domain, landing}:
                add("redirect_via", via)

    return [Observation(domain, kind, value, commodity) for (kind, value), commodity in found.items()]


def _form_collector(form: dict, page_domain: str) -> str | None:
    if not isinstance(form, dict):
        return None
    action = str(form.get("action") or "")
    if action.lower().startswith("mailto:"):
        return action.lower().split("?", 1)[0]
    parsed = urlparse(action)
    host = (parsed.hostname or "").lower()
    if not host or registered_domain(host) == page_domain:
        return None
    if any(host == service or host.endswith("." + service) for service in FORM_SERVICES):
        # On shared form services the *endpoint path* identifies the account,
        # e.g. formspree.io/f/abc123; the host alone is shared by everyone.
        path = parsed.path.rstrip("/")
        return f"{host}{path}" if path and path != "/" else None
    return host


def _is_provider_host(hostname: str) -> bool:
    lowered = hostname.lower()
    return any(marker in lowered for markers in PROVIDER_MARKERS.values() for marker in markers) or any(
        marker in lowered for marker in ("ultradns", "dnsmadeeasy", "dynect", "name-services", "dnsimple", "porkbun", "gandi.net", "afternic", "parkingcrew", "sedoparking", "bodis")
    )
