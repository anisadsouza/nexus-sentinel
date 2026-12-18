"""Infrastructure evidence for a hostname: DNS records, hosting providers,
TLS certificate details and domain registration age (RDAP).

All network access is read-only. RDAP is fetched through the SSRF-safe
client, and DNS uses a configured resolver.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from functools import lru_cache
import json
import os
import time

from nexus_sentinel.dns_client import DNSError, query
from nexus_sentinel.domain_intel import registered_domain
from nexus_sentinel.netsafe import FetchPolicy, is_public_address, safe_fetch

# Substrings in NS / CNAME / PTR / server headers that identify shared
# providers. Shared provider infrastructure is weak evidence of a relationship
# between two sites, so the graph down-weights it.
PROVIDER_MARKERS = {
    "cloudflare": ("cloudflare", "cf-ns"),
    "amazon-aws": ("amazonaws", "awsdns", "cloudfront", "awsglobalaccelerator"),
    "google-cloud": ("googledomains", "googlehosted", "ghs.google", "googleusercontent", "1e100.net"),
    "microsoft-azure": ("azure", "windows.net", "azurewebsites", "trafficmanager"),
    "akamai": ("akamai", "edgekey", "edgesuite"),
    "fastly": ("fastly",),
    "vercel": ("vercel",),
    "netlify": ("netlify",),
    "github-pages": ("github.io", "githubusercontent"),
    "godaddy": ("domaincontrol", "secureserver"),
    "ns1": ("nsone.net",),
    "microsoft-365-mail": ("protection.outlook.com",),
    "google-workspace-mail": ("aspmx.l.google.com", "googlemail.com"),
    "namecheap": ("registrar-servers", "namecheaphosting"),
    "digitalocean": ("digitalocean",),
    "hostinger": ("hostinger", "dns-parking"),
    "ovh": ("ovh.net", "ovh.com"),
    "hetzner": ("hetzner", "your-server.de"),
    "wix": ("wixdns", "wix.com"),
    "squarespace": ("squarespace",),
    "shopify": ("myshopify", "shopify"),
}


def collect_infrastructure(
    hostname: str,
    fetch_peer_ip: str | None = None,
    tls: dict[str, object] | None = None,
    server_header: str | None = None,
    timeout: float = 2.0,
) -> dict[str, object]:
    return assemble_infrastructure(
        gather_network_facts(hostname, timeout), fetch_peer_ip, tls, server_header
    )


def gather_network_facts(hostname: str, timeout: float = 2.0) -> dict[str, object]:
    """The slow part (DNS + RDAP). Safe to run in parallel with the page fetch."""
    host = (hostname or "").strip(".").lower()
    domain = registered_domain(host)
    started = time.monotonic()
    if _is_ip_literal(host):
        dns: dict[str, object] = {"status": "not_applicable", "a": [host], "aaaa": [], "cname": [], "ns": [], "mx": [],
                                  "spf": None, "rcode": None, "resolves": True, "has_mail_server": False, "errors": []}
        registration: dict[str, object] = {"status": "not_applicable"}
    else:
        dns = _collect_dns(host, domain, timeout)
        if not _rdap_enabled():
            registration = {"status": "disabled"}
        elif dns.get("rcode") == "NXDOMAIN" or "." not in domain:
            registration = {"status": "unavailable", "reason": "domain does not exist"}
        else:
            registration = lookup_registration(domain)
    return {
        "host": host,
        "domain": domain,
        "dns": dns,
        "registration": registration,
        "elapsed_ms": int((time.monotonic() - started) * 1000),
    }


def assemble_infrastructure(
    facts: dict[str, object],
    fetch_peer_ip: str | None = None,
    tls: dict[str, object] | None = None,
    server_header: str | None = None,
) -> dict[str, object]:
    dns = dict(facts["dns"])
    addresses = sorted(set(dns.get("a", [])) | set(dns.get("aaaa", [])) | ({fetch_peer_ip} if fetch_peer_ip else set()))
    provider_text = " ".join(
        [*dns.get("ns", []), *dns.get("cname", []), *dns.get("mx", []), server_header or ""]
    ).lower()
    return {
        "status": "collected" if dns.get("status") in {"ok", "not_applicable"} else "partial",
        "hostname": facts["host"],
        "registered_domain": facts["domain"],
        "dns": dns,
        "addresses": [{"ip": address, "public": is_public_address(address)} for address in addresses[:20]],
        "server_ip": fetch_peer_ip,
        "server_header": (server_header or "")[:120] or None,
        "providers": sorted(
            provider for provider, markers in PROVIDER_MARKERS.items() if any(marker in provider_text for marker in markers)
        ),
        "tls": _enrich_tls(tls),
        "registration": facts["registration"],
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "elapsed_ms": facts.get("elapsed_ms"),
    }


def _is_ip_literal(host: str) -> bool:
    from ipaddress import ip_address

    try:
        ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def _collect_dns(host: str, domain: str, timeout: float) -> dict[str, object]:
    lookups = {
        "a": (host, "A"),
        "aaaa": (host, "AAAA"),
        "cname": (host, "CNAME"),
        "ns": (domain, "NS"),
        "mx": (domain, "MX"),
        "txt": (domain, "TXT"),
    }
    result: dict[str, object] = {key: [] for key in lookups}
    errors: list[str] = []
    rcode = None

    def run(item):
        key, (name, rtype) = item
        try:
            response = query(name, rtype, timeout=timeout)
            return key, response.rcode, response.values(rtype), None
        except (DNSError, OSError, ValueError) as error:
            return key, None, [], str(error)

    with ThreadPoolExecutor(max_workers=len(lookups)) as pool:
        for key, code, values, error in pool.map(run, lookups.items()):
            if error:
                errors.append(f"{key}: {error}")
                continue
            if key == "a":
                rcode = code
            if key == "txt":
                result["spf"] = next((value for value in values if value.lower().startswith("v=spf1")), None)
                values = []
            elif key == "mx":
                values = sorted(values, key=lambda value: int(value.split(" ", 1)[0]) if value.split(" ", 1)[0].isdigit() else 0)
                values = [value.split(" ", 1)[1] if " " in value else value for value in values]
                # RFC 7505 "null MX" (a single "." target): the domain
                # explicitly accepts no mail.
                result["null_mx"] = bool(values) and all(not value.strip(".") for value in values)
                values = [value for value in values if value.strip(".")]
            result[key] = sorted(set(values)) if key != "mx" else values

    result.pop("txt", None)
    result.setdefault("spf", None)
    result["rcode"] = rcode
    result["resolves"] = bool(result["a"] or result["aaaa"])
    result["has_mail_server"] = bool(result["mx"])
    result.setdefault("null_mx", False)
    result["errors"] = errors
    result["status"] = "ok" if rcode is not None else "unavailable"
    return result


def _enrich_tls(tls: dict[str, object] | None) -> dict[str, object] | None:
    if not tls:
        return None
    enriched = dict(tls)
    now = datetime.now(timezone.utc)
    for key, target in (("not_before", "age_days"), ("not_after", "days_until_expiry")):
        value = tls.get(key)
        if not value:
            enriched[target] = None
            continue
        try:
            moment = datetime.fromisoformat(str(value))
        except ValueError:
            enriched[target] = None
            continue
        delta = (now - moment) if target == "age_days" else (moment - now)
        enriched[target] = delta.days
    issuer = str(tls.get("issuer") or "").lower()
    enriched["free_certificate_authority"] = any(name in issuer for name in ("let's encrypt", "zerossl", "cloudflare", "google trust services"))
    return enriched


def _rdap_enabled() -> bool:
    return os.environ.get("NEXUS_SENTINEL_RDAP", "1").strip() != "0"


@lru_cache(maxsize=4096)
def lookup_registration(domain: str) -> dict[str, object]:
    """Registration date and registrar from RDAP (cached per process)."""
    policy = FetchPolicy.from_env(timeout=4.0, total_deadline=8.0, max_bytes=300_000, max_redirects=3)
    result = safe_fetch(f"https://rdap.org/domain/{domain}", policy)
    if not result.ok or result.status != 200:
        return {"status": "unavailable", "reason": result.error or f"HTTP {result.status}"}
    try:
        payload = json.loads(result.body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return {"status": "unavailable", "reason": "RDAP response was not JSON"}
    return parse_rdap(payload, source=result.final_url)


def parse_rdap(payload: dict, source: str | None = None) -> dict[str, object]:
    events = {
        str(event.get("eventAction", "")).lower(): event.get("eventDate")
        for event in payload.get("events", []) if isinstance(event, dict)
    }
    created = events.get("registration")
    registrar = None
    for entity in payload.get("entities", []) or []:
        if isinstance(entity, dict) and "registrar" in (entity.get("roles") or []):
            registrar = _vcard_name(entity.get("vcardArray"))
            break
    age_days = None
    if created:
        try:
            created_at = datetime.fromisoformat(str(created).replace("Z", "+00:00"))
            if created_at.tzinfo is None:
                created_at = created_at.replace(tzinfo=timezone.utc)
            age_days = (datetime.now(timezone.utc) - created_at).days
        except ValueError:
            age_days = None
    return {
        "status": "found",
        "created": created,
        "updated": events.get("last changed"),
        "expires": events.get("expiration"),
        "age_days": age_days,
        "registrar": registrar,
        "statuses": list(payload.get("status", []))[:10],
        "source": source,
    }


def _vcard_name(vcard) -> str | None:
    try:
        for item in vcard[1]:
            if item[0] == "fn":
                return str(item[3])[:120]
    except (TypeError, IndexError):
        return None
    return None
