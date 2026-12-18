"""Domain intelligence: registered-domain parsing, lexical traits and brand
impersonation detection (homoglyphs, typosquatting, combosquatting, brand
abuse in subdomains or paths).

Everything here is offline and deterministic so it can be used both at
analysis time and when building ML training features.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from ipaddress import ip_address
import math
import re
import unicodedata

# Multi-label public suffixes that matter most for phishing analysis. This is a
# deliberately small subset of the Public Suffix List, covering common ccTLD
# second levels plus "private" suffixes for free hosting platforms that are
# heavily abused (each customer gets their own subdomain).
MULTI_LABEL_SUFFIXES = frozenset(
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.nz", "org.nz", "co.za", "org.za", "co.jp", "ne.jp", "or.jp", "ac.jp",
        "co.in", "net.in", "org.in", "gov.in", "co.id", "or.id", "co.kr", "or.kr",
        "com.br", "net.br", "org.br", "gov.br", "com.mx", "com.ar", "com.co",
        "com.cn", "net.cn", "org.cn", "com.hk", "com.tw", "com.sg", "com.my",
        "com.ph", "com.vn", "com.tr", "com.pk", "com.ng", "com.eg", "com.sa",
        "co.il", "co.th", "in.th", "com.ua", "com.pl", "co.ke",
    }
)

FREE_HOSTING_SUFFIXES = frozenset(
    {
        "000webhostapp.com", "appspot.com", "azurewebsites.net", "blogspot.com",
        "firebaseapp.com", "github.io", "gitlab.io", "glitch.me", "herokuapp.com",
        "netlify.app", "ngrok.io", "ngrok-free.app", "pages.dev", "r2.dev",
        "repl.co", "replit.app", "surge.sh", "trycloudflare.com", "vercel.app",
        "web.app", "weebly.com", "wixsite.com", "workers.dev", "duckdns.org",
        "sharepoint.com", "godaddysites.com", "webflow.io", "framer.app",
        "square.site", "carrd.co", "ipfs.io", "dweb.link", "on.fleek.co",
    }
)

URL_SHORTENERS = frozenset(
    {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
        "cutt.ly", "rebrand.ly", "tiny.cc", "shorturl.at", "rb.gy", "t.ly",
        "s.id", "v.gd", "lnkd.in", "bl.ink", "short.io", "qrco.de",
    }
)

# Brand catalogue: brand -> (official registered domains, extra tokens that
# indicate the brand). Official domains are never flagged as impersonation.
BRAND_CATALOG: dict[str, dict[str, tuple[str, ...]]] = {
    "paypal": {"domains": ("paypal.com", "paypal.me", "paypalobjects.com"), "tokens": ("paypal",)},
    "microsoft": {
        "domains": (
            "microsoft.com", "live.com", "office.com", "office365.com", "outlook.com",
            "microsoftonline.com", "sharepoint.com", "onedrive.com", "msn.com",
            "windows.net", "azure.com", "bing.com", "skype.com", "xbox.com",
        ),
        "tokens": ("microsoft", "office365", "outlook", "onedrive", "sharepoint", "msonline"),
    },
    "apple": {"domains": ("apple.com", "icloud.com", "me.com"), "tokens": ("apple", "icloud", "appleid", "itunes")},
    "google": {
        "domains": ("google.com", "gmail.com", "youtube.com", "googleusercontent.com", "gstatic.com", "googleapis.com", "goo.gl"),
        "tokens": ("google", "gmail"),
    },
    "amazon": {
        "domains": ("amazon.com", "amazon.co.uk", "amazon.de", "amazon.in", "amazon.co.jp", "amazonaws.com", "aws.amazon.com", "primevideo.com"),
        "tokens": ("amazon", "amazn"),
    },
    "facebook": {"domains": ("facebook.com", "fb.com", "meta.com", "messenger.com", "fbcdn.net"), "tokens": ("facebook",)},
    "instagram": {"domains": ("instagram.com", "cdninstagram.com"), "tokens": ("instagram",)},
    "whatsapp": {"domains": ("whatsapp.com", "whatsapp.net", "wa.me"), "tokens": ("whatsapp",)},
    "netflix": {"domains": ("netflix.com", "nflxext.com"), "tokens": ("netflix",)},
    "dropbox": {"domains": ("dropbox.com", "dropboxusercontent.com"), "tokens": ("dropbox",)},
    "docusign": {"domains": ("docusign.com", "docusign.net"), "tokens": ("docusign",)},
    "adobe": {"domains": ("adobe.com", "adobelogin.com", "acrobat.com"), "tokens": ("adobe",)},
    "linkedin": {"domains": ("linkedin.com", "lnkd.in"), "tokens": ("linkedin",)},
    "chase": {"domains": ("chase.com", "jpmorganchase.com", "jpmorgan.com"), "tokens": ("jpmorgan",)},
    "wellsfargo": {"domains": ("wellsfargo.com", "wf.com"), "tokens": ("wellsfargo",)},
    "bankofamerica": {"domains": ("bankofamerica.com", "bofa.com"), "tokens": ("bankofamerica",)},
    "hsbc": {"domains": ("hsbc.com", "hsbc.co.uk"), "tokens": ("hsbc",)},
    "barclays": {"domains": ("barclays.com", "barclays.co.uk"), "tokens": ("barclays",)},
    "dhl": {"domains": ("dhl.com", "dhl.de"), "tokens": ()},
    "fedex": {"domains": ("fedex.com",), "tokens": ("fedex",)},
    "usps": {"domains": ("usps.com",), "tokens": ()},
    "coinbase": {"domains": ("coinbase.com",), "tokens": ("coinbase",)},
    "binance": {"domains": ("binance.com",), "tokens": ("binance",)},
    "metamask": {"domains": ("metamask.io",), "tokens": ("metamask",)},
    "steam": {"domains": ("steampowered.com", "steamcommunity.com"), "tokens": ("steamcommunity", "steampowered")},
    "netsuite": {"domains": ("netsuite.com",), "tokens": ("netsuite",)},
    "yahoo": {"domains": ("yahoo.com", "yahoo.co.jp"), "tokens": ("yahoo",)},
    "twitter": {"domains": ("twitter.com", "x.com", "t.co"), "tokens": ("twitter",)},
    "telegram": {"domains": ("telegram.org", "t.me"), "tokens": ("telegram",)},
}

# Unicode characters that render like ASCII letters (subset of the Unicode
# confusables table, focused on Latin/Cyrillic/Greek lookalikes).
_UNICODE_CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "ѕ": "s", "і": "i", "ј": "j", "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l",
    "ԛ": "q", "ԝ": "w", "к": "k", "м": "m", "т": "t", "в": "b", "н": "h",
    "ο": "o", "α": "a", "ν": "v", "ρ": "p", "τ": "t", "υ": "u", "ε": "e",
    "ι": "i", "κ": "k", "χ": "x", "ϲ": "c", "ɑ": "a", "ı": "i", "ℓ": "l",
    "ⅼ": "l", "ᴠ": "v", "ꮃ": "w", "ɢ": "g",
}
# ASCII-level lookalikes used by typosquatters.
_ASCII_LOOKALIKES = (("rn", "m"), ("vv", "w"), ("cl", "d"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("4", "a"), ("7", "t"))

_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")


@dataclass(frozen=True)
class ImpersonationFinding:
    brand: str
    technique: str
    matched: str
    detail: str
    severity: str  # high | medium | low

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class DomainProfile:
    hostname: str
    unicode_hostname: str
    registered_domain: str
    subdomain: str
    tld: str
    is_ip: bool
    is_punycode: bool
    has_non_ascii: bool
    uses_free_hosting: bool
    free_hosting_suffix: str | None
    is_url_shortener: bool
    official_brand: str | None
    label_entropy: float
    digit_ratio: float
    hostname_length: int
    impersonation: tuple[ImpersonationFinding, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, object]:
        payload = asdict(self)
        payload["impersonation"] = [finding.to_dict() for finding in self.impersonation]
        return payload


def registered_domain(hostname: str) -> str:
    """Return the registrable domain (eTLD+1) for a hostname."""
    host = (hostname or "").strip(".").lower()
    if not host or _is_ip(host):
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last_three = ".".join(labels[-3:])
    last_two = ".".join(labels[-2:])
    # Free hosting platforms behave like public suffixes: each customer owns
    # label + suffix.
    for suffix in FREE_HOSTING_SUFFIXES:
        if host.endswith("." + suffix):
            suffix_len = suffix.count(".") + 1
            return ".".join(labels[-(suffix_len + 1):])
    if last_two in MULTI_LABEL_SUFFIXES:
        return last_three
    return last_two


def public_suffix(hostname: str) -> str:
    domain = registered_domain(hostname)
    if not domain or _is_ip(domain):
        return ""
    return domain.split(".", 1)[1] if "." in domain else ""


def decode_hostname(hostname: str) -> str:
    """Decode punycode (xn--) labels to Unicode for display and analysis."""
    labels = []
    for label in (hostname or "").split("."):
        if label.startswith("xn--"):
            try:
                labels.append(label.encode("ascii").decode("idna"))
                continue
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


def confusable_skeleton(text: str) -> str:
    """Map lookalike characters to a canonical ASCII skeleton."""
    normalized = unicodedata.normalize("NFKC", text.lower())
    mapped = "".join(_UNICODE_CONFUSABLES.get(char, char) for char in normalized)
    # Strip combining marks (e.g. accented letters such as "pаypál").
    decomposed = unicodedata.normalize("NFKD", mapped)
    return "".join(char for char in decomposed if not unicodedata.combining(char))


def ascii_lookalike_variants(text: str) -> set[str]:
    variants = {text}
    for source, target in _ASCII_LOOKALIKES:
        for current in list(variants):
            if source in current:
                variants.add(current.replace(source, target))
    return variants


def damerau_levenshtein(first: str, second: str) -> int:
    """Optimal string alignment distance (adjacent transpositions count as 1)."""
    if first == second:
        return 0
    rows, cols = len(first) + 1, len(second) + 1
    table = [[0] * cols for _ in range(rows)]
    for i in range(rows):
        table[i][0] = i
    for j in range(cols):
        table[0][j] = j
    for i in range(1, rows):
        for j in range(1, cols):
            cost = 0 if first[i - 1] == second[j - 1] else 1
            table[i][j] = min(
                table[i - 1][j] + 1,
                table[i][j - 1] + 1,
                table[i - 1][j - 1] + cost,
            )
            if (
                i > 1
                and j > 1
                and first[i - 1] == second[j - 2]
                and first[i - 2] == second[j - 1]
            ):
                table[i][j] = min(table[i][j], table[i - 2][j - 2] + 1)
    return table[-1][-1]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    total = float(len(text))
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def official_brand_for(hostname: str) -> str | None:
    domain = registered_domain(hostname)
    host = (hostname or "").lower()
    for brand, entry in BRAND_CATALOG.items():
        for official in entry["domains"]:
            if domain == official or host == official or host.endswith("." + official):
                return brand
    return None


def profile_domain(hostname: str, path: str = "") -> DomainProfile:
    host = (hostname or "").strip(".").lower()
    unicode_host = decode_hostname(host)
    is_ip = _is_ip(host) or _is_numeric_ip_encoding(host)
    domain = registered_domain(host)
    tld = host.rsplit(".", 1)[-1] if "." in host and not is_ip else ""
    subdomain = host[: -len(domain)].rstrip(".") if domain and host.endswith(domain) else ""
    free_suffix = next(
        (suffix for suffix in FREE_HOSTING_SUFFIXES if host == suffix or host.endswith("." + suffix)),
        None,
    )
    main_label = domain.split(".", 1)[0] if domain else host
    official = official_brand_for(host)
    findings = () if (is_ip or official) else tuple(_detect_impersonation(host, unicode_host, domain, subdomain, path, free_suffix))

    return DomainProfile(
        hostname=host,
        unicode_hostname=unicode_host,
        registered_domain=domain,
        subdomain=subdomain,
        tld=tld,
        is_ip=is_ip,
        is_punycode=any(label.startswith("xn--") for label in host.split(".")),
        has_non_ascii=any(ord(char) > 127 for char in unicode_host),
        uses_free_hosting=free_suffix is not None,
        free_hosting_suffix=free_suffix,
        is_url_shortener=domain in URL_SHORTENERS or host in URL_SHORTENERS,
        official_brand=official,
        label_entropy=round(shannon_entropy(main_label), 4),
        digit_ratio=round(sum(char.isdigit() for char in host) / len(host), 4) if host else 0.0,
        hostname_length=len(host),
        impersonation=findings,
    )


def _detect_impersonation(
    host: str,
    unicode_host: str,
    domain: str,
    subdomain: str,
    path: str,
    free_suffix: str | None,
) -> list[ImpersonationFinding]:
    findings: list[ImpersonationFinding] = []
    seen: set[tuple[str, str]] = set()

    def add(brand: str, technique: str, matched: str, detail: str, severity: str) -> None:
        key = (brand, technique)
        if key in seen:
            return
        seen.add(key)
        findings.append(ImpersonationFinding(brand, technique, matched, detail, severity))

    unicode_domain = registered_domain(unicode_host) if unicode_host else domain
    main_label = unicode_domain.split(".", 1)[0]
    skeleton = confusable_skeleton(main_label)
    ascii_main = domain.split(".", 1)[0]
    has_unicode = any(ord(char) > 127 for char in main_label)
    sub_tokens = [token for token in _TOKEN_SPLIT.split(confusable_skeleton(subdomain)) if token]
    domain_tokens = [token for token in _TOKEN_SPLIT.split(skeleton) if token]
    path_tokens = [token for token in _TOKEN_SPLIT.split((path or "").lower()) if token]

    for brand, entry in BRAND_CATALOG.items():
        brand_tokens = {brand, *entry["tokens"]}

        # 1. Homoglyph: Unicode label whose skeleton equals the brand.
        if has_unicode and any(skeleton == token or skeleton.replace("-", "") == token for token in brand_tokens):
            add(brand, "homoglyph", unicode_host, f"'{unicode_host}' uses lookalike Unicode characters to spell '{brand}'.", "high")
            continue
        if has_unicode and any(token in skeleton for token in brand_tokens if len(token) >= 5):
            add(brand, "homoglyph", unicode_host, f"'{unicode_host}' hides the brand '{brand}' behind lookalike Unicode characters.", "high")
            continue

        # 2. ASCII lookalikes such as paypa1 / rnicrosoft.
        if not has_unicode and ascii_main not in brand_tokens:
            variants = ascii_lookalike_variants(ascii_main)
            variant_tokens = {
                token
                for variant in variants
                if variant != ascii_main
                for token in _TOKEN_SPLIT.split(variant)
                if token
            }
            if any(variant in brand_tokens for variant in variants) or (
                variant_tokens & brand_tokens
                and not set(_TOKEN_SPLIT.split(ascii_main)) & brand_tokens
            ):
                add(brand, "lookalike_characters", domain, f"'{domain}' swaps characters (e.g. 1→l, 0→o, rn→m) to imitate '{brand}'.", "high")
                continue

        # 3. Typosquatting: edit distance to the brand.
        for token in brand_tokens:
            if len(token) < 5 or ascii_main == token:
                continue
            distance = damerau_levenshtein(skeleton, token)
            limit = 1 if len(token) <= 8 else 2
            if 0 < distance <= limit:
                add(brand, "typosquatting", domain, f"'{domain}' is {distance} edit(s) away from '{token}'.", "high")
                break

        # 4. Combosquatting: brand token combined with other words in the registered label.
        if any(token in domain_tokens for token in brand_tokens) and len(domain_tokens) > 1:
            add(brand, "combosquatting", domain, f"'{domain}' combines '{brand}' with extra words on a domain the brand does not own.", "high")
        elif any(len(token) >= 6 and token in skeleton and skeleton != token for token in brand_tokens):
            add(brand, "combosquatting", domain, f"'{domain}' embeds '{brand}' inside a longer domain name.", "medium")
        elif skeleton in brand_tokens and domain.split(".", 1)[-1] not in {
            official.split(".", 1)[-1] for official in entry["domains"]
        } and len(skeleton) >= 4:
            add(brand, "tld_swap", domain, f"'{domain}' uses the '{brand}' name on a different domain ending.", "high")

        # 5. Brand used as a subdomain of an unrelated domain (paypal.com.evil.top).
        if any(token in sub_tokens for token in brand_tokens) or any(
            official.split(".")[0] in sub_tokens and "com" in sub_tokens for official in entry["domains"]
        ):
            add(brand, "brand_in_subdomain", host, f"'{brand}' appears in the subdomain of '{domain}', which the brand does not own.", "high" if free_suffix is None else "medium")

        # 6. Brand in the path of an unrelated site.
        if any(token in path_tokens for token in brand_tokens if len(token) >= 4):
            add(brand, "brand_in_path", host, f"The link path mentions '{brand}' but the site is '{domain}'.", "low")

    if free_suffix and findings:
        add(findings[0].brand, "brand_on_free_hosting", host, f"Brand content is hosted on the free platform '{free_suffix}'.", "medium")
    return findings


def _is_ip(host: str) -> bool:
    try:
        ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def _is_numeric_ip_encoding(host: str) -> bool:
    """Detect decimal (3232235777), hex (0xc0a80101) or octal-dotted IP hosts."""
    if re.fullmatch(r"\d{8,10}", host):
        return 0 < int(host) <= 0xFFFFFFFF
    if re.fullmatch(r"0x[0-9a-f]{1,8}", host):
        return True
    parts = host.split(".")
    if len(parts) == 4 and all(re.fullmatch(r"0x[0-9a-f]+|0[0-7]+|\d+", part) for part in parts):
        return any(part.startswith("0") and len(part) > 1 for part in parts)
    return False
