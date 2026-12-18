"""Domain reputation context for the risk engine (stdlib only).

* ``popular_domains.txt.gz``: the most visited registered domains, generated
  from the Tranco research list by ``scripts/update_reputation_list.py``.
* Official brand domains come from ``domain_intel.BRAND_CATALOG``.

Popularity is *evidence*, not an allowlist. It is never applied to hosts where
anyone can publish content (free hosting, file sharing, forms, shorteners),
because phishing pages are routinely hosted on popular platforms.
"""

from __future__ import annotations

from functools import lru_cache
import gzip
from pathlib import Path

from nexus_sentinel.domain_intel import (
    FREE_HOSTING_SUFFIXES,
    URL_SHORTENERS,
    official_brand_for,
    registered_domain,
)

POPULAR_LIST_PATH = Path(__file__).resolve().parent / "data" / "popular_domains.txt.gz"
ABUSED_PLATFORMS_PATH = Path(__file__).resolve().parent / "data" / "abused_platforms.txt"

# Popularity belongs to a site's own pages. On multi-tenant platforms the
# first label is chosen by the customer, so only the apex, www and these
# common service labels inherit the registered domain's popularity.
SERVICE_LABELS = frozenset(
    {
        "www", "docs", "developer", "developers", "support", "help", "accounts", "account", "login", "signin",
        "auth", "id", "sso", "mail", "store", "shop", "blog", "news", "en", "m", "mobile", "app", "my", "portal",
        "status", "learn", "community", "forum", "forums", "api", "cloud", "console", "dashboard", "pay",
        "checkout", "secure", "online", "myaccount", "wiki", "web", "about", "careers", "investor", "investors",
    }
)

# Hosts and suffixes where any user can publish a page or file.
USER_CONTENT_HOSTS = frozenset(
    {
        *FREE_HOSTING_SUFFIXES,
        *URL_SHORTENERS,
        "docs.google.com", "drive.google.com", "sites.google.com", "forms.gle", "script.google.com",
        "storage.googleapis.com", "firebasestorage.googleapis.com", "googleusercontent.com",
        "amazonaws.com", "cloudfront.net", "windows.net", "azureedge.net", "azurefd.net",
        "dropboxusercontent.com", "dl.dropbox.com", "1drv.ms", "onedrive.live.com",
        "forms.office.com", "forms.microsoft.com", "notion.site", "wordpress.com", "medium.com",
        "linktr.ee", "telegra.ph", "t.me", "wa.me", "githubusercontent.com", "gitbook.io",
        "canva.site", "my.canva.site", "mailchimpsites.com", "mystrikingly.com", "jimdosite.com",
        "yolasite.com", "squarespace.com", "typeform.com", "jotform.com", "surveymonkey.com",
        "zohopublic.com", "hs-sites.com", "hubspotpagebuilder.com", "webcindario.com", "tilda.ws",
        "wix.com", "mybluehost.me", "translate.goog", "ipfs.dweb.link", "cloudflare-ipfs.com",
        "r2.cloudflarestorage.com", "backblazeb2.com", "digitaloceanspaces.com", "pinata.cloud",
        "website.yandexcloud.net", "myshopify.com", "bubbleapps.io", "softr.app", "glide.page",
    }
)


@lru_cache(maxsize=1)
def _popular_ranks() -> dict[str, int]:
    if not POPULAR_LIST_PATH.exists():
        return {}
    ranks: dict[str, int] = {}
    with gzip.open(POPULAR_LIST_PATH, "rt", encoding="utf-8") as handle:
        for rank, line in enumerate(handle, start=1):
            domain = line.strip().lower()
            if domain and not domain.startswith("#") and domain not in ranks:
                ranks[domain] = rank
    return ranks


@lru_cache(maxsize=1)
def _abused_platforms() -> frozenset[str]:
    if not ABUSED_PLATFORMS_PATH.exists():
        return frozenset()
    return frozenset(
        line.strip().lower()
        for line in ABUSED_PLATFORMS_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    )


def popular_list_size() -> int:
    return len(_popular_ranks())


def is_user_content_host(host: str) -> bool:
    host = (host or "").lower().rstrip(".")
    return any(host == entry or host.endswith("." + entry) for entry in USER_CONTENT_HOSTS)


def reputation_for(host: str) -> dict[str, object]:
    host = (host or "").lower().rstrip(".")
    domain = registered_domain(host) or host
    user_content = is_user_content_host(host) or domain in _abused_platforms()
    official = None if is_user_content_host(host) else official_brand_for(host)
    rank = None
    if not user_content and _inherits_popularity(host, domain):
        rank = _popular_ranks().get(domain)
    return {
        "registered_domain": domain,
        "popular_rank": rank,
        "official_brand": official,
        "user_content": user_content and not official,
    }


def _inherits_popularity(host: str, domain: str) -> bool:
    if host == domain:
        return True
    labels = host[: -len(domain)].rstrip(".").split(".")
    return len(labels) == 1 and labels[0] in SERVICE_LABELS
