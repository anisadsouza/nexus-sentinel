"""Threat-intelligence feeds (PhishTank, OpenPhish) as evidence.

Principle: a URL in a feed is intelligence *evidence*, not a verdict. A match
adds a bounded amount to the fused engine's log-odds (``FEED_EVIDENCE``) with a
plain reason naming the source and dates; reputation, analyst labels and other
evidence still apply, and there is no verdict floor. Feeds contain mistakes and
compromised legitimate sites, and phishing on shared platforms must never flag
the platform.

* Retrieval: ``FeedManager.refresh()`` downloads each source over TLS with a
  size limit and timeout; ``start_scheduler()`` repeats it every
  ``NEXUS_SENTINEL_FEED_INTERVAL_HOURS`` (default 6) in a background thread.
* Parsing and normalisation: http(s) URLs only, lower-case scheme and host,
  default port and fragment removed, ``www.`` kept as a separate host only for
  the domain key. Duplicates inside and across runs collapse to one row per
  (source, normalised URL), with ``first_seen`` / ``last_seen``.
* Unavailable or malformed feeds: the run is recorded as failed and the
  previous data is kept untouched. A download that parses to fewer than
  ``MIN_KEEP_RATIO`` of the previous size is treated as malformed (a truncated
  file must not "delist" thousands of URLs).
* Staleness: entries count as evidence only while their source had a
  successful run within ``STALE_HOURS`` and the entry was still listed then.
  Older listings are shown for context with no score effect.
* Matching: exact normalised URL (strong), or the same website when the
  website is not shared hosting, a popular site, an official brand domain or a
  known abused platform (weaker).
"""
from __future__ import annotations

import bz2
import csv
import io
import os
import threading
import urllib.request
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit, urlunsplit

from nexus_sentinel.domain_intel import registered_domain
from nexus_sentinel.reputation import reputation_for

SOURCES = {
    "openphish": {"name": "OpenPhish", "url": "https://openphish.com/feed.txt", "format": "lines"},
    "phishtank": {"name": "PhishTank", "url": "https://data.phishtank.com/data/online-valid.csv.bz2", "format": "phishtank"},
}
FEED_EVIDENCE = {"feed_url_listed": 2.0, "feed_domain_listed": 1.0}  # log-odds; no floor
STALE_HOURS = 48
MIN_KEEP_RATIO = 0.2
MAX_DOWNLOAD_BYTES = 200 * 1024 * 1024
MAX_URL_LENGTH = 2048
TIMEOUT_SECONDS = 120


class FeedError(ValueError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def normalise_feed_url(raw: str) -> str | None:
    """Canonical form used to compare URLs; None if it is not a usable http(s) URL."""
    text = str(raw or "").strip().replace("&amp;", "&")
    if not text or len(text) > MAX_URL_LENGTH or any(ch.isspace() for ch in text):
        return None
    try:
        parts = urlsplit(text)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not host:
        return None
    netloc = host if port in (None, 80 if scheme == "http" else 443) else f"{host}:{port}"
    if ":" in host and not host.startswith("["):
        netloc = f"[{host}]" if port is None else f"[{host}]:{port}"
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


def feed_domain(normalised: str) -> str:
    host = (urlsplit(normalised).hostname or "").lower()
    return registered_domain(host) or host


def parse_feed(fmt: str, payload: bytes) -> tuple[dict[str, dict[str, str]], int]:
    """Return ({normalised_url: {"url", "source_time", "target"}}, skipped_lines)."""
    entries: dict[str, dict[str, str]] = {}
    skipped = 0
    text = payload.decode("utf-8", errors="replace")
    if fmt == "lines":
        rows = ({"url": line} for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#"))
    elif fmt == "phishtank":
        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames or "url" not in reader.fieldnames:
            raise FeedError("PhishTank file has no 'url' column")
        rows = reader
    else:
        raise FeedError(f"Unknown feed format {fmt}")
    for row in rows:
        normalised = normalise_feed_url(row.get("url") or "")
        if normalised is None:
            skipped += 1
            continue
        if fmt == "phishtank" and str(row.get("verified", "yes")).lower() not in ("yes", "true", "1"):
            skipped += 1
            continue
        entries.setdefault(
            normalised,
            {
                "url": str(row.get("url")).strip()[:MAX_URL_LENGTH],
                "source_time": str(row.get("submission_time") or row.get("verification_time") or "")[:40],
                "target": str(row.get("target") or "")[:80],
            },
        )
    return entries, skipped


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    """Feeds decide verdict evidence, so they must not be readable or changeable
    on the network: refuse any redirect that leaves HTTPS."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not str(newurl).lower().startswith("https://"):
            raise FeedError(f"feed redirected away from HTTPS ({str(newurl)[:80]})")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _download(url: str) -> bytes:
    from nexus_sentinel.netsafe import trusted_tls_context

    if not url.lower().startswith("https://"):
        raise FeedError("feeds are only downloaded over HTTPS")
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=trusted_tls_context()), _HttpsOnlyRedirects())
    request = urllib.request.Request(url, headers={"User-Agent": "nexus-sentinel-feed/1.0"})
    with opener.open(request, timeout=TIMEOUT_SECONDS) as response:  # nosec B310: https only, fixed feed URLs
        raw = response.read(MAX_DOWNLOAD_BYTES + 1)
    if len(raw) > MAX_DOWNLOAD_BYTES:
        raise FeedError("download larger than the size limit")
    if url.split("?", 1)[0].endswith(".bz2"):
        decompressor = bz2.BZ2Decompressor()
        raw = decompressor.decompress(raw, MAX_DOWNLOAD_BYTES + 1)
        if len(raw) > MAX_DOWNLOAD_BYTES:
            raise FeedError("decompressed feed larger than the size limit")
    return raw


class FeedManager:
    def __init__(self, store, downloader=_download, sources: dict | None = None) -> None:
        self.store = store
        self.download = downloader
        self.sources = sources or SOURCES
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ---------------------------------------------------------------- refresh
    def refresh(self, only: str | None = None) -> list[dict[str, object]]:
        """Fetch every source (or one). Never raises: failures are recorded."""
        results = []
        with self._lock:  # one refresh at a time
            for key, source in self.sources.items():
                if only and key != only:
                    continue
                results.append(self._refresh_one(key, source))
        return results

    def refresh_in_background(self, on_refresh=None) -> bool:
        """Start a refresh thread; False if one is already running."""
        if self._lock.locked():
            return False

        def run() -> None:
            results = self.refresh()
            if on_refresh:
                try:
                    on_refresh(results)
                except Exception:
                    pass

        threading.Thread(target=run, name="nexus-feed-refresh", daemon=True).start()
        return True

    def _refresh_one(self, key: str, source: dict[str, str]) -> dict[str, object]:
        started = _now().isoformat()
        try:
            payload = self.download(source["url"])
            entries, skipped = parse_feed(source["format"], payload)
            previous = self.store.query_one("SELECT COUNT(*) AS n FROM feed_entries WHERE source = ? AND active = 1", (key,))["n"]
            if not entries:
                raise FeedError("feed parsed to zero URLs")
            if previous and len(entries) < previous * MIN_KEEP_RATIO:
                raise FeedError(f"feed shrank from {previous} to {len(entries)} URLs; treated as malformed, previous data kept")
            added = self._store_entries(key, entries)
            run = {"source": key, "status": "ok", "entries": len(entries), "added": added, "skipped": skipped, "error": None}
        except Exception as error:  # unavailable or malformed: keep previous data
            run = {"source": key, "status": "failed", "entries": 0, "added": 0, "skipped": 0, "error": str(error)[:300]}
        self.store.execute(
            "INSERT INTO feed_runs(source, started_at, finished_at, status, entries, added, skipped, error) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (key, started, _now().isoformat(), run["status"], run["entries"], run["added"], run["skipped"], run["error"]),
        )
        return run

    def _store_entries(self, key: str, entries: dict[str, dict[str, str]]) -> int:
        now = _now().isoformat()
        existing = {row["url_norm"] for row in self.store.query("SELECT url_norm FROM feed_entries WHERE source = ?", (key,))}
        with self.store.transaction() as conn:
            conn.execute("UPDATE feed_entries SET active = 0 WHERE source = ?", (key,))
            conn.executemany(
                "INSERT INTO feed_entries(source, url_norm, url, domain, first_seen, last_seen, source_time, target, active)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)"
                " ON CONFLICT(source, url_norm) DO UPDATE SET last_seen = excluded.last_seen, active = 1,"
                " source_time = COALESCE(NULLIF(excluded.source_time, ''), feed_entries.source_time)",
                [
                    (key, norm, item["url"], feed_domain(norm), now, now, item["source_time"], item["target"])
                    for norm, item in entries.items()
                ],
            )
        return len(set(entries) - existing)

    # ---------------------------------------------------------------- status
    def status(self) -> list[dict[str, object]]:
        out = []
        for key, source in self.sources.items():
            last_ok = self.store.query_one(
                "SELECT finished_at, entries FROM feed_runs WHERE source = ? AND status = 'ok' ORDER BY id DESC LIMIT 1", (key,)
            )
            last = self.store.query_one("SELECT finished_at, status, error FROM feed_runs WHERE source = ? ORDER BY id DESC LIMIT 1", (key,))
            active = self.store.query_one("SELECT COUNT(*) AS n FROM feed_entries WHERE source = ? AND active = 1", (key,))["n"]
            fresh = bool(last_ok) and _now() - datetime.fromisoformat(last_ok["finished_at"]) <= timedelta(hours=STALE_HOURS)
            out.append(
                {
                    "source": key,
                    "name": source["name"],
                    "listed_urls": active,
                    "last_success": last_ok["finished_at"] if last_ok else None,
                    "last_attempt": last["finished_at"] if last else None,
                    "last_status": last["status"] if last else "never",
                    "last_error": last["error"] if last else None,
                    "state": "fresh" if fresh else ("stale" if last_ok else "never loaded"),
                }
            )
        return out

    def _fresh_sources(self) -> dict[str, str]:
        """source -> time of its last successful run, for sources that are not stale."""
        fresh = {}
        cutoff = _now() - timedelta(hours=STALE_HOURS)
        for key in self.sources:
            row = self.store.query_one("SELECT finished_at FROM feed_runs WHERE source = ? AND status = 'ok' ORDER BY id DESC LIMIT 1", (key,))
            if row and datetime.fromisoformat(row["finished_at"]) >= cutoff:
                fresh[key] = row["finished_at"]
        return fresh

    # ---------------------------------------------------------------- matching
    def matches(self, url: str) -> list[dict[str, object]]:
        """Feed listings for a URL: exact URL first, then the same website (when safe to compare)."""
        normalised = normalise_feed_url(url)
        if not normalised:
            return []
        rows = [dict(row, match="url") for row in self.store.query("SELECT * FROM feed_entries WHERE url_norm = ?", (normalised,))]
        domain = feed_domain(normalised)
        if domain and website_match_allowed(urlsplit(normalised).hostname or ""):
            rows += [
                dict(row, match="domain")
                for row in self.store.query(
                    "SELECT * FROM feed_entries WHERE domain = ? AND url_norm != ? ORDER BY active DESC, last_seen DESC LIMIT 20",
                    (domain, normalised),
                )
            ]
        return rows

    def evidence(self, url: str) -> list[dict[str, object]]:
        """Engine evidence items from fresh, active listings (one strongest item)."""
        listings = self.matches(url)
        if not listings:
            return []
        fresh = self._fresh_sources()
        names = {key: source["name"] for key, source in self.sources.items()}
        for kind, rule in (("url", "feed_url_listed"), ("domain", "feed_domain_listed")):
            current = [row for row in listings if row["match"] == kind and row["active"] and row["source"] in fresh]
            if current:
                sources = sorted({names.get(row["source"], row["source"]) for row in current})
                first = min(row["first_seen"] for row in current)[:10]
                last = max(fresh[row["source"]] for row in current)[:10]
                what = "This exact link is" if kind == "url" else "Another link on this website is"
                return [
                    {
                        "rule": rule,
                        "label": "Listed in a phishing feed" if kind == "url" else "Website listed in a phishing feed",
                        "reason": f"{what} listed by {', '.join(sources)} (first seen {first}, still listed {last}). Feeds can contain mistakes, so this adds evidence rather than deciding.",
                        "log_odds": FEED_EVIDENCE[rule],
                        "sources": sources,
                        "first_seen": first,
                        "last_confirmed": last,
                    }
                ]
        return []

    def history_note(self, url: str) -> str | None:
        """Plain note for listings that no longer count (stale feed or delisted)."""
        listings = self.matches(url)
        if not listings or self.evidence(url):
            return None
        row = max(listings, key=lambda item: item["last_seen"])
        return f"Previously listed by {self.sources.get(row['source'], {}).get('name', row['source'])} (last seen {row['last_seen'][:10]}); no longer counted."

    def scan_matches(self, limit: int = 200, recent: int = 5000) -> list[dict[str, object]]:
        """Saved scans (newest ``recent``) whose exact URL is currently listed.

        ``missed`` marks scans the engine called safe: candidates for review."""
        out = []
        for row in self.store.query(
            "SELECT id, url, registered_domain, classification, risk_score, analyzed_at FROM scans ORDER BY id DESC LIMIT ?", (recent,)
        ):
            normalised = normalise_feed_url(row["url"])
            if not normalised:
                continue
            hits = self.store.query("SELECT source, first_seen FROM feed_entries WHERE url_norm = ? AND active = 1", (normalised,))
            if hits:
                out.append(
                    {
                        **dict(row),
                        "sources": sorted({hit["source"] for hit in hits}),
                        "first_listed": min(hit["first_seen"] for hit in hits),
                        "missed": row["classification"] == "safe",
                    }
                )
                if len(out) >= limit:
                    break
        return out

    # ---------------------------------------------------------------- scheduling
    def start_scheduler(self, interval_hours: float | None = None, first_delay: float = 30.0, on_refresh=None) -> None:
        if self._thread and self._thread.is_alive():
            return
        hours = interval_hours or float(os.environ.get("NEXUS_SENTINEL_FEED_INTERVAL_HOURS", "6") or 6)
        interval = max(hours, 0.25) * 3600

        def loop() -> None:
            delay = first_delay
            while not self._stop.wait(delay):
                results = self.refresh()
                if on_refresh:
                    try:
                        on_refresh(results)
                    except Exception:  # alerts must never stop the scheduler
                        pass
                delay = interval

        self._thread = threading.Thread(target=loop, name="nexus-feed-scheduler", daemon=True)
        self._thread.start()

    def stop_scheduler(self) -> None:
        self._stop.set()


def website_match_allowed(host: str) -> bool:
    """Whole-website matching is unsafe for shared hosting, popular sites and brands."""
    info = reputation_for(host)
    return not (info.get("user_content") or info.get("popular_rank") or info.get("official_brand"))
