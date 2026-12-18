"""Alerts: tell people when something needs attention.

Alerts are stored in SQLite (shown in the dashboard's Alerts tab) and can also
be sent to a webhook (``NEXUS_SENTINEL_ALERT_WEBHOOK``, https only, public
addresses only, signed with HMAC-SHA256 when ``NEXUS_SENTINEL_ALERT_SECRET`` is
set). Each alert has a ``dedupe_key`` so the same event never alerts twice.

What raises an alert:

* **Watched website changed**: a website on the watchlist got a different
  verdict, new IP addresses or a new certificate than its previous saved scan.
* **Confirmed phishing back online**: a website an analyst confirmed as
  phishing was scanned again and its page loaded.
* **Phishing campaign found / grew**: a campaign reached a phishing verdict,
  or gained websites since the last alert.
* **Possible missed phishing**: a saved link the engine called safe is listed
  in a fresh threat feed (a review candidate, not a verdict).
* **Threat feed problem**: a feed failed or went stale.
* **Drift**: the last 7 days of saved scans look different from the 30 days
  before (population stability index over the engine's probability and HTTPS
  share). Means "re-check the model", not "something is wrong".
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import threading
from datetime import datetime, timedelta, timezone

SEVERITIES = ("info", "warning", "high")
DRIFT_PSI = 0.2            # common rule of thumb: > 0.2 is a significant shift
DRIFT_MIN_SCANS = 200      # per window, below this PSI is too noisy
CHECK_INTERVAL_SECONDS = 600


def _now() -> datetime:
    return datetime.now(timezone.utc)


class AlertManager:
    def __init__(self, service, webhook_url: str | None = None, sender=None) -> None:
        self.service = service
        self.store = service.store
        self.webhook_url = webhook_url if webhook_url is not None else os.environ.get("NEXUS_SENTINEL_ALERT_WEBHOOK", "").strip()
        self.secret = os.environ.get("NEXUS_SENTINEL_ALERT_SECRET", "")
        self.sender = sender or _post_webhook
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ---------------------------------------------------------------- core
    def raise_alert(self, kind: str, severity: str, title: str, detail: str, subject: str, key: str) -> dict[str, object] | None:
        """Store an alert unless one with the same key exists. Returns the new alert or None."""
        severity = severity if severity in SEVERITIES else "info"
        created = _now().isoformat()
        inserted = self.store.execute(
            "INSERT OR IGNORE INTO alerts(created_at, kind, severity, title, detail, subject, dedupe_key, read, delivered)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0)",
            (created, kind, severity, title[:300], detail[:2000], subject[:300], key[:400]),
        )
        if not inserted:
            return None
        alert = dict(self.store.query_one("SELECT * FROM alerts WHERE dedupe_key = ?", (key[:400],)))
        if self.webhook_url:
            threading.Thread(target=self._deliver, args=(alert,), daemon=True).start()
        return alert

    def _deliver(self, alert: dict[str, object]) -> None:
        payload = json.dumps({key: alert[key] for key in ("id", "created_at", "kind", "severity", "title", "detail", "subject")}).encode()
        headers = {"Content-Type": "application/json", "User-Agent": "nexus-sentinel-alerts/1.0"}
        if self.secret:
            headers["X-Nexus-Signature"] = "sha256=" + hmac.new(self.secret.encode(), payload, hashlib.sha256).hexdigest()
        try:
            ok = self.sender(self.webhook_url, payload, headers)
        except Exception:
            ok = False
        self.store.execute("UPDATE alerts SET delivered = ? WHERE id = ?", (1 if ok else -1, alert["id"]))

    def list(self, limit: int = 100, unread_only: bool = False) -> list[dict[str, object]]:
        sql = "SELECT * FROM alerts" + (" WHERE read = 0" if unread_only else "") + " ORDER BY id DESC LIMIT ?"
        return [dict(row) for row in self.store.query(sql, (max(1, min(limit, 500)),))]

    def unread_count(self) -> int:
        return int(self.store.query_one("SELECT COUNT(*) AS n FROM alerts WHERE read = 0")["n"])

    def mark_read(self, alert_id: int | None = None) -> int:
        if alert_id is None:
            return self.store.execute("UPDATE alerts SET read = 1 WHERE read = 0")
        return self.store.execute("UPDATE alerts SET read = 1 WHERE id = ?", (alert_id,))

    # ---------------------------------------------------------------- watchlist
    def watch(self, domain: str, note: str = "") -> dict[str, object]:
        from nexus_sentinel.domain_intel import registered_domain

        cleaned = str(domain or "").strip().lower().rstrip(".")
        if "://" in cleaned:
            from urllib.parse import urlsplit

            cleaned = (urlsplit(cleaned).hostname or "").lower()
        cleaned = registered_domain(cleaned) or cleaned
        if not cleaned or len(cleaned) > 253 or "." not in cleaned or any(ch.isspace() for ch in cleaned):
            raise ValueError("Enter a website name such as example.com.")
        self.store.execute(
            "INSERT INTO watchlist(domain, added_at, note) VALUES (?, ?, ?) ON CONFLICT(domain) DO UPDATE SET note = excluded.note",
            (cleaned, _now().isoformat(), str(note or "")[:300]),
        )
        return {"domain": cleaned, "note": note}

    def unwatch(self, domain: str) -> bool:
        return bool(self.store.execute("DELETE FROM watchlist WHERE domain = ?", (str(domain or "").strip().lower(),)))

    def watchlist(self) -> list[dict[str, object]]:
        return [dict(row) for row in self.store.query("SELECT domain, added_at, note FROM watchlist ORDER BY domain")]

    # ---------------------------------------------------------------- triggers
    def on_records_saved(self, records) -> None:
        """Cheap checks for newly saved scans (watchlist, confirmed sites back online)."""
        domains = sorted({str(r.extracted_features.get("registered_domain") or "") for r in records} - {""})
        if not domains:
            return
        marks = ",".join("?" * len(domains))
        watched = {row["domain"] for row in self.store.query(f"SELECT domain FROM watchlist WHERE domain IN ({marks})", domains)}
        confirmed = {d for d, label in self.service.feedback.labels_for_domains(domains).items() if label == "phishing"}
        for record in records:
            domain = str(record.extracted_features.get("registered_domain") or "")
            if domain in watched:
                self._check_watched(domain)
            if domain in confirmed and record.content_analysis.get("status") == "fetched":
                self.raise_alert(
                    "confirmed_back_online",
                    "high",
                    f"Confirmed phishing site is online: {domain}",
                    f"{record.url} loaded when it was checked on {record.analyzed_at[:16].replace('T', ' ')}. "
                    "A reviewer had confirmed this website as phishing. Consider blocking it or requesting a takedown.",
                    domain,
                    f"online:{domain}:{record.analyzed_at[:10]}",
                )

    def _check_watched(self, domain: str) -> None:
        rows = self.store.query(
            "SELECT id, url, classification, record_json FROM scans WHERE registered_domain = ? ORDER BY id DESC LIMIT 2", (domain,)
        )
        if len(rows) < 2:
            return
        new, old = json.loads(rows[0]["record_json"]), json.loads(rows[1]["record_json"])
        changes = []
        if rows[0]["classification"] != rows[1]["classification"]:
            changes.append(f"verdict changed from {rows[1]['classification']} to {rows[0]['classification']}")
        new_infra, old_infra = new.get("infrastructure") or {}, old.get("infrastructure") or {}
        if new_infra.get("status") == "collected" and old_infra.get("status") == "collected":
            new_ips, old_ips = _ips(new_infra), _ips(old_infra)
            if new_ips - old_ips:
                changes.append("new IP addresses: " + ", ".join(sorted(new_ips - old_ips)[:5]))
            new_cert = ((new_infra.get("tls") or {}).get("sha256") or "")
            old_cert = ((old_infra.get("tls") or {}).get("sha256") or "")
            if new_cert and old_cert and new_cert != old_cert:
                changes.append("new TLS certificate")
        if changes:
            self.raise_alert(
                "watch_changed",
                "high" if rows[0]["classification"] == "phishing" else "warning",
                f"Watched website changed: {domain}",
                "; ".join(changes).capitalize() + ".",
                domain,
                f"watch:{domain}:{rows[0]['id']}",
            )

    def check_campaigns(self) -> None:
        for campaign in self.service.graph.campaigns():
            if campaign.get("verdict") not in ("phishing_campaign", "confirmed_phishing_campaign"):
                continue
            size = int(campaign.get("size") or 0)
            domains = ", ".join(campaign.get("domains", [])[:5])
            self.raise_alert(
                "campaign",
                "high" if campaign.get("status") == "active" else "warning",
                f"Phishing campaign: {size} linked websites",
                f"{domains}{' and more' if size > 5 else ''}. Shared: "
                + ", ".join(sorted({str(item.get('label')).lower() for item in campaign.get('linking_evidence', [])})[:4])
                + f". Urgency {campaign.get('priority', 0)}/100.",
                str(campaign["id"]),
                f"campaign:{campaign['id']}:{size}",  # a new alert only when it grows
            )

    def on_feed_refresh(self, runs: list[dict[str, object]]) -> None:
        for run in runs:
            if run.get("status") == "failed":
                self.raise_alert(
                    "feed_problem",
                    "warning",
                    f"Threat feed could not be updated: {run['source']}",
                    f"{run.get('error') or 'Unknown error'}. The previous list is kept; it stops counting as evidence after 48 hours.",
                    str(run["source"]),
                    f"feed:{run['source']}:{_now().date()}",
                )
        for match in self.service.feeds.scan_matches(limit=200):
            if match["missed"]:
                self.raise_alert(
                    "possible_miss",
                    "warning",
                    f"Possible missed phishing: {match['registered_domain']}",
                    f"{match['url']} was judged safe ({match['risk_score']}/100) but is now listed by {', '.join(match['sources'])}. "
                    "Please review it; feeds can contain mistakes.",
                    str(match["registered_domain"]),
                    f"miss:{match['id']}",
                )

    def check_feed_health(self) -> None:
        for feed in self.service.feeds.status():
            if feed["state"] == "stale":
                self.raise_alert(
                    "feed_problem",
                    "warning",
                    f"Threat feed is out of date: {feed['name']}",
                    f"Last successful update {str(feed['last_success'])[:16].replace('T', ' ')}. Its listings no longer count as evidence.",
                    feed["source"],
                    f"stale:{feed['source']}:{_now().date()}",
                )

    def check_drift(self) -> dict[str, object] | None:
        now = _now()
        recent = self._window(now - timedelta(days=7), now)
        baseline = self._window(now - timedelta(days=37), now - timedelta(days=7))
        if len(recent) < DRIFT_MIN_SCANS or len(baseline) < DRIFT_MIN_SCANS:
            return None
        probability = psi([p for p, _h in baseline], [p for p, _h in recent], bins=10)
        https = psi([h for _p, h in baseline], [h for _p, h in recent], bins=2)
        result = {"probability_psi": round(probability, 3), "https_psi": round(https, 3), "recent": len(recent), "baseline": len(baseline)}
        if max(probability, https) > DRIFT_PSI:
            self.raise_alert(
                "drift",
                "info",
                "New links look different from before",
                f"Compared with the previous 30 days, the last 7 days of saved checks differ (stability index: scores {result['probability_psi']}, "
                f"HTTPS share {result['https_psi']}; above {DRIFT_PSI} is a notable shift). Consider re-checking accuracy or retraining.",
                "model",
                f"drift:{now.date()}",
            )
        return result

    def _window(self, start: datetime, end: datetime) -> list[tuple[float, float]]:
        values = []
        for row in self.store.query(
            "SELECT record_json FROM scans WHERE analyzed_at >= ? AND analyzed_at < ? ORDER BY id DESC LIMIT 5000",
            (start.isoformat(), end.isoformat()),
        ):
            record = json.loads(row["record_json"])
            probability = (record.get("risk_engine") or {}).get("probability")
            if probability is None:
                continue
            values.append((float(probability), 1.0 if (record.get("extracted_features") or {}).get("uses_https") else 0.0))
        return values

    # ---------------------------------------------------------------- scheduling
    def run_checks(self) -> None:
        for check in (self.check_campaigns, self.check_feed_health, self.check_drift):
            try:
                check()
            except Exception:  # one failing check must not stop the others
                pass

    def start_scheduler(self, interval: float = CHECK_INTERVAL_SECONDS, first_delay: float = 60.0) -> None:
        if self._thread and self._thread.is_alive():
            return

        def loop() -> None:
            delay = first_delay
            while not self._stop.wait(delay):
                self.run_checks()
                delay = interval

        self._thread = threading.Thread(target=loop, name="nexus-alert-checks", daemon=True)
        self._thread.start()


def _ips(infra: dict) -> set[str]:
    dns = infra.get("dns") or {}
    found = set(dns.get("a") or []) | set(dns.get("aaaa") or [])
    found |= {str(item.get("ip")) for item in infra.get("addresses") or [] if isinstance(item, dict) and item.get("ip")}
    return found


def psi(expected: list[float], actual: list[float], bins: int = 10) -> float:
    """Population stability index between two samples of values in [0, 1]."""
    def shares(values):
        counts = [0] * bins
        for value in values:
            counts[min(int(max(value, 0.0) * bins), bins - 1)] += 1
        total = max(len(values), 1)
        return [max(count / total, 1e-4) for count in counts]

    e, a = shares(expected), shares(actual)
    return sum((ai - ei) * math.log(ai / ei) for ei, ai in zip(e, a))


def _post_webhook(url: str, payload: bytes, headers: dict[str, str]) -> bool:
    """POST to a public https endpoint, with the same SSRF protection as live checks."""
    from nexus_sentinel.netsafe import FetchPolicy, _PinnedHTTPSConnection, resolve_public_addresses, trusted_tls_context, validate_url

    # Private addresses only with an explicit, webhook-specific switch (an
    # intranet receiver); the live-inspection setting does not apply here.
    allow_private = os.environ.get("NEXUS_SENTINEL_ALERT_WEBHOOK_ALLOW_PRIVATE", "").strip() == "1"
    policy = FetchPolicy(allowed_ports=frozenset({443}), allow_private=allow_private)
    scheme, host, port, target = validate_url(url, policy)
    if scheme != "https":
        return False
    address = resolve_public_addresses(host, port, policy)[0]
    context = trusted_tls_context()
    if context is None:
        return False
    connection = _PinnedHTTPSConnection(host, port, address, timeout=10, context=context)
    try:
        connection.request("POST", target, body=payload, headers=headers)
        response = connection.getresponse()
        response.read(1024)
        return 200 <= response.status < 300
    finally:
        connection.close()
