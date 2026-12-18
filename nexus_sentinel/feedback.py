"""Analyst feedback: confirmed labels for URLs or whole domains.

* A label overrides the automatic verdict on later scans of the same URL (or
  any URL on the domain, for domain-scope labels). The automatic verdict is
  kept next to it, so every override is auditable.
* Feedback measures the engine on real use: how often analysts confirm or
  reject its verdicts (observed false positives and false negatives).
* ``export_rows`` produces a labelled dataset (URLs, Labels) for retraining,
  closing the human-in-the-loop cycle.

Only the latest active entry per URL or domain counts; older entries are kept
(inactive) as history.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterator

from nexus_sentinel.store import Store
from nexus_sentinel.training import domain_of

LABELS = ("phishing", "legitimate")
SCOPES = ("url", "domain")
MAX_NOTE = 1000
MAX_ANALYST = 80


class FeedbackError(ValueError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _row(row) -> dict[str, object]:
    return {key: row[key] for key in row.keys()}


class FeedbackStore:
    def __init__(self, store: Store) -> None:
        self._store = store

    def add(
        self,
        url: str,
        label: str,
        scope: str = "url",
        note: str = "",
        analyst: str = "",
        record: dict[str, object] | None = None,
    ) -> dict[str, object]:
        url = str(url or "").strip()
        if not url or len(url) > 4096:
            raise FeedbackError("A URL is required.")
        if label not in LABELS:
            raise FeedbackError(f"Label must be one of: {', '.join(LABELS)}.")
        if scope not in SCOPES:
            raise FeedbackError(f"Scope must be one of: {', '.join(SCOPES)}.")
        domain = domain_of(url)
        if not domain:
            raise FeedbackError("Could not read a domain from the URL.")
        engine = (record or {}).get("risk_engine") or {}
        automatic = engine.get("automatic") or {}
        engine_classification = automatic.get("classification") or (record or {}).get("classification")
        engine_probability = automatic.get("probability") if automatic else engine.get("probability")
        with self._store.transaction() as conn:
            if scope == "url":
                conn.execute("UPDATE feedback SET active = 0 WHERE active = 1 AND scope = 'url' AND url = ?", (url,))
            else:
                conn.execute("UPDATE feedback SET active = 0 WHERE active = 1 AND scope = 'domain' AND domain = ?", (domain,))
            cursor = conn.execute(
                "INSERT INTO feedback (created_at, url, domain, scope, label, engine_classification, engine_probability,"
                " analyst, note, active) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)",
                (
                    _now(), url, domain, scope, label, engine_classification,
                    float(engine_probability) if isinstance(engine_probability, (int, float)) else None,
                    str(analyst or "")[:MAX_ANALYST], str(note or "")[:MAX_NOTE],
                ),
            )
            feedback_id = cursor.lastrowid
        return self.get(int(feedback_id))

    def get(self, feedback_id: int) -> dict[str, object] | None:
        row = self._store.query_one("SELECT * FROM feedback WHERE id = ?", (feedback_id,))
        return _row(row) if row else None

    def retract(self, feedback_id: int) -> bool:
        return self._store.execute("UPDATE feedback SET active = 0 WHERE id = ? AND active = 1", (feedback_id,)) > 0

    def lookup(self, url: str) -> dict[str, object] | None:
        """Active label for this exact URL, else for its domain."""
        row = self._store.query_one(
            "SELECT * FROM feedback WHERE active = 1 AND scope = 'url' AND url = ? ORDER BY id DESC LIMIT 1", (url,)
        )
        if row is None:
            row = self._store.query_one(
                "SELECT * FROM feedback WHERE active = 1 AND scope = 'domain' AND domain = ? ORDER BY id DESC LIMIT 1",
                (domain_of(url),),
            )
        return _row(row) if row else None

    def labels_for_domains(self, domains: list[str]) -> dict[str, str]:
        """Latest active label per domain (domain scope, else any URL on it)."""
        labels: dict[str, str] = {}
        for start in range(0, len(domains), 500):
            chunk = domains[start:start + 500]
            marks = ",".join("?" * len(chunk))
            for row in self._store.query(
                f"SELECT domain, label, scope FROM feedback WHERE active = 1 AND domain IN ({marks}) ORDER BY scope = 'domain', id",
                chunk,
            ):
                labels[row["domain"]] = row["label"]  # domain scope sorts last, so it wins
        return labels

    def list(self, limit: int = 100, offset: int = 0, label: str | None = None, include_inactive: bool = False) -> list[dict[str, object]]:
        clauses, params = [], []
        if not include_inactive:
            clauses.append("active = 1")
        if label in LABELS:
            clauses.append("label = ?")
            params.append(label)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._store.query(
            f"SELECT * FROM feedback {where} ORDER BY id DESC LIMIT ? OFFSET ?",
            (*params, max(1, min(int(limit), 500)), max(0, int(offset))),
        )
        return [_row(row) for row in rows]

    def summary(self) -> dict[str, object]:
        rows = self._store.query("SELECT label, engine_classification FROM feedback WHERE active = 1")
        counts = {"phishing": 0, "legitimate": 0}
        confirmed = false_positive = false_negative = flagged_correct = 0
        for row in rows:
            counts[row["label"]] = counts.get(row["label"], 0) + 1
            engine = row["engine_classification"]
            if engine is None:
                continue
            flagged = engine in ("suspicious", "phishing")
            if row["label"] == "legitimate" and flagged:
                false_positive += 1
            elif row["label"] == "phishing" and not flagged:
                false_negative += 1
            else:
                confirmed += 1
                if flagged:
                    flagged_correct += 1
        reviewed = confirmed + false_positive + false_negative
        return {
            "total": sum(counts.values()),
            "by_label": counts,
            "reviewed_with_engine_verdict": reviewed,
            "engine_confirmed": confirmed,
            "false_positives": false_positive,
            "false_negatives": false_negative,
            "agreement_rate": round(confirmed / reviewed, 4) if reviewed else None,
            "note": "Measured only on links analysts chose to review, so it is not an unbiased error rate.",
        }

    def export_rows(self) -> Iterator[tuple[str, int]]:
        """Latest active URL-scope label per URL as (url, 1 = phishing)."""
        for row in self._store.iterate(
            "SELECT url, label FROM feedback WHERE active = 1 AND scope = 'url' ORDER BY id LIMIT ? OFFSET ?", ()
        ):
            yield row["url"], 1 if row["label"] == "phishing" else 0
