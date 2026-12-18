"""Background batch jobs for large URL lists.

Design goals:
* bounded memory - URLs are stored in `job_items` up front and processed in
  chunks read back from SQLite; each finished chunk is written immediately;
* reliability - a failing URL is recorded as `failed` and the job continues;
  jobs interrupted by a restart are resumed from their pending items;
* control - jobs can be cancelled between chunks; progress, rate and ETA are
  reported; results are paged and downloads are streamed.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
import queue
import threading
import uuid
from typing import Iterator

from nexus_sentinel.service import AnalysisRecord, AnalysisService, storage_dict

JOB_MODES = {"quick", "live"}
ACTIVE_STATUSES = {"queued", "running", "cancelling"}


def _env_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, default)))
    except ValueError:
        return default


@dataclass(frozen=True)
class JobLimits:
    """Per-job limits. Defaults suit investigations (1,000 links recommended,
    5,000 normal maximum); the job system itself has been tested at 100,000
    links and can be raised with the environment variables below."""

    quick_max_urls: int = 5_000
    live_max_urls: int = 1_000
    recommended_urls: int = 1_000
    workers: int = 8
    chunk_size: int = 50

    @classmethod
    def from_env(cls) -> "JobLimits":
        return cls(
            quick_max_urls=_env_int("NEXUS_SENTINEL_JOB_QUICK_MAX", 5_000),
            live_max_urls=_env_int("NEXUS_SENTINEL_JOB_LIVE_MAX", 1_000),
            recommended_urls=_env_int("NEXUS_SENTINEL_JOB_RECOMMENDED", 1_000),
            workers=_env_int("NEXUS_SENTINEL_JOB_WORKERS", 8),
            chunk_size=_env_int("NEXUS_SENTINEL_JOB_CHUNK", 50),
        )

    def max_for(self, mode: str) -> int:
        return self.live_max_urls if mode == "live" else self.quick_max_urls


class JobError(ValueError):
    pass


class JobManager:
    def __init__(self, service: AnalysisService, limits: JobLimits | None = None) -> None:
        self._service = service
        self._store = service.store
        self.limits = limits or JobLimits.from_env()
        self._queue: "queue.Queue[str]" = queue.Queue()
        self._done_events: dict[str, threading.Event] = {}
        self._events_lock = threading.Lock()
        self._dispatcher = threading.Thread(target=self._dispatch_loop, name="nexus-jobs", daemon=True)
        self._dispatcher.start()
        self._resume_interrupted_jobs()

    # ----- public API --------------------------------------------------
    def submit(
        self,
        urls: list[str],
        mode: str = "quick",
        save: bool = False,
        source_name: str | None = None,
    ) -> dict[str, object]:
        mode = mode if mode in JOB_MODES else "quick"
        if mode == "live" and not self._service.has_live_fetcher:
            mode = "quick"
        unique_urls = list(dict.fromkeys(urls))
        duplicates = len(urls) - len(unique_urls)
        if not unique_urls:
            raise JobError("No valid URLs were found in the CSV file.")
        limit = self.limits.max_for(mode)
        if len(unique_urls) > limit:
            raise JobError(
                f"{mode.capitalize()} mode accepts up to {limit:,} unique URLs per job "
                f"(this file has {len(unique_urls):,})."
                + (" Use quick mode for larger lists." if mode == "live" else "")
            )

        job_id = "job_" + uuid.uuid4().hex[:16]
        now = _now()
        with self._store.transaction() as conn:
            conn.execute(
                "INSERT INTO jobs(id, status, mode, save_to_history, total, duplicates_removed, source_name, created_at, updated_at)"
                " VALUES (?, 'queued', ?, ?, ?, ?, ?, ?, ?)",
                (job_id, mode, int(save), len(unique_urls), duplicates, (source_name or "")[:200], now, now),
            )
            conn.executemany(
                "INSERT INTO job_items(job_id, idx, url) VALUES (?, ?, ?)",
                ((job_id, index, url) for index, url in enumerate(unique_urls)),
            )
        self._enqueue(job_id)
        return self.get(job_id) or {}

    def get(self, job_id: str) -> dict[str, object] | None:
        row = self._store.query_one("SELECT * FROM jobs WHERE id = ?", (job_id,))
        return _job_payload(row, self._summary(job_id)) if row else None

    def list_jobs(self, limit: int = 20) -> list[dict[str, object]]:
        rows = self._store.query("SELECT * FROM jobs ORDER BY created_at DESC LIMIT ?", (limit,))
        return [_job_payload(row, None) for row in rows]

    def cancel(self, job_id: str) -> dict[str, object] | None:
        self._store.execute(
            "UPDATE jobs SET status = CASE WHEN status = 'queued' THEN 'cancelled' ELSE 'cancelling' END,"
            " updated_at = ?, finished_at = CASE WHEN status = 'queued' THEN ? ELSE finished_at END"
            " WHERE id = ? AND status IN ('queued', 'running')",
            (_now(), _now(), job_id),
        )
        job = self.get(job_id)
        if job and job["status"] == "cancelled":
            self._mark_done(job_id)
        return job

    def results(
        self,
        job_id: str,
        offset: int = 0,
        limit: int = 100,
        classification: str | None = None,
        sort: str = "score_desc",
    ) -> dict[str, object]:
        where, params = _results_filter(job_id, classification)
        order = _results_order(sort)
        rows = self._store.query(
            f"SELECT idx, url, status, risk_score, classification, model_probability, top_reason, error, record_json"
            f" FROM job_items WHERE {where} ORDER BY {order} LIMIT ? OFFSET ?",
            [*params, max(1, min(limit, 500)), max(0, offset)],
        )
        total_row = self._store.query_one(f"SELECT COUNT(*) AS n FROM job_items WHERE {where}", params)
        return {
            "job_id": job_id,
            "offset": offset,
            "total_matching": int(total_row["n"]) if total_row else 0,
            "results": [_result_payload(row) for row in rows],
        }

    def stream_csv(self, job_id: str) -> Iterator[bytes]:
        header = ["url", "status", "classification", "risk_score", "model_risk_pct", "top_reason", "error"]
        yield (_csv_line(header)).encode("utf-8")
        for row in self._store.iterate(
            "SELECT url, status, classification, risk_score, model_probability, top_reason, error"
            " FROM job_items WHERE job_id = ? ORDER BY idx LIMIT ? OFFSET ?",
            (job_id,),
        ):
            yield _csv_line(
                [
                    row["url"], row["status"], row["classification"] or "",
                    "" if row["risk_score"] is None else row["risk_score"],
                    "" if row["model_probability"] is None else row["model_probability"],
                    row["top_reason"] or "", row["error"] or "",
                ]
            ).encode("utf-8")

    def stream_jsonl(self, job_id: str) -> Iterator[bytes]:
        for row in self._store.iterate(
            "SELECT idx, url, status, risk_score, classification, model_probability, top_reason, error, record_json"
            " FROM job_items WHERE job_id = ? ORDER BY idx LIMIT ? OFFSET ?",
            (job_id,),
        ):
            yield (json.dumps(_result_payload(row)) + "\n").encode("utf-8")

    def wait(self, job_id: str, timeout: float = 30.0) -> bool:
        """Block until the job finishes (used by tests and the CLI)."""
        job = self.get(job_id)
        if job and job["status"] not in ACTIVE_STATUSES:
            return True
        return self._event_for(job_id).wait(timeout)

    # ----- worker side -------------------------------------------------
    def _dispatch_loop(self) -> None:
        while True:
            job_id = self._queue.get()
            try:
                self._run_job(job_id)
            except Exception as error:  # pragma: no cover - last-resort guard
                self._store.execute(
                    "UPDATE jobs SET status = 'failed', error = ?, finished_at = ?, updated_at = ? WHERE id = ?",
                    (str(error)[:500], _now(), _now(), job_id),
                )
            finally:
                self._mark_done(job_id)

    def _run_job(self, job_id: str) -> None:
        row = self._store.query_one("SELECT status, mode, save_to_history FROM jobs WHERE id = ?", (job_id,))
        if row is None or row["status"] not in {"queued", "running"}:
            return
        live = row["mode"] == "live"
        save = bool(row["save_to_history"])
        self._store.execute(
            "UPDATE jobs SET status = 'running', started_at = COALESCE(started_at, ?), updated_at = ? WHERE id = ?",
            (_now(), _now(), job_id),
        )

        with ThreadPoolExecutor(max_workers=self.limits.workers, thread_name_prefix="nexus-job-worker") as pool:
            while True:
                status = self._store.query_one("SELECT status FROM jobs WHERE id = ?", (job_id,))
                if status is None or status["status"] == "cancelling":
                    self._store.execute(
                        "UPDATE jobs SET status = 'cancelled', finished_at = ?, updated_at = ? WHERE id = ?",
                        (_now(), _now(), job_id),
                    )
                    return
                chunk = self._store.query(
                    "SELECT idx, url FROM job_items WHERE job_id = ? AND status = 'pending' ORDER BY idx LIMIT ?",
                    (job_id, self.limits.chunk_size),
                )
                if not chunk:
                    break
                outcomes = list(pool.map(lambda item: self._analyze_item(item, live, save), chunk))
                self._write_chunk(job_id, outcomes, save)

        self._store.execute(
            "UPDATE jobs SET status = 'completed', finished_at = ?, updated_at = ? WHERE id = ? AND status = 'running'",
            (_now(), _now(), job_id),
        )

    def _analyze_item(self, item, live: bool, save: bool):
        try:
            record = self._service.build_record(item["url"], save=save, live=live)
            return item["idx"], record, None
        except Exception as error:  # one bad URL must not stop the job
            return item["idx"], None, f"{error.__class__.__name__}: {error}"[:300]

    def _write_chunk(self, job_id: str, outcomes, save: bool) -> None:
        done = failed = 0
        saved_records: list[AnalysisRecord] = []
        with self._store.transaction() as conn:
            for idx, record, error in outcomes:
                if record is None:
                    failed += 1
                    conn.execute(
                        "UPDATE job_items SET status = 'failed', error = ? WHERE job_id = ? AND idx = ?",
                        (error, job_id, idx),
                    )
                    continue
                done += 1
                payload = _compact_record(record)
                conn.execute(
                    "UPDATE job_items SET status = 'done', risk_score = ?, classification = ?, model_probability = ?,"
                    " top_reason = ?, record_json = ? WHERE job_id = ? AND idx = ?",
                    (
                        record.risk_score,
                        record.classification,
                        _model_probability(record),
                        _top_reason(record),
                        json.dumps(payload),
                        job_id,
                        idx,
                    ),
                )
                if save:
                    saved_records.append(record)
            # History rows commit in the same transaction as the job progress,
            # so a crash can never mark items done without saving them.
            if saved_records:
                self._store.insert_scans([storage_dict(record) for record in saved_records], conn=conn)
            conn.execute(
                "UPDATE jobs SET completed = completed + ?, failed = failed + ?, updated_at = ? WHERE id = ?",
                (done, failed, _now(), job_id),
            )
        if saved_records:
            self._service.remember_records(saved_records)

    def _resume_interrupted_jobs(self) -> None:
        for row in self._store.query(
            "SELECT id, status FROM jobs WHERE status IN ('queued', 'running', 'cancelling') ORDER BY created_at"
        ):
            if row["status"] == "cancelling":
                self._store.execute(
                    "UPDATE jobs SET status = 'cancelled', finished_at = ?, updated_at = ? WHERE id = ?",
                    (_now(), _now(), row["id"]),
                )
                continue
            self._enqueue(row["id"])

    def _summary(self, job_id: str) -> dict[str, int]:
        rows = self._store.query(
            "SELECT classification, COUNT(*) AS n FROM job_items WHERE job_id = ? AND status = 'done' GROUP BY classification",
            (job_id,),
        )
        counts = {row["classification"]: int(row["n"]) for row in rows}
        return {key: counts.get(key, 0) for key in ("safe", "suspicious", "phishing")}

    def _enqueue(self, job_id: str) -> None:
        self._event_for(job_id).clear()
        self._queue.put(job_id)

    def _event_for(self, job_id: str) -> threading.Event:
        with self._events_lock:
            return self._done_events.setdefault(job_id, threading.Event())

    def _mark_done(self, job_id: str) -> None:
        self._event_for(job_id).set()


# ----- helpers ---------------------------------------------------------
def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _job_payload(row, summary: dict[str, int] | None) -> dict[str, object]:
    total = int(row["total"])
    processed = int(row["completed"]) + int(row["failed"])
    payload: dict[str, object] = {
        "id": row["id"],
        "status": row["status"],
        "mode": row["mode"],
        "save_to_history": bool(row["save_to_history"]),
        "total": total,
        "completed": int(row["completed"]),
        "failed": int(row["failed"]),
        "processed": processed,
        "progress_pct": round(processed / total * 100, 1) if total else 100.0,
        "duplicates_removed": int(row["duplicates_removed"]),
        "source_name": row["source_name"],
        "error": row["error"],
        "created_at": row["created_at"],
        "started_at": row["started_at"],
        "finished_at": row["finished_at"],
        "rate_per_second": None,
        "eta_seconds": None,
    }
    if row["started_at"] and processed:
        end = row["finished_at"] or _now()
        elapsed = max(
            (datetime.fromisoformat(end) - datetime.fromisoformat(row["started_at"])).total_seconds(), 0.001
        )
        rate = processed / elapsed
        payload["rate_per_second"] = round(rate, 2)
        if row["status"] == "running":
            payload["eta_seconds"] = int((total - processed) / rate) if rate else None
    if summary is not None:
        payload["summary"] = {**summary, "failed": int(row["failed"]), "total_urls": total}
    return payload


def _results_filter(job_id: str, classification: str | None) -> tuple[str, list[object]]:
    if classification in {"safe", "suspicious", "phishing"}:
        return "job_id = ? AND status = 'done' AND classification = ?", [job_id, classification]
    if classification == "failed":
        return "job_id = ? AND status = 'failed'", [job_id]
    return "job_id = ? AND status != 'pending'", [job_id]


def _results_order(sort: str) -> str:
    return {
        "score_asc": "risk_score IS NULL, risk_score ASC, idx",
        "model_desc": "model_probability IS NULL, model_probability DESC, idx",
        "url_asc": "url ASC",
        "input_order": "idx ASC",
    }.get(sort, "risk_score IS NULL, risk_score DESC, idx")


def _result_payload(row) -> dict[str, object]:
    if row["record_json"]:
        payload = json.loads(row["record_json"])
    else:
        payload = {
            "url": row["url"],
            "risk_score": None,
            "classification": None,
            "score_breakdown": [],
            "ml_analysis": {},
            "similar_group_size": 0,
        }
    payload["job_index"] = row["idx"]
    payload["job_status"] = row["status"]
    payload["error"] = row["error"]
    return payload


def _compact_record(record: AnalysisRecord) -> dict[str, object]:
    """Drop data repeated identically on every record (model report,
    candidate tables) so 100k stored results stay small."""
    payload = record.to_dict()
    ml = dict(payload.get("ml_analysis") or {})
    for key in ("candidate_models", "global_top_features", "evaluation", "decision_thresholds", "feature_vector"):
        ml.pop(key, None)
    payload["ml_analysis"] = ml
    features = dict(payload.get("extracted_features") or {})
    features.pop("domain_profile", None)
    payload["extracted_features"] = features
    engine = dict(payload.get("risk_engine") or {})
    engine.pop("notes", None)
    payload["risk_engine"] = engine
    return payload


def _model_probability(record: AnalysisRecord) -> float | None:
    value = record.ml_analysis.get("prediction_probability")
    return float(value) if isinstance(value, (int, float)) else None


def _top_reason(record: AnalysisRecord) -> str:
    strongest = _strongest_engine_reason(record.risk_engine)
    if strongest:
        return strongest[:300]
    if not record.score_breakdown:
        return ""
    top = max(record.score_breakdown, key=lambda item: int(item.get("points", 0)))
    return str(top.get("reason", ""))[:300]


def _csv_line(values: list[object]) -> str:
    cells = []
    for value in values:
        text = str(value)
        # Neutralise spreadsheet formula injection from attacker-controlled URLs.
        if text[:1] in {"=", "+", "-", "@"}:
            text = "'" + text
        cells.append('"' + text.replace('"', '""') + '"')
    return ",".join(cells) + "\r\n"


def _strongest_engine_reason(engine: dict[str, object]) -> str:
    """Largest single piece of evidence that raised the fused score."""
    best: tuple[float, str] | None = None
    for component in engine.get("components") or []:
        for item in component.get("items") or []:
            weight = float(item.get("log_odds") or 0.0)
            if weight > 0 and (best is None or weight > best[0]):
                best = (weight, str(item.get("reason") or item.get("label") or ""))
    return best[1] if best else ""
