"""SQLite persistence for Nexus Sentinel.

One shared connection guarded by a lock: the dashboard runs request threads
and background job workers, and SQLite serialises writes anyway. WAL mode
lets readers continue while a job is writing results.
"""

from __future__ import annotations

from contextlib import contextmanager
import json
from pathlib import Path
import sqlite3
import threading
from typing import Iterator

SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT NOT NULL,
    hostname TEXT,
    registered_domain TEXT,
    analyzed_at TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    classification TEXT NOT NULL,
    record_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_analyzed_at ON scans(analyzed_at);
CREATE INDEX IF NOT EXISTS idx_scans_domain ON scans(registered_domain);

CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL,            -- queued | running | cancelling | cancelled | completed | failed
    mode TEXT NOT NULL,              -- quick | live
    save_to_history INTEGER NOT NULL,
    total INTEGER NOT NULL,
    completed INTEGER NOT NULL DEFAULT 0,
    failed INTEGER NOT NULL DEFAULT 0,
    duplicates_removed INTEGER NOT NULL DEFAULT 0,
    source_name TEXT,
    error TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_jobs_created ON jobs(created_at);

CREATE TABLE IF NOT EXISTS job_items (
    job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    idx INTEGER NOT NULL,
    url TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',   -- pending | done | failed
    risk_score INTEGER,
    classification TEXT,
    model_probability REAL,
    top_reason TEXT,
    error TEXT,
    record_json TEXT,
    PRIMARY KEY (job_id, idx)
);
CREATE INDEX IF NOT EXISTS idx_job_items_status ON job_items(job_id, status);
CREATE INDEX IF NOT EXISTS idx_job_items_score ON job_items(job_id, risk_score);
"""


class Store:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = str(path) if path else ":memory:"
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON")
            if self.path != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL")
                self._conn.execute("PRAGMA synchronous = NORMAL")
            self._conn.executescript(_SCHEMA)
            row = self._conn.execute("SELECT version FROM schema_version").fetchone()
            if row is None:
                self._conn.execute("INSERT INTO schema_version(version) VALUES (?)", (SCHEMA_VERSION,))

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._conn.execute("COMMIT")

    def query(self, sql: str, params: tuple | list = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def query_one(self, sql: str, params: tuple | list = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute(sql, params).fetchone()

    def execute(self, sql: str, params: tuple | list = ()) -> int:
        with self._lock:
            cursor = self._conn.execute(sql, params)
            return cursor.rowcount

    def iterate(self, sql: str, params: tuple | list = (), batch_size: int = 500) -> Iterator[sqlite3.Row]:
        """Yield rows in pages so huge result sets are never held in memory.
        `sql` must end with `LIMIT ? OFFSET ?` placeholders."""
        offset = 0
        while True:
            rows = self.query(sql, [*params, batch_size, offset])
            if not rows:
                return
            yield from rows
            offset += len(rows)

    # ----- scans -------------------------------------------------------
    def count_scans(self) -> int:
        row = self.query_one("SELECT COUNT(*) AS n FROM scans")
        return int(row["n"]) if row else 0

    def insert_scans(self, records: list[dict[str, object]], conn: sqlite3.Connection | None = None) -> None:
        """Insert scan records. Pass `conn` to join a transaction that is
        already open (so job results and history commit atomically)."""
        if not records:
            return
        rows = []
        for record in records:
            features = record.get("extracted_features") or {}
            rows.append(
                (
                    record["url"],
                    features.get("hostname"),
                    features.get("registered_domain") or features.get("hostname"),
                    record["analyzed_at"],
                    int(record["risk_score"]),
                    record["classification"],
                    json.dumps(record),
                )
            )
        sql = (
            "INSERT INTO scans(url, hostname, registered_domain, analyzed_at, risk_score, classification, record_json)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)"
        )
        if conn is not None:
            conn.executemany(sql, rows)
            return
        with self.transaction() as own_conn:
            own_conn.executemany(sql, rows)

    def load_scan_dicts(self) -> list[dict[str, object]]:
        return [json.loads(row["record_json"]) for row in self.query("SELECT record_json FROM scans ORDER BY id")]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
