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

SCHEMA_VERSION = 7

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

-- One infrastructure fact seen for one domain in one saved scan (schema v2).
CREATE TABLE IF NOT EXISTS observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    domain TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    commodity INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_obs_kind_value ON observations(kind, value);
CREATE INDEX IF NOT EXISTS idx_obs_domain ON observations(domain, observed_at);
CREATE INDEX IF NOT EXISTS idx_obs_scan ON observations(scan_id);

-- Analyst labels (schema v3). Only the latest active row per URL/domain counts.
CREATE TABLE IF NOT EXISTS feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    url TEXT NOT NULL,
    domain TEXT NOT NULL,
    scope TEXT NOT NULL,                  -- url | domain
    label TEXT NOT NULL,                  -- phishing | legitimate
    engine_classification TEXT,           -- automatic verdict when the label was given
    engine_probability REAL,
    analyst TEXT,
    note TEXT,
    active INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_feedback_url ON feedback(url, active);
CREATE INDEX IF NOT EXISTS idx_feedback_domain ON feedback(domain, active);

-- STIX 2.1 ids (random UUIDv4, as the spec recommends), created once per
-- exported object so repeat exports keep the same ids (schema v4).
CREATE TABLE IF NOT EXISTS stix_ids (
    key TEXT PRIMARY KEY,
    stix_id TEXT NOT NULL
);

-- Threat-intelligence feeds (schema v5). One row per (source, normalised URL).
CREATE TABLE IF NOT EXISTS feed_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,                 -- openphish | phishtank
    url_norm TEXT NOT NULL,
    url TEXT NOT NULL,
    domain TEXT NOT NULL,
    first_seen TEXT NOT NULL,             -- first run that listed it
    last_seen TEXT NOT NULL,              -- latest run that listed it
    source_time TEXT,                     -- submission time reported by the feed
    target TEXT,
    active INTEGER NOT NULL DEFAULT 1,    -- listed in the latest successful run
    UNIQUE(source, url_norm)
);
CREATE INDEX IF NOT EXISTS idx_feed_url ON feed_entries(url_norm);
CREATE INDEX IF NOT EXISTS idx_feed_domain ON feed_entries(domain);
CREATE TABLE IF NOT EXISTS feed_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    status TEXT NOT NULL,                 -- ok | failed
    entries INTEGER NOT NULL DEFAULT 0,
    added INTEGER NOT NULL DEFAULT 0,
    skipped INTEGER NOT NULL DEFAULT 0,
    error TEXT
);
CREATE INDEX IF NOT EXISTS idx_feed_runs ON feed_runs(source, id);

-- Alerts and the watchlist (schema v6). dedupe_key stops repeat alerts.
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,               -- info | warning | high
    title TEXT NOT NULL,
    detail TEXT NOT NULL,
    subject TEXT NOT NULL,
    dedupe_key TEXT NOT NULL UNIQUE,
    read INTEGER NOT NULL DEFAULT 0,
    delivered INTEGER NOT NULL DEFAULT 0  -- webhook: 0 not sent, 1 ok, -1 failed
);
CREATE INDEX IF NOT EXISTS idx_alerts_read ON alerts(read, id);
CREATE TABLE IF NOT EXISTS watchlist (
    domain TEXT PRIMARY KEY,
    added_at TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT ''
);

-- Users, sessions and the hash-chained audit log (schema v7).
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,          -- pbkdf2_sha256$iterations$salt$hash
    role TEXT NOT NULL,                   -- viewer | analyst | admin
    disabled INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_login TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,          -- SHA-256 of the cookie value; the token itself is never stored
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    address TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    username TEXT NOT NULL,
    role TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail TEXT NOT NULL,
    address TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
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
            elif int(row["version"]) < SCHEMA_VERSION:
                self._migrate(int(row["version"]))

    def _migrate(self, from_version: int) -> None:
        # New tables come from the CREATE ... IF NOT EXISTS schema above; this
        # only backfills data and records the new version.
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            if from_version < 2:
                # Backfill observations for scans saved before the graph existed.
                for scan in self._conn.execute("SELECT id, record_json FROM scans").fetchall():
                    self._insert_observations(self._conn, scan["id"], json.loads(scan["record_json"]))
            self._conn.execute("UPDATE schema_version SET version = ?", (SCHEMA_VERSION,))
        except BaseException:
            self._conn.execute("ROLLBACK")
            raise
        self._conn.execute("COMMIT")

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

        def write(connection: sqlite3.Connection) -> None:
            for row, record in zip(rows, records):
                cursor = connection.execute(sql, row)
                self._insert_observations(connection, cursor.lastrowid, record)

        if conn is not None:
            write(conn)
            return
        with self.transaction() as own_conn:
            write(own_conn)

    @staticmethod
    def _insert_observations(connection: sqlite3.Connection, scan_id: int, record: dict[str, object]) -> None:
        from nexus_sentinel.observations import observations_for_record

        observed_at = str(record.get("analyzed_at") or "")
        connection.executemany(
            "INSERT INTO observations(scan_id, domain, observed_at, kind, value, commodity) VALUES (?, ?, ?, ?, ?, ?)",
            [
                (scan_id, item.domain, observed_at, item.kind, item.value, int(item.commodity))
                for item in observations_for_record(record)
            ],
        )

    def observation_version(self) -> int:
        """Changes whenever observations change (used to cache the graph)."""
        row = self.query_one("SELECT COALESCE(MAX(id), 0) AS v, COUNT(*) AS n FROM observations")
        return int(row["v"]) * 1_000_003 + int(row["n"]) if row else 0

    def load_scan_dicts(self) -> list[dict[str, object]]:
        return [json.loads(row["record_json"]) for row in self.query("SELECT record_json FROM scans ORDER BY id")]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
