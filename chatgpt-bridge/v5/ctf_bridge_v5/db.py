"""Durable task journal. No task content is ever executed as code."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any

STATES = {"queued", "leased", "running", "retry_wait", "completed", "quarantined", "cancelled"}
MAX_TASK_BYTES = 64 * 1024


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class TaskStore:
    def __init__(self, db_path: str | Path):
        self.path = Path(db_path).expanduser()
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    def _init_db(self) -> None:
        with self._connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS tasks (
                    task_id TEXT PRIMARY KEY,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    task_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN
                      ('queued','leased','running','retry_wait','completed','quarantined','cancelled')),
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    lease_owner TEXT,
                    lease_until REAL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    result_json TEXT,
                    error TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_tasks_state_created
                  ON tasks(state, created_at);
                CREATE TABLE IF NOT EXISTS events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    task_id TEXT NOT NULL REFERENCES tasks(task_id),
                    at REAL NOT NULL,
                    old_state TEXT,
                    new_state TEXT NOT NULL,
                    detail TEXT
                );
            """)

    def submit(self, task_type: str, params: dict[str, Any],
               idempotency_key: str | None = None) -> dict[str, Any]:
        if not isinstance(task_type, str) or not task_type or len(task_type) > 64:
            raise ValueError("task_type inválido")
        if not isinstance(params, dict):
            raise ValueError("params debe ser un objeto")
        payload = {"type": task_type, "params": params}
        encoded = canonical_json(payload)
        if len(encoded.encode("utf-8")) > MAX_TASK_BYTES:
            raise ValueError("La tarea supera 64 KiB")
        key = idempotency_key or hashlib.sha256(encoded.encode()).hexdigest()
        if not isinstance(key, str) or not 1 <= len(key) <= 128:
            raise ValueError("idempotency_key inválida")
        now = time.time()
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                "SELECT * FROM tasks WHERE idempotency_key=?", (key,)
            ).fetchone()
            if existing:
                db.commit()
                return dict(existing)
            task_id = uuid.uuid4().hex
            digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
            db.execute("""
                INSERT INTO tasks(task_id,idempotency_key,task_type,payload_json,
                  payload_sha256,state,created_at,updated_at)
                VALUES(?,?,?,?,?,'queued',?,?)
            """, (task_id, key, task_type, encoded, digest, now, now))
            db.execute("""
                INSERT INTO events(task_id,at,old_state,new_state,detail)
                VALUES(?,?,NULL,'queued','submitted')
            """, (task_id, now))
            row = db.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            db.commit()
            return dict(row)

    def recover_expired(self) -> int:
        now = time.time()
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute(
                "SELECT task_id FROM tasks WHERE state IN ('leased','running') "
                "AND lease_until IS NOT NULL AND lease_until < ?", (now,)
            ).fetchall()
            for row in rows:
                db.execute("UPDATE tasks SET state='queued',lease_owner=NULL,lease_until=NULL,"
                           "updated_at=? WHERE task_id=?", (now, row["task_id"]))
                db.execute("INSERT INTO events(task_id,at,old_state,new_state,detail) "
                           "VALUES(?,?,'running','queued','expired lease recovery')",
                           (row["task_id"], now))
            db.commit()
            return len(rows)

    def lease_next(self, worker_id: str, lease_seconds: int = 120) -> dict[str, Any] | None:
        now = time.time()
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT * FROM tasks WHERE state IN ('queued','retry_wait') "
                "ORDER BY created_at LIMIT 1"
            ).fetchone()
            if not row:
                db.commit()
                return None
            db.execute("UPDATE tasks SET state='leased',lease_owner=?,lease_until=?,"
                       "updated_at=?,attempts=attempts+1 WHERE task_id=?",
                       (worker_id, now + lease_seconds, now, row["task_id"]))
            db.execute("INSERT INTO events(task_id,at,old_state,new_state,detail) "
                       "VALUES(?,?,?,'leased',?)",
                       (row["task_id"], now, row["state"], worker_id))
            leased = db.execute("SELECT * FROM tasks WHERE task_id=?",
                                (row["task_id"],)).fetchone()
            db.commit()
            return dict(leased)

    def transition(self, task_id: str, new_state: str, *, result: Any = None,
                   error: str | None = None, detail: str | None = None) -> None:
        if new_state not in STATES:
            raise ValueError("Estado desconocido")
        now = time.time()
        result_json = canonical_json(result) if result is not None else None
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT state FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            if not row:
                raise KeyError("task_id desconocido")
            old = row["state"]
            allowed = {
                "queued": {"leased", "cancelled", "quarantined"},
                "retry_wait": {"leased", "cancelled", "quarantined"},
                "leased": {"running", "queued", "quarantined", "cancelled"},
                "running": {"completed", "retry_wait", "quarantined", "cancelled"},
                "completed": set(), "quarantined": set(), "cancelled": set(),
            }
            if new_state not in allowed[old]:
                raise ValueError(f"Transición no permitida: {old} -> {new_state}")
            db.execute("UPDATE tasks SET state=?,updated_at=?,result_json=?,error=?,"
                       "lease_owner=NULL,lease_until=NULL WHERE task_id=?",
                       (new_state, now, result_json, error, task_id))
            db.execute("INSERT INTO events(task_id,at,old_state,new_state,detail) "
                       "VALUES(?,?,?,?,?)", (task_id, now, old, new_state, detail or error))
            db.commit()

    def get(self, task_id: str) -> dict[str, Any] | None:
        with self._connect() as db:
            row = db.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            return dict(row) if row else None

    def list_recent(self, limit: int = 20) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 100))
        with self._connect() as db:
            rows = db.execute("SELECT task_id,task_type,state,created_at,updated_at,attempts "
                              "FROM tasks ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
            return [dict(row) for row in rows]

    def status(self) -> dict[str, Any]:
        with self._connect() as db:
            counts = {row["state"]: row["n"] for row in db.execute(
                "SELECT state,COUNT(*) AS n FROM tasks GROUP BY state"
            )}
        return {"version": "5.0.0a1", "database": str(self.path),
                "task_counts": counts, "states": sorted(STATES)}
