"""Durable, isolated V5.3 task journal (SQLite)."""
from __future__ import annotations
import json, sqlite3, time
from pathlib import Path
from typing import Any

class StateStore:
    def __init__(self, path: str | Path):
        self.path=Path(path).expanduser()
        self.path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        with self._db() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS tasks(
              task_id TEXT PRIMARY KEY, payload TEXT NOT NULL, payload_sha256 TEXT NOT NULL,
              state TEXT NOT NULL, created REAL NOT NULL, updated REAL NOT NULL,
              result TEXT, error TEXT)""")
    def _db(self):
        db=sqlite3.connect(self.path,timeout=15)
        db.row_factory=sqlite3.Row
        db.execute("PRAGMA busy_timeout=15000")
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db
    def import_task(self, task_id: str, payload: dict[str,Any], digest: str) -> str:
        raw=json.dumps(payload,sort_keys=True,separators=(",",":"),ensure_ascii=False)
        now=time.time()
        with self._db() as db:
            row=db.execute("SELECT payload_sha256,state FROM tasks WHERE task_id=?",(task_id,)).fetchone()
            if row:
                if row["payload_sha256"]!=digest: raise ValueError("task_id reused with different content")
                return row["state"]
            db.execute("INSERT INTO tasks VALUES(?,?,?,'queued',?,?,NULL,NULL)",(task_id,raw,digest,now,now))
        return "queued"
    def next_task(self):
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute("SELECT * FROM tasks WHERE state='queued' ORDER BY created LIMIT 1").fetchone()
            if not row: db.commit(); return None
            db.execute("UPDATE tasks SET state='running',updated=? WHERE task_id=? AND state='queued'",(time.time(),row["task_id"]))
            db.commit()
            return dict(row)
    def finish(self, task_id: str, result: dict[str,Any]):
        with self._db() as db:
            db.execute("UPDATE tasks SET state='published',result=?,updated=?,error=NULL WHERE task_id=? AND state='running'",
                       (json.dumps(result,sort_keys=True,separators=(",",":")),time.time(),task_id))
    def fail(self, task_id: str, error: str):
        with self._db() as db:
            db.execute("UPDATE tasks SET state='failed',error=?,updated=? WHERE task_id=? AND state='running'",
                       (error[:500],time.time(),task_id))
    def status(self):
        with self._db() as db:
            return {r["state"]:r["n"] for r in db.execute("SELECT state,COUNT(*) n FROM tasks GROUP BY state")}
