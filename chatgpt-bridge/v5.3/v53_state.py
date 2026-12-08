"""Durable, isolated V5.3 task journal (SQLite)."""
from __future__ import annotations
import json, sqlite3, time
from contextlib import contextmanager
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
              result TEXT, error TEXT, lease_until REAL, attempts INTEGER NOT NULL DEFAULT 0)""")
            cols={r["name"] for r in db.execute("PRAGMA table_info(tasks)")}
            if "lease_until" not in cols: db.execute("ALTER TABLE tasks ADD COLUMN lease_until REAL")
            if "attempts" not in cols: db.execute("ALTER TABLE tasks ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0")
    @contextmanager
    def _db(self):
        db=sqlite3.connect(self.path,timeout=15)
        db.row_factory=sqlite3.Row
        try:
            db.execute("PRAGMA busy_timeout=15000")
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
    def import_task(self, task_id: str, payload: dict[str,Any], digest: str) -> str:
        raw=json.dumps(payload,sort_keys=True,separators=(",",":"),ensure_ascii=False)
        now=time.time()
        with self._db() as db:
            row=db.execute("SELECT payload_sha256,state FROM tasks WHERE task_id=?",(task_id,)).fetchone()
            if row:
                if row["payload_sha256"]!=digest: raise ValueError("task_id reused with different content")
                return row["state"]
            db.execute("INSERT INTO tasks(task_id,payload,payload_sha256,state,created,updated) VALUES(?,?,?,'queued',?,?)",
                       (task_id,raw,digest,now,now))
        return "queued"
    def next_task(self):
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute("SELECT * FROM tasks WHERE state='queued' ORDER BY created LIMIT 1").fetchone()
            if not row: return None
            now=time.time()
            db.execute("UPDATE tasks SET state='running',updated=?,lease_until=?,attempts=attempts+1 WHERE task_id=? AND state='queued'",
                       (now,now+120,row["task_id"]))
            return dict(db.execute("SELECT * FROM tasks WHERE task_id=?",(row["task_id"],)).fetchone())
    def heartbeat(self, task_id: str, lease_seconds: int=120) -> bool:
        now=time.time()
        with self._db() as db:
            cur=db.execute("UPDATE tasks SET updated=?,lease_until=? WHERE task_id=? AND state='running'",
                           (now,now+lease_seconds,task_id))
            return cur.rowcount==1
    def finish(self, task_id: str, result: dict[str,Any]):
        with self._db() as db:
            db.execute("UPDATE tasks SET state='published',result=?,updated=?,lease_until=NULL,error=NULL WHERE task_id=? AND state='running'",
                       (json.dumps(result,sort_keys=True,separators=(",",":")),time.time(),task_id))
    def fail(self, task_id: str, error: str):
        with self._db() as db:
            db.execute("UPDATE tasks SET state='failed',error=?,updated=?,lease_until=NULL WHERE task_id=? AND state='running'",
                       (error[:500],time.time(),task_id))
    def status(self):
        with self._db() as db:
            counts={r["state"]:r["n"] for r in db.execute("SELECT state,COUNT(*) n FROM tasks GROUP BY state")}
            stale=db.execute("SELECT task_id,attempts,updated FROM tasks WHERE state='running' AND lease_until<?",(time.time(),)).fetchall()
            return {"counts":counts,"stale_running":[dict(r) for r in stale]}
