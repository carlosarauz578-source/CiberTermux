"""One-shot worker for the durable V5 task queue."""
from __future__ import annotations

import argparse
import os
import time
import uuid
from pathlib import Path

from .db import TaskStore
from .handlers import execute


def process_once(store: TaskStore, workspace: Path, worker_id: str) -> bool:
    task = store.lease_next(worker_id)
    if not task:
        return False
    task_id = task["task_id"]
    store.transition(task_id, "running", detail="worker started")
    try:
        import json
        payload = json.loads(task["payload_json"])
        result = execute(payload["type"], payload["params"], workspace)
        store.transition(task_id, "completed", result=result, detail="handler completed")
    except (ValueError, KeyError, TypeError) as exc:
        store.transition(task_id, "quarantined", error=str(exc)[:240],
                         detail="deterministic handler/input error")
    except Exception as exc:  # noqa: BLE001 — quarantine unexpected failures, never retry blindly
        store.transition(task_id, "quarantined", error=type(exc).__name__,
                         detail="unexpected failure; manual review required")
    return True


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default=str(Path.home() / ".local/share/ctf-bridge-v5/state.sqlite3"))
    parser.add_argument("--workspace", default=str(Path.home() / "ctf-bridge-v5-isolated/workspace"))
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--poll-seconds", type=int, default=3)
    args = parser.parse_args()
    workspace = Path(args.workspace).expanduser().resolve()
    workspace.mkdir(mode=0o700, parents=True, exist_ok=True)
    store = TaskStore(args.db)
    recovered = store.recover_expired()
    worker_id = "worker-" + uuid.uuid4().hex[:12]
    print(f"CTF Bridge V5 worker {worker_id}; recovered={recovered}; workspace={workspace}")
    while True:
        did_work = process_once(store, workspace, worker_id)
        if args.once:
            break
        if not did_work:
            time.sleep(max(1, min(args.poll_seconds, 60)))


if __name__ == "__main__":
    main()
