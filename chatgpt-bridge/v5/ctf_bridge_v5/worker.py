"""One-shot worker for the durable V5 task queue."""
from __future__ import annotations

import argparse
import json
import sys
import threading
import time
import uuid
from pathlib import Path

from .db import TaskStore
from .handlers import execute


def process_once(store: TaskStore, workspace: Path, worker_id: str, transport=None) -> bool:
    task = store.lease_next(worker_id)
    if not task:
        return False
    task_id = task["task_id"]
    token = task["lease_token"]
    store.transition(task_id, "running", lease_token=token, detail="worker started")

    # Keep the durable lease alive for commands that legitimately run for hours.
    stop_heartbeat = threading.Event()

    def heartbeat() -> None:
        while not stop_heartbeat.wait(30):
            if not store.renew_lease(task_id, token, lease_seconds=120):
                return

    heartbeat_thread = threading.Thread(target=heartbeat, daemon=True)
    heartbeat_thread.start()
    try:
        payload = json.loads(task["payload_json"])
        result = execute(payload["type"], payload["params"], workspace, github_transport=transport)
        store.transition(task_id, "completed", lease_token=token,
                         result=result, detail="handler completed")
    except (ValueError, KeyError, TypeError) as exc:
        store.transition(task_id, "quarantined", lease_token=token, error=str(exc)[:240],
                         detail="deterministic handler/input error")
    except Exception as exc:  # noqa: BLE001 — quarantine unexpected failures, never retry blindly
        store.transition(task_id, "quarantined", lease_token=token, error=type(exc).__name__,
                         detail="unexpected failure; manual review required")
    finally:
        stop_heartbeat.set()
        heartbeat_thread.join(timeout=2)
    return True

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default=str(Path.home() / ".local/share/ctf-bridge-v5/state.sqlite3"))
    parser.add_argument("--workspace", default=str(Path.home() / "ctf-bridge-v5-isolated/workspace"))
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--poll-seconds", type=int, default=3)
    parser.add_argument("--github", action="store_true",
                        help="poll configured private GitHub inbox/results transport")
    parser.add_argument("--github-poll-seconds", type=int, default=15)
    args = parser.parse_args()
    workspace = Path(args.workspace).expanduser().resolve()
    workspace.mkdir(mode=0o700, parents=True, exist_ok=True)
    store = TaskStore(args.db)
    recovered = store.recover_expired()
    worker_id = "worker-" + uuid.uuid4().hex[:12]
    transport = None
    if args.github:
        from .github_transport import GitHubTransport
        transport = GitHubTransport.from_env()
    print(f"CTF Bridge V5 worker {worker_id}; recovered={recovered}; workspace={workspace}")
    if args.once:
        if transport:
            transport.poll_once(store, workspace, worker_id)
        process_once(store, workspace, worker_id, transport=transport)
        if transport:
            transport.poll_once(store, workspace, worker_id)
        return

    # Poll GitHub independently: a long-running command must not block inbox intake.
    stop_poller = threading.Event()

    def github_poller() -> None:
        while not stop_poller.is_set():
            try:
                if transport:
                    transport.poll_once(store, workspace, worker_id)
            except Exception as exc:  # noqa: BLE001 — keep polling after transient transport errors
                print(f"GitHub transport error: {type(exc).__name__}", file=sys.stderr)
            stop_poller.wait(max(5, args.github_poll_seconds))

    poller_thread = None
    if transport:
        poller_thread = threading.Thread(target=github_poller, name="github-inbox-poller", daemon=True)
        poller_thread.start()

    try:
        while True:
            did_work = process_once(store, workspace, worker_id, transport=transport)
            if not did_work:
                time.sleep(max(1, min(args.poll_seconds, 60)))
    except KeyboardInterrupt:
        print("CTF Bridge worker stopping", file=sys.stderr)
    finally:
        stop_poller.set()
        if poller_thread:
            poller_thread.join(timeout=25)


if __name__ == "__main__":
    main()
