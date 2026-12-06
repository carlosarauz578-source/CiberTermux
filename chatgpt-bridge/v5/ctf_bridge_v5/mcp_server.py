"""Local MCP interface. Keep stdio private; do not expose publicly."""
from __future__ import annotations

import argparse
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from .db import TaskStore

mcp = FastMCP("ctf-bridge-v5")
_store: TaskStore | None = None


def store() -> TaskStore:
    if _store is None:
        raise RuntimeError("MCP database not initialized")
    return _store


@mcp.tool()
def bridge_status() -> dict:
    """Return V5 version and durable task counts."""
    return store().status()


@mcp.tool()
def submit_analysis_task(task_type: str, params: dict,
                         idempotency_key: str = "") -> dict:
    """Queue an allowlisted local analysis task. This does not execute shell commands."""
    task = store().submit(task_type, params, idempotency_key or None)
    return {"task_id": task["task_id"], "state": task["state"],
            "task_type": task["task_type"], "payload_sha256": task["payload_sha256"]}


@mcp.tool()
def get_task_result(task_id: str) -> dict:
    """Read task state and result by exact task ID."""
    task = store().get(task_id)
    if not task:
        return {"found": False}
    import json
    return {"found": True, "task_id": task_id, "state": task["state"],
            "result": json.loads(task["result_json"]) if task["result_json"] else None,
            "error": task["error"], "attempts": task["attempts"]}


@mcp.tool()
def list_tasks(limit: int = 20) -> list[dict]:
    """List recent task summaries (maximum 100)."""
    return store().list_recent(limit)


def main() -> None:
    global _store
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default=str(Path.home() / ".local/share/ctf-bridge-v5/state.sqlite3"))
    args = parser.parse_args()
    _store = TaskStore(args.db)
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
