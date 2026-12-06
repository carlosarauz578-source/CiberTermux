import json

import pytest

from ctf_bridge_v5.db import TaskStore
from ctf_bridge_v5.handlers import execute, HandlerError


def test_submit_is_idempotent(tmp_path):
    store = TaskStore(tmp_path / "state.db")
    first = store.submit("selftest", {}, "same-key")
    second = store.submit("selftest", {}, "same-key")
    assert first["task_id"] == second["task_id"]
    assert store.status()["task_counts"]["queued"] == 1


def test_task_survives_reopen(tmp_path):
    path = tmp_path / "state.db"
    first = TaskStore(path).submit("selftest", {}, "persist")
    reopened = TaskStore(path)
    assert reopened.get(first["task_id"])["state"] == "queued"


def test_state_machine_rejects_invalid_transition(tmp_path):
    store = TaskStore(tmp_path / "state.db")
    task = store.submit("selftest", {}, "state")
    with pytest.raises(ValueError):
        store.transition(task["task_id"], "completed")


def test_worker_completes_allowlisted_task(tmp_path):
    store = TaskStore(tmp_path / "state.db")
    task = store.submit("selftest", {}, "worker")
    from ctf_bridge_v5.worker import process_once
    assert process_once(store, tmp_path, "test-worker")
    result = store.get(task["task_id"])
    assert result["state"] == "completed"
    assert json.loads(result["result_json"])["ok"] is True


def test_path_traversal_rejected(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    with pytest.raises(HandlerError):
        execute("file_info", {"path": "../secret"}, workspace)


def test_file_inspection_is_bounded_and_hashes(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "sample.txt").write_text("hello")
    result = execute("file_info", {"path": "sample.txt"}, workspace)
    assert result["size_bytes"] == 5
    assert len(result["sha256"]) == 64
