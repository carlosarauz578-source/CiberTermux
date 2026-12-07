import json
import time

import pytest

from ctf_bridge_v5.db import TaskStore
from ctf_bridge_v5.handlers import HandlerError, execute


def test_submit_is_idempotent_and_rejects_key_collision(tmp_path):
    store = TaskStore(tmp_path / "state.db")
    first = store.submit("selftest", {}, "same-key")
    second = store.submit("selftest", {}, "same-key")
    assert first["task_id"] == second["task_id"]
    assert store.status()["task_counts"]["queued"] == 1
    with pytest.raises(ValueError, match="payload diferente"):
        store.submit("file_info", {"path": "x"}, "same-key")


def test_unkeyed_identical_tasks_are_distinct(tmp_path):
    store = TaskStore(tmp_path / "state.db")
    first = store.submit("selftest", {})
    second = store.submit("selftest", {})
    assert first["task_id"] != second["task_id"]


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


def test_stale_worker_cannot_transition_after_recovery(tmp_path):
    store = TaskStore(tmp_path / "state.db")
    task = store.submit("selftest", {}, "stale")
    leased = store.lease_next("worker-a", lease_seconds=1)
    store.transition(task["task_id"], "running", lease_token=leased["lease_token"])
    with store._connect() as db:
        db.execute("UPDATE tasks SET lease_until=? WHERE task_id=?",
                   (time.time() - 1, task["task_id"]))
    assert store.recover_expired() == 1
    replacement = store.lease_next("worker-b", lease_seconds=30)
    with pytest.raises(ValueError, match="lease token"):
        store.transition(task["task_id"], "running", lease_token=leased["lease_token"])
    store.transition(task["task_id"], "running", lease_token=replacement["lease_token"])
    store.transition(task["task_id"], "completed", lease_token=replacement["lease_token"])
    assert store.get(task["task_id"])["state"] == "completed"


def test_recovery_audit_records_actual_old_state(tmp_path):
    store = TaskStore(tmp_path / "state.db")
    task = store.submit("selftest", {}, "audit")
    store.lease_next("worker-a", lease_seconds=1)
    with store._connect() as db:
        db.execute("UPDATE tasks SET lease_until=? WHERE task_id=?",
                   (time.time() - 1, task["task_id"]))
    assert store.recover_expired() == 1
    with store._connect() as db:
        event = db.execute("SELECT old_state,new_state FROM events "
                           "WHERE task_id=? ORDER BY event_id DESC LIMIT 1",
                           (task["task_id"],)).fetchone()
    assert tuple(event) == ("leased", "queued")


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


def test_custom_command_executes_inside_workspace(tmp_path, monkeypatch):
    monkeypatch.setenv("CTF_BRIDGE_ENABLE_SHELL", "1")
    from ctf_bridge_v5.command_executor import execute_command
    result = execute_command({"command": "printf 'hello-termux'", "timeout_seconds": 5}, tmp_path)
    assert result["returncode"] == 0
    assert "hello-termux" in result["output"]


def test_custom_command_rejects_workspace_escape(tmp_path, monkeypatch):
    monkeypatch.setenv("CTF_BRIDGE_ENABLE_SHELL", "1")
    from ctf_bridge_v5.command_executor import CommandExecutionError, execute_command
    with pytest.raises(CommandExecutionError):
        execute_command({"command": "pwd", "cwd": "../"}, tmp_path)


def test_custom_command_timeout_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setenv("CTF_BRIDGE_ENABLE_SHELL", "1")
    from ctf_bridge_v5.command_executor import execute_command
    result = execute_command({"command": "sleep 2", "timeout_seconds": 1}, tmp_path)
    assert result["timed_out"] is True


def test_custom_command_does_not_forward_bridge_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("CTF_BRIDGE_ENABLE_SHELL", "1")
    from ctf_bridge_v5.command_executor import execute_command
    monkeypatch.setenv("CTF_BRIDGE_GITHUB_TOKEN", "must-not-leak")
    result = execute_command({"command": "env"}, tmp_path)
    assert "must-not-leak" not in result["output"]


def test_custom_shell_is_disabled_until_local_opt_in(tmp_path, monkeypatch):
    from ctf_bridge_v5.command_executor import CommandExecutionError, execute_command
    monkeypatch.delenv("CTF_BRIDGE_ENABLE_SHELL", raising=False)
    with pytest.raises(CommandExecutionError, match="desactivado"):
        execute_command({"command": "id"}, tmp_path)


def test_custom_command_output_is_hard_bounded(tmp_path, monkeypatch):
    monkeypatch.setenv("CTF_BRIDGE_ENABLE_SHELL", "1")
    from ctf_bridge_v5.command_executor import MAX_OUTPUT_BYTES, execute_command
    result = execute_command({"command": "yes X | head -c 200000", "timeout_seconds": 5}, tmp_path)
    assert result["output_truncated"] is True
    assert result["output_bytes_returned"] <= MAX_OUTPUT_BYTES
