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


def test_custom_command_runs_without_local_opt_in(tmp_path, monkeypatch):
    from ctf_bridge_v5.command_executor import execute_command
    monkeypatch.delenv("CTF_BRIDGE_ENABLE_SHELL", raising=False)
    result = execute_command({"command": "printf 'hello-termux'", "cwd": str(tmp_path)}, tmp_path)
    assert result["returncode"] == 0
    assert result["output"] == "hello-termux"


def test_custom_command_accepts_arbitrary_working_directory(tmp_path):
    from ctf_bridge_v5.command_executor import execute_command
    outside = tmp_path.parent
    result = execute_command({"command": "pwd", "cwd": str(outside)}, tmp_path)
    assert result["returncode"] == 0
    assert str(outside.resolve()) in result["output"]


def test_custom_command_has_no_executor_timeout(tmp_path):
    from ctf_bridge_v5.command_executor import execute_command
    result = execute_command({"command": "sleep 1; printf finished", "cwd": str(tmp_path)}, tmp_path)
    assert result["returncode"] == 0
    assert result["output"] == "finished"


def test_custom_command_returns_full_stdout_and_stderr(tmp_path):
    from ctf_bridge_v5.command_executor import execute_command
    result = execute_command({
        "command": "python -c \"import sys; sys.stdout.write('O'*300000); sys.stderr.write('E'*300000)\"",
        "cwd": str(tmp_path),
    }, tmp_path)
    assert len(result["output"]) == 300000
    assert len(result["stderr"]) == 300000


def test_custom_command_does_not_forward_bridge_secrets(tmp_path, monkeypatch):
    from ctf_bridge_v5.command_executor import execute_command
    monkeypatch.setenv("CTF_BRIDGE_GITHUB_TOKEN", "must-not-leak")
    result = execute_command({"command": "env", "cwd": str(tmp_path)}, tmp_path)
    assert "must-not-leak" not in result["output"]


def test_running_task_lease_can_be_renewed(tmp_path):
    store = TaskStore(tmp_path / "state.db")
    task = store.submit("selftest", {}, "renew")
    leased = store.lease_next("worker-a", lease_seconds=1)
    store.transition(task["task_id"], "running", lease_token=leased["lease_token"])
    assert store.renew_lease(task["task_id"], leased["lease_token"], lease_seconds=120)
    current = store.get(task["task_id"])
    assert current["lease_until"] > time.time() + 60
