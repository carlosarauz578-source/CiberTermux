import base64
import json

from ctf_bridge_v5.db import TaskStore
from ctf_bridge_v5.github_transport import GitHubTransport


class FakeGitHubTransport(GitHubTransport):
    def __init__(self, envelope):
        super().__init__("owner/private-repo", "test-token")
        self.task_bytes = json.dumps(envelope).encode()
        self.task_sha = "task-sha"
        self.writes = {}
        self.deleted = []

    def _request(self, method, path, body=None):
        if method == "GET" and path == self.inbox:
            return [{"name": self.envelope_id + ".json", "type": "file"}]
        if method == "GET" and path == f"{self.inbox}/{self.envelope_id}.json":
            return {
                "type": "file", "size": len(self.task_bytes), "sha": self.task_sha,
                "content": base64.b64encode(self.task_bytes).decode(),
            }
        if method == "GET" and path.startswith(self.results + "/"):
            return None
        if method == "PUT":
            self.writes[path] = body
            return {"ok": True}
        if method == "DELETE":
            self.deleted.append((path, body["sha"]))
            return {"ok": True}
        raise AssertionError((method, path, body))

    @property
    def envelope_id(self):
        return self._envelope_id

    @envelope_id.setter
    def envelope_id(self, value):
        self._envelope_id = value


def test_github_inbox_task_publishes_result_before_delete(tmp_path):
    envelope = {
        "schema_version": 1, "task_id": "smoke-001",
        "type": "selftest", "params": {},
    }
    transport = FakeGitHubTransport(envelope)
    transport.envelope_id = "smoke-001"
    store = TaskStore(tmp_path / "state.db")
    assert transport.poll_once(store, tmp_path, "test-worker") == 1
    assert "chatgpt-bridge/v5/results/smoke-001.json" in transport.writes
    output = json.loads(base64.b64decode(
        transport.writes["chatgpt-bridge/v5/results/smoke-001.json"]["content"]
    ))
    assert output["state"] == "completed"
    assert output["result"]["ok"] is True
    assert transport.deleted == [(f"{transport.inbox}/smoke-001.json", "task-sha")]
