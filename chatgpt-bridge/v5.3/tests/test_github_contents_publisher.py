import base64
import hashlib
import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from github_contents_publisher import (
    GitHubContentsPublisher,
    ImmutableArtifactConflict,
    PublishError,
)


def publisher():
    return GitHubContentsPublisher("owner", "repo", "branch", token="test-token", retries=2)


def test_remote_identical_object_is_idempotent(tmp_path):
    local = tmp_path / "chunk.b64"
    local.write_bytes(b"encoded-chunk")
    remote = b"encoded-chunk"
    body = {"encoding": "base64", "content": base64.b64encode(remote).decode()}
    with patch.object(GitHubContentsPublisher, "_request", return_value=(200, body)):
        result = publisher().put_immutable(local, "artifacts/task/chunk.b64", "test")
    assert result["verified"] is True
    assert result["already_present"] is True
    assert result["sha256"] == hashlib.sha256(remote).hexdigest()


def test_different_remote_object_is_never_overwritten(tmp_path):
    local = tmp_path / "chunk.b64"
    local.write_bytes(b"new-content")
    body = {"encoding": "base64", "content": base64.b64encode(b"old-content").decode()}
    with patch.object(GitHubContentsPublisher, "_request", return_value=(200, body)):
        with pytest.raises(ImmutableArtifactConflict):
            publisher().put_immutable(local, "artifacts/task/chunk.b64", "test")


def test_upload_then_readback_verification(tmp_path):
    local = tmp_path / "report.md"
    local.write_bytes(b"# report")
    remote = b"# report"
    get_body = {"encoding": "base64", "content": base64.b64encode(remote).decode()}
    calls = []
    def fake_request(method, path, payload=None):
        calls.append(method)
        if method == "GET":
            if calls.count("GET") == 1:
                return 404, {}
            return 200, get_body
        assert method == "PUT"
        return 201, {}
    with patch.object(GitHubContentsPublisher, "_request", side_effect=fake_request):
        result = publisher().put_immutable(local, "results/task.report.md", "test")
    assert result["verified"] is True
    assert calls == ["GET", "PUT", "GET"]


def test_rejects_unsafe_path_and_oversized_file(tmp_path):
    local = tmp_path / "payload"
    local.write_bytes(b"x")
    p = publisher()
    with pytest.raises(PublishError):
        p.put_immutable(local, "../escape", "test")
    local.write_bytes(b"x" * (700 * 1024 + 1))
    with pytest.raises(PublishError):
        p.put_immutable(local, "artifacts/large", "test")

def test_rejects_non_github_api_endpoint():
    with pytest.raises(PublishError):
        GitHubContentsPublisher(
            "owner", "repo", "branch", token="test-token",
            api_base="https://attacker.example"
        )
