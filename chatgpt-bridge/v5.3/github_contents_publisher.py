"""V5.3 GitHub Contents API publisher for immutable artifact objects.

Artifacts are uploaded and read back before the caller may publish a result
manifest. Existing identical objects are treated as successful retries;
different bytes at the same path are a hard conflict and are never overwritten.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import time
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

MAX_UPLOAD_BYTES = 700 * 1024
DEFAULT_RETRIES = 5
OWNER_RE = re.compile(r"^[A-Za-z0-9-]+$")
REPO_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class PublishError(RuntimeError):
    pass


class ImmutableArtifactConflict(PublishError):
    pass


class TransientTransportError(PublishError):
    pass


def _validate_remote_path(path: str) -> str:
    if not isinstance(path, str) or not path or path.startswith("/"):
        raise PublishError("invalid remote path")
    parts = path.split("/")
    if any(p in ("", ".", "..") or not re.fullmatch(r"[A-Za-z0-9._-]+", p) for p in parts):
        raise PublishError("unsafe remote path")
    return "/".join(quote(p, safe="._-") for p in parts)


class GitHubContentsPublisher:
    def __init__(
        self,
        owner: str,
        repo: str,
        branch: str,
        token: str | None = None,
        token_env: str = "CTF_BRIDGE_GITHUB_TOKEN",
        timeout: float = 20.0,
        retries: int = DEFAULT_RETRIES,
        api_base: str = "https://api.github.com",
    ) -> None:
        if not OWNER_RE.fullmatch(owner) or not REPO_RE.fullmatch(repo):
            raise PublishError("invalid repository identifier")
        if not branch or any(c in branch for c in "\r\n"):
            raise PublishError("invalid branch")
        if not 1 <= retries <= 8:
            raise PublishError("retries must be between 1 and 8")
        self.owner, self.repo, self.branch = owner, repo, branch
        self.token = token if token is not None else os.environ.get(token_env, "")
        if not self.token or "\r" in self.token or "\n" in self.token:
            raise PublishError("GitHub token is missing or invalid")
        self.timeout, self.retries = timeout, retries
        parsed = urlsplit(api_base)
        if (parsed.scheme != "https" or parsed.hostname != "api.github.com"
                or parsed.port not in (None, 443) or parsed.username or parsed.password
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
            raise PublishError("API endpoint must be the official GitHub HTTPS API")
        self.api_base = "https://api.github.com"

    def _url(self, path: str) -> str:
        safe = _validate_remote_path(path)
        return (f"{self.api_base}/repos/{self.owner}/{self.repo}/contents/{safe}"
                f"?ref={quote(self.branch, safe='')}")

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None):
        data = None if payload is None else json.dumps(payload, separators=(",", ":")).encode()
        req = Request(self._url(path), data=data, method=method, headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "CTF-Bridge-V5.3",
            **({"Content-Type": "application/json"} if data is not None else {}),
        })
        try:
            with urlopen(req, timeout=self.timeout) as response:
                raw = response.read(2 * 1024 * 1024)
                return response.status, json.loads(raw) if raw else {}
        except HTTPError as exc:
            body = exc.read(64 * 1024)
            try:
                detail = json.loads(body) if body else {}
            except json.JSONDecodeError:
                detail = {}
            return exc.code, detail
        except (URLError, TimeoutError, OSError) as exc:
            raise TransientTransportError(
                f"GitHub transport error: {type(exc).__name__}"
            ) from exc

    @staticmethod
    def _remote_bytes(body: dict[str, Any]) -> bytes:
        if body.get("encoding") != "base64" or not isinstance(body.get("content"), str):
            raise PublishError("remote object is not available as Base64 content")
        try:
            return base64.b64decode(body["content"], validate=False)
        except (ValueError, TypeError) as exc:
            raise PublishError("remote object has invalid Base64 content") from exc

    def _read_remote(self, path: str) -> bytes | None:
        for attempt in range(self.retries):
            try:
                status, body = self._request("GET", path)
            except TransientTransportError:
                if attempt + 1 == self.retries:
                    raise
                time.sleep(min(2 ** attempt, 16))
                continue
            if status == 404:
                return None
            if status == 200:
                return self._remote_bytes(body)
            retryable = status in (429, 500, 502, 503, 504)
            if status == 403 and "rate limit" in str(body.get("message", "")).lower():
                retryable = True
            if not retryable:
                raise PublishError(f"GitHub GET failed with HTTP {status}")
            if attempt + 1 < self.retries:
                time.sleep(min(2 ** attempt, 16))
        raise PublishError("GitHub GET could not be confirmed after bounded retries")

    def put_immutable(self, local_path: Path, remote_path: str, message: str) -> dict[str, Any]:
        local_path = Path(local_path)
        if not local_path.is_file() or local_path.is_symlink():
            raise PublishError("artifact must be a regular non-symlink file")
        size = local_path.stat().st_size
        if size > MAX_UPLOAD_BYTES:
            raise PublishError(f"upload object exceeds {MAX_UPLOAD_BYTES} bytes")
        content = local_path.read_bytes()
        digest = hashlib.sha256(content).hexdigest()
        payload = {
            "message": message,
            "content": base64.b64encode(content).decode("ascii"),
            "branch": self.branch,
        }

        for attempt in range(self.retries):
            # Always check first: a prior PUT may have succeeded despite a lost response.
            remote = self._read_remote(remote_path)
            if remote is not None:
                if hashlib.sha256(remote).hexdigest() != digest or remote != content:
                    raise ImmutableArtifactConflict("remote path already contains different bytes")
                return {"path": remote_path, "size_bytes": size, "sha256": digest,
                        "verified": True, "already_present": True}

            try:
                status, _body = self._request("PUT", remote_path, payload)
            except TransientTransportError:
                if attempt + 1 < self.retries:
                    time.sleep(min(2 ** attempt, 16))
                    continue
                raise
            if status in (200, 201):
                remote = self._read_remote(remote_path)
                if remote == content:
                    return {"path": remote_path, "size_bytes": size, "sha256": digest,
                            "verified": True, "already_present": False}
            elif status == 403 and "rate limit" in str(_body.get("message", "")).lower():
                pass
            elif status not in (409, 422, 429, 500, 502, 503, 504):
                raise PublishError(f"GitHub PUT failed with HTTP {status}")

            if attempt + 1 < self.retries:
                time.sleep(min(2 ** attempt, 16))
        raise PublishError("artifact upload could not be confirmed after bounded retries")

    def publish_bundle(
        self,
        artifacts: list[tuple[Path, str]],
        manifest_path: Path,
        manifest_remote_path: str,
        message: str,
    ) -> dict[str, Any]:
        """Upload and verify all artifact objects, then publish the manifest last."""
        if not artifacts:
            raise PublishError("bundle must contain at least one artifact")
        results = []
        for local_path, remote_path in artifacts:
            if remote_path == manifest_remote_path:
                raise PublishError("manifest path cannot also be an artifact path")
            results.append(self.put_immutable(local_path, remote_path, message))
        manifest_result = self.put_immutable(manifest_path, manifest_remote_path, message)
        return {"artifacts": results, "manifest": manifest_result, "published": True}
