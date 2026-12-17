"""GitHub Contents API inbox/results transport.

Use a PRIVATE repository. Never place credentials, cookies, tokens, or private challenge
artifacts in task JSON. Command tasks execute as the local Termux app user.
"""
from __future__ import annotations

import base64
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .db import MAX_TASK_BYTES, TaskStore, canonical_json

TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
MAX_RESULT_BYTES = 256 * 1024
MAX_API_RESPONSE_BYTES = 1_000_000
RESULT_CHUNK_BYTES = 96 * 1024


class GitHubAPIError(RuntimeError):
    pass


class GitHubTransport:
    def __init__(self, repository: str, token: str, branch: str = "main",
                 inbox: str = "chatgpt-bridge/v5/inbox",
                 results: str = "chatgpt-bridge/v5/results"):
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
            raise ValueError("CTF_BRIDGE_GITHUB_REPO debe ser owner/repo")
        if not token or any(ch.isspace() for ch in token):
            raise ValueError("CTF_BRIDGE_GITHUB_TOKEN ausente o inválido")
        for path in (inbox, results):
            if path.startswith("/") or ".." in Path(path).parts:
                raise ValueError("ruta GitHub inválida")
        self.repository = repository
        self.token = token
        self.branch = branch
        self.inbox = inbox.strip("/")
        self.results = results.strip("/")
        self.api = f"https://api.github.com/repos/{repository}/contents"

    @classmethod
    def from_env(cls) -> GitHubTransport:
        return cls(
            os.environ.get("CTF_BRIDGE_GITHUB_REPO", "carlosarauz578-source/CiberTermux-Private"),
            os.environ.get("CTF_BRIDGE_GITHUB_TOKEN", ""),
            os.environ.get("CTF_BRIDGE_GITHUB_BRANCH", "main"),
            os.environ.get("CTF_BRIDGE_GITHUB_INBOX", "chatgpt-bridge/v5/inbox"),
            os.environ.get("CTF_BRIDGE_GITHUB_RESULTS", "chatgpt-bridge/v5/results"),
        )

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        url = self.api + "/" + urllib.parse.quote(path, safe="/")
        if method == "GET":
            url += "?" + urllib.parse.urlencode({"ref": self.branch})
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "ctf-bridge-v5",
        }
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                raw = response.read(MAX_API_RESPONSE_BYTES + 1)
                if len(raw) > MAX_API_RESPONSE_BYTES:
                    raise GitHubAPIError("respuesta GitHub supera el límite de 1 MB")
                return json.loads(raw.decode("utf-8")) if raw else {}
        except urllib.error.HTTPError as exc:
            detail = exc.read(2048).decode("utf-8", errors="replace")
            if exc.code == 404:
                return None
            raise GitHubAPIError(f"GitHub HTTP {exc.code}: {detail[:300]}") from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            raise GitHubAPIError(f"conexión GitHub fallida: {type(exc).__name__}") from exc

    def _read_file(self, path: str) -> tuple[bytes, str] | None:
        item = self._request("GET", path)
        if item is None:
            return None
        if item.get("type") != "file" or item.get("size", MAX_TASK_BYTES + 1) > MAX_TASK_BYTES:
            raise GitHubAPIError("archivo remoto no regular o supera 600 KiB")
        try:
            content = base64.b64decode(item["content"], validate=False)
        except (KeyError, ValueError) as exc:
            raise GitHubAPIError("contenido remoto base64 inválido") from exc
        if len(content) > MAX_TASK_BYTES:
            raise GitHubAPIError("tarea remota supera 600 KiB")
        return content, item["sha"]

    def _write_json_once(self, path: str, value: dict[str, Any]) -> None:
        encoded = canonical_json(value).encode("utf-8")
        if len(encoded) > MAX_RESULT_BYTES:
            raise GitHubAPIError("documento JSON supera el tamaño de una pieza")
        existing = self._request("GET", path)
        if existing is not None:
            current = base64.b64decode(existing.get("content", ""), validate=False)
            if current == encoded:
                return
            raise GitHubAPIError("el resultado remoto ya existe con contenido diferente")
        body = {
            "message": f"CTF Bridge V5 result {Path(path).stem}",
            "content": base64.b64encode(encoded).decode("ascii"),
            "branch": self.branch,
        }
        self._request("PUT", path, body)

    def _write_result(self, task_id: str, value: dict[str, Any]) -> None:
        """Store large results as independently retrievable, checksummed chunks."""
        encoded = canonical_json(value).encode("utf-8")
        if len(encoded) <= MAX_RESULT_BYTES:
            self._write_json_once(f"{self.results}/{task_id}.json", value)
            return
        chunks = [
            encoded[offset:offset + RESULT_CHUNK_BYTES]
            for offset in range(0, len(encoded), RESULT_CHUNK_BYTES)
        ]
        chunk_paths = []
        for index, chunk in enumerate(chunks, start=1):
            name = f"{task_id}.part{index:06d}.json"
            path = f"{self.results}/{name}"
            self._write_json_once(path, {
                "schema_version": 1,
                "task_id": task_id,
                "part": index,
                "total_parts": len(chunks),
                "data_base64": base64.b64encode(chunk).decode("ascii"),
            })
            chunk_paths.append(path)
        self._write_json_once(f"{self.results}/{task_id}.json", {
            "schema_version": 1,
            "task_id": task_id,
            "state": "completed",
            "chunked": True,
            "encoding": "base64 chunks of serialized result JSON",
            "total_bytes": len(encoded),
            "sha256": __import__("hashlib").sha256(encoded).hexdigest(),
            "total_parts": len(chunks),
            "chunks": chunk_paths,
        })

    def _delete_if_unchanged(self, path: str, expected_sha: str) -> None:
        current = self._request("GET", path)
        if current is None:
            return
        if current.get("sha") != expected_sha:
            raise GitHubAPIError("la tarea cambió durante el procesamiento; no se elimina")
        self._request("DELETE", path, {
            "message": f"CTF Bridge V5 consumed {Path(path).stem}",
            "sha": expected_sha,
            "branch": self.branch,
        })

    def download_to_workspace(self, remote_path: str, destination: str, workspace: Path) -> dict[str, Any]:
        """Download a regular file from this authenticated private repo without exposing its token."""
        if not isinstance(remote_path, str) or not remote_path or remote_path.startswith("/"):
            raise GitHubAPIError("remote_path debe ser relativo al repositorio")
        parts = Path(remote_path).parts
        if any(part in ("", ".", "..") for part in parts) or "\\" in remote_path:
            raise GitHubAPIError("remote_path inválido")
        if not isinstance(destination, str) or not destination or Path(destination).is_absolute():
            raise GitHubAPIError("destination debe ser relativo al workspace")
        dest_parts = Path(destination).parts
        if any(part in ("", ".", "..") for part in dest_parts) or "\\" in destination:
            raise GitHubAPIError("destination inválido")
        root = workspace.resolve()
        target = (root / Path(*dest_parts)).resolve()
        if target == root or root not in target.parents:
            raise GitHubAPIError("destination fuera del workspace")
        current = root
        for part in dest_parts:
            current = current / part
            if current.is_symlink():
                raise GitHubAPIError("no se permiten enlaces simbólicos en destination")
        remote = self._read_file(remote_path)
        if remote is None:
            raise GitHubAPIError("archivo remoto no encontrado")
        data, _sha = remote
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        temporary = target.with_name(target.name + ".ctf-bridge-tmp")
        try:
            temporary.write_bytes(data)
            os.replace(temporary, target)
        finally:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
        return {"downloaded": True, "repository": self.repository,
                "remote_path": remote_path, "destination": str(target),
                "size_bytes": len(data)}

    def poll_once(self, store: TaskStore, workspace: Path, worker_id: str) -> int:
        listing = self._request("GET", self.inbox)
        if listing is None:
            return 0
        if not isinstance(listing, list):
            raise GitHubAPIError("el inbox remoto no es un directorio")
        processed = 0
        for item in sorted(listing, key=lambda entry: entry.get("name", "")):
            name = item.get("name", "")
            if item.get("type") != "file" or not name.endswith(".json"):
                continue
            task_id = name[:-5]
            if not TASK_ID_RE.fullmatch(task_id):
                continue
            remote_path = f"{self.inbox}/{name}"
            remote = self._read_file(remote_path)
            if remote is None:
                continue
            raw, remote_sha = remote
            try:
                envelope = json.loads(raw.decode("utf-8"))
                if not isinstance(envelope, dict) or envelope.get("schema_version") != 1:
                    raise ValueError("schema_version debe ser 1")
                if envelope.get("task_id") != task_id:
                    raise ValueError("task_id no coincide con el nombre")
                task_type = envelope.get("type")
                params = envelope.get("params", {})
                if not isinstance(params, dict):
                    raise TypeError("params debe ser un objeto")
                key = f"github:{self.repository}:{task_id}"
                task = store.submit(task_type, params, key)
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError) as exc:
                self._write_json_once(f"{self.results}/{task_id}.json", {
                    "schema_version": 1, "task_id": task_id, "state": "rejected",
                    "error": str(exc)[:200],
                })
                self._delete_if_unchanged(remote_path, remote_sha)
                processed += 1
                continue

            # Import only. The worker loop leases queued tasks; transport must never
            # execute an arbitrary oldest task while handling this inbox entry.
            current = store.get(task["task_id"])
            if current and current["state"] in {"completed", "quarantined", "cancelled"}:
                result = json.loads(current["result_json"]) if current["result_json"] else None
                output = {
                    "schema_version": 1, "task_id": task_id, "state": current["state"],
                    "task_type": current["task_type"], "result": result,
                    "error": current["error"], "attempts": current["attempts"],
                }
                self._write_result(task_id, output)
                self._delete_if_unchanged(remote_path, remote_sha)
                processed += 1
        return processed
