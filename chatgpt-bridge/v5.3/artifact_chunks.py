"""V5.3 resumable, integrity-checked artifact chunk preparation.

This module prepares portable Base64 chunk objects and a manifest. It deliberately
does not perform network I/O: the worker's GitHub publisher must upload each chunk,
verify remote content, and publish the task result manifest last.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

DEFAULT_CHUNK_BYTES = 384 * 1024
MAX_CHUNK_BYTES = 384 * 1024
MAX_CHUNKS = 10000
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")


class ArtifactTransferError(ValueError):
    pass


def _valid_id(value: str, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise ArtifactTransferError(f"invalid {label}")
    return value


def _digest_file(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            size += len(block)
            digest.update(block)
    return size, digest.hexdigest()


def prepare_chunks(
    source: Path,
    output_dir: Path,
    task_id: str,
    artifact_id: str,
    chunk_bytes: int = DEFAULT_CHUNK_BYTES,
) -> dict[str, Any]:
    """Create immutable Base64 chunk files and a JSON manifest for one artifact."""
    _valid_id(task_id, "task_id")
    _valid_id(artifact_id, "artifact_id")
    if isinstance(chunk_bytes, bool) or not isinstance(chunk_bytes, int):
        raise ArtifactTransferError("chunk_bytes must be an integer")
    if not 1 <= chunk_bytes <= MAX_CHUNK_BYTES:
        raise ArtifactTransferError(f"chunk_bytes must be between 1 and {MAX_CHUNK_BYTES}")
    source = Path(source)
    if not source.is_file() or source.is_symlink():
        raise ArtifactTransferError("source must be a regular, non-symlink file")

    target = Path(output_dir) / task_id / artifact_id
    target.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(target, 0o700)

    total_size, full_hash = _digest_file(source)
    total_chunks = max(1, (total_size + chunk_bytes - 1) // chunk_bytes)
    if total_chunks > MAX_CHUNKS:
        raise ArtifactTransferError("artifact requires too many chunks")

    chunks = []
    with source.open("rb") as stream:
        for index in range(total_chunks):
            raw = stream.read(chunk_bytes)
            encoded = base64.b64encode(raw).decode("ascii")
            name = f"{artifact_id}.{index:06d}.chunk.b64"
            path = target / name
            temp = path.with_suffix(path.suffix + ".tmp")
            temp.write_text(encoded, encoding="ascii")
            os.chmod(temp, 0o600)
            os.replace(temp, path)
            chunks.append({
                "index": index,
                "total": total_chunks,
                "name": name,
                "size_bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "encoded_size_bytes": len(encoded),
            })

    manifest = {
        "schema_version": 1,
        "task_id": task_id,
        "artifact_id": artifact_id,
        "encoding": "base64",
        "chunk_bytes_max": chunk_bytes,
        "total_chunks": total_chunks,
        "size_bytes": total_size,
        "sha256": full_hash,
        "chunks": chunks,
    }
    manifest_path = target / "manifest.json"
    temp_manifest = target / "manifest.json.tmp"
    temp_manifest.write_text(
        json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    os.chmod(temp_manifest, 0o600)
    os.replace(temp_manifest, manifest_path)
    return manifest


def verify_and_reassemble(
    manifest_path: Path,
    chunk_dir: Path,
    destination: Path,
) -> dict[str, Any]:
    """Validate ordering, lengths and hashes; atomically reconstruct exact bytes."""
    manifest_path = Path(manifest_path)
    chunk_dir = Path(chunk_dir)
    destination = Path(destination)
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ArtifactTransferError("manifest cannot be read") from exc

    if manifest.get("schema_version") != 1 or manifest.get("encoding") != "base64":
        raise ArtifactTransferError("unsupported manifest schema or encoding")
    task_id = _valid_id(manifest.get("task_id"), "task_id")
    artifact_id = _valid_id(manifest.get("artifact_id"), "artifact_id")
    chunks = manifest.get("chunks")
    total = manifest.get("total_chunks")
    if not isinstance(chunks, list) or not isinstance(total, int) or isinstance(total, bool):
        raise ArtifactTransferError("invalid chunk list")
    if not 1 <= total <= MAX_CHUNKS or len(chunks) != total:
        raise ArtifactTransferError("missing or excessive chunks")
    if manifest.get("size_bytes", -1) < 0:
        raise ArtifactTransferError("invalid artifact size")

    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=destination.name + ".", suffix=".part",
                                     dir=str(destination.parent))
    digest = hashlib.sha256()
    total_size = 0
    try:
        with os.fdopen(fd, "wb") as output:
            for expected_index, entry in enumerate(chunks):
                if not isinstance(entry, dict) or entry.get("index") != expected_index:
                    raise ArtifactTransferError("chunk missing, duplicated, or out of order")
                if entry.get("total") != total:
                    raise ArtifactTransferError("inconsistent chunk count")
                name = entry.get("name")
                expected_name = f"{artifact_id}.{expected_index:06d}.chunk.b64"
                if name != expected_name:
                    raise ArtifactTransferError("unsafe or unexpected chunk filename")
                encoded = (chunk_dir / name).read_text(encoding="ascii")
                raw = base64.b64decode(encoded, validate=True)
                if len(raw) != entry.get("size_bytes"):
                    raise ArtifactTransferError("chunk byte length mismatch")
                if hashlib.sha256(raw).hexdigest() != entry.get("sha256"):
                    raise ArtifactTransferError("chunk SHA-256 mismatch")
                output.write(raw)
                digest.update(raw)
                total_size += len(raw)
            output.flush()
            os.fsync(output.fileno())
        if total_size != manifest["size_bytes"]:
            raise ArtifactTransferError("reassembled artifact size mismatch")
        if digest.hexdigest() != manifest["sha256"]:
            raise ArtifactTransferError("reassembled artifact SHA-256 mismatch")
        os.replace(temp_name, destination)
    except Exception:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass
        raise

    return {
        "task_id": task_id,
        "artifact_id": artifact_id,
        "path": str(destination),
        "size_bytes": total_size,
        "sha256": digest.hexdigest(),
        "verified": True,
    }
