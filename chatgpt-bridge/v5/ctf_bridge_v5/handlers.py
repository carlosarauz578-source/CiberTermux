"""Inspection and command handlers for the local V5 workspace."""
from __future__ import annotations

import hashlib
import platform
import re
from pathlib import Path
from typing import Any

from .command_executor import execute_command

MAX_READ = 1_048_576


class HandlerError(ValueError):
    pass


def _workspace_path(workspace: Path, relative: Any) -> Path:
    if not isinstance(relative, str) or not relative or len(relative) > 240:
        raise HandlerError("path debe ser una ruta relativa de hasta 240 caracteres")
    candidate = Path(relative)
    if candidate.is_absolute() or any(part in ("..", "") for part in candidate.parts):
        raise HandlerError("ruta fuera del workspace")
    root = workspace.resolve()
    target = (root / candidate).resolve()
    if target != root and root not in target.parents:
        raise HandlerError("ruta fuera del workspace")
    current = root
    for part in candidate.parts:
        current = current / part
        if current.is_symlink():
            raise HandlerError("no se permiten enlaces simbólicos")
    if not target.is_file():
        raise HandlerError("el archivo no existe o no es regular")
    return target


def execute(task_type: str, params: dict[str, Any], workspace: Path, github_transport: Any = None) -> dict[str, Any]:
    if task_type == "command":
        return execute_command(params, workspace)
    if task_type == "github_download":
        if github_transport is None:
            raise HandlerError("transporte GitHub autenticado no disponible en este worker")
        return github_transport.download_to_workspace(
            params.get("remote_path"), params.get("destination"), workspace)
    if task_type == "selftest":
        return {"ok": True, "python": platform.python_version(),
                "platform": platform.platform(), "workspace_exists": workspace.is_dir(),
                "arbitrary_shell": True,
                "network_access": "commands run with Termux user permissions"}
    if task_type == "environment_inventory":
        return {"python": platform.python_version(), "platform": platform.platform(),
                "workspace": str(workspace), "workspace_exists": workspace.is_dir(),
                "available_handlers": ["selftest", "environment_inventory", "file_info",
                                       "text_inspect", "binary_strings", "command", "github_download"]}
    if task_type not in {"file_info", "text_inspect", "binary_strings"}:
        raise HandlerError("handler no permitido")
    path = _workspace_path(workspace, params.get("path"))
    size = path.stat().st_size
    if size > MAX_READ:
        raise HandlerError("archivo supera el límite de lectura de 1 MiB")
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if task_type == "file_info":
        return {"name": path.name, "size_bytes": size, "sha256": digest,
                "extension": path.suffix.lower(), "read_limit": MAX_READ}
    if task_type == "text_inspect":
        decoded = data.decode("utf-8", errors="replace")
        return {"size_bytes": size, "sha256": digest, "text_preview": decoded[:12000],
                "line_count": decoded.count("\n") + (1 if decoded else 0)}
    strings = [s.decode("ascii") for s in re.findall(rb"[\x20-\x7e]{4,}", data)]
    flags = [s[:240] for s in strings if re.search(
        r"(?i)(?:TH|FLAG|TROPICALHUNTERS)\{[^}\r\n]{1,200}\}", s)]
    return {"size_bytes": size, "sha256": digest, "ascii_strings_count": len(strings),
            "flag_candidates": flags[:40], "file_executed": False}
