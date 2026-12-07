"""Unrestricted custom shell execution for the local Termux user.

This is a remote shell, not a sandbox. Use only with an owner-controlled private
GitHub inbox. Commands run with the same OS permissions as the Termux app user.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any


class CommandExecutionError(ValueError):
    pass


def _child_environment() -> dict[str, str]:
    """Preserve the Termux environment without forwarding bridge credentials."""
    blocked = ("CTF_BRIDGE_", "TOKEN", "SECRET", "PASSWORD", "API_KEY", "APIKEY")
    return {
        key: value for key, value in os.environ.items()
        if not any(marker in key.upper() for marker in blocked)
    }


def execute_command(params: dict[str, Any], workspace: Path) -> dict[str, Any]:
    command = params.get("command")
    cwd_value = params.get("cwd")
    if not isinstance(command, str) or not command.strip():
        raise CommandExecutionError("command debe ser texto no vacío")
    if cwd_value is None:
        cwd = Path.home()
    elif isinstance(cwd_value, str) and cwd_value.strip():
        cwd = Path(cwd_value).expanduser()
        if not cwd.is_absolute():
            cwd = Path.home() / cwd
        cwd = cwd.resolve()
    else:
        raise CommandExecutionError("cwd debe ser una ruta válida")
    if not cwd.is_dir():
        raise CommandExecutionError(f"directorio no existe: {cwd}")

    shell = shutil.which("sh") or "/bin/sh"
    completed = subprocess.run(
        command,
        shell=True,
        executable=shell,
        cwd=cwd,
        env=_child_environment(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    stdout = completed.stdout.decode("utf-8", errors="replace")
    stderr = completed.stderr.decode("utf-8", errors="replace")
    return {
        "command": command,
        "cwd": str(cwd),
        "returncode": completed.returncode,
        "output": stdout,
        "stderr": stderr,
        "execution_user": "current Termux app user",
        "shell": shell,
    }
