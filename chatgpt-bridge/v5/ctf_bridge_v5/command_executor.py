"""Bounded custom command execution for the local Termux user."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any

MAX_COMMAND_CHARS = 8_000
MAX_OUTPUT_BYTES = 48 * 1024
DEFAULT_TIMEOUT = 60
MAX_TIMEOUT = 120


class CommandExecutionError(ValueError):
    pass


def execute_command(params: dict[str, Any], workspace: Path) -> dict[str, Any]:
    command = params.get("command")
    timeout = params.get("timeout_seconds", DEFAULT_TIMEOUT)
    cwd_value = params.get("cwd", ".")
    if not isinstance(command, str) or not command.strip() or len(command) > MAX_COMMAND_CHARS:
        raise CommandExecutionError("command debe ser texto no vacío de hasta 8000 caracteres")
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= MAX_TIMEOUT:
        raise CommandExecutionError("timeout_seconds debe estar entre 1 y 120")
    if not isinstance(cwd_value, str) or not cwd_value or len(cwd_value) > 240:
        raise CommandExecutionError("cwd inválido")
    root = workspace.resolve()
    candidate = Path(cwd_value)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise CommandExecutionError("cwd debe permanecer dentro del workspace")
    cwd = (root / candidate).resolve()
    if cwd != root and root not in cwd.parents:
        raise CommandExecutionError("cwd fuera del workspace")
    if not cwd.is_dir():
        raise CommandExecutionError("cwd no existe o no es un directorio")

    # Never pass bridge authentication variables to child processes.
    env = {k: v for k, v in os.environ.items()
           if not (k.startswith("CTF_BRIDGE_") or "TOKEN" in k.upper()
                   or "SECRET" in k.upper() or "PASSWORD" in k.upper())}
    try:
        completed = subprocess.run(
            command, shell=True, executable="/bin/sh", cwd=cwd, env=env,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=timeout, check=False,
        )
        timed_out = False
        returncode = completed.returncode
        stdout = completed.stdout
        stderr = completed.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        returncode = None
        stdout = exc.stdout or b""
        stderr = exc.stderr or b""
    combined = stdout + (b"\n[stderr]\n" if stderr else b"") + stderr
    truncated = len(combined) > MAX_OUTPUT_BYTES
    combined = combined[:MAX_OUTPUT_BYTES]
    return {
        "command": command,
        "cwd": str(cwd),
        "returncode": returncode,
        "timed_out": timed_out,
        "output_truncated": truncated,
        "output": combined.decode("utf-8", errors="replace"),
        "output_bytes_returned": len(combined),
        "execution_user": "current Termux user",
        "shell": "/bin/sh",
    }
