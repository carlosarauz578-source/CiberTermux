"""Unrestricted custom shell execution for the local Termux user.

This is a remote shell, not a sandbox. Use only with an owner-controlled private
GitHub inbox. Commands run with the same OS permissions as the Termux app user.
"""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Any


class CommandExecutionError(ValueError):
    pass


DEFAULT_TIMEOUT_SECONDS = 120
MAX_TIMEOUT_SECONDS = 600
OUTPUT_LIMIT_BYTES = 256 * 1024


def _child_environment() -> dict[str, str]:
    """Preserve the Termux environment without forwarding bridge credentials."""
    blocked = ("CTF_BRIDGE_", "TOKEN", "SECRET", "PASSWORD", "API_KEY", "APIKEY")
    return {
        key: value for key, value in os.environ.items()
        if not any(marker in key.upper() for marker in blocked)
    }


def _decode_limited(data: bytes | None) -> str:
    raw = data or b""
    if len(raw) > OUTPUT_LIMIT_BYTES:
        omitted = len(raw) - OUTPUT_LIMIT_BYTES
        raw = raw[:OUTPUT_LIMIT_BYTES]
        suffix = f"\\n...[output truncated; {omitted} bytes omitted]"
    else:
        suffix = ""
    return raw.decode("utf-8", errors="replace") + suffix


def execute_command(params: dict[str, Any], workspace: Path) -> dict[str, Any]:
    command = params.get("command")
    cwd_value = params.get("cwd")
    timeout_value = params.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)

    if not isinstance(command, str) or not command.strip():
        raise CommandExecutionError("command debe ser texto no vacío")
    if isinstance(timeout_value, bool) or not isinstance(timeout_value, (int, float)):
        raise CommandExecutionError("timeout_seconds debe ser un número entre 1 y 600")
    if not 1 <= timeout_value <= MAX_TIMEOUT_SECONDS:
        raise CommandExecutionError("timeout_seconds debe estar entre 1 y 600")
    timeout_seconds = float(timeout_value)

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
    started = time.monotonic()
    process = subprocess.Popen(
        command,
        shell=True,
        executable=shell,
        cwd=cwd,
        env=_child_environment(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    timed_out = False
    try:
        stdout_bytes, stderr_bytes = process.communicate(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        timed_out = True
        # Kill the entire command process group, not just the shell wrapper.
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            process.communicate(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        # Also terminate any descendants that survived the shell's exit.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        stdout_bytes, stderr_bytes = process.communicate()

    elapsed = round(time.monotonic() - started, 3)
    return {
        "command": command,
        "cwd": str(cwd),
        "returncode": process.returncode,
        "output": _decode_limited(stdout_bytes),
        "stderr": _decode_limited(stderr_bytes),
        "timed_out": timed_out,
        "timeout_seconds": timeout_seconds,
        "elapsed_seconds": elapsed,
        "execution_user": "current Termux app user",
        "shell": shell,
    }
