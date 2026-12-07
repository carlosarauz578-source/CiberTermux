"""Bounded custom command execution for the local Termux user.

This is intentionally a remote shell, not a sandbox. Only use it with a private,
owner-controlled GitHub inbox and on devices/workspaces you are authorized to manage.
"""
from __future__ import annotations

import os
import selectors
import signal
import subprocess
import time
from pathlib import Path
from typing import Any

MAX_COMMAND_CHARS = 8_000
MAX_OUTPUT_BYTES = 48 * 1024
DEFAULT_TIMEOUT = 60
MAX_TIMEOUT = 120
READ_CHUNK = 8 * 1024


class CommandExecutionError(ValueError):
    pass


def _child_environment() -> dict[str, str]:
    """Keep basic Termux runtime variables but do not forward bridge credentials."""
    blocked = ("CTF_BRIDGE_", "TOKEN", "SECRET", "PASSWORD", "API_KEY", "APIKEY")
    return {
        key: value for key, value in os.environ.items()
        if not any(marker in key.upper() for marker in blocked)
    }


def execute_command(params: dict[str, Any], workspace: Path) -> dict[str, Any]:
    if os.environ.get("CTF_BRIDGE_ENABLE_SHELL") != "1":
        raise CommandExecutionError("shell remoto desactivado; configura CTF_BRIDGE_ENABLE_SHELL=1 localmente")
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

    started = time.monotonic()
    process = subprocess.Popen(
        command,
        shell=True,
        executable="/bin/sh",
        cwd=cwd,
        env=_child_environment(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        close_fds=True,
    )
    selector = selectors.DefaultSelector()
    captured = bytearray()
    truncated = False
    timed_out = False
    stderr_marker_written = False
    streams = {process.stdout: "stdout", process.stderr: "stderr"}
    try:
        for pipe, label in streams.items():
            selector.register(pipe, selectors.EVENT_READ, label)
        deadline = started + timeout
        open_streams = len(streams)
        while open_streams:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = process.poll() is None or open_streams > 0
                break
            events = selector.select(min(remaining, 0.25))
            if not events and process.poll() is not None:
                # Drain EOF from any remaining descriptors without blocking.
                continue
            for key, _ in events:
                chunk = os.read(key.fileobj.fileno(), READ_CHUNK)
                if not chunk:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                    open_streams -= 1
                    continue
                prefix = b""
                if key.data == "stderr" and not stderr_marker_written:
                    prefix = b"\\n[stderr]\\n"
                    stderr_marker_written = True
                room = MAX_OUTPUT_BYTES - len(captured)
                if prefix and room > 0:
                    captured.extend(prefix[:room])
                    room = MAX_OUTPUT_BYTES - len(captured)
                if room > 0:
                    captured.extend(chunk[:room])
                if len(chunk) > room:
                    truncated = True
        if timed_out:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        try:
            process.wait(timeout=max(0.01, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
    finally:
        selector.close()
        for pipe in (process.stdout, process.stderr):
            if pipe and not pipe.closed:
                pipe.close()

    return {
        "command": command,
        "cwd": str(cwd),
        "returncode": process.returncode,
        "timed_out": timed_out,
        "output_truncated": truncated,
        "output": bytes(captured).decode("utf-8", errors="replace"),
        "output_bytes_returned": len(captured),
        "duration_seconds": round(time.monotonic() - started, 3),
        "execution_user": "current Termux user",
        "shell": "/bin/sh",
    }
