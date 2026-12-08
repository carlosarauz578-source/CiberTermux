"""V5.3 bounded long-command executor with disk-backed complete output.

Unlike V5.1, output is streamed to files instead of being held in RAM or silently
truncated. The returned JSON contains bounded previews and complete artifact metadata.
The worker must publish these artifacts before acknowledging task completion.
"""
from __future__ import annotations
import hashlib, os, re, shutil, signal, subprocess, time
from pathlib import Path
from typing import Any

DEFAULT_TIMEOUT_SECONDS = 300
MAX_TIMEOUT_SECONDS = 3600
PREVIEW_BYTES = 32 * 1024
MAX_COMMAND_BYTES = 64 * 1024
TASK_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")

class CommandExecutionError(ValueError):
    pass

def _child_environment() -> dict[str, str]:
    blocked=("CTF_BRIDGE_", "TOKEN", "SECRET", "PASSWORD", "API_KEY", "APIKEY")
    return {k:v for k,v in os.environ.items()
            if not any(x in k.upper() for x in blocked)}

def _hash_file(path: Path) -> tuple[int,str]:
    h=hashlib.sha256(); size=0
    with path.open("rb") as f:
        for block in iter(lambda:f.read(1024*1024),b""):
            size+=len(block); h.update(block)
    return size,h.hexdigest()

def _preview(path: Path) -> str:
    with path.open("rb") as f: raw=f.read(PREVIEW_BYTES)
    size=path.stat().st_size
    suffix=f"\n[Preview: first {len(raw)} of {size} bytes; full output is attached as an artifact.]" if size>len(raw) else ""
    return raw.decode("utf-8",errors="replace")+suffix

def execute_command(params: dict[str,Any], workspace: Path) -> dict[str,Any]:
    command=params.get("command")
    task_id=params.get("task_id")
    timeout=params.get("timeout_seconds",DEFAULT_TIMEOUT_SECONDS)
    if not isinstance(command,str) or not command.strip():
        raise CommandExecutionError("command must be non-empty text")
    if len(command.encode("utf-8"))>MAX_COMMAND_BYTES:
        raise CommandExecutionError("command exceeds 64 KiB; put complex logic in a script file")
    if not isinstance(task_id,str) or not TASK_RE.fullmatch(task_id):
        raise CommandExecutionError("invalid task_id")
    if isinstance(timeout,bool) or not isinstance(timeout,(int,float)) or not 1<=timeout<=MAX_TIMEOUT_SECONDS:
        raise CommandExecutionError("timeout_seconds must be between 1 and 3600")
    cwd_value=params.get("cwd")
    cwd=Path.home() if cwd_value is None else Path(cwd_value).expanduser()
    if not cwd.is_absolute(): cwd=Path.home()/cwd
    cwd=cwd.resolve()
    if not cwd.is_dir(): raise CommandExecutionError("working directory does not exist")
    artifact_dir=(workspace/".ctf-bridge"/"artifacts"/task_id).resolve()
    root=workspace.resolve()
    if root not in artifact_dir.parents: raise CommandExecutionError("artifact path escapes workspace")
    artifact_dir.mkdir(parents=True,exist_ok=True,mode=0o700)
    os.chmod(artifact_dir,0o700)
    out_path=artifact_dir/"stdout.txt"; err_path=artifact_dir/"stderr.txt"
    shell=shutil.which("sh") or "/bin/sh"
    started=time.monotonic()
    with out_path.open("wb") as stdout, err_path.open("wb") as stderr:
        proc=subprocess.Popen(command,shell=True,executable=shell,cwd=cwd,
            env=_child_environment(),stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,
            start_new_session=True)
        timed_out=False
        try:
            proc.wait(timeout=float(timeout))
        except subprocess.TimeoutExpired:
            timed_out=True
            try: os.killpg(proc.pid,signal.SIGTERM)
            except ProcessLookupError: pass
            try: proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try: os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError: pass
                proc.wait()
        except KeyboardInterrupt:
            # Ctrl+C / worker shutdown must not leave the command running orphaned.
            try: os.killpg(proc.pid,signal.SIGTERM)
            except ProcessLookupError: pass
            try: proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try: os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError: pass
                proc.wait()
            raise
    elapsed=round(time.monotonic()-started,3)
    artifacts=[]
    for kind,path in (("stdout",out_path),("stderr",err_path)):
        size,digest=_hash_file(path)
        artifacts.append({"name":path.name,"kind":kind,"path":str(path),
            "media_type":"text/plain","size_bytes":size,"sha256":digest})
    return {"command":command,"cwd":str(cwd),"returncode":proc.returncode,
        "stdout_preview":_preview(out_path),"stderr_preview":_preview(err_path),
        "artifacts":artifacts,"timed_out":timed_out,"timeout_seconds":float(timeout),
        "elapsed_seconds":elapsed,"execution_user":"current Termux app user",
        "shell":shell,"output_complete_on_disk":True,
        "publication_required_before_task_completion":True}
