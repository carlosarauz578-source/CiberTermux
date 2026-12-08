from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pytest
from command_executor import execute_command, CommandExecutionError

def test_large_stdout_and_stderr_are_complete_artifacts(tmp_path):
    r=execute_command({"task_id":"large-001","command":"python -c \"import sys;sys.stdout.write('A'*2000000);sys.stderr.write('B'*1500000)\"","cwd":str(tmp_path),"timeout_seconds":30},tmp_path)
    assert r["returncode"]==0
    out,err=r["artifacts"]
    assert out["size_bytes"]==2_000_000
    assert err["size_bytes"]==1_500_000
    assert len(out["sha256"])==64 and len(err["sha256"])==64
    assert Path(out["path"]).read_bytes()==b"A"*2_000_000
    assert Path(err["path"]).read_bytes()==b"B"*1_500_000
    assert "Preview:" in r["stdout_preview"]

def test_timeout_is_bounded_and_reported(tmp_path):
    r=execute_command({"task_id":"timeout-001","command":"sleep 5","cwd":str(tmp_path),"timeout_seconds":1},tmp_path)
    assert r["timed_out"] is True

def test_rejects_timeout_over_one_hour(tmp_path):
    with pytest.raises(CommandExecutionError):
        execute_command({"task_id":"bad-001","command":"true","timeout_seconds":3601},tmp_path)

def test_requires_unique_task_id(tmp_path):
    with pytest.raises(CommandExecutionError):
        execute_command({"command":"true"},tmp_path)


def test_keyboard_interrupt_terminates_process_group(tmp_path, monkeypatch):
    import command_executor
    calls=[]
    class FakeProcess:
        pid=424242
        returncode=-15
        def wait(self,timeout=None):
            calls.append(("wait",timeout))
            if len([x for x in calls if x[0]=="wait"])==1:
                raise KeyboardInterrupt()
            return self.returncode
    monkeypatch.setattr(command_executor.subprocess,"Popen",lambda *a,**k:FakeProcess())
    monkeypatch.setattr(command_executor.os,"killpg",lambda pid,sig:calls.append(("killpg",pid,sig)))
    with pytest.raises(KeyboardInterrupt):
        execute_command({"task_id":"interrupt-001","command":"sleep 999","cwd":str(tmp_path),"timeout_seconds":60},tmp_path)
    assert ("killpg",424242,command_executor.signal.SIGTERM) in calls
    assert len([x for x in calls if x[0]=="wait"])==2
