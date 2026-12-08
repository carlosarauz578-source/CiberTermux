import base64,json,sys
from pathlib import Path
from unittest.mock import patch
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from v53_worker import GitHubInbox,run_handler,WorkerError

def test_inbox_import_validates_and_is_idempotent():
    raw=json.dumps({"schema_version":1,"task_id":"task-1","type":"selftest","params":{}}).encode()
    item={"name":"task-1.json","type":"file"}
    body={"type":"file","content":base64.b64encode(raw).decode()}
    inbox=GitHubInbox("owner","repo","main","secret","inbox")
    with patch.object(inbox,"request",side_effect=[[item],body]):
        class Store:
            def __init__(self): self.called=[]
            def import_task(self,*a): self.called.append(a); return "queued"
        store=Store()
        assert inbox.poll(store)==1
        assert store.called[0][0]=="task-1"

def test_shell_disabled_by_default(tmp_path):
    env={"schema_version":1,"task_id":"task-1","type":"command","params":{"command":"echo nope"}}
    with pytest.raises(WorkerError):
        run_handler(env,tmp_path,False,None)

def test_selftest_does_not_need_shell(tmp_path):
    env={"schema_version":1,"task_id":"task-1","type":"selftest","params":{}}
    assert run_handler(env,tmp_path,False,None)["ok"] is True

def test_rejects_task_id_mismatch():
    raw=json.dumps({"schema_version":1,"task_id":"other","type":"selftest","params":{}}).encode()
    item={"name":"task-1.json","type":"file"}
    body={"type":"file","content":base64.b64encode(raw).decode()}
    inbox=GitHubInbox("owner","repo","main","secret","inbox")
    with patch.object(inbox,"request",side_effect=[[item],body]):
        with pytest.raises(WorkerError): inbox.poll(type("S",(),{"import_task":lambda *a:"queued"})())

def test_rejects_invalid_base64():
    item={"name":"task-1.json","type":"file"}
    body={"type":"file","content":"%%%"}
    inbox=GitHubInbox("owner","repo","main","secret","inbox")
    with patch.object(inbox,"request",side_effect=[[item],body]):
        with pytest.raises(WorkerError): inbox.poll(type("S",(),{"import_task":lambda *a:"queued"})())

from v53_worker import publish_result

class FakePublisher:
    def __init__(self): self.calls=[]
    def put_immutable(self,local_path,remote_path,message):
        data=Path(local_path).read_bytes()
        import hashlib
        result={"path":remote_path,"size_bytes":len(data),"sha256":hashlib.sha256(data).hexdigest(),"verified":True}
        self.calls.append((remote_path,result))
        return result

def test_small_artifact_and_markdown_report_publish(tmp_path):
    source=tmp_path/"stdout.txt"; source.write_text("safe output")
    workspace=tmp_path/"workspace"; workspace.mkdir()
    publisher=FakePublisher()
    result=publish_result("task-small",{"task_type":"command","artifacts":[
        {"path":str(source),"kind":"stdout","media_type":"text/plain"}]},workspace,publisher,"results")
    assert len(publisher.calls)==2
    assert publisher.calls[0][0]=="results/task-small/artifacts/000-stdout.txt"
    assert publisher.calls[1][0]=="results/task-small/report.md"
    assert result["report"]["verified"] is True
    assert "artifacts" not in result

def test_large_artifact_publishes_chunks_then_chunk_manifest_then_report(tmp_path):
    source=tmp_path/"stdout.txt"; source.write_bytes(bytes(range(256))*4000)
    workspace=tmp_path/"workspace"; workspace.mkdir()
    publisher=FakePublisher()
    result=publish_result("task-large",{"task_type":"command","artifacts":[
        {"path":str(source),"kind":"stdout","media_type":"text/plain"}]},workspace,publisher,"results")
    names=[x[0] for x in publisher.calls]
    assert any("/chunks/000/artifact-000." in x for x in names)
    assert names[-2].endswith("/manifest.json")
    assert names[-1]=="results/task-large/report.md"
    assert result["artifacts_published"][0]["chunked"] is True
    assert result["artifacts_published"][0]["sha256"]==__import__("hashlib").sha256(source.read_bytes()).hexdigest()
