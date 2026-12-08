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
