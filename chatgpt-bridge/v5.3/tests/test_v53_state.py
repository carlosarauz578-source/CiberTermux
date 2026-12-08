import hashlib,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from v53_state import StateStore

def test_import_idempotent_and_conflict(tmp_path):
    s=StateStore(tmp_path/"state.sqlite3")
    p={"schema_version":1,"task_id":"abc","type":"selftest","params":{}}
    d=hashlib.sha256(b"same").hexdigest()
    assert s.import_task("abc",p,d)=="queued"
    assert s.import_task("abc",p,d)=="queued"
    try: s.import_task("abc",p,"different")
    except ValueError: pass
    else: raise AssertionError("changed payload must conflict")

def test_claim_and_finish(tmp_path):
    s=StateStore(tmp_path/"state.sqlite3")
    p={"schema_version":1,"task_id":"abc","type":"selftest","params":{}}
    s.import_task("abc",p,hashlib.sha256(b"x").hexdigest())
    task=s.next_task()
    assert task["task_id"]=="abc"
    assert s.next_task() is None
    s.finish("abc",{"ok":True})
    assert s.status()=={"published":1}
