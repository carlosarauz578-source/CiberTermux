import hashlib,sys,time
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

def test_claim_heartbeat_and_finish(tmp_path):
    s=StateStore(tmp_path/"state.sqlite3")
    p={"schema_version":1,"task_id":"abc","type":"selftest","params":{}}
    s.import_task("abc",p,hashlib.sha256(b"x").hexdigest())
    task=s.next_task()
    assert task["task_id"]=="abc" and task["attempts"]==1
    assert s.next_task() is None
    assert s.heartbeat("abc") is True
    s.finish("abc",{"ok":True})
    assert s.status()["counts"]=={"published":1}
    assert s.status()["stale_running"]==[]

def test_stale_running_is_reported_not_reexecuted(tmp_path):
    s=StateStore(tmp_path/"state.sqlite3")
    p={"schema_version":1,"task_id":"abc","type":"selftest","params":{}}
    s.import_task("abc",p,hashlib.sha256(b"x").hexdigest())
    s.next_task()
    with s._db() as db: db.execute("UPDATE tasks SET lease_until=? WHERE task_id='abc'",(time.time()-1,))
    assert s.status()["stale_running"][0]["task_id"]=="abc"
    assert s.next_task() is None
