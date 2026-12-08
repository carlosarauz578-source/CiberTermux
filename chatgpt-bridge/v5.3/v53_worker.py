"""Independent V5.3 GitHub inbox worker. Never imports or changes V5.1/V5.2 state."""
from __future__ import annotations
import argparse, base64, fcntl, hashlib, json, os, re, shutil, signal, sys, threading, time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from v53_state import StateStore
from github_contents_publisher import GitHubContentsPublisher, MAX_UPLOAD_BYTES
from artifact_chunks import prepare_chunks

TASK_ID=re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
MAX_TASK=64*1024
MAX_INBOX_ITEMS=200
MAX_DOWNLOAD=100*1024*1024

class WorkerError(RuntimeError): pass

class GitHubInbox:
    def __init__(self, owner, repo, branch, token, inbox):
        self.owner,self.repo,self.branch,self.token=owner,repo,branch,token
        self.inbox=inbox.strip("/")
        self.base=f"https://api.github.com/repos/{owner}/{repo}/contents"
        if not token: raise WorkerError("missing GitHub token")
    def request(self,path):
        url=f"{self.base}/{quote(path,safe='/._-')}?ref={quote(self.branch,safe='')}"
        req=Request(url,headers={"Accept":"application/vnd.github+json","Authorization":f"Bearer {self.token}",
          "X-GitHub-Api-Version":"2022-11-28","User-Agent":"CTF-Bridge-V5.3-worker"})
        try:
            with urlopen(req,timeout=25) as r:
                raw=r.read(MAX_TASK+1_000_000)
                if len(raw)>MAX_TASK+1_000_000: raise WorkerError("GitHub response too large")
                return json.loads(raw)
        except HTTPError as e:
            if e.code==404: return None
            raise WorkerError(f"GitHub inbox HTTP {e.code}") from e
        except (URLError,TimeoutError,OSError) as e: raise WorkerError(f"GitHub inbox transport: {type(e).__name__}") from e
    def poll(self,store):
        listing=self.request(self.inbox)
        if listing is None: return 0
        if not isinstance(listing,list): raise WorkerError("inbox is not a directory")
        count=0
        for item in sorted(listing,key=lambda x:x.get("name",""))[:MAX_INBOX_ITEMS]:
            name=item.get("name","")
            if item.get("type")!="file" or not name.endswith(".json"): continue
            task_id=name[:-5]
            if not TASK_ID.fullmatch(task_id): continue
            remote=self.request(f"{self.inbox}/{name}")
            if not isinstance(remote,dict) or remote.get("type")!="file": continue
            try:
                encoded="".join(remote.get("content","").split())
                raw=base64.b64decode(encoded,validate=True)
                if len(raw)>MAX_TASK: raise ValueError("task exceeds 64 KiB")
                envelope=json.loads(raw.decode("utf-8"))
                if not isinstance(envelope,dict) or envelope.get("schema_version")!=1: raise ValueError("schema_version must be 1")
                if envelope.get("task_id")!=task_id: raise ValueError("task_id/name mismatch")
                if not isinstance(envelope.get("params",{}),dict): raise ValueError("params must be object")
                digest=hashlib.sha256(raw).hexdigest()
                store.import_task(task_id,envelope,digest)
                count+=1
            except (ValueError,UnicodeDecodeError,json.JSONDecodeError) as e:
                raise WorkerError(f"invalid task {task_id}: {str(e)[:160]}") from e
        return count

def safe_download(inbox: GitHubInbox, remote_path: str, destination: str, workspace: Path):
    if not isinstance(remote_path,str) or remote_path.startswith("/") or any(p in ("",".","..") for p in remote_path.split("/")):
        raise WorkerError("invalid remote_path")
    if not isinstance(destination,str) or Path(destination).is_absolute() or any(p in ("",".","..") for p in Path(destination).parts):
        raise WorkerError("invalid destination")
    target=(workspace/destination).resolve()
    if workspace.resolve() not in target.parents: raise WorkerError("destination escapes workspace")
    cur=workspace.resolve()
    for part in Path(destination).parts:
        cur=cur/part
        if cur.is_symlink(): raise WorkerError("symlink destination forbidden")
    remote=inbox.request(remote_path)
    if not isinstance(remote,dict) or remote.get("type")!="file": raise WorkerError("remote file not found")
    encoded="".join(remote.get("content","").split())
    data=base64.b64decode(encoded,validate=True)
    if len(data)>MAX_DOWNLOAD: raise WorkerError("download exceeds 100 MiB")
    target.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    temp=target.with_name(target.name+".tmp")
    temp.write_bytes(data); os.chmod(temp,0o600); os.replace(temp,target)
    return {"downloaded":True,"path":str(target),"size_bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()}

def run_handler(envelope, workspace, allow_shell, inbox):
    kind=envelope.get("type"); params=envelope.get("params",{}); task_id=envelope["task_id"]
    if kind=="selftest":
        return {"ok":True,"python":sys.version.split()[0],"workspace":str(workspace),"shell_enabled":allow_shell}
    if kind=="environment_inventory":
        return {"python":sys.version.split()[0],"platform":sys.platform,"workspace":str(workspace),
                "commands":{n:shutil.which(n) for n in ("git","curl","openssl","file","clamscan","tshark","nmap","tcpdump","whois","jq")}}
    if kind=="github_download":
        return safe_download(inbox,params.get("remote_path"),params.get("destination"),workspace)
    if kind=="command":
        if not allow_shell: raise WorkerError("shell disabled; set CTF_BRIDGE_ALLOW_SHELL=1 after reviewing the security implications")
        from command_executor import execute_command
        p=dict(params); p["task_id"]=task_id
        return execute_command(p,workspace)
    raise WorkerError("unsupported task type")

def publish_result(task_id, result, workspace, publisher, results_prefix):
    result=dict(result); artifact_entries=[]
    for index,artifact in enumerate(result.get("artifacts",[])):
        source=Path(artifact["path"])
        if not source.is_file() or source.is_symlink(): raise WorkerError("executor artifact missing or unsafe")
        rel=f"{results_prefix}/{task_id}/artifacts/{index:03d}-{source.name}"
        if source.stat().st_size<=MAX_UPLOAD_BYTES:
            meta=publisher.put_immutable(source,rel,f"V5.3 artifact {task_id}")
            artifact_entries.append({**meta,"kind":artifact.get("kind"),"media_type":artifact.get("media_type")})
        else:
            chunk_root=workspace/".ctf-bridge"/"transfer"
            manifest=prepare_chunks(source,chunk_root,task_id,f"artifact-{index:03d}")
            chunk_dir=chunk_root/task_id/f"artifact-{index:03d}"; uploaded=[]
            for part in manifest["chunks"]:
                local=chunk_dir/part["name"]
                remote=f"{results_prefix}/{task_id}/chunks/{index:03d}/{part['name']}"
                uploaded.append(publisher.put_immutable(local,remote,f"V5.3 chunk {task_id}"))
            manifest_local=chunk_dir/"manifest.json"
            manifest_remote=f"{results_prefix}/{task_id}/chunks/{index:03d}/manifest.json"
            manifest_upload=publisher.put_immutable(manifest_local,manifest_remote,f"V5.3 chunk manifest {task_id}")
            artifact_entries.append({"kind":artifact.get("kind"),"chunk_manifest":manifest_upload,
                "chunks":uploaded,"size_bytes":manifest["size_bytes"],"sha256":manifest["sha256"],"chunked":True})
    result["artifacts_published"]=artifact_entries
    result.pop("artifacts",None)
    # Publish a concise Markdown report without echoing raw command lines or output.
    task_kind=result.get("task_type","task")
    report_lines=[
        "# CTF Bridge V5.3 task report",
        "",
        f"- Task ID: `{task_id}`",
        f"- State: `completed`",
        f"- Handler: `{task_kind}`",
    ]
    if "returncode" in result:
        report_lines.extend([
            f"- Exit code: `{result['returncode']}`",
            f"- Timed out: `{bool(result.get('timed_out',False))}`",
            f"- Elapsed seconds: `{result.get('elapsed_seconds','unknown')}`",
        ])
    report_lines.extend(["", "## Verified artifacts", ""])
    if artifact_entries:
        for item in artifact_entries:
            report_lines.append(f"- `{item.get('path',item.get('chunk_manifest',{}).get('path','chunked artifact'))}` — {item.get('size_bytes','?')} bytes — SHA-256 `{item.get('sha256','see chunk manifest')}`")
    else:
        report_lines.append("- No file artifacts were produced.")
    report=workspace/f".{task_id}.report.md"
    report.write_text("\\n".join(report_lines)+"\\n",encoding="utf-8")
    os.chmod(report,0o600)
    result["report"]=publisher.put_immutable(report,f"{results_prefix}/{task_id}/report.md",f"V5.3 report {task_id}")
    return result

def _graceful_interrupt(signum, _frame):
    raise KeyboardInterrupt(f"received signal {signum}")

def main():
    signal.signal(signal.SIGINT,_graceful_interrupt)
    signal.signal(signal.SIGTERM,_graceful_interrupt)
    ap=argparse.ArgumentParser(description="Isolated CTF Bridge V5.3 worker")
    ap.add_argument("--once",action="store_true")
    ap.add_argument("--poll-seconds",type=int,default=15)
    ap.add_argument("--workspace",default=str(Path.home()/ "ctf-bridge-v5.3/workspace"))
    ap.add_argument("--state",default=str(Path.home()/".local/share/ctf-bridge-v5.3/state.sqlite3"))
    args=ap.parse_args()
    owner=os.environ.get("CTF_BRIDGE_GITHUB_OWNER","carlosarauz578-source")
    repo=os.environ.get("CTF_BRIDGE_GITHUB_REPO","CiberTermux-Private")
    branch=os.environ.get("CTF_BRIDGE_GITHUB_BRANCH","main")
    inbox_path=os.environ.get("CTF_BRIDGE_GITHUB_INBOX","chatgpt-bridge/v5.3/inbox")
    results_path=os.environ.get("CTF_BRIDGE_GITHUB_RESULTS","chatgpt-bridge/v5.3/results")
    token=os.environ.get("CTF_BRIDGE_GITHUB_TOKEN","")
    workspace=Path(args.workspace).expanduser().resolve()
    workspace.mkdir(parents=True,exist_ok=True,mode=0o700); os.chmod(workspace,0o700)
    lock_path=Path(args.state).expanduser().with_suffix(".lock")
    lock_path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    lock=lock_path.open("a+")
    try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError: raise SystemExit("another V5.3 worker already holds the lock")
    store=StateStore(args.state)
    inbox=GitHubInbox(owner,repo,branch,token,inbox_path)
    publisher=GitHubContentsPublisher(owner,repo,branch,token=token)
    allow_shell=os.environ.get("CTF_BRIDGE_ALLOW_SHELL","0")=="1"
    print(f"V5.3 worker ready; workspace={workspace}; shell_enabled={allow_shell}; state={store.status()}")
    while True:
        try:
            inbox.poll(store)
            task=store.next_task()
            if task:
                task_id=task["task_id"]; stop=threading.Event()
                def beat():
                    while not stop.wait(30):
                        if not store.heartbeat(task_id): return
                thread=threading.Thread(target=beat,daemon=True); thread.start()
                try:
                    envelope=json.loads(task["payload"])
                    result=run_handler(envelope,workspace,allow_shell,inbox)
                    result["task_type"]=envelope.get("type")
                    result=publish_result(task_id,result,workspace,publisher,results_path)
                    final={"schema_version":1,"task_id":task_id,"state":"completed","result":result}
                    manifest=workspace/f".{task_id}.result.json"
                    manifest.write_text(json.dumps(final,sort_keys=True,separators=(",",":"),ensure_ascii=False),encoding="utf-8")
                    os.chmod(manifest,0o600)
                    publisher.put_immutable(manifest,f"{results_path}/{task_id}.json",f"V5.3 result {task_id}")
                    store.finish(task_id,final)
                    print(f"published task={task_id}")
                except Exception as e:
                    error={"schema_version":1,"task_id":task_id,"state":"failed","error":f"{type(e).__name__}: {str(e)[:300]}"}
                    try:
                        failure=workspace/f".{task_id}.failure.json"
                        failure.write_text(json.dumps(error,sort_keys=True,separators=(",",":")),encoding="utf-8")
                        os.chmod(failure,0o600)
                        publisher.put_immutable(failure,f"{results_path}/{task_id}.json",f"V5.3 failure {task_id}")
                    except Exception as publish_error:
                        print(f"failure manifest not published: {type(publish_error).__name__}",file=sys.stderr)
                    store.fail(task_id,f"{type(e).__name__}: {str(e)[:400]}")
                    print(f"task failed task={task_id} error={type(e).__name__}",file=sys.stderr)
                finally:
                    stop.set(); thread.join(timeout=2)
            elif args.once: break
        except Exception as e:
            print(f"worker loop error: {type(e).__name__}",file=sys.stderr)
        if args.once: break
        time.sleep(max(5,min(args.poll_seconds,300)))

if __name__=="__main__": main()
