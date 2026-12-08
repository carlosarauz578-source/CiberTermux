#!/data/data/com.termux/files/usr/bin/python
"""Download public HTTPS files into quarantine and scan without executing/extracting."""
from __future__ import annotations
import hashlib, ipaddress, json, os, re, shutil, socket, subprocess, sys, time
from pathlib import Path
from urllib.parse import urlsplit, unquote
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler
from urllib.error import URLError, HTTPError
HOME=Path.home(); BASE=HOME/"ctf-bridge-v5.2"; QUARANTINE=BASE/"quarantine"; REPORTS=BASE/"reports"
MAX_BYTES=100*1024*1024; TIMEOUT=25; REDIRECTS=5
def validate_url(raw):
    if len(raw)>8192: raise ValueError("URL exceeds 8192 characters")
    u=urlsplit(raw)
    if u.scheme!="https" or not u.hostname or u.username or u.password: raise ValueError("Only credential-free HTTPS URLs are accepted")
    if u.port not in (None,443): raise ValueError("Only HTTPS port 443 is accepted")
    host=u.hostname.rstrip(".").lower()
    if host=="localhost" or host.endswith(".localhost") or host.endswith(".local"): raise ValueError("Local hostnames are blocked")
    try: ips={ipaddress.ip_address(x[4][0]) for x in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)}
    except Exception as e: raise ValueError("Host could not be resolved") from e
    if not ips or any(not ip.is_global for ip in ips): raise ValueError("Private, loopback, link-local, or reserved destinations are blocked")
    return raw
class SafeRedirect(HTTPRedirectHandler):
    max_redirections=REDIRECTS; max_repeats=REDIRECTS
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        validate_url(newurl); return super().redirect_request(req,fp,code,msg,headers,newurl)
def main(raw):
    QUARANTINE.mkdir(parents=True,exist_ok=True,mode=0o700); REPORTS.mkdir(parents=True,exist_ok=True,mode=0o700)
    os.chmod(BASE,0o700); os.chmod(QUARANTINE,0o700); os.chmod(REPORTS,0o700); started=int(time.time())
    try:
        validate_url(raw); opener=build_opener(ProxyHandler({}),SafeRedirect())
        req=Request(raw,headers={"User-Agent":"CTF-Bridge-V5.2-SafeIntake/1.0","Accept":"*/*"})
        with opener.open(req,timeout=TIMEOUT) as response:
            validate_url(response.geturl()); length=response.headers.get("Content-Length")
            if length and int(length)>MAX_BYTES: raise ValueError("File exceeds 100 MiB limit")
            name=Path(unquote(urlsplit(response.geturl()).path)).name
            name=re.sub(r"[^A-Za-z0-9._-]+","_",name)[:100].strip("._") or "download.bin"
            target=QUARANTINE/f"{started}-{os.getpid()}-{name}"; digest=hashlib.sha256(); total=0
            try:
                with target.open("xb") as f:
                    os.chmod(target,0o600)
                    while True:
                        chunk=response.read(1024*1024)
                        if not chunk: break
                        total+=len(chunk)
                        if total>MAX_BYTES: raise ValueError("Download exceeded 100 MiB limit")
                        digest.update(chunk); f.write(chunk)
            except Exception: target.unlink(missing_ok=True); raise
        mime="unknown"
        if shutil.which("file"):
            p=subprocess.run(["file","--brief","--mime-type",str(target)],capture_output=True,text=True,timeout=10)
            if p.returncode==0: mime=p.stdout.strip()[:200]
        av_status="unavailable"; av_detail="ClamAV not installed"; clamscan=shutil.which("clamscan")
        if clamscan:
            try:
                p=subprocess.run([clamscan,"--no-summary",str(target)],capture_output=True,text=True,timeout=180)
                av_status={0:"no_detection",1:"infected",2:"scan_error"}.get(p.returncode,"scan_error")
                av_detail=(p.stdout+" "+p.stderr).strip()[-1200:]
            except subprocess.TimeoutExpired: av_status="scan_timeout"; av_detail="ClamAV exceeded 180 seconds"
        report={"schema_version":1,"timestamp":started,"filename":target.name,"size_bytes":total,"sha256":digest.hexdigest(),"mime_type":mime,"clamav_status":av_status,"clamav_detail":av_detail,"disposition":"quarantined_not_executed","note":"No extraction, execution, or automatic release was performed."}
        rp=REPORTS/(target.name+".json"); rp.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8"); os.chmod(rp,0o600)
        print(json.dumps(report)); return 0 if av_status=="no_detection" else 3
    except (ValueError,URLError,HTTPError,OSError,subprocess.SubprocessError) as e:
        print(json.dumps({"status":"rejected_or_failed","reason":str(e)[:300],"url_logged":False})); return 2
if __name__=="__main__":
    if len(sys.argv)!=2: print("Usage: secure-intake.py HTTPS_URL"); raise SystemExit(2)
    raise SystemExit(main(sys.argv[1]))
