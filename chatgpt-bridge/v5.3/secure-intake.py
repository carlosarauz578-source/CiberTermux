#!/data/data/com.termux/files/usr/bin/python
"""V5.3 HTTPS intake with destination-IP pinning, redirect revalidation and quarantine.

No proxy environment is used. The TCP connection is made to the exact IP that was
validated, while TLS SNI and certificate verification use the original hostname.
"""
from __future__ import annotations
import hashlib, http.client, ipaddress, json, os, re, shutil, socket, ssl, subprocess, sys, time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit, unquote

HOME=Path.home(); BASE=HOME/"ctf-bridge-v5.3"; QUARANTINE=BASE/"quarantine"; REPORTS=BASE/"reports"
MAX_BYTES=100*1024*1024; TIMEOUT=30; MAX_REDIRECTS=5
ALLOWED_HOSTS=set(filter(None,os.environ.get("CTF_BRIDGE_ALLOWED_DOWNLOAD_HOSTS","").lower().split(",")))

def resolve_public(host):
    try: literal=ipaddress.ip_address(host)
    except ValueError: literal=None
    addresses={literal} if literal else {ipaddress.ip_address(x[4][0]) for x in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)}
    if not addresses or any(not a.is_global for a in addresses):
        raise ValueError("host resolves to a non-public or reserved address")
    return sorted(addresses,key=lambda x:(x.version,int(x)))[0]

def parse_and_pin(url):
    if len(url)>8192: raise ValueError("URL too long")
    u=urlsplit(url)
    if u.scheme!="https" or not u.hostname or u.username or u.password or u.port not in (None,443):
        raise ValueError("only credential-free HTTPS on port 443 is allowed")
    host=u.hostname.rstrip(".").lower()
    if host in ("localhost",) or host.endswith((".localhost",".local")): raise ValueError("local host blocked")
    if ALLOWED_HOSTS and host not in ALLOWED_HOSTS: raise ValueError("host not in configured allowlist")
    ip=resolve_public(host)
    return u,host,ip

def request_pinned(url):
    u,host,ip=parse_and_pin(url)
    context=ssl.create_default_context()
    raw=socket.create_connection((str(ip),443),timeout=TIMEOUT)
    try:
        tls=context.wrap_socket(raw,server_hostname=host)
        conn=http.client.HTTPSConnection(host,443,timeout=TIMEOUT,context=context)
        conn.sock=tls
        path=urlunsplit(("", "",u.path or "/",u.query,""))
        conn.request("GET",path,headers={"Host":host,"User-Agent":"CTF-Bridge-V5.3-SafeIntake/1.0","Accept":"*/*","Connection":"close"})
        response=conn.getresponse()
        return conn,response,host,ip
    except Exception:
        raw.close()
        raise

def safe_name(url):
    name=Path(unquote(urlsplit(url).path)).name
    name=re.sub(r"[^A-Za-z0-9._-]+","_",name)[:100].strip("._")
    return name or "download.bin"

def main(url):
    QUARANTINE.mkdir(parents=True,exist_ok=True,mode=0o700); REPORTS.mkdir(parents=True,exist_ok=True,mode=0o700)
    os.chmod(BASE,0o700); os.chmod(QUARANTINE,0o700); os.chmod(REPORTS,0o700)
    started=int(time.time()); current=url; conn=None
    try:
        for hop in range(MAX_REDIRECTS+1):
            conn,response,host,ip=request_pinned(current)
            if response.status in (301,302,303,307,308):
                location=response.getheader("Location"); conn.close()
                if not location: raise ValueError("redirect missing Location")
                from urllib.parse import urljoin
                current=urljoin(current,location)
                parse_and_pin(current)
                if hop==MAX_REDIRECTS: raise ValueError("redirect limit exceeded")
                continue
            if response.status<200 or response.status>=300: raise ValueError(f"HTTP status {response.status}")
            length=response.getheader("Content-Length")
            if length and int(length)>MAX_BYTES: raise ValueError("file exceeds 100 MiB")
            target=QUARANTINE/f"{started}-{os.getpid()}-{safe_name(current)}"
            digest=hashlib.sha256(); total=0
            try:
                with target.open("xb") as f:
                    os.chmod(target,0o600)
                    while True:
                        block=response.read(1024*1024)
                        if not block: break
                        total+=len(block)
                        if total>MAX_BYTES: raise ValueError("download exceeded 100 MiB")
                        digest.update(block); f.write(block)
            except Exception:
                target.unlink(missing_ok=True); raise
            finally: conn.close()
            break
        mime="unknown"
        if shutil.which("file"):
            p=subprocess.run(["file","--brief","--mime-type",str(target)],capture_output=True,text=True,timeout=10)
            if p.returncode==0: mime=p.stdout.strip()[:200]
        av_status="unavailable"; av_detail="ClamAV not installed"
        scanner=shutil.which("clamscan")
        if scanner:
            try:
                p=subprocess.run([scanner,"--no-summary",str(target)],capture_output=True,text=True,timeout=180)
                av_status={0:"no_detection",1:"infected",2:"scan_error"}.get(p.returncode,"scan_error")
                av_detail=(p.stdout+" "+p.stderr).strip()[-1200:]
            except subprocess.TimeoutExpired: av_status="scan_timeout"; av_detail="ClamAV timeout"
        report={"schema_version":2,"timestamp":started,"filename":target.name,"size_bytes":total,
            "sha256":digest.hexdigest(),"mime_type":mime,"resolved_ip":str(ip),
            "clamav_status":av_status,"clamav_detail":av_detail,
            "disposition":"quarantined_not_executed","extracted":False,"executed":False}
        rp=REPORTS/(target.name+".json"); rp.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8"); os.chmod(rp,0o600)
        print(json.dumps(report)); return 0 if av_status=="no_detection" else 3
    except Exception as e:
        if conn:
            try: conn.close()
            except Exception: pass
        print(json.dumps({"status":"rejected_or_failed","reason":str(e)[:300],"url_logged":False}))
        return 2

if __name__=="__main__":
    if len(sys.argv)!=2: raise SystemExit("Usage: secure-intake-v53.py HTTPS_URL")
    raise SystemExit(main(sys.argv[1]))
