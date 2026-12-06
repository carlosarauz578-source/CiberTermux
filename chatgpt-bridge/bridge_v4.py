#!/usr/bin/env python3
"""CTF Bridge V4: managed agent runtime with bounded, allowlisted handlers. Tasks are data, never code."""
import base64
import hashlib
from html.parser import HTMLParser
import http.client
import ssl
import stat
import ipaddress
import socket
import json
import os
import re
import subprocess
import time
import zipfile
import tarfile
import io
import zlib
import importlib.util
import importlib.metadata
import platform
import shutil
import sys
import signal
import threading
import atexit
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlsplit, unquote, urljoin
from urllib.request import Request, build_opener, HTTPHandler, HTTPRedirectHandler
from urllib.error import HTTPError, URLError


ROOT = Path.home() / "ctf-bridge-v4-isolated"
REPO = ROOT / "repo"
sys.path.insert(0, str(REPO / "chatgpt-bridge"))
cyber_static = None
WORKSPACE = ROOT / "workspace"
REMOTE = "https://github.com/carlosarauz578-source/CiberTermux.git"
PRIVATE_REPO = ROOT / "private-repo"
PRIVATE_REMOTE = "https://github.com/carlosarauz578-source/CiberTermux-Private.git"
NETWORK_SCOPE = "tropicalhunters.com and its subdomains; any valid TCP port; public-IP DNS pinning"
PORT = None  # Any valid TCP port; only bounded HTTP(S) GET is supported.
POLL_SECONDS = 15
GIT_RETRIES = 3
GIT_RETRY_BASE_SECONDS = 2
HEARTBEAT_SECONDS = 60
RUNNER_VERSION = "4.0.0"
LAST_HEARTBEAT = 0.0
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_TEXT_BYTES = 1024 * 1024
MAX_RESULT_BYTES = 48 * 1024
SESSION_ROOT = ROOT / "sessions"
MAX_ACTIVE_SESSIONS = 2
MAX_SESSION_SECONDS = 90
MAX_SESSION_OUTPUT = 128 * 1024
MAX_SESSION_READ = 16 * 1024
MAX_ARCHIVE_ENTRIES = 256
MAX_GIF_FRAMES = 500
TASK_TYPES = {
    "selftest_v3", "file_info_v3", "image_forensics_v3", "cyber_static_inspect_v3", "download_file_v3",
    "archive_inspect_v3", "text_inspect_v3", "document_inspect_v3", "apk_inspect_v3", "http_inspect_v3",
    "repo_asset_stage_v3", "environment_inventory_v3", "tool_catalog_v3", "capability_check_v3", "evidence_triage_v3", "analysis_plan_v3",
    "http_discover_v3", "html_extract_v3", "binary_strings_inspect_v3",
    "managed_tool_start_v3", "managed_session_status_v3",
    "managed_session_read_v3", "managed_session_stop_v3", "agent_status_v4"
}


def now():
    return datetime.now(timezone.utc).isoformat()


def git(*args, timeout=60):
    return subprocess.run(
        ["git", *args], cwd=REPO, text=True, capture_output=True,
        timeout=timeout,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    )


def git_private(*args, timeout=60):
    return subprocess.run(
        ["git", *args], cwd=PRIVATE_REPO, text=True, capture_output=True,
        timeout=timeout,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    )


def _git_transient(result):
    message = ((result.stderr or "") + " " + (result.stdout or "")).lower()
    markers = (
        "could not resolve host", "connection timed out", "operation timed out",
        "connection reset", "temporary failure", "network is unreachable",
        "failed to connect", "remote end hung up", "http 502", "http 503", "http 504"
    )
    return any(marker in message for marker in markers)


def git_retry(private, *args, timeout=60, attempts=GIT_RETRIES):
    runner = git_private if private else git
    last = None
    for attempt in range(attempts):
        try:
            last = runner(*args, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            if attempt + 1 >= attempts:
                raise RuntimeError("Git agotó el tiempo tras reintentos acotados") from exc
            time.sleep(GIT_RETRY_BASE_SECONDS * (attempt + 1))
            continue
        if last.returncode == 0 or not _git_transient(last) or attempt + 1 >= attempts:
            return last
        time.sleep(GIT_RETRY_BASE_SECONDS * (attempt + 1))
    return last


def git_divergence(private):
    runner = git_private if private else git
    r = runner("rev-list", "--left-right", "--count", "origin/main...HEAD")
    if r.returncode:
        raise RuntimeError("No se pudo calcular divergencia Git: " + r.stderr[-180:])
    parts = r.stdout.strip().split()
    if len(parts) != 2 or not all(x.isdigit() for x in parts):
        raise RuntimeError("Respuesta inesperada al calcular divergencia Git")
    behind, ahead = map(int, parts)
    return behind, ahead


def sync_repository(private, allow_push=False):
    label = "privado" if private else "público"
    fetch = git_retry(private, "fetch", "origin", "main")
    if fetch.returncode:
        raise RuntimeError("Fetch " + label + " falló: " + fetch.stderr[-180:])
    behind, ahead = git_divergence(private)
    if behind and ahead:
        raise RuntimeError(
            "Repositorio " + label + " divergente (behind=" + str(behind)
            + ", ahead=" + str(ahead) + "); se preservan ambos historiales, sin rebase/reset"
        )
    if behind:
        pull = git_retry(private, "pull", "--ff-only", "origin", "main")
        if pull.returncode:
            raise RuntimeError("Fast-forward " + label + " falló: " + pull.stderr[-180:])
    elif ahead and allow_push:
        push = git_retry(private, "push", "origin", "HEAD:main")
        if push.returncode:
            raise RuntimeError("Push pendiente " + label + " falló: " + push.stderr[-180:])
    state = "synced" if not behind and (not ahead or allow_push) else "local_ahead_preserved"
    return {"behind": behind, "ahead": ahead, "status": state}


def _version_tuple(value):
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", str(value))
    if not match:
        return (0, 0, 0)
    return tuple(int(part) for part in match.groups())


def self_update_if_needed(public_sync):
    # Only install code fetched from the canonical public repo after an exact sync.
    if public_sync.get("status") != "synced" or public_sync.get("behind") or public_sync.get("ahead"):
        return False
    running = Path(__file__).resolve()
    root = ROOT.resolve()
    if running.parent != root:
        return False
    source = REPO / "chatgpt-bridge" / "bridge_v4.py"
    if source.is_symlink() or not source.is_file():
        return False
    if source.stat().st_size > 256 * 1024:
        raise RuntimeError("Actualización V4 supera el tamaño permitido")
    candidate = source.read_text(encoding="utf-8")
    compile(candidate, str(source), "exec")
    candidate_version = re.search(r'^RUNNER_VERSION = "([^"]+)"', candidate, re.M)
    if not candidate_version:
        raise RuntimeError("Actualización V4 sin versión identificable")
    if _version_tuple(candidate_version.group(1)) <= _version_tuple(RUNNER_VERSION):
        return False
    temp = running.with_name(running.name + ".update")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(temp), flags, 0o700)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(candidate)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(str(temp), str(running))
    except Exception:
        try:
            temp.unlink()
        except OSError:
            pass
        raise
    print("V4 actualización verificada:", candidate_version.group(1), "— reiniciando", flush=True)
    stop_all_sessions()
    os.execv(sys.executable, [sys.executable, str(running)])
    return True


def setup():
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    WORKSPACE.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not (REPO / ".git").exists():
        if REPO.exists() and any(REPO.iterdir()):
            raise RuntimeError("La carpeta repo-v3 no está vacía y no es Git")
        p = subprocess.run(
            ["git", "clone", "--branch", "main", REMOTE, str(REPO)],
            capture_output=True, text=True, timeout=120,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"}
        )
        if p.returncode:
            raise RuntimeError("No se pudo clonar el repositorio: " + p.stderr[-300:])
    git("config", "user.name", "CTF Bridge V4")
    git("config", "user.email", "ctf-bridge@users.noreply.github.com")
    # Import the companion analyzer only after the repository clone exists.
    # This makes a clean first installation bootable.
    global cyber_static
    if cyber_static is None:
        sys.path.insert(0, str(REPO / "chatgpt-bridge"))
        cyber_static = importlib.import_module("cyber_static")
    # Synchronization is handled by the resilient main loop. Do not abort
    # startup merely because a local clone is ahead/behind or temporarily offline.
    if not (PRIVATE_REPO / ".git").exists():
        if PRIVATE_REPO.exists() and any(PRIVATE_REPO.iterdir()):
            raise RuntimeError("La carpeta private-repo no está vacía y no es Git")
        p = subprocess.run(
            ["git", "clone", "--branch", "main", PRIVATE_REMOTE, str(PRIVATE_REPO)],
            capture_output=True, text=True, timeout=120,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"}
        )
        if p.returncode:
            raise RuntimeError("No se pudo acceder al repositorio privado; revisa permisos GitHub de Termux: " + p.stderr[-260:])
    git_private("config", "user.name", "CTF Bridge V3")
    git_private("config", "user.email", "ctf-bridge@users.noreply.github.com")
    # Preserve local commits; main loop classifies divergence without rebasing.


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


ALLOWLIST_CONFIG = PRIVATE_REPO / "chatgpt-bridge" / "config" / "allowed-domains.json"
DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _valid_domain_name(value):
    if not isinstance(value, str) or not value or len(value) > 253:
        return False
    normalized = value.rstrip(".").lower()
    try:
        ipaddress.ip_address(normalized)
        return False
    except ValueError:
        pass
    labels = normalized.split(".")
    return len(labels) >= 2 and all(DOMAIN_LABEL_RE.fullmatch(label) for label in labels)


def load_authorized_host_suffixes():
    try:
        if ALLOWLIST_CONFIG.is_symlink():
            return ()
        info = ALLOWLIST_CONFIG.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > 16384:
            return ()
        config = json.loads(ALLOWLIST_CONFIG.read_text(encoding="utf-8"))
        if (not isinstance(config, dict) or config.get("schema_version") != 1
                or config.get("allow_subdomains") is not True
                or config.get("allow_all_ports") is not True):
            return ()
        domains = config.get("allowed_domains")
        if not isinstance(domains, list) or not 1 <= len(domains) <= 1000:
            return ()
        normalized = []
        for domain in domains:
            if not _valid_domain_name(domain):
                return ()
            normalized.append(domain.rstrip(".").lower())
        return tuple(sorted(set(normalized)))
    except (OSError, UnicodeError, ValueError, TypeError):
        return ()


def is_authorized_host(host):
    normalized = str(host).rstrip(".").lower()
    if not _valid_domain_name(normalized):
        return False
    suffixes = load_authorized_host_suffixes()
    return any(normalized == suffix or normalized.endswith("." + suffix)
               for suffix in suffixes)


def host_header_value(scheme, host, port):
    default_port = 443 if scheme == "https" else 80
    return host if port == default_port else f"{host}:{port}"


def checked_http_url(value):
    # Multiport: cualquier puerto TCP válido, pero solo en el host del laboratorio autorizado.
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise ValueError("URL inválida")
    u = urlsplit(value)
    try:
        port = u.port
    except ValueError:
        raise ValueError("Puerto inválido")
    if (u.scheme not in ("http", "https") or u.hostname is None
            or u.username or u.password or u.fragment):
        raise ValueError("Se requiere URL HTTP/HTTPS pública sin credenciales ni fragmento")
    host = u.hostname.rstrip(".").lower()
    if not is_authorized_host(host):
        raise ValueError("Dominio fuera de la allowlist CTF")
    effective_port = port or (443 if u.scheme == "https" else 80)
    if not 1 <= effective_port <= 65535:
        raise ValueError("Puerto fuera de rango")
    return value


def resolve_public_addresses(host, port):
    try:
        records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise ValueError("No se pudo resolver el host")
    addresses = []
    for item in records:
        raw = item[4][0].split("%", 1)[0]
        address = ipaddress.ip_address(raw)
        if not address.is_global:
            raise ValueError("La URL resuelve a una dirección no pública")
        if raw not in addresses:
            addresses.append(raw)
    if not addresses:
        raise ValueError("El host no tiene direcciones públicas")
    return addresses


def checked_download_url(value):
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise ValueError("URL inválida")
    u = urlsplit(value)
    try:
        port = u.port
    except ValueError:
        raise ValueError("Puerto inválido")
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password or u.fragment:
        raise ValueError("Se requiere URL HTTP/HTTPS pública sin credenciales ni fragmento")
    host = u.hostname.rstrip(".").lower()
    if not host or any(ch.isspace() for ch in host):
        raise ValueError("Nombre de host inválido")
    if not is_authorized_host(host):
        raise ValueError("Dominio fuera de la allowlist CTF")
    effective_port = port or (443 if u.scheme == "https" else 80)
    if not 1 <= effective_port <= 65535:
        raise ValueError("Puerto fuera de rango")
    addresses = resolve_public_addresses(host, effective_port)
    return u, host, effective_port, addresses


class PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port, pin, timeout):
        super().__init__(host, port=port, timeout=timeout)
        self.pin = pin

    def connect(self):
        self.sock = socket.create_connection((self.pin, self.port), self.timeout)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, pin, timeout):
        super().__init__(host, port=port, timeout=timeout, context=ssl.create_default_context())
        self.pin = pin

    def connect(self):
        raw = socket.create_connection((self.pin, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


def download_file(params):
    # Bounded streaming download with validated, allowlisted redirects.
    current_url = params.get("url", "")
    limit = min(max(int(params.get("max_bytes", 16 * 1024 * 1024)), 1024), MAX_FILE_BYTES)
    timeout = min(max(int(params.get("timeout_seconds", 20)), 3), 30)
    redirects = 0
    conn = None
    while True:
        parsed, host, port, addresses = checked_download_url(current_url)
        request_path = parsed.path or "/"
        if parsed.query:
            request_path += "?" + parsed.query
        conn = (PinnedHTTPSConnection if parsed.scheme == "https" else PinnedHTTPConnection)(
            host, port, addresses[0], timeout
        )
        try:
            conn.request("GET", request_path, headers={
                "Host": host_header_value(parsed.scheme, host, port),
                "User-Agent": "CTF-Bridge-V3/3.35.0",
                "Accept": "*/*", "Accept-Encoding": "identity", "Connection": "close"
            })
            response = conn.getresponse()
            status = response.status
            if status in (301, 302, 303, 307, 308):
                location = response.getheader("Location")
                response.read(2048)
                conn.close()
                conn = None
                if not location or redirects >= 4:
                    raise ValueError("Redirección ausente o se superó el máximo de 4")
                next_url = urljoin(current_url, location)
                next_parsed = urlsplit(next_url)
                if parsed.scheme == "https" and next_parsed.scheme != "https":
                    raise ValueError("Se bloqueó la degradación HTTPS a HTTP")
                current_url = next_url
                redirects += 1
                continue
            if status in (408, 425, 429, 500, 502, 503, 504):
                raise RuntimeError("HTTP temporal durante descarga: " + str(status))
            if status < 200 or status >= 300:
                raise ValueError("Respuesta HTTP no exitosa: " + str(status))
            ctype = str(response.getheader("Content-Type", ""))[:160]
            declared = response.getheader("Content-Length")
            if declared and declared.isdigit() and int(declared) > limit:
                raise ValueError("El archivo supera el límite configurado")
            break
        except Exception:
            if conn is not None:
                conn.close()
            raise

    raw_name = Path(unquote(parsed.path)).name
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", raw_name)[:100].strip("._") or "download.bin"
    temp = WORKSPACE / (".download-" + str(os.getpid()) + "-" + str(time.time_ns()) + ".part")
    fd = os.open(str(temp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    digest = hashlib.sha256()
    total = 0
    preview_bytes = bytearray()
    scan_tail = b""
    flag_candidates = []
    try:
        with os.fdopen(fd, "wb") as stream:
            while True:
                chunk = response.read(min(65536, limit + 1 - total))
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    raise ValueError("El archivo supera el límite configurado")
                digest.update(chunk)
                stream.write(chunk)
                scan_data = scan_tail + chunk
                for match in re.finditer(rb"(?i)(?:TH|FLAG|TROPICALHUNTERS)\{[^}\r\n]{1,200}\}", scan_data):
                    candidate = match.group(0).decode("ascii", errors="replace")
                    if candidate not in flag_candidates and len(flag_candidates) < 20:
                        flag_candidates.append(candidate)
                scan_tail = scan_data[-512:]
                if len(preview_bytes) < 12000:
                    preview_bytes.extend(chunk[:12000 - len(preview_bytes)])
            stream.flush()
            os.fsync(stream.fileno())
        if total == 0:
            raise ValueError("La respuesta no contiene datos")
        sha256 = digest.hexdigest()
        target_name = sha256[:12] + "-" + safe_name
        target = WORKSPACE / target_name
        if target.exists() or target.is_symlink():
            raise ValueError("El destino ya existe; no se sobrescribe")
        os.replace(str(temp), str(target))
    except Exception:
        try:
            temp.unlink()
        except OSError:
            pass
        raise
    finally:
        if conn is not None:
            conn.close()

    result = {
        "downloaded": True, "file_name": safe_name, "workspace_path": target_name,
        "size_bytes": total, "sha256": sha256, "content_type": ctype,
        "http_status": status, "redirects_followed": redirects,
        "final_url_host": host, "dns_pinned_ip": addresses[0],
        "dns_rebinding_mitigated": True, "streamed_to_disk": True,
        "file_executed": False, "file_contents_published": False,
        "flag_candidates": flag_candidates,
        "flag_candidate_scan": "bounded printable ASCII CTF marker scan"
    }
    textual = safe_name.lower().endswith((".txt", ".md", ".json", ".xml", ".html", ".csv", ".log", ".yaml", ".yml")) or ctype.lower().startswith("text/")
    if textual:
        preview = bytes(preview_bytes).decode("utf-8", errors="replace")
        result["text_preview"] = redact_http_text(preview)
        result["text_preview_truncated"] = total > len(preview_bytes)
    return result

def inspect_http(params):
    url = checked_http_url(params.get("url", ""))
    parsed, host, port, addresses = checked_download_url(url)
    limit = min(max(int(params.get("max_bytes", 8192)), 512), 16384)
    timeout = min(max(int(params.get("timeout_seconds", 12)), 3), 15)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    conn = (PinnedHTTPSConnection if parsed.scheme == "https" else PinnedHTTPConnection)(
        host, port, addresses[0], timeout
    )
    try:
        conn.request("GET", path, headers={
            "Host": host_header_value(parsed.scheme, host, port),
            "User-Agent": "CTF-Bridge-V3/3.33.4",
            "Accept": "text/html,application/json,text/plain,*/*",
            "Connection": "close"
        })
        response = conn.getresponse()
        status = response.status
        headers = response.headers
        if status in (301, 302, 303, 307, 308):
            body = response.read(min(limit, 2048))
        else:
            body = response.read(limit)
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        raise RuntimeError("Conexión HTTP: " + str(exc)[:100])
    finally:
        conn.close()
    ctype = str(headers.get("Content-Type", ""))[:120] if headers else ""
    # Return bounded plain text only; never return cookies or authorization headers.
    charset = re.search(r"charset=([A-Za-z0-9._-]+)", ctype, re.I)
    encoding = charset.group(1) if charset else "utf-8"
    decoded = body.decode(encoding, errors="replace")
    # Redact common credential formats before any result enters the public repository.
    decoded = re.sub(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)\S+", r"\1[REDACTED]", decoded)
    decoded = re.sub(r"(?i)((?:password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*)[^\s,;<>]+", r"\1[REDACTED]", decoded)
    decoded = re.sub(r"-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----", "[PRIVATE KEY REDACTED]", decoded, flags=re.S)
    result = {
        "http_status": status, "content_type": ctype,
        "bytes_read": len(body), "body_sha256": hashlib.sha256(body).hexdigest(),
        "body_text_included": params.get("include_body") is True,
        "truncated": len(body) >= limit,
        "redirect_blocked": status in (301, 302, 303, 307, 308)
    }
    if params.get("include_body") is True:
        result["body_text"] = decoded[:6000]
    return result



def redact_http_text(value):
    value = re.sub(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)\S+", r"\1[REDACTED]", value)
    value = re.sub(r"(?i)((?:password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*)[^\s,;<>]+", r"\1[REDACTED]", value)
    value = re.sub(r"-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----",
                   "[PRIVATE KEY REDACTED]", value, flags=re.S)
    return value


def bounded_http_get(url, limit=8192, timeout=10):
    # GET only, pinned public DNS, exact authorized host, no redirect following.
    url = checked_http_url(url)
    parsed, host, port, addresses = checked_download_url(url)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    conn = (PinnedHTTPSConnection if parsed.scheme == "https" else PinnedHTTPConnection)(
        host, port, addresses[0], timeout
    )
    try:
        conn.request("GET", path, headers={
            "Host": host_header_value(parsed.scheme, host, port),
            "User-Agent": "CTF-Bridge-V3/3.33.4",
            "Accept": "text/html,application/xhtml+xml,text/plain,application/xml,*/*",
            "Connection": "close"
        })
        response = conn.getresponse()
        status = response.status
        headers = response.headers
        body = response.read(limit)
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        raise RuntimeError("Conexión HTTP: " + str(exc)[:100])
    finally:
        conn.close()
    content_type = str(headers.get("Content-Type", ""))[:160] if headers else ""
    charset = re.search(r"charset=([A-Za-z0-9._-]+)", content_type, re.I)
    encoding = charset.group(1) if charset else "utf-8"
    decoded = body.decode(encoding, errors="replace")
    return {
        "url": url, "http_status": status, "content_type": content_type,
        "bytes_read": len(body), "sha256": hashlib.sha256(body).hexdigest(),
        "truncated": len(body) >= limit,
        "redirect_blocked": status in (301, 302, 303, 307, 308),
        "body_text": redact_http_text(decoded)[:6000]
    }


class BoundedHTMLExtractor(HTMLParser):
    def __init__(self, base_url):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.links = []
        self.scripts = []
        self.forms = []
        self.comments = []
        self.title_parts = []
        self.in_title = False

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "title":
            self.in_title = True
        if tag in ("a", "link", "iframe", "source"):
            target = values.get("href") or values.get("src")
            if target:
                self.links.append({"tag": tag, "url": urljoin(self.base_url, target)[:1000]})
        if tag == "script":
            src = values.get("src")
            if src:
                self.scripts.append(urljoin(self.base_url, src)[:1000])
        if tag == "form":
            self.forms.append({
                "action": urljoin(self.base_url, values.get("action", ""))[:1000],
                "method": (values.get("method") or "get").lower()[:12],
                "inputs": []
            })
        if tag == "input" and self.forms:
            self.forms[-1]["inputs"].append({
                "type": (values.get("type") or "text")[:30],
                "name": (values.get("name") or "")[:100]
            })

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title and len(self.title_parts) < 20:
            self.title_parts.append(data[:200])

    def handle_comment(self, data):
        if len(self.comments) < 40:
            self.comments.append(redact_http_text(data[:500]))


def html_extract(params):
    limit = min(max(params.get("max_bytes", 12000), 1024), 16384)
    timeout = min(max(params.get("timeout_seconds", 10), 3), 15)
    response = bounded_http_get(params.get("url", ""), limit, timeout)
    ctype = response["content_type"].lower()
    if "html" not in ctype and "<html" not in response["body_text"].lower():
        return {
            "http": {k: v for k, v in response.items() if k != "body_text"},
            "error": "La respuesta no parece HTML",
            "html_parsed": False
        }
    parser = BoundedHTMLExtractor(params["url"])
    try:
        parser.feed(response["body_text"])
        parser.close()
    except Exception:
        pass
    return {
        "http": {k: v for k, v in response.items() if k != "body_text"},
        "html_parsed": True,
        "title": " ".join(parser.title_parts)[:300],
        "links": parser.links[:100],
        "scripts": parser.scripts[:60],
        "forms": parser.forms[:30],
        "comments": parser.comments[:40],
        "limits": {"links": 100, "scripts": 60, "forms": 30, "comments": 40},
        "no_javascript_executed": True
    }


def http_discover(params):
    start = checked_http_url(params.get("url", ""))
    parsed = urlsplit(start)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    candidates = [start, urljoin(origin, "/robots.txt"), urljoin(origin, "/sitemap.xml")]
    seen = set()
    responses = []
    discovered = []
    for candidate in candidates:
        if candidate in seen:
            continue
        seen.add(candidate)
        try:
            item = bounded_http_get(candidate, 8192, min(max(params.get("timeout_seconds", 10), 3), 15))
            body = item.pop("body_text")
            item["body_excerpt"] = body[:4500]
            responses.append(item)
            if candidate == start and ("html" in item["content_type"].lower() or "<html" in body.lower()):
                parser = BoundedHTMLExtractor(start)
                try:
                    parser.feed(body)
                    parser.close()
                except Exception:
                    pass
                for link in parser.links:
                    target = link["url"]
                    target_parts = urlsplit(target)
                    if target_parts.hostname == parsed.hostname and target_parts.port == parsed.port:
                        discovered.append({"source": "homepage", "tag": link["tag"], "url": target})
            elif candidate.endswith("/robots.txt"):
                for line in body.splitlines():
                    match = re.match(r"(?i)^\s*(?:allow|disallow|sitemap)\s*:\s*(.*?)\s*$", line)
                    if match and match.group(1):
                        value = match.group(1)
                        target = urljoin(origin, value)
                        discovered.append({"source": "robots.txt", "directive": line.split(":", 1)[0].strip(), "url": target[:1000]})
            elif candidate.endswith("/sitemap.xml"):
                for loc in re.findall(r"<loc>\s*(.*?)\s*</loc>", body, flags=re.I | re.S)[:100]:
                    target = urljoin(origin, re.sub(r"&amp;", "&", loc.strip()))
                    discovered.append({"source": "sitemap.xml", "url": target[:1000]})
        except Exception as exc:
            responses.append({"url": candidate, "error": str(exc)[:180]})
    unique = []
    known = set()
    for item in discovered:
        if item["url"] not in known and len(unique) < 120:
            known.add(item["url"])
            unique.append(item)
    return {
        "start_url": start,
        "requests_made": len(responses),
        "responses": responses,
        "discovered_references": unique,
        "limits": {"requests": 3, "references": 120, "per_response_bytes": 8192},
        "methods": ["GET"],
        "redirects_followed": False
    }


def safe_file(params):
    rel = params.get("path")
    if not isinstance(rel, str) or not rel or len(rel) > 240:
        raise ValueError("Se requiere una ruta relativa dentro de workspace")
    candidate = Path(rel)
    if candidate.is_absolute() or any(part in ("..", "") for part in candidate.parts):
        raise ValueError("Ruta no permitida")
    base = WORKSPACE.resolve()
    target = (base / candidate).resolve(strict=True)
    if not target.is_relative_to(base) or not target.is_file():
        raise ValueError("Solo se permiten archivos regulares dentro de workspace")
    # Reject symlinks in the supplied path, even if they resolve inside workspace.
    cur = base
    for part in candidate.parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError("No se permiten enlaces simbólicos")
    size = target.stat().st_size
    if size > MAX_FILE_BYTES:
        raise ValueError("Archivo supera el límite de 16 MiB")
    return target, size


def read_bounded(path, size):
    base = WORKSPACE.resolve()
    try:
        relative = Path(path).relative_to(base)
    except ValueError:
        raise ValueError("Ruta fuera de workspace")
    if not relative.parts or any(part in ("", ".", "..") for part in relative.parts):
        raise ValueError("Ruta relativa no permitida")
    flags_dir = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags_file = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    current_fd = os.open(str(base), flags_dir)
    try:
        for part in relative.parts[:-1]:
            next_fd = os.open(part, flags_dir, dir_fd=current_fd)
            os.close(current_fd)
            current_fd = next_fd
        file_fd = os.open(relative.parts[-1], flags_file, dir_fd=current_fd)
    finally:
        os.close(current_fd)
    try:
        info = os.fstat(file_fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Solo se permiten archivos regulares")
        if info.st_size > MAX_FILE_BYTES or info.st_size != size:
            raise ValueError("El archivo cambió o supera el límite durante la lectura")
        chunks = []
        remaining = MAX_FILE_BYTES + 1
        while remaining:
            chunk = os.read(file_fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > MAX_FILE_BYTES or len(data) != size:
            raise ValueError("El archivo cambió o supera el límite durante la lectura")
        return data
    finally:
        os.close(file_fd)


def stage_approved_repo_asset():
    # One immutable allowlist entry: no caller-supplied source or destination paths.
    rel = Path("retos") / "th2" / "arbol.gif"
    repo_base = REPO.resolve(strict=True)
    source_link = REPO / rel
    cur = REPO
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError("El artefacto aprobado no puede contener enlaces simbólicos")
    source = source_link.resolve(strict=True)
    if not source.is_relative_to(repo_base) or not source.is_file():
        raise ValueError("El artefacto aprobado no es un archivo regular del repositorio")
    size = source.stat().st_size
    if size > MAX_FILE_BYTES:
        raise ValueError("El artefacto supera el límite de 16 MiB")
    data = source.read_bytes()
    if len(data) != size or len(data) > MAX_FILE_BYTES:
        raise ValueError("El artefacto cambió durante la copia o supera el límite")
    target = WORKSPACE / "arbol.gif"
    temp = WORKSPACE / ".arbol.gif.stage"
    if target.is_symlink() or temp.is_symlink():
        raise ValueError("No se permiten enlaces simbólicos en el destino")
    if temp.exists():
        raise ValueError("Existe un staging temporal previo; requiere revisión manual")
    with temp.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    temp.replace(target)
    return {
        "source": "retos/th2/arbol.gif",
        "staged_path": "arbol.gif",
        "size_bytes": size,
        "sha256": hashlib.sha256(data).hexdigest(),
        "file_contents_published": False
    }


def file_info(params):
    path, size = safe_file(params)
    data = read_bounded(path, size)
    return {
        "file_name": path.name[:100], "size_bytes": size,
        "sha256": hashlib.sha256(data).hexdigest(),
        "extension": path.suffix.lower()[:16],
        "signature": data[:16].hex()
    }


def gif_frame_count(data):
    if len(data) < 13 or data[:6] not in (b"GIF87a", b"GIF89a"):
        raise ValueError("GIF inválido")
    packed = data[10]
    pos = 13
    if packed & 0x80:
        pos += 3 * (2 ** ((packed & 0x07) + 1))
    frames = 0

    def skip_subblocks(buf, index):
        while index < len(buf):
            n = buf[index]
            index += 1
            if n == 0:
                return index
            index += n
            if index > len(buf):
                raise ValueError("Bloque GIF truncado")
        raise ValueError("Subbloques GIF incompletos")

    while pos < len(data):
        marker = data[pos]
        pos += 1
        if marker == 0x3B:
            break
        if marker == 0x21:
            if pos >= len(data):
                raise ValueError("Extensión GIF truncada")
            pos += 1  # extension label
            pos = skip_subblocks(data, pos)
        elif marker == 0x2C:
            if pos + 9 > len(data):
                raise ValueError("Descriptor GIF truncado")
            local_packed = data[pos + 8]
            pos += 9
            if local_packed & 0x80:
                pos += 3 * (2 ** ((local_packed & 0x07) + 1))
            if pos >= len(data):
                raise ValueError("Datos de imagen GIF truncados")
            pos += 1  # LZW minimum code size
            pos = skip_subblocks(data, pos)
            frames += 1
            if frames > MAX_GIF_FRAMES:
                raise ValueError("GIF supera el máximo de 500 fotogramas")
        else:
            raise ValueError("Marcador GIF desconocido")
    return frames


def printable_strings(data, limit=20):
    found, seen = [], set()
    for match in re.finditer(rb"[\x20-\x7e]{4,120}", data[:MAX_FILE_BYTES]):
        value = re.sub(r"\s+", " ", match.group(0).decode("ascii", errors="ignore").strip())
        if value and value not in seen:
            seen.add(value)
            found.append(value[:120])
            if len(found) >= limit:
                break
    return found


def png_pixel_lsb_inspect(data):
    # Bounded PNG pixel reconstruction for 8-bit, non-interlaced common color types.
    pos = 8
    width = height = bit_depth = color_type = interlace = None
    idat_parts = []
    idat_total = 0
    while pos + 12 <= len(data):
        length = int.from_bytes(data[pos:pos + 4], "big")
        kind = data[pos + 4:pos + 8]
        end = pos + 12 + length
        if end > len(data) or length > MAX_FILE_BYTES:
            raise ValueError("PNG chunk bounds invalid")
        payload = data[pos + 8:pos + 8 + length]
        if kind == b"IHDR" and len(payload) == 13:
            width = int.from_bytes(payload[0:4], "big")
            height = int.from_bytes(payload[4:8], "big")
            bit_depth, color_type, interlace = payload[8], payload[9], payload[12]
        elif kind == b"IDAT":
            idat_total += len(payload)
            if idat_total > MAX_FILE_BYTES:
                raise ValueError("PNG IDAT exceeds bounded input")
            idat_parts.append(payload)
        pos = end
        if kind == b"IEND":
            break
    channels_by_type = {0: 1, 2: 3, 4: 2, 6: 4}
    channels = channels_by_type.get(color_type)
    if (not width or not height or width * height > 2_000_000
            or bit_depth != 8 or interlace != 0 or channels is None):
        return {"pixel_scan": "unsupported_png_layout",
                "bit_depth": bit_depth, "color_type": color_type,
                "interlace": interlace}
    row_bytes = width * channels
    expected = (row_bytes + 1) * height
    if expected > 12 * 1024 * 1024:
        return {"pixel_scan": "decompressed_size_limit"}
    dec = zlib.decompressobj()
    raw = dec.decompress(b"".join(idat_parts), expected + 1)
    if len(raw) != expected or not dec.eof:
        return {"pixel_scan": "incomplete_or_size_mismatch",
                "decompressed_bytes": len(raw), "expected_bytes": expected}
    pixels = bytearray(row_bytes * height)
    prev = bytearray(row_bytes)
    offset = 0
    for y in range(height):
        filt = raw[offset]
        src = raw[offset + 1:offset + 1 + row_bytes]
        offset += row_bytes + 1
        row = bytearray(row_bytes)
        for x, value in enumerate(src):
            left = row[x - channels] if x >= channels else 0
            above = prev[x]
            upper_left = prev[x - channels] if x >= channels else 0
            if filt == 0:
                predictor = 0
            elif filt == 1:
                predictor = left
            elif filt == 2:
                predictor = above
            elif filt == 3:
                predictor = (left + above) // 2
            elif filt == 4:
                p = left + above - upper_left
                pa, pb, pc = abs(p-left), abs(p-above), abs(p-upper_left)
                predictor = left if pa <= pb and pa <= pc else (above if pb <= pc else upper_left)
            else:
                return {"pixel_scan": "invalid_png_filter", "filter": filt}
            row[x] = (value + predictor) & 255
        pixels[y * row_bytes:(y + 1) * row_bytes] = row
        prev = row
    channel_names = {1: ["gray"], 2: ["gray", "alpha"],
                     3: ["red", "green", "blue"],
                     4: ["red", "green", "blue", "alpha"]}[channels]
    candidates = {}
    for channel_index, name in enumerate(channel_names):
        if name == "alpha":
            continue
        bits = bytearray()
        bit_acc = bit_count = 0
        for i in range(channel_index, len(pixels), channels):
            bit_acc = (bit_acc << 1) | (pixels[i] & 1)
            bit_count += 1
            if bit_count == 8:
                bits.append(bit_acc)
                bit_acc = bit_count = 0
        strings = printable_strings(bytes(bits), 8)
        if strings:
            candidates[name] = strings[:8]
    bits = bytearray()
    bit_acc = bit_count = 0
    for i in range(0, len(pixels), channels):
        for channel_index in range(channels):
            if channel_names[channel_index] == "alpha":
                continue
            bit_acc = (bit_acc << 1) | (pixels[i + channel_index] & 1)
            bit_count += 1
            if bit_count == 8:
                bits.append(bit_acc)
                bit_acc = bit_count = 0
    combined = printable_strings(bytes(bits), 8)
    # Repeat extraction with least-significant-bit-first byte packing.
    lsb_first_by_channel = {}
    for channel_index, name in enumerate(channel_names):
        if name == "alpha":
            continue
        packed = bytearray()
        acc = count = 0
        for i in range(channel_index, len(pixels), channels):
            acc |= (pixels[i] & 1) << count
            count += 1
            if count == 8:
                packed.append(acc)
                acc = count = 0
        strings = printable_strings(bytes(packed), 8)
        if strings:
            lsb_first_by_channel[name] = strings[:8]
    packed = bytearray()
    acc = count = 0
    for i in range(0, len(pixels), channels):
        for channel_index in range(channels):
            if channel_names[channel_index] == "alpha":
                continue
            acc |= (pixels[i + channel_index] & 1) << count
            count += 1
            if count == 8:
                packed.append(acc)
                acc = count = 0
    combined_lsb_first = printable_strings(bytes(packed), 8)
    # Bounded higher-bitplane scan (planes 1-7), plus alternate RGB channel order
    # for plane 0. All decoding remains in memory; only short printable runs are returned.
    higher_bitplanes = []
    for plane in range(1, 8):
        plane_channels = {}
        for channel_index, name in enumerate(channel_names):
            if name == "alpha":
                continue
            packed_plane = bytearray()
            acc_plane = count_plane = 0
            for pixel_index in range(channel_index, len(pixels), channels):
                acc_plane = (acc_plane << 1) | ((pixels[pixel_index] >> plane) & 1)
                count_plane += 1
                if count_plane == 8:
                    packed_plane.append(acc_plane)
                    acc_plane = count_plane = 0
            found_plane = printable_strings(bytes(packed_plane), 4)
            if found_plane:
                plane_channels[name] = found_plane
        packed_combined = bytearray()
        acc_combined = count_combined = 0
        for pixel_index in range(0, len(pixels), channels):
            for channel_index, name in enumerate(channel_names):
                if name == "alpha":
                    continue
                acc_combined = (acc_combined << 1) | ((pixels[pixel_index + channel_index] >> plane) & 1)
                count_combined += 1
                if count_combined == 8:
                    packed_combined.append(acc_combined)
                    acc_combined = count_combined = 0
        found_combined = printable_strings(bytes(packed_combined), 4)
        higher_bitplanes.append({"plane": plane, "by_channel": plane_channels,
                                 "combined": found_combined})
    channel_order_candidates = []
    color_indices = [i for i, name in enumerate(channel_names) if name in ("red", "green", "blue")]
    if len(color_indices) == 3:
        import itertools
        for order in itertools.permutations(color_indices):
            packed_order = bytearray()
            acc_order = count_order = 0
            for pixel_index in range(0, len(pixels), channels):
                for channel_index in order:
                    acc_order = (acc_order << 1) | (pixels[pixel_index + channel_index] & 1)
                    count_order += 1
                    if count_order == 8:
                        packed_order.append(acc_order)
                        acc_order = count_order = 0
            found_order = printable_strings(bytes(packed_order), 4)
            if found_order:
                channel_order_candidates.append({
                    "order": [channel_names[i] for i in order],
                    "strings": found_order
                })
    # Build a bounded, in-memory grayscale PNG preview so analysts can visually
    # inspect image content without installing OCR packages or exporting raw files.
    gray = bytearray(width * height)
    for pixel_index in range(width * height):
        base = pixel_index * channels
        if channels in (1, 2):
            luminance = pixels[base]
            alpha = pixels[base + 1] if channels == 2 else 255
        else:
            red, green, blue = pixels[base], pixels[base + 1], pixels[base + 2]
            luminance = (299 * red + 587 * green + 114 * blue) // 1000
            alpha = pixels[base + 3] if channels == 4 else 255
        gray[pixel_index] = (luminance * alpha + 255 * (255 - alpha)) // 255

    def png_chunk(tag, payload):
        body = tag + payload
        return (len(payload).to_bytes(4, "big") + body
                + (zlib.crc32(body) & 0xffffffff).to_bytes(4, "big"))

    preview_width, preview_height = width, height
    preview_pixels = gray
    preview_rows = b"".join(
        b"\\x00" + bytes(preview_pixels[y * preview_width:(y + 1) * preview_width])
        for y in range(preview_height)
    )
    preview_compressed = zlib.compress(preview_rows, 9)
    if len(preview_compressed) > 30 * 1024:
        preview_width, preview_height = (width + 1) // 2, (height + 1) // 2
        preview_pixels = bytearray(
            gray[y * 2 * width + x * 2]
            for y in range(preview_height) for x in range(preview_width)
        )
        preview_rows = b"".join(
            b"\\x00" + bytes(preview_pixels[y * preview_width:(y + 1) * preview_width])
            for y in range(preview_height)
        )
        preview_compressed = zlib.compress(preview_rows, 9)
    preview_png = (
        b"\\x89PNG\\r\\n\\x1a\\n"
        + png_chunk(b"IHDR", preview_width.to_bytes(4, "big")
                    + preview_height.to_bytes(4, "big") + b"\\x08\\x00\\x00\\x00\\x00")
        + png_chunk(b"IDAT", preview_compressed)
        + png_chunk(b"IEND", b"")
    )
    preview_b64 = base64.b64encode(preview_png).decode("ascii") if len(preview_png) <= 32 * 1024 else None
    return {"pixel_scan": "completed", "pixel_count": width * height,
            "channels": channel_names, "lsb_strings_by_channel": candidates,
            "lsb_combined_strings": combined[:8],
            "lsb_first_strings_by_channel": lsb_first_by_channel,
            "lsb_first_combined_strings": combined_lsb_first[:8],
            "higher_bitplanes": higher_bitplanes,
            "lsb_channel_order_candidates": channel_order_candidates,
            "visual_preview_png_base64": preview_b64,
            "visual_preview_dimensions": [preview_width, preview_height],
            "visual_preview_note": "Grayscale preview; no OCR, extraction, or execution."}


def inspect_png_image(data):
    result = {"format": "PNG", "text_chunks": [], "chunk_count": 0}
    result["width"] = int.from_bytes(data[16:20], "big")
    result["height"] = int.from_bytes(data[20:24], "big")
    pos, ended = 8, False
    while pos + 12 <= len(data) and result["chunk_count"] < 512:
        length = int.from_bytes(data[pos:pos + 4], "big")
        kind = data[pos + 4:pos + 8]
        end = pos + 12 + length
        if length > MAX_FILE_BYTES or end > len(data):
            result["chunk_scan_truncated"] = True
            break
        payload = data[pos + 8:pos + 8 + length]
        result["chunk_count"] += 1
        if kind == b"tEXt":
            key, sep, value = payload.partition(b"\x00")
            if sep:
                result["text_chunks"].append({
                    "keyword": key[:80].decode("latin-1", errors="replace"),
                    "text": value[:1000].decode("utf-8", errors="replace")
                })
        elif kind == b"iTXt":
            fields = payload.split(b"\x00", 5)
            if len(fields) == 6:
                result["text_chunks"].append({
                    "keyword": fields[0][:80].decode("latin-1", errors="replace"),
                    "text": fields[5][:1000].decode("utf-8", errors="replace")
                })
        elif kind == b"zTXt":
            key = payload.partition(b"\x00")[0]
            result["text_chunks"].append({
                "keyword": key[:80].decode("latin-1", errors="replace"),
                "compressed_text": True
            })
        pos = end
        if kind == b"IEND":
            ended = True
            break
    result["iend_present"] = ended
    result["trailing_bytes"] = len(data) - pos if ended else 0
    if ended and pos < len(data):
        result["trailing_strings"] = printable_strings(data[pos:], 20)
    result["text_chunks"] = result["text_chunks"][:20]
    return result


def inspect_jpeg_image(data):
    result = {"format": "JPEG", "marker_counts": {}, "comments": [],
              "metadata_strings": []}
    pos, scan_started = 2, False
    while pos < len(data) and not scan_started and len(result["marker_counts"]) < 512:
        if data[pos] != 0xFF:
            pos += 1
            continue
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1
        if pos >= len(data):
            break
        marker = data[pos]
        pos += 1
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7 or marker == 0x01:
            key = f"FF{marker:02X}"
            result["marker_counts"][key] = result["marker_counts"].get(key, 0) + 1
            if marker == 0xD9:
                break
            continue
        if pos + 2 > len(data):
            break
        seg_len = int.from_bytes(data[pos:pos + 2], "big")
        if seg_len < 2 or pos + seg_len > len(data):
            result["segment_scan_truncated"] = True
            break
        payload = data[pos + 2:pos + seg_len]
        key = f"FF{marker:02X}"
        result["marker_counts"][key] = result["marker_counts"].get(key, 0) + 1
        if marker == 0xFE:
            result["comments"].append(payload[:1000].decode("utf-8", errors="replace"))
        elif marker in (0xE1, 0xED, 0xE2):
            result["metadata_strings"].extend(printable_strings(payload, 8))
        pos += seg_len
        if marker == 0xDA:
            scan_started = True
    eoi = data.rfind(b"\xFF\xD9")
    result["eoi_present"] = eoi >= 0
    result["trailing_bytes"] = len(data) - (eoi + 2) if eoi >= 0 else 0
    if eoi >= 0 and eoi + 2 < len(data):
        result["trailing_strings"] = printable_strings(data[eoi + 2:], 20)
    result["metadata_strings"] = list(dict.fromkeys(result["metadata_strings"]))[:20]
    result["comments"] = result["comments"][:10]
    return result


def image_forensics_data(data, filename):
    result = {"file_name": str(filename)[:100], "size_bytes": len(data),
              "sha256": hashlib.sha256(data).hexdigest()}
    if data.startswith((b"GIF87a", b"GIF89a")) and len(data) >= 10:
        result.update({"format": "GIF",
                       "width": int.from_bytes(data[6:8], "little"),
                       "height": int.from_bytes(data[8:10], "little"),
                       "frames": gif_frame_count(data)})
        trailer = data.rfind(b"\x3B")
        result["trailing_bytes"] = len(data) - trailer - 1 if trailer >= 0 else 0
        if trailer >= 0 and trailer + 1 < len(data):
            result["trailing_strings"] = printable_strings(data[trailer + 1:], 20)
    elif data.startswith(b"\x89PNG\r\n\x1a\n") and len(data) >= 24 and data[12:16] == b"IHDR":
        result.update(inspect_png_image(data))
        result.update(png_pixel_lsb_inspect(data))
    elif data.startswith(b"\xff\xd8"):
        result.update(inspect_jpeg_image(data))
    else:
        result.update({"format": "unknown", "header_hex": data[:24].hex(),
                       "printable_strings": printable_strings(data, 20)})
    w, h = result.get("width", 0), result.get("height", 0)
    if w * h > 40_000_000:
        raise ValueError("Imagen supera el límite de 40 megapíxeles")
    result["decoded_or_executed"] = False
    return result


def image_forensics(params):
    path, size = safe_file(params)
    data = read_bounded(path, size)
    return image_forensics_data(data, path.name)


def archive_inspect_data(data, filename):
    # Inspect archive metadata only. Never extract entries or recurse into nested archives.
    entries = unsafe_paths = total_declared = total_compressed = 0
    nested_archives = macro_indicators = executable_or_script_entries = 0
    symlink_entries = encrypted_entries = external_relationships = 0
    truncated = False
    archive_kind = "unknown"
    if zipfile.is_zipfile(io.BytesIO(data)):
        archive_kind = "zip"
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = zf.infolist()
            truncated = len(infos) > MAX_ARCHIVE_ENTRIES
            for info in infos[:MAX_ARCHIVE_ENTRIES]:
                entries += 1
                name = info.filename.replace("\\", "/")
                parts = name.split("/")
                if (name.startswith("/") or name.startswith("//")
                        or re.match(r"^[A-Za-z]:", name)
                        or any(part == ".." for part in parts)):
                    unsafe_paths += 1
                lower = name.lower()
                suffix = Path(lower).suffix
                if suffix in {".zip", ".jar", ".apk", ".tar", ".tgz", ".gz", ".7z", ".rar"}:
                    nested_archives += 1
                if "vbaproject.bin" in lower or lower.endswith((".xlsm", ".docm", ".pptm", ".ppsm")):
                    macro_indicators += 1
                if suffix in {".exe", ".dll", ".so", ".sh", ".bash", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".py"}:
                    executable_or_script_entries += 1
                mode = (info.external_attr >> 16) & 0xFFFF
                if (mode & 0o170000) == 0o120000:
                    symlink_entries += 1
                if info.flag_bits & 0x1:
                    encrypted_entries += 1
                if lower.endswith(".rels"):
                    try:
                        rel_data = zf.read(info)
                        external_relationships += len(re.findall(
                            rb'TargetMode\s*=\s*"External"', rel_data, re.I
                        ))
                    except Exception:
                        pass
                total_declared += max(0, info.file_size)
                total_compressed += max(0, info.compress_size)
    else:
        try:
            archive_kind = "tar"
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
                for member in tf:
                    entries += 1
                    name = member.name.replace("\\", "/")
                    parts = name.split("/")
                    if (name.startswith("/") or name.startswith("//")
                            or re.match(r"^[A-Za-z]:", name)
                            or any(part == ".." for part in parts)):
                        unsafe_paths += 1
                    suffix = Path(name.lower()).suffix
                    if suffix in {".zip", ".jar", ".apk", ".tar", ".tgz", ".gz", ".7z", ".rar"}:
                        nested_archives += 1
                    if suffix in {".exe", ".dll", ".so", ".sh", ".bash", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".py"}:
                        executable_or_script_entries += 1
                    if member.issym() or member.islnk():
                        symlink_entries += 1
                    total_declared += max(0, member.size)
                    if entries >= MAX_ARCHIVE_ENTRIES:
                        truncated = True
                        break
        except tarfile.ReadError:
            raise ValueError("Formato ZIP/TAR no reconocido")
    ratio = round(total_declared / max(1, total_compressed), 2) if archive_kind == "zip" else None
    return {
        "file_name": str(filename)[:100], "archive_format": archive_kind,
        "entries_inspected": entries, "entry_limit": MAX_ARCHIVE_ENTRIES,
        "entry_listing_truncated": truncated, "unsafe_path_entries": unsafe_paths,
        "nested_archive_entries": nested_archives, "macro_indicators": macro_indicators,
        "executable_or_script_entries": executable_or_script_entries,
        "symlink_entries": symlink_entries, "encrypted_entries": encrypted_entries,
        "external_relationship_targets": external_relationships,
        "declared_uncompressed_bytes": total_declared,
        "declared_compressed_bytes": total_compressed,
        "declared_compression_ratio": ratio,
        "extracted": False, "nested_archives_opened": False
    }


def archive_inspect(params):
    path, size = safe_file(params)
    data = read_bounded(path, size)
    return archive_inspect_data(data, path.name)



def apk_inspect_data(data, filename):
    # APK-only static ZIP metadata and bounded manifest inspection; never extract.
    if not zipfile.is_zipfile(io.BytesIO(data)):
        raise ValueError("El APK no es un contenedor ZIP válido")
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        infos = zf.infolist()
        truncated = len(infos) > MAX_ARCHIVE_ENTRIES
        inspected = infos[:MAX_ARCHIVE_ENTRIES]
        names = [info.filename.replace("\\", "/") for info in inspected]
        manifest_infos = [info for info in inspected if info.filename == "AndroidManifest.xml"]
        dex_files = [name for name in names if re.fullmatch(r"classes(?:[2-9]|[1-9][0-9]+)?\.dex", name)]
        native_libs = [name for name in names if re.fullmatch(r"lib/[^/]+/[^/]+\.so", name)]
        native_abis = sorted({name.split("/")[1] for name in native_libs})[:16]
        v1_signatures = sum(
            1 for name in names
            if name.upper().startswith("META-INF/")
            and name.upper().endswith((".RSA", ".DSA", ".EC"))
        )
        asset_web_files = sum(
            1 for name in names
            if name.lower().startswith("assets/")
            and Path(name.lower()).suffix in {".html", ".htm", ".js"}
        )
        manifest_kind = "missing"
        permission_count = 0
        component_counts = {"activity": 0, "service": 0, "receiver": 0, "provider": 0}
        manifest_error = None
        if manifest_infos:
            info = manifest_infos[0]
            if info.file_size > 262144:
                manifest_kind = "oversized"
            else:
                try:
                    with zf.open(info, "r") as stream:
                        manifest = stream.read(262145)
                    if len(manifest) > 262144:
                        manifest_kind = "oversized"
                    elif manifest.startswith(b"\x03\x00\x08\x00"):
                        manifest_kind = "binary_android_xml"
                    elif manifest.lstrip().startswith(b"<"):
                        manifest_kind = "plain_xml"
                        xml = manifest.decode("utf-8", errors="replace")
                        permission_count = len(re.findall(
                            r"<uses-permission(?:-sdk-\d+)?\b", xml, re.I
                        ))
                        for component in component_counts:
                            component_counts[component] = len(re.findall(
                                r"<" + component + r"\b", xml, re.I
                            ))
                    else:
                        manifest_kind = "unrecognized"
                except Exception:
                    manifest_kind = "unreadable"
                    manifest_error = "manifest_read_failed"
        return {
            "file_name": str(filename)[:100],
            "container_valid": True,
            "manifest_present": bool(manifest_infos),
            "manifest_format": manifest_kind,
            "manifest_permissions_count_plain_xml_only": permission_count,
            "manifest_component_counts_plain_xml_only": component_counts,
            "dex_file_count": len(dex_files),
            "native_library_count": len(native_libs),
            "native_abis": native_abis,
            "v1_signature_file_count": v1_signatures,
            "v2_v3_signature_status": "not_checked",
            "asset_web_file_count": asset_web_files,
            "entries_inspected": len(inspected),
            "entry_limit": MAX_ARCHIVE_ENTRIES,
            "entry_listing_truncated": truncated,
            "manifest_error": manifest_error,
            "extracted": False,
            "code_executed": False
        }


def apk_inspect(params):
    path, size = safe_file(params)
    if path.suffix.lower() != ".apk":
        raise ValueError("apk_inspect_v3 solo acepta archivos .apk")
    data = read_bounded(path, size)
    return apk_inspect_data(data, path.name)


def document_inspect_data(data, filename):
    # Static indicators only; never render, extract, or execute document content.
    name = str(filename)[:100]
    if data.startswith(b"%PDF-"):
        patterns = {
            "page_objects": rb"/Type\s*/Page\b",
            "javascript_markers": rb"/JavaScript\b",
            "js_action_markers": rb"/JS\b",
            "open_action_markers": rb"/OpenAction\b",
            "additional_action_markers": rb"/AA\b",
            "embedded_file_markers": rb"/EmbeddedFile\b",
            "launch_action_markers": rb"/Launch\b",
            "uri_action_markers": rb"/URI\b",
            "acroform_markers": rb"/AcroForm\b",
            "encryption_markers": rb"/Encrypt\b"
        }
        counts = {key: len(re.findall(pattern, data)) for key, pattern in patterns.items()}
        return {
            "file_name": name, "format": "PDF",
            "header_valid": True, "eof_marker_present": b"%%EOF" in data[-2048:],
            "object_markers": len(re.findall(rb"\b\d+\s+\d+\s+obj\b", data)),
            "indicators": counts, "content_returned": False,
            "content_extracted": False, "active_content_executed": False
        }
    if data.startswith(bytes.fromhex("d0cf11e0a1b11ae1")):
        if len(data) < 512:
            raise ValueError("Cabecera OLE/CFB incompleta")
        byte_order = int.from_bytes(data[28:30], "little")
        sector_shift = int.from_bytes(data[30:32], "little")
        mini_sector_shift = int.from_bytes(data[32:34], "little")
        if byte_order != 0xFFFE or sector_shift not in (9, 12) or mini_sector_shift != 6:
            raise ValueError("Cabecera OLE/CFB inconsistente")
        return {
            "file_name": name, "format": "OLE Compound File",
            "header_valid": True, "byte_order": "little-endian",
            "sector_size": 1 << sector_shift,
            "mini_sector_size": 1 << mini_sector_shift,
            "fat_sector_count": int.from_bytes(data[44:48], "little"),
            "directory_start_sector": int.from_bytes(data[48:52], "little"),
            "mini_stream_cutoff": int.from_bytes(data[56:60], "little"),
            "mini_fat_sector_count": int.from_bytes(data[60:64], "little"),
            "content_extracted": False, "active_content_executed": False
        }
    raise ValueError("Formato de documento no soportado")


def document_inspect(params):
    path, size = safe_file(params)
    data = read_bounded(path, size)
    return document_inspect_data(data, path.name)


def text_inspect(params):
    path, size = safe_file(params)
    if size > MAX_TEXT_BYTES:
        raise ValueError("Análisis de texto limitado a 1 MiB")
    data = read_bounded(path, size)
    text = data.decode("utf-8", errors="replace")
    patterns = {
        "private_key_marker": r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        "token_like": r"(?i)(?:api[_-]?key|access[_-]?token|password|secret)\s*[:=]",
        "url_count": r"https?://",
        "script_tag_count": r"(?i)<script\b"
    }
    counts = {name: len(re.findall(pattern, text)) for name, pattern in patterns.items()}
    return {"file_name": path.name[:100], "size_bytes": size,
            "utf8_replacement_chars": text.count("\ufffd"),
            "line_count": text.count("\n") + (1 if text else 0),
            "character_count": len(text), "pattern_counts": counts,
            "content_returned": False}




# Inventory is deliberately observational: it checks known executable names and
# Python module specs without running tools, importing packages, or exposing env vars.
INVENTORY_BINARIES = (
    "python", "python3", "git", "curl", "wget", "openssl", "clang", "gcc",
    "make", "cmake", "gdb", "lldb", "file", "readelf", "objdump", "strings",
    "nm", "strace", "tcpdump", "tshark", "nmap", "nc", "socat", "jq",
    "unzip", "zip", "tar", "ffmpeg", "exiftool", "binwalk", "foremost",
    "yara", "radare2", "rizin", "apktool", "jadx", "sqlite3", "node",
    "php", "ruby", "perl", "busybox"
)
INVENTORY_MODULES = (
    "requests", "cryptography", "PIL", "pefile", "capstone", "unicorn",
    "lief", "scapy", "dpkt", "pyshark", "construct", "Crypto", "numpy",
    "pandas", "oletools", "yara", "magic"
)


def environment_inventory(_params):
    binaries = {}
    for name in INVENTORY_BINARIES:
        found = shutil.which(name)
        binaries[name] = bool(found)
    modules = {}
    for name in INVENTORY_MODULES:
        try:
            modules[name] = importlib.util.find_spec(name) is not None
        except (ImportError, ValueError, ModuleNotFoundError):
            modules[name] = False

    def sysconf_bytes(key):
        try:
            value = os.sysconf(key)
            return int(value) if value and value > 0 else None
        except (ValueError, OSError, TypeError):
            return None

    page_size = sysconf_bytes("SC_PAGE_SIZE")
    phys_pages = sysconf_bytes("SC_PHYS_PAGES")
    memory_total = page_size * phys_pages if page_size and phys_pages else None
    try:
        disk = os.statvfs(WORKSPACE)
        disk_total = int(disk.f_blocks * disk.f_frsize)
        disk_free = int(disk.f_bavail * disk.f_frsize)
    except OSError:
        disk_total = disk_free = None

    return {
        "platform": {
            "system": platform.system()[:40],
            "release": platform.release()[:80],
            "machine": platform.machine()[:40],
            "python_version": platform.python_version(),
            "termux_detected": Path("/data/data/com.termux/files/usr").is_dir(),
            "cpu_cores": os.cpu_count()
        },
        "resources": {
            "memory_total_bytes": memory_total,
            "workspace_disk_total_bytes": disk_total,
            "workspace_disk_free_bytes": disk_free
        },
        "executables_available": binaries,
        "python_modules_available": modules,
        "executables_executed": False,
        "modules_imported": False,
        "environment_variables_disclosed": False
    }



# Fixed, read-only version probes. No task can supply a command or arguments.
TOOL_VERSION_PROBES = {
    "python": ("python", "--version"), "git": ("git", "--version"),
    "clang": ("clang", "--version"), "gcc": ("gcc", "--version"),
    "openssl": ("openssl", "version"), "nmap": ("nmap", "--version"),
    "tshark": ("tshark", "--version"), "node": ("node", "--version"),
    "php": ("php", "--version"), "jq": ("jq", "--version"),
    "readelf": ("readelf", "--version"), "objdump": ("objdump", "--version"),
    "gdb": ("gdb", "--version"), "ffmpeg": ("ffmpeg", "-version"),
    "exiftool": ("exiftool", "-ver"), "radare2": ("radare2", "-v"),
    "sqlite3": ("sqlite3", "--version")
}
MODULE_DISTRIBUTIONS = {
    "requests": "requests", "cryptography": "cryptography", "PIL": "Pillow",
    "pefile": "pefile", "capstone": "capstone", "unicorn": "unicorn",
    "lief": "lief", "scapy": "scapy", "dpkt": "dpkt", "pyshark": "pyshark",
    "construct": "construct", "Crypto": "pycryptodome", "numpy": "numpy",
    "pandas": "pandas", "oletools": "oletools", "yara": "yara-python",
    "magic": "python-magic"
}


def tool_catalog(_params):
    versions = {}
    safe_env = {"PATH": os.environ.get("PATH", ""), "LANG": "C", "LC_ALL": "C"}
    for name, probe in TOOL_VERSION_PROBES.items():
        executable = shutil.which(probe[0])
        if not executable:
            continue
        try:
            p = subprocess.run(
                [executable, *probe[1:]], cwd=WORKSPACE,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, errors="replace",
                timeout=3, check=False, shell=False, close_fds=True, env=safe_env
            )
            first = next((line.strip() for line in p.stdout.splitlines() if line.strip()), "")
            versions[name] = {"version_text": first[:180], "return_code": int(p.returncode), "timed_out": False}
        except subprocess.TimeoutExpired:
            versions[name] = {"version_text": None, "return_code": None, "timed_out": True}
        except OSError:
            versions[name] = {"version_text": None, "return_code": None, "timed_out": False}

    module_versions = {}
    for module, distribution in MODULE_DISTRIBUTIONS.items():
        try:
            module_versions[module] = importlib.metadata.version(distribution)
        except Exception:
            module_versions[module] = None

    packages = []
    package_listing_available = False
    dpkg = shutil.which("dpkg-query")
    if dpkg:
        try:
            p = subprocess.run(
                [dpkg, "-W", "-f=${binary:Package}\\t${Version}\\n"],
                cwd=WORKSPACE, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, errors="replace", timeout=5, check=False,
                shell=False, close_fds=True, env=safe_env
            )
            if p.returncode == 0:
                package_listing_available = True
                for line in p.stdout.splitlines()[:100]:
                    name, sep, version = line.partition("\t")
                    if sep and name and version:
                        packages.append({"name": name[:100], "version": version[:100]})
        except (subprocess.TimeoutExpired, OSError):
            pass

    return {
        "tool_versions": versions,
        "python_distribution_versions": module_versions,
        "installed_termux_packages": packages,
        "package_listing_available": package_listing_available,
        "package_listing_limit": 100,
        "commands_executed": "fixed version probes and dpkg-query only",
        "network_access": False,
        "package_installation_performed": False,
        "environment_variables_disclosed": False
    }


# Fixed capability profiles. Tasks can select only a named profile; they cannot
# provide executable names, commands, arguments, paths, or module names.
CAPABILITY_PROFILES = {
    "network_forensics": {"required_executables": ["tshark", "nmap"], "required_modules": [], "optional_executables": ["tcpdump", "nc"], "optional_modules": ["scapy", "dpkt", "pyshark"]},
    "web_api_analysis": {"required_executables": ["python", "curl"], "required_modules": ["requests"], "optional_executables": ["node", "jq"], "optional_modules": []},
    "cryptography": {"required_executables": ["openssl", "python"], "required_modules": ["Crypto"], "optional_executables": [], "optional_modules": ["cryptography"]},
    "binary_reversing": {"required_executables": ["file", "readelf", "objdump", "strings"], "required_modules": [], "optional_executables": ["gdb", "radare2", "rizin"], "optional_modules": ["capstone", "unicorn", "lief"]},
    "pwn_analysis": {"required_executables": ["clang", "python", "readelf", "objdump"], "required_modules": [], "optional_executables": ["gdb"], "optional_modules": ["capstone", "unicorn"]},
    "image_forensics": {"required_executables": ["python"], "required_modules": [], "optional_executables": ["exiftool", "ffmpeg"], "optional_modules": ["PIL"]},
    "archive_forensics": {"required_executables": ["python", "tar", "unzip"], "required_modules": [], "optional_executables": ["7z"], "optional_modules": []},
    "android_apk_analysis": {"required_executables": ["python"], "required_modules": [], "optional_executables": ["apktool", "jadx", "sqlite3"], "optional_modules": ["lief"]},
    "document_forensics": {"required_executables": ["python"], "required_modules": [], "optional_executables": ["file", "exiftool"], "optional_modules": ["oletools", "magic"]}
}


def capability_check(params):
    profile = params.get("profile")
    spec = CAPABILITY_PROFILES[profile]

    def check_executables(names):
        return {name: bool(shutil.which(name)) for name in names}

    def check_modules(names):
        found = {}
        for name in names:
            try:
                found[name] = importlib.util.find_spec(name) is not None
            except (ImportError, ValueError, ModuleNotFoundError):
                found[name] = False
        return found

    required_bins = check_executables(spec["required_executables"])
    optional_bins = check_executables(spec["optional_executables"])
    required_mods = check_modules(spec["required_modules"])
    optional_mods = check_modules(spec["optional_modules"])
    missing_required = ([n for n, ok in required_bins.items() if not ok]
                        + [n for n, ok in required_mods.items() if not ok])
    missing_optional = ([n for n, ok in optional_bins.items() if not ok]
                        + [n for n, ok in optional_mods.items() if not ok])
    return {
        "profile": profile,
        "status": "ready" if not missing_required else "partial",
        "required": {"executables": required_bins, "python_modules": required_mods},
        "optional": {"executables": optional_bins, "python_modules": optional_mods},
        "missing_required": missing_required,
        "missing_optional": missing_optional,
        "installation_recommended": False,
        "commands_executed": False,
        "network_access": False,
        "note": "Solo comprueba disponibilidad; no ejecuta herramientas ni instala paquetes."
    }



def analysis_plan(params):
    # Deterministic, bounded orchestration of existing local read-only handlers.
    path, size = safe_file(params)
    data = read_bounded(path, size)
    ext = path.suffix.lower()

    if data.startswith((b"GIF87a", b"GIF89a", b"\x89PNG\r\n\x1a\n", b"\xff\xd8")):
        detected = "image"
        planned = ["file_info_v3", "image_forensics_v3"]
    elif zipfile.is_zipfile(io.BytesIO(data)):
        detected = "android_apk" if ext == ".apk" else ("office_open_xml" if ext in {".docx", ".xlsx", ".pptx"} else "zip_archive")
        planned = (["file_info_v3", "archive_inspect_v3", "apk_inspect_v3"]
                   if ext == ".apk" else ["file_info_v3", "archive_inspect_v3"])
    elif data.startswith(b"%PDF-"):
        detected, planned = "pdf_document", ["file_info_v3", "document_inspect_v3"]
    elif data.startswith((b"\x7fELF", b"MZ")):
        detected, planned = "executable_binary", ["file_info_v3", "cyber_static_inspect_v3"]
    elif data.startswith(b"SQLite format 3\x00"):
        detected, planned = "sqlite_database", ["file_info_v3", "cyber_static_inspect_v3"]
    elif data.startswith((b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a")):
        detected, planned = "packet_capture", ["file_info_v3", "cyber_static_inspect_v3"]
    elif data.startswith(bytes.fromhex("d0cf11e0a1b11ae1")):
        detected, planned = "ole_compound_document", ["file_info_v3", "document_inspect_v3"]
    else:
        try:
            decoded = data.decode("utf-8")
            is_text = "\x00" not in decoded
        except UnicodeDecodeError:
            is_text = False
        if is_text and size <= MAX_TEXT_BYTES:
            detected, planned = "utf8_text", ["file_info_v3", "text_inspect_v3"]
        else:
            detected, planned = "unknown_binary", ["file_info_v3"]

    # Fixed dispatch table: no task-supplied function names or commands.
    runners = {
        "file_info_v3": file_info,
        "image_forensics_v3": image_forensics,
        "archive_inspect_v3": archive_inspect,
        "apk_inspect_v3": apk_inspect,
        "text_inspect_v3": text_inspect,
        "document_inspect_v3": document_inspect,
        "cyber_static_inspect_v3": lambda p: cyber_static.inspect(read_bounded(*safe_file(p)), Path(p["path"]).name)
    }
    stage_results = []
    completed = []
    failed = []
    for stage in planned[:3]:
        try:
            evidence = runners[stage](params)
            stage_results.append({"stage": stage, "status": "ok", "evidence": evidence})
            completed.append(stage)
        except Exception as exc:
            stage_results.append({"stage": stage, "status": "error", "error": str(exc)[:180]})
            failed.append(stage)
            break

    return {
        "detected_type": detected,
        "planned_pipeline": planned,
        "completed_stages": completed,
        "failed_stages": failed,
        "stage_results": stage_results,
        "pipeline_status": "partial" if failed else "complete",
        "max_stages": 3,
        "content_extracted": False,
        "external_tools_executed": False,
        "network_access": False,
        "note": "Orquestación local de solo lectura. Solo se ejecutan handlers fijos; no se extraen archivos ni se ejecutan herramientas externas."
    }


def evidence_triage(params):
    # Backward-compatible alias for the staged planner.
    return analysis_plan(params)


# Managed process sessions: fixed read-only tool profiles, never caller-supplied commands.
MANAGED_TOOL_PROFILES = {
    "elf_header": ("readelf", ("-h",)),
    "elf_sections": ("readelf", ("-S",)),
    "elf_symbols": ("readelf", ("-Ws",)),
    "objdump_headers": ("objdump", ("-f", "-h")),
    "strings_ascii": ("strings", ("-a", "-n", "4")),
    "file_type": ("file", ("-b",)),
    "sha256": ("openssl", ("dgst", "-sha256"))
}
ACTIVE_SESSIONS = {}
SESSION_HISTORY = {}


def _session_log_path(session_id):
    if not re.fullmatch(r"[a-f0-9]{24}", str(session_id)):
        raise ValueError("session_id inválido")
    SESSION_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    return SESSION_ROOT / (session_id + ".log")


def _session_reader(session, process, log_path):
    written = 0
    try:
        with log_path.open("ab", buffering=0) as output:
            while True:
                chunk = process.stdout.read(4096)
                if not chunk:
                    break
                remaining = MAX_SESSION_OUTPUT - written
                if remaining > 0:
                    output.write(chunk[:remaining])
                    written += min(len(chunk), remaining)
                if len(chunk) > remaining:
                    session["output_truncated"] = True
                    try:
                        os.killpg(process.pid, signal.SIGTERM)
                    except OSError:
                        pass
                    break
    except OSError:
        session["reader_error"] = True
    finally:
        try:
            process.stdout.close()
        except Exception:
            pass
        session["output_bytes"] = written
        session["reader_done"] = True


def _terminate_session(session, grace_seconds=2):
    process = session.get("process")
    if process is None or process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except OSError:
        try:
            process.terminate()
        except OSError:
            pass
    try:
        process.wait(timeout=grace_seconds)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            try:
                process.kill()
            except OSError:
                pass
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass


def reap_sessions():
    current = time.monotonic()
    for session_id, session in list(ACTIVE_SESSIONS.items()):
        process = session["process"]
        if current - session["started_monotonic"] > MAX_SESSION_SECONDS and process.poll() is None:
            session["timed_out"] = True
            _terminate_session(session)
        code = process.poll()
        if code is not None:
            session["return_code"] = int(code)
            reader = session.get("reader")
            if reader is not None:
                reader.join(timeout=0.05)
            if session.get("reader_done"):
                staged = session.get("staged_path")
                if staged is not None:
                    try:
                        staged.unlink()
                    except OSError:
                        pass
                SESSION_HISTORY[session_id] = session
                ACTIVE_SESSIONS.pop(session_id, None)
    while len(SESSION_HISTORY) > 50:
        oldest_id = next(iter(SESSION_HISTORY))
        oldest = SESSION_HISTORY.pop(oldest_id)
        for item in (oldest.get("log_path"), oldest.get("staged_path")):
            if item is not None:
                try:
                    item.unlink()
                except OSError:
                    pass


def stop_all_sessions():
    for session in list(ACTIVE_SESSIONS.values()):
        _terminate_session(session)
    for session_id, session in list(ACTIVE_SESSIONS.items()):
        try:
            reader = session.get("reader")
            if reader is not None:
                reader.join(timeout=0.2)
            session["return_code"] = session["process"].poll()
            staged = session.get("staged_path")
            if staged is not None:
                try:
                    staged.unlink()
                except OSError:
                    pass
            SESSION_HISTORY[session_id] = session
        except Exception:
            pass
    ACTIVE_SESSIONS.clear()



atexit.register(stop_all_sessions)


def managed_tool_start(params):
    reap_sessions()
    profile = params.get("profile")
    if profile not in MANAGED_TOOL_PROFILES:
        raise ValueError("Perfil de herramienta no reconocido")
    if len(ACTIVE_SESSIONS) >= MAX_ACTIVE_SESSIONS:
        raise ValueError("Límite de sesiones activas alcanzado")
    source, size = safe_file({"path": params.get("path")})
    data = read_bounded(source, size)
    executable_name, fixed_args = MANAGED_TOOL_PROFILES[profile]
    executable = shutil.which(executable_name)
    if not executable:
        raise ValueError("La herramienta requerida no está instalada: " + executable_name)

    SESSION_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    session_id = hashlib.sha256(os.urandom(32)).hexdigest()[:24]
    log_path = _session_log_path(session_id)
    suffix = source.suffix.lower()
    if not re.fullmatch(r"\.[a-z0-9]{1,10}", suffix):
        suffix = ".bin"
    staged = SESSION_ROOT / (session_id + suffix)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(staged), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        with log_path.open("xb"):
            pass
        os.chmod(log_path, 0o600)
        argv = [executable, *fixed_args, str(staged)]
        safe_env = {"PATH": os.environ.get("PATH", ""), "LANG": "C", "LC_ALL": "C"}
        process = subprocess.Popen(
            argv, cwd=WORKSPACE, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            shell=False, close_fds=True, start_new_session=True, env=safe_env
        )
    except Exception:
        for item in (staged, log_path):
            try:
                item.unlink()
            except OSError:
                pass
        raise

    session = {
        "session_id": session_id, "profile": profile,
        "source_name": source.name[:100], "source_size_bytes": size,
        "started_at": now(), "started_monotonic": time.monotonic(),
        "process": process, "log_path": log_path, "staged_path": staged,
        "output_bytes": 0, "output_truncated": False,
        "reader_done": False, "reader_error": False,
        "timed_out": False, "return_code": None
    }
    reader = threading.Thread(
        target=_session_reader, args=(session, process, log_path),
        name="ctf-session-" + session_id, daemon=True
    )
    session["reader"] = reader
    ACTIVE_SESSIONS[session_id] = session
    reader.start()
    return {
        "session_id": session_id, "profile": profile, "state": "running",
        "source_name": source.name[:100], "source_size_bytes": size,
        "max_runtime_seconds": MAX_SESSION_SECONDS,
        "max_output_bytes": MAX_SESSION_OUTPUT,
        "command_executed": executable_name + " with fixed read-only arguments",
        "shell_used": False, "network_access": False, "source_file_executed": False
    }


def _find_session(session_id):
    if not isinstance(session_id, str) or not re.fullmatch(r"[a-f0-9]{24}", session_id):
        raise ValueError("session_id inválido")
    reap_sessions()
    session = ACTIVE_SESSIONS.get(session_id) or SESSION_HISTORY.get(session_id)
    if session is None:
        raise ValueError("Sesión no encontrada o runner reiniciado")
    return session


def managed_session_status(params):
    session = _find_session(params.get("session_id"))
    code = session["process"].poll()
    return {
        "session_id": session["session_id"], "profile": session["profile"],
        "state": "running" if code is None else ("completed" if code == 0 else "failed"),
        "return_code": None if code is None else int(code),
        "output_bytes": session.get("output_bytes", 0),
        "output_truncated": bool(session.get("output_truncated")),
        "timed_out": bool(session.get("timed_out")),
        "reader_error": bool(session.get("reader_error")),
        "source_file_executed": False
    }


def managed_session_read(params):
    session = _find_session(params.get("session_id"))
    limit = params.get("max_bytes", MAX_SESSION_READ)
    if type(limit) is not int or not 1 <= limit <= MAX_SESSION_READ:
        raise ValueError("max_bytes debe estar entre 1 y 16384")
    path = session["log_path"]
    if path.is_symlink() or not path.is_file():
        raise ValueError("Registro de sesión no disponible")
    with path.open("rb") as stream:
        stream.seek(0, os.SEEK_END)
        total = stream.tell()
        stream.seek(max(0, total - limit), os.SEEK_SET)
        raw = stream.read(limit)
    return {
        "session_id": session["session_id"],
        "output": raw.decode("utf-8", errors="replace"),
        "bytes_returned": len(raw), "total_output_bytes": total,
        "truncated": total > len(raw) or bool(session.get("output_truncated"))
    }


def managed_session_stop(params):
    session_id = params.get("session_id")
    session = _find_session(session_id)
    _terminate_session(session)
    reap_sessions()
    return {
        "session_id": session_id, "state": "stopped",
        "return_code": session["process"].poll(), "source_file_executed": False
    }



def agent_status_v4():
    reap_sessions()
    active = []
    for sid, session in ACTIVE_SESSIONS.items():
        active.append({
            "session_id": sid,
            "profile": session.get("profile"),
            "state": "running" if session["process"].poll() is None else "finishing",
            "started_at": session.get("started_at"),
            "output_bytes": int(session.get("output_bytes", 0)),
            "output_truncated": bool(session.get("output_truncated"))
        })
    return {
        "agent_version": RUNNER_VERSION,
        "runtime_root": str(ROOT),
        "workspace_ready": WORKSPACE.is_dir(),
        "poll_seconds": POLL_SECONDS,
        "heartbeat_seconds": HEARTBEAT_SECONDS,
        "active_sessions": active,
        "active_session_count": len(active),
        "max_active_sessions": MAX_ACTIVE_SESSIONS,
        "managed_profiles": sorted(MANAGED_TOOL_PROFILES),
        "task_handlers": sorted(TASK_TYPES),
        "arbitrary_shell_enabled": False,
        "task_code_execution_enabled": False,
        "network_policy": "bounded HTTP(S) GET only; private allowlist; public-IP pinning",
        "session_persistence_across_runner_restart": False
    }


def handle(task):
    kind = task.get("type")
    params = task.get("params", {})
    if not isinstance(params, dict):
        raise ValueError("params debe ser un objeto JSON")
    if kind == "agent_status_v4":
        return agent_status_v4()
    if kind == "managed_tool_start_v3":
        return managed_tool_start(params)
    if kind == "managed_session_status_v3":
        return managed_session_status(params)
    if kind == "managed_session_read_v3":
        return managed_session_read(params)
    if kind == "managed_session_stop_v3":
        return managed_session_stop(params)
    if kind == "environment_inventory_v3":
        return environment_inventory(params)
    if kind == "tool_catalog_v3":
        return tool_catalog(params)
    if kind == "capability_check_v3":
        return capability_check(params)
    if kind == "evidence_triage_v3":
        return evidence_triage(params)
    if kind == "analysis_plan_v3":
        return analysis_plan(params)
    if kind == "selftest_v3":
        png_fixture = (b"\x89PNG\r\n\x1a\n"
                       + (13).to_bytes(4, "big") + b"IHDR"
                       + (1).to_bytes(4, "big") + (1).to_bytes(4, "big")
                       + b"\x08\x02\x00\x00\x00" + b"\x00" * 4
                       + (0).to_bytes(4, "big") + b"IEND" + b"\x00" * 4
                       + b"TH{png_trailing_test}")
        png_image_test = image_forensics_data(png_fixture, "fixture.png")
        jpeg_fixture = b"\xff\xd8\xff\xd9TH{jpeg_trailing_test}"
        jpeg_image_test = image_forensics_data(jpeg_fixture, "fixture.jpg")
        image_tests = {
            "png_text_after_iend_detected": (
                png_image_test["format"] == "PNG"
                and png_image_test["iend_present"]
                and png_image_test["trailing_strings"] == ["TH{png_trailing_test}"]
            ),
            "jpeg_text_after_eoi_detected": (
                jpeg_image_test["format"] == "JPEG"
                and jpeg_image_test["eoi_present"]
                and jpeg_image_test["trailing_strings"] == ["TH{jpeg_trailing_test}"]
            ),
            "no_image_decode_or_execution": (
                png_image_test["decoded_or_executed"] is False
                and jpeg_image_test["decoded_or_executed"] is False
            )
        }
        pdf_fixture = (b"%PDF-1.7\\n1 0 obj << /Type /Page /OpenAction "
                       b"/JavaScript /JS /EmbeddedFile >> endobj\\n%%EOF\\n")
        pdf_report = document_inspect_data(pdf_fixture, "selftest.pdf")
        ole_fixture = bytearray(512)
        ole_fixture[:8] = bytes.fromhex("d0cf11e0a1b11ae1")
        ole_fixture[28:30] = (0xFFFE).to_bytes(2, "little")
        ole_fixture[30:32] = (9).to_bytes(2, "little")
        ole_fixture[32:34] = (6).to_bytes(2, "little")
        ole_report = document_inspect_data(bytes(ole_fixture), "selftest.ole")
        document_tests = {
            "pdf_header_and_indicators": (
                pdf_report["header_valid"]
                and pdf_report["indicators"]["page_objects"] == 1
                and pdf_report["indicators"]["open_action_markers"] == 1
                and pdf_report["indicators"]["javascript_markers"] == 1
                and pdf_report["indicators"]["embedded_file_markers"] == 1
                and pdf_report["eof_marker_present"]
            ),
            "ole_header_and_sector_layout": (
                ole_report["header_valid"]
                and ole_report["sector_size"] == 512
                and ole_report["mini_sector_size"] == 64
            )
        }
        zip_buffer = io.BytesIO()
        with zipfile.ZipFile(zip_buffer, "w", compression=zipfile.ZIP_DEFLATED) as fixture_zip:
            fixture_zip.writestr("../escape.txt", "x")
            fixture_zip.writestr("word/vbaProject.bin", b"VBA")
            fixture_zip.writestr("nested/sample.zip", b"PK\\x03\\x04")
            fixture_zip.writestr("word/_rels/document.xml.rels",
                                 '<Relationships><Relationship TargetMode="External" Target="https://example.invalid"/></Relationships>')
        apk_buffer = io.BytesIO()
        with zipfile.ZipFile(apk_buffer, "w", compression=zipfile.ZIP_DEFLATED) as fixture_apk:
            fixture_apk.writestr("AndroidManifest.xml",
                                 '<manifest><uses-permission android:name="android.permission.INTERNET"/>'
                                 '<application><activity android:name=".MainActivity"/></application></manifest>')
            fixture_apk.writestr("classes.dex", b"dex\n035\x00")
            fixture_apk.writestr("lib/arm64-v8a/libsample.so", b"\x7fELF")
            fixture_apk.writestr("META-INF/CERT.RSA", b"test")
        apk_report = apk_inspect_data(apk_buffer.getvalue(), "selftest.apk")
        apk_tests = {
            "manifest_and_plain_xml_permission_detected": (
                apk_report["manifest_present"]
                and apk_report["manifest_format"] == "plain_xml"
                and apk_report["manifest_permissions_count_plain_xml_only"] == 1
            ),
            "dex_and_native_abi_detected": (
                apk_report["dex_file_count"] == 1
                and apk_report["native_library_count"] == 1
                and apk_report["native_abis"] == ["arm64-v8a"]
            ),
            "v1_signature_file_detected": apk_report["v1_signature_file_count"] == 1,
            "no_extraction_or_execution": (
                apk_report["extracted"] is False
                and apk_report["code_executed"] is False
            )
        }
        archive_report = archive_inspect_data(zip_buffer.getvalue(), "selftest.docx")
        archive_tests = {
            "zip_path_traversal_detected": archive_report["unsafe_path_entries"] == 1,
            "office_macro_indicator_detected": archive_report["macro_indicators"] == 1,
            "nested_archive_detected": archive_report["nested_archive_entries"] == 1,
            "external_relationship_detected": archive_report["external_relationship_targets"] == 1,
            "no_extraction_or_recursion": (
                archive_report["extracted"] is False
                and archive_report["nested_archives_opened"] is False
            )
        }
        cyber_tests = cyber_static.selftest()
        return {"message": "CTF_BRIDGE_V3_SELFTEST_OK",
                "cyber_static_tests": cyber_tests,
                "cyber_static_tests_passed": all(cyber_tests.values()),
                "workspace_ready": WORKSPACE.is_dir(),
                "handlers": sorted(TASK_TYPES),
                "image_forensics_tests": image_tests,
                "image_forensics_tests_passed": all(image_tests.values()),
                "document_parser_tests": document_tests,
                "document_parser_tests_passed": all(document_tests.values()),
                "archive_security_tests": archive_tests,
                "archive_security_tests_passed": all(archive_tests.values()),
                "apk_static_tests": apk_tests,
                "apk_static_tests_passed": all(apk_tests.values()),
                "test_fixtures_in_memory_only": True}
    if kind == "repo_asset_stage_v3":
        return stage_approved_repo_asset()
    if kind == "file_info_v3":
        return file_info(params)
    if kind == "image_forensics_v3":
        return image_forensics(params)
    if kind == "cyber_static_inspect_v3":
        path, size = safe_file(params)
        return cyber_static.inspect(read_bounded(path, size), path.name)
    if kind == "binary_strings_inspect_v3":
        path, size = safe_file(params)
        data = read_bounded(path, size)
        strings = [item.decode("ascii") for item in re.findall(rb"[\x20-\x7e]{4,}", data)]
        candidates = [item[:240] for item in strings if re.search(r"(?i)(?:TH|FLAG|TROPICALHUNTERS)\{[^}\r\n]{1,200}\}", item)]
        indicators = [item[:240] for item in strings if re.search(r"(?i)flag|tropical|hunter|password|secret|key|bigbang|phrase|destination|destino", item)]
        return {"sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data),
                "ascii_strings_count": len(strings), "flag_candidates": candidates[:40],
                "indicator_strings": indicators[:80], "file_executed": False}
    if kind == "archive_inspect_v3":
        return archive_inspect(params)
    if kind == "apk_inspect_v3":
        return apk_inspect(params)
    if kind == "text_inspect_v3":
        return text_inspect(params)
    if kind == "document_inspect_v3":
        return document_inspect(params)
    if kind == "download_file_v3":
        return download_file(params)
    if kind == "http_inspect_v3":
        return inspect_http(params)
    if kind == "http_discover_v3":
        return http_discover(params)
    if kind == "html_extract_v3":
        return html_extract(params)
    raise ValueError("Tipo de tarea no soportado")


def _atomic_private_write(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError("Destino de publicación no puede ser enlace simbólico")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        try:
            path.unlink()
        except OSError:
            pass
        raise


def push_pending_private():
    fetch = git_retry(True, "fetch", "origin", "main")
    if fetch.returncode:
        raise RuntimeError("Fetch antes de publicar falló: " + fetch.stderr[-180:])
    behind, ahead = git_divergence(True)
    if behind and ahead:
        raise RuntimeError(
            "Publicación detenida para preservar historial: privado divergente "
            + "(behind=" + str(behind) + ", ahead=" + str(ahead) + ")"
        )
    if behind:
        pull = git_retry(True, "pull", "--ff-only", "origin", "main")
        if pull.returncode:
            raise RuntimeError("Fast-forward antes de publicar falló: " + pull.stderr[-180:])
    if ahead:
        push = git_retry(True, "push", "origin", "HEAD:main")
        if push.returncode:
            raise RuntimeError("Push privado falló: " + push.stderr[-180:])
    return True


def publish_result_file(out, rel, payload, commit_message):
    if out.exists():
        existing = out.read_text(encoding="utf-8")
        if existing != payload:
            raise RuntimeError("Ya existe un resultado distinto con el mismo identificador")
    else:
        _atomic_private_write(out, payload)
    add = git_private("add", rel)
    if add.returncode:
        raise RuntimeError("Git add falló: " + add.stderr[-180:])
    staged = git_private("diff", "--cached", "--quiet", "--", rel)
    if staged.returncode == 1:
        commit = git_private("commit", "-m", commit_message, "--", rel)
        if commit.returncode:
            raise RuntimeError("Git commit falló: " + commit.stderr[-180:])
    elif staged.returncode != 0:
        raise RuntimeError("No se pudo verificar el índice Git para el archivo publicado")
    push_pending_private()
    return True


def publish(result):
    tid = result["task_id"]
    out_dir = PRIVATE_REPO / "chatgpt-bridge" / "results"
    out = out_dir / (tid + ".json")
    payload = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if len(payload.encode("utf-8")) > MAX_RESULT_BYTES:
        raise ValueError("Resultado supera el límite de publicación")
    return publish_result_file(
        out, "chatgpt-bridge/results/" + out.name, payload,
        "CTF Bridge V4 private result " + tid
    )


def publish_status_file(out, rel, payload, commit_message):
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.is_symlink():
        raise ValueError("El estado no puede ser enlace simbólico")
    tmp = out.with_name("." + out.name + ".tmp")
    if tmp.exists() or tmp.is_symlink():
        raise ValueError("Existe un temporal de estado previo; no se sobrescribe")
    _atomic_private_write(tmp, payload)
    os.replace(str(tmp), str(out))
    add = git_private("add", rel)
    if add.returncode:
        raise RuntimeError("Git add de estado falló: " + add.stderr[-180:])
    staged = git_private("diff", "--cached", "--quiet", "--", rel)
    if staged.returncode == 1:
        commit = git_private("commit", "-m", commit_message, "--", rel)
        if commit.returncode:
            raise RuntimeError("Git commit de estado falló: " + commit.stderr[-180:])
    elif staged.returncode != 0:
        raise RuntimeError("No se pudo verificar el índice Git del estado")
    push_pending_private()
    return True


def publish_heartbeat(sync_public, sync_private):
    global LAST_HEARTBEAT
    current = time.monotonic()
    if current - LAST_HEARTBEAT < HEARTBEAT_SECONDS:
        return False
    status = {
        "schema_version": 1, "runner_version": RUNNER_VERSION,
        "state": "online", "updated_at": now(),
        "poll_seconds": POLL_SECONDS,
        "public_sync": sync_public, "private_sync": sync_private,
        "workspace_ready": WORKSPACE.is_dir(),
        "handlers_count": len(TASK_TYPES)
    }
    payload = json.dumps(status, indent=2, ensure_ascii=False) + "\n"
    out = PRIVATE_REPO / "chatgpt-bridge" / "status" / "runner.json"
    publish_status_file(
        out, "chatgpt-bridge/status/runner.json", payload,
        "CTF Bridge V4 runner heartbeat"
    )
    LAST_HEARTBEAT = current
    return True


def validate_task(task, task_file):
    # Inbox files are untrusted public-repository data, never executable code.
    allowed_top = {"schema_version", "task_id", "type", "challenge", "params"}
    if set(task) - allowed_top:
        raise ValueError("Campos superiores no permitidos")
    if task.get("schema_version") != 1 or type(task.get("schema_version")) is not int:
        raise ValueError("schema_version debe ser el entero 1")
    tid = task.get("task_id")
    if not isinstance(tid, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", tid):
        raise ValueError("task_id inválido")
    if task_file.stem != tid:
        raise ValueError("task_id no coincide con el nombre del archivo")
    kind = task.get("type")
    if kind not in TASK_TYPES:
        raise ValueError("Tipo de tarea no soportado")
    challenge = task.get("challenge", "")
    if not isinstance(challenge, str) or len(challenge) > 80:
        raise ValueError("challenge inválido")
    params = task.get("params", {})
    if not isinstance(params, dict):
        raise ValueError("params debe ser un objeto JSON")

    schemas = {
        "selftest_v3": set(),
        "agent_status_v4": set(),
        "managed_tool_start_v3": {"profile", "path"},
        "managed_session_status_v3": {"session_id"},
        "managed_session_read_v3": {"session_id", "max_bytes"},
        "managed_session_stop_v3": {"session_id"},
        "download_file_v3": {"url", "max_bytes", "timeout_seconds"},
        "repo_asset_stage_v3": set(),
        "environment_inventory_v3": set(),
        "tool_catalog_v3": set(),
        "capability_check_v3": {"profile"},
        "evidence_triage_v3": {"path"},
        "analysis_plan_v3": {"path"},
        "file_info_v3": {"path"},
        "image_forensics_v3": {"path"},
        "cyber_static_inspect_v3": {"path"},
        "archive_inspect_v3": {"path"},
        "apk_inspect_v3": {"path"},
        "text_inspect_v3": {"path"},
        "document_inspect_v3": {"path"},
        "http_inspect_v3": {"url", "max_bytes", "timeout_seconds", "include_body"},
        "http_discover_v3": {"url", "timeout_seconds"},
        "html_extract_v3": {"url", "max_bytes", "timeout_seconds"},
        "binary_strings_inspect_v3": {"path"}
    }
    if set(params) - schemas[kind]:
        raise ValueError("Parámetros no permitidos para este handler")
    if kind == "managed_tool_start_v3":
        if not isinstance(params.get("profile"), str) or params["profile"] not in MANAGED_TOOL_PROFILES:
            raise ValueError("profile de herramienta no reconocido")
        value = params.get("path")
        if not isinstance(value, str) or not value or len(value) > 240:
            raise ValueError("path debe ser una ruta relativa de hasta 240 caracteres")
    if kind in {"managed_session_status_v3", "managed_session_read_v3", "managed_session_stop_v3"}:
        value = params.get("session_id")
        if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{24}", value):
            raise ValueError("session_id inválido")
    if kind == "managed_session_read_v3" and "max_bytes" in params:
        if type(params["max_bytes"]) is not int or not 1 <= params["max_bytes"] <= MAX_SESSION_READ:
            raise ValueError("max_bytes debe estar entre 1 y 16384")
    if kind in {"file_info_v3", "image_forensics_v3", "cyber_static_inspect_v3", "archive_inspect_v3", "apk_inspect_v3", "text_inspect_v3", "document_inspect_v3", "binary_strings_inspect_v3"}:
        value = params.get("path")
        if not isinstance(value, str) or not value or len(value) > 240:
            raise ValueError("path debe ser una ruta relativa de hasta 240 caracteres")
    if kind == "capability_check_v3":
        if not isinstance(params.get("profile"), str) or params["profile"] not in CAPABILITY_PROFILES:
            raise ValueError("profile no reconocido")
    if kind in {"evidence_triage_v3", "analysis_plan_v3"}:
        value = params.get("path")
        if not isinstance(value, str) or not value or len(value) > 240:
            raise ValueError("path debe ser una ruta relativa de hasta 240 caracteres")
    if kind == "download_file_v3":
        if not isinstance(params.get("url"), str) or len(params["url"]) > 2048:
            raise ValueError("url inválida")
        if "max_bytes" in params and (type(params["max_bytes"]) is not int or not 1024 <= params["max_bytes"] <= MAX_FILE_BYTES):
            raise ValueError("max_bytes debe ser un entero entre 1024 y 33554432")
        if "timeout_seconds" in params and (type(params["timeout_seconds"]) is not int or not 3 <= params["timeout_seconds"] <= 30):
            raise ValueError("timeout_seconds debe ser un entero entre 3 y 30")
    if kind in {"http_inspect_v3", "http_discover_v3", "html_extract_v3"}:
        if not isinstance(params.get("url"), str) or len(params["url"]) > 2048:
            raise ValueError("url inválida")
        if "max_bytes" in params and (type(params["max_bytes"]) is not int or not 1024 <= params["max_bytes"] <= 16384):
            raise ValueError("max_bytes debe ser un entero entre 1024 y 16384")
        if "timeout_seconds" in params and (type(params["timeout_seconds"]) is not int or not 3 <= params["timeout_seconds"] <= 15):
            raise ValueError("timeout_seconds debe ser un entero entre 3 y 15")
        if kind == "http_inspect_v3" and "include_body" in params and type(params["include_body"]) is not bool:
            raise ValueError("include_body debe ser booleano")
    return tid, kind, params

REPORTED_TASK_ERRORS = set()


def quarantine_invalid_task(task_file, error):
    try:
        if task_file.is_symlink() or not task_file.is_file():
            return False
        raw = task_file.read_bytes()
        if len(raw) > 64 * 1024:
            raw = raw[:64 * 1024]
        digest = hashlib.sha256(raw).hexdigest()
        record = {
            "schema_version": 1, "record_type": "invalid_task",
            "file_name": task_file.name[:120], "sha256": digest,
            "observed_bytes": task_file.stat().st_size,
            "error": str(error)[:200], "observed_at": now(),
            "task_content_stored": False, "task_executed": False
        }
        record_id = hashlib.sha256((task_file.name + digest).encode("utf-8")).hexdigest()[:24]
        out = PRIVATE_REPO / "chatgpt-bridge" / "quarantine" / (record_id + ".json")
        payload = json.dumps(record, indent=2, ensure_ascii=False) + "\n"
        return publish_result_file(
            out, "chatgpt-bridge/quarantine/" + out.name, payload,
            "CTF Bridge V3 quarantine invalid task " + record_id
        )
    except Exception as quarantine_error:
        print("V3 cuarentena pendiente:", str(quarantine_error)[:160], flush=True)
        return False


def process_tasks():
    inbox = PRIVATE_REPO / "chatgpt-bridge" / "inbox"
    if not inbox.is_dir():
        return
    for task_file in sorted(inbox.glob("*.json")):
        try:
            if task_file.is_symlink() or not task_file.is_file():
                raise ValueError("El archivo de tarea debe ser regular y no ser enlace")
            task_size = task_file.stat().st_size
            if task_size > 64 * 1024:
                raise ValueError("Tarea supera el límite de 64 KiB")
            raw_task = task_file.read_text(encoding="utf-8")
            task = json.loads(raw_task)
            if not isinstance(task, dict):
                raise ValueError("La tarea debe ser un objeto JSON")
            tid, kind, params = validate_task(task, task_file)
            result_path = PRIVATE_REPO / "chatgpt-bridge" / "results" / (tid + ".json")
            if result_path.exists():
                continue
            started = now()
            attempts = 0
            while True:
                attempts += 1
                try:
                    evidence = handle(task)
                    status = "ok"
                    error = None
                    break
                except Exception as exc:
                    message = str(exc).lower()
                    transient = isinstance(exc, (RuntimeError, OSError, TimeoutError)) and any(
                        marker in message for marker in (
                            "timeout", "timed out", "temporarily unavailable",
                            "temporary failure", "connection reset", "connection refused",
                            "could not resolve", "network is unreachable", "try again", "http temporal"
                        )
                    )
                    if transient and attempts < 3:
                        time.sleep(2 * attempts)
                        continue
                    evidence = {}
                    status = "rejected" if isinstance(exc, (ValueError, KeyError, TypeError)) else "error"
                    error = str(exc)[:240]
                    break
            result = {
                "schema_version": 1, "task_id": tid, "type": kind,
                "runner_version": RUNNER_VERSION, "status": status,
                "attempts": attempts,
                "started_at": started, "completed_at": now(),
                "evidence": evidence, "error": error
            }
            if publish(result):
                print("V4 RESULTADO:", tid, status, flush=True)
                # Continue through the complete sorted snapshot of the inbox.
                # Each task remains isolated, validated, and serialized; a result
                # already present is skipped. New tasks arriving mid-cycle are
                # picked up on the next poll, preventing unbounded directory churn.
                continue
        except Exception as exc:
            if isinstance(exc, (ValueError, UnicodeDecodeError)):
                quarantine_invalid_task(task_file, exc)
            notice = (task_file.name, str(exc)[:180])
            if notice not in REPORTED_TASK_ERRORS:
                REPORTED_TASK_ERRORS.add(notice)
                print("V4 tarea pendiente:", task_file.name, notice[1], flush=True)


def main():
    signal.signal(signal.SIGTERM, lambda signum, frame: (stop_all_sessions(), sys.exit(128 + signum)))
    signal.signal(signal.SIGINT, lambda signum, frame: (stop_all_sessions(), sys.exit(128 + signum)))
    print("CTF BRIDGE V4 — agente administrado y aislado", flush=True)
    print("Agent runtime:", RUNNER_VERSION, flush=True)
    print("Workspace:", WORKSPACE, flush=True)
    print("HTTP/HTTPS GET: allowlist privada administrable; puertos TCP válidos; DNS/IP fijada; redirecciones bloqueadas", flush=True)
    print("Handlers:", ", ".join(sorted(TASK_TYPES)), flush=True)
    setup()
    while True:
        try:
            public_state = sync_repository(False)
            self_update_if_needed(public_state)
            private_state = sync_repository(True, allow_push=True)
            reap_sessions()
            process_tasks()
            try:
                publish_heartbeat(public_state, private_state)
            except Exception as heartbeat_error:
                print("V4 heartbeat pendiente:", str(heartbeat_error)[:180], flush=True)
        except Exception as exc:
            print("V4 recuperación:", str(exc)[:220], flush=True)
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
