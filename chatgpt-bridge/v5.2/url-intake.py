#!/data/data/com.termux/files/usr/bin/python
"""Local Android share-sheet intake for signed Tropical Hunters challenge files."""
from __future__ import annotations
import subprocess
import sys
from urllib.parse import urlsplit, parse_qs

def main() -> int:
    if len(sys.argv) != 2:
        print("No URL received.")
        return 2
    raw = sys.argv[1]
    if len(raw) > 8192:
        print("Rejected: URL too long.")
        return 2
    try:
        u = urlsplit(raw)
        q = parse_qs(u.query, keep_blank_values=False)
        valid = (
            u.scheme == "https"
            and u.hostname == "ctf.tropicalhunters.com"
            and u.username is None and u.password is None
            and u.port in (None, 443)
            and u.path.startswith("/files/")
            and ".." not in u.path.split("/")
            and bool(q.get("token"))
        )
    except ValueError:
        valid = False
    if not valid:
        print("Rejected: only signed HTTPS CTF file links from the approved host are accepted.")
        return 2
    # Never print, persist, or log the signed URL. It is passed only to the local
    # Android DownloadManager integration; its bearer token is not sent to GitHub.
    try:
        result = subprocess.run(
            ["termux-download", "-t", "CTF evidence", "-d", "Shared from ChatGPT", raw],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=30, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        print("Download request could not be started. V5.1 remains available.")
        return 1
    if result.returncode == 0:
        print("Download request submitted locally. The existing watcher will inspect supported PCAP/PCAPNG files.")
        return 0
    print("Android DownloadManager did not accept the request. The URL was not saved to GitHub or logs.")
    return result.returncode or 1

if __name__ == "__main__":
    raise SystemExit(main())
