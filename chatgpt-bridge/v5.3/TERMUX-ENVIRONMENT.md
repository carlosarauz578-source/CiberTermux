# Termux environment prerequisites

Use `setup-termux.sh` from the normal Termux app user. It refreshes package
indexes and installs only the named packages; it does **not** run a full
`pkg upgrade`, overwrite the Android share receiver, change V5.1/V5.2, or
install/activate a V5.3 worker.

Runtime and analysis tools:
- Python, Git, curl, OpenSSL and CA certificates
- `file`, ClamAV (`clamscan`, `freshclam`), coreutils
- Wireshark CLI (`tshark`, `capinfos`), tcpdump, Nmap and whois
- jq, unzip and Termux tools

The script creates `~/.venvs/ctf-bridge-v5.3` and installs pytest there for
isolated testing. The V5.3 Python modules currently use the standard library
at runtime; pytest is a development/test dependency, not a worker runtime
dependency. Do not install requests, cryptography, PyYAML or other libraries
unless a later reviewed component actually requires them.

## Device validation (2026-12-08)

On Android 12 / aarch64 / Python 3.13.13, the V5.3 test suite was run inside
Termux using the dedicated virtual environment: **13 passed in 1.97s**.
The validation checkout is isolated from the active V5.1/V5.2 workspaces.

This confirms the current unit-test modules run on this Termux/Python version.
It does not validate the future worker integration, live GitHub artifact
publishing, DNS-pinning behavior under real network conditions, or Android
share-intent handoff. Those remain separate integration gates.
