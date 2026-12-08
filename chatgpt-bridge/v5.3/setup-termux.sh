#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail

if [ -z "${PREFIX:-}" ] || [ ! -x "$PREFIX/bin/pkg" ]; then
  echo "ERROR: this installer is intended for Termux on Android." >&2
  exit 2
fi
if [ "$(id -u)" -eq 0 ]; then
  echo "ERROR: run inside the normal Termux app user, not as root." >&2
  exit 2
fi

AVAILABLE_KB="$(df -Pk "$HOME" | awk 'NR==2 {print $4}')"
if [ -z "$AVAILABLE_KB" ] || [ "$AVAILABLE_KB" -lt 500000 ]; then
  echo "ERROR: at least 500 MiB free space is required." >&2
  exit 3
fi

echo "[1/4] Refreshing package indexes (no full upgrade)..."
pkg update -y

echo "[2/4] Installing V5.3 runtime and CTF support tools..."
pkg install -y \
  bash python git curl openssl ca-certificates file clamav \
  coreutils termux-tools jq unzip tshark nmap tcpdump whois

echo "[3/4] Preparing isolated V5.3 test environment..."
VENV="$HOME/.venvs/ctf-bridge-v5.3"
mkdir -p "$HOME/.venvs"
if [ ! -x "$VENV/bin/python" ]; then
  python -m venv "$VENV"
fi
"$VENV/bin/python" -m pip install --upgrade pip
"$VENV/bin/python" -m pip install --upgrade pytest

echo "[4/4] Verifying required commands..."
missing=0
for tool in python git curl openssl file clamscan freshclam sha256sum base64 timeout setsid jq unzip tshark capinfos nmap tcpdump whois; do
  if command -v "$tool" >/dev/null 2>&1; then
    printf 'OK      %s\n' "$tool"
  else
    printf 'MISSING %s\n' "$tool"
    missing=1
  fi
done
"$VENV/bin/python" -m pytest --version
python --version
df -h "$HOME"

if [ "$missing" -ne 0 ]; then
  echo "ERROR: one or more required commands are missing." >&2
  exit 4
fi
echo "V5.3 Termux prerequisites are ready. This script does not install or activate a worker."
