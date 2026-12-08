#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${CTF_BRIDGE_PYTHON:-$HOME/.venvs/ctf-bridge-v5.3/bin/python}"
if [[ ! -x "$PYTHON" ]]; then
  echo "ERROR: Python environment not found: $PYTHON" >&2
  echo "Create it with: python -m venv ~/.venvs/ctf-bridge-v5.3" >&2
  exit 2
fi
if [[ -z "${CTF_BRIDGE_GITHUB_TOKEN:-}" ]]; then
  CONFIG_FILE="$HOME/.config/ctf-bridge-v5.3/github.env"
  if [[ -f "$CONFIG_FILE" && -O "$CONFIG_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$CONFIG_FILE"
  fi
fi
if [[ -z "${CTF_BRIDGE_GITHUB_TOKEN:-}" ]]; then
  echo "ERROR: CTF_BRIDGE_GITHUB_TOKEN is not configured." >&2
  echo "Use a dedicated fine-grained token for the private CiberTermux-Private repository." >&2
  exit 2
fi
export CTF_BRIDGE_ALLOW_SHELL="${CTF_BRIDGE_ALLOW_SHELL:-0}"
exec "$PYTHON" "$HERE/v53_worker.py" "$@"
