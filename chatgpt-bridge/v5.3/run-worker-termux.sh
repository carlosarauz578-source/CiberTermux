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
  # Reuse the already-configured V5.1 credential as a fallback.
  # V5.1 and V5.3 target the same private repository; do not duplicate secrets.
  LEGACY_CONFIG="$HOME/.config/ctf-bridge-v5.1/worker.env"
  if [[ -f "$LEGACY_CONFIG" && -O "$LEGACY_CONFIG" ]]; then
    LEGACY_MODE="$(stat -c '%a' "$LEGACY_CONFIG" 2>/dev/null || true)"
    if [[ "$LEGACY_MODE" == "600" || "$LEGACY_MODE" == "400" ]]; then
      # shellcheck disable=SC1090
      source "$LEGACY_CONFIG"
      if [[ -n "${CTF_BRIDGE_GITHUB_TOKEN:-}" ]]; then
        echo "Using existing V5.1 GitHub credential (no new token required)."
      fi
    else
      echo "WARNING: Ignoring V5.1 credential file with unsafe permissions: $LEGACY_MODE" >&2
    fi
  fi
fi
if [[ -z "${CTF_BRIDGE_GITHUB_TOKEN:-}" ]]; then
  echo "ERROR: CTF_BRIDGE_GITHUB_TOKEN is not configured." >&2
  echo "Configure V5.1 or V5.3 credentials locally; never paste tokens into chat." >&2
  exit 2
fi
export CTF_BRIDGE_ALLOW_SHELL="${CTF_BRIDGE_ALLOW_SHELL:-0}"
exec "$PYTHON" "$HERE/v53_worker.py" "$@"
