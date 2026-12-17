#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
PID_FILE="$HOME/.local/share/ctf-bridge-v5.2/worker.pid"
DB_FILE="$HOME/.local/share/ctf-bridge-v5.2/state.sqlite3"
if [[ ! -f "$PID_FILE" ]]; then echo "V5.2: stopped"; exit 0; fi
pid="$(cat "$PID_FILE" 2>/dev/null || true)"
if [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
  cmdline="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)"
  if [[ "$cmdline" == *"ctf_bridge_v5.worker"* && "$cmdline" == *"$DB_FILE"* ]]; then
    echo "V5.2: running (pid $pid)"
    exit 0
  fi
fi
echo "V5.2: stopped (stale PID file)"
exit 1
