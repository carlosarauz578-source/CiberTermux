#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
PID_FILE="$HOME/.local/share/ctf-bridge-v5.2/worker.pid"
DB_FILE="$HOME/.local/share/ctf-bridge-v5.2/state.sqlite3"
[[ -f "$PID_FILE" ]] || { echo "V5.2 is not running (no PID file)."; exit 0; }
pid="$(cat "$PID_FILE" 2>/dev/null || true)"
if [[ ! "$pid" =~ ^[0-9]+$ ]] || ! kill -0 "$pid" 2>/dev/null; then
  rm -f "$PID_FILE"; echo "Stale V5.2 PID file removed."; exit 0
fi
cmdline="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)"
if [[ "$cmdline" != *"ctf_bridge_v5.worker"* || "$cmdline" != *"$DB_FILE"* ]]; then
  echo "PID does not match the V5.2 worker; refusing to stop it."
  exit 1
fi
kill "$pid"
rm -f "$PID_FILE"
echo "V5.2 stopped. V5.1 was not touched."
