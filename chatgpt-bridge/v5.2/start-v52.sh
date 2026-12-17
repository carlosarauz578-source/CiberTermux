#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
HOME_DIR="$HOME"
ENV_FILE="$HOME_DIR/.config/ctf-bridge-v5.1/worker.env"
PACKAGE_ROOT="$HOME_DIR/CiberTermux-V5.1/chatgpt-bridge/v5"
DB_DIR="$HOME_DIR/.local/share/ctf-bridge-v5.2"
DB_FILE="$DB_DIR/state.sqlite3"
WORKSPACE="$HOME_DIR/ctf-bridge-v5.2/workspace"
LOG_FILE="$DB_DIR/worker.log"
PID_FILE="$DB_DIR/worker.pid"

[[ -f "$ENV_FILE" ]] || { echo "V5.1 private config not found; V5.2 not started."; exit 1; }
[[ -f "$PACKAGE_ROOT/ctf_bridge_v5/worker.py" ]] || { echo "Installed V5.1 worker package not found; V5.2 not started."; exit 1; }
mkdir -p "$DB_DIR" "$WORKSPACE"
chmod 700 "$DB_DIR" "$WORKSPACE"
set -a
# shellcheck disable=SC1090
. "$ENV_FILE"
set +a
: "${CTF_BRIDGE_GITHUB_REPO:?Missing repository in existing private config}"
: "${CTF_BRIDGE_GITHUB_TOKEN:?Missing token in existing private config}"
export CTF_BRIDGE_GITHUB_INBOX="chatgpt-bridge/v5.2/inbox"
export CTF_BRIDGE_GITHUB_RESULTS="chatgpt-bridge/v5.2/results"
export PYTHONPATH="$PACKAGE_ROOT${PYTHONPATH:+:$PYTHONPATH}"

if [[ -f "$PID_FILE" ]]; then
  old_pid="$(cat "$PID_FILE" 2>/dev/null || true)"
  if [[ "$old_pid" =~ ^[0-9]+$ ]] && kill -0 "$old_pid" 2>/dev/null; then
    cmdline="$(tr '\0' ' ' < "/proc/$old_pid/cmdline" 2>/dev/null || true)"
    if [[ "$cmdline" == *"ctf_bridge_v5.worker"* && "$cmdline" == *"$DB_FILE"* ]]; then
      echo "V5.2 already running (pid $old_pid)."
      exit 0
    fi
  fi
fi

nohup python -u -m ctf_bridge_v5.worker --github --github-poll-seconds 15 \
  --db "$DB_FILE" --workspace "$WORKSPACE" \
  >>"$LOG_FILE" 2>&1 </dev/null &
new_pid=$!
printf '%s\n' "$new_pid" > "$PID_FILE"
chmod 600 "$PID_FILE" "$LOG_FILE" 2>/dev/null || true
sleep 2
if kill -0 "$new_pid" 2>/dev/null; then
  echo "V5.2 started independently (pid $new_pid)."
else
  rm -f "$PID_FILE"
  echo "V5.2 failed to start; inspect the V5.2 log. V5.1 was not changed."
  exit 1
fi
