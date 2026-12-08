#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
BASE="https://raw.githubusercontent.com/carlosarauz578-source/CiberTermux/ctf-bridge-v5.1/chatgpt-bridge/v5.2"
BIN="$HOME/.local/bin"
DATA="$HOME/.local/share/ctf-bridge-v5.2"
TERMUX_DIR="$HOME/.termux"
ENV_FILE="$HOME/.config/ctf-bridge-v5.1/worker.env"
PACKAGE="$HOME/CiberTermux-V5.1/chatgpt-bridge/v5/ctf_bridge_v5/worker.py"

[[ -f "$ENV_FILE" ]] || { echo "Existing V5.1 config missing; aborting without changes."; exit 1; }
[[ -f "$PACKAGE" ]] || { echo "Existing V5.1 package missing; aborting without changes."; exit 1; }
command -v python >/dev/null || { echo "Python missing; aborting without installing or changing V5.1."; exit 1; }
command -v curl >/dev/null || { echo "curl missing; install it separately, then retry."; exit 1; }
mkdir -p "$BIN" "$DATA" "$HOME/ctf-bridge-v5.2/workspace" "$TERMUX_DIR"
chmod 700 "$DATA" "$HOME/ctf-bridge-v5.2/workspace"
fetch() { curl -fsSL "$BASE/$1" -o "$2"; }
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fetch start-v52.sh "$tmp/start"
fetch stop-v52.sh "$tmp/stop"
fetch status-v52.sh "$tmp/status"
fetch url-intake.py "$tmp/url-intake.py"
fetch secure-intake.py "$tmp/secure-intake.py"
fetch termux-url-opener "$tmp/termux-url-opener"
install -m 700 "$tmp/start" "$BIN/ctf-bridge-v5.2-start"
install -m 700 "$tmp/stop" "$BIN/ctf-bridge-v5.2-stop"
install -m 700 "$tmp/status" "$BIN/ctf-bridge-v5.2-status"
install -m 700 "$tmp/url-intake.py" "$BIN/ctf-bridge-v5.2-url-intake.py"
install -m 700 "$tmp/secure-intake.py" "$BIN/ctf-bridge-v5.2-secure-intake.py"
if [[ ! -e "$TERMUX_DIR/termux-url-opener" ]]; then
  install -m 700 "$tmp/termux-url-opener" "$TERMUX_DIR/termux-url-opener"
  echo "Android URL share receiver installed."
else
  echo "Existing termux-url-opener preserved; URL share receiver not overwritten."
fi
"$BIN/ctf-bridge-v5.2-start"
echo "V5.2 optional sidecar installation complete. V5.1 files, database, and worker were not modified."
