#!/data/data/com.termux/files/usr/bin/bash
# Safe V5.1 start/stop/status helper. Does not install, update, or reset anything.
set -euo pipefail
umask 077

ACTION="${1:-start}"
SESSION="ctf-bridge-v51"
CONFIG_DIR="$HOME/.config/ctf-bridge-v5.1"
ENV_FILE="$CONFIG_DIR/worker.env"
DB_FILE="$HOME/.local/share/ctf-bridge-v5.1/state.sqlite3"
WORKSPACE="$HOME/ctf-bridge-v5.1/workspace"
LOG_DIR="$HOME/.local/share/ctf-bridge-v5.1"
LOG_FILE="$LOG_DIR/worker.log"
PRIVATE_REPO="carlosarauz578-source/CiberTermux-Private"

status() {
    if ! tmux has-session -t "$SESSION" 2>/dev/null; then
        echo "CTF Bridge V5.1: DETENIDO"
        return 1
    fi
    local pane
    pane="$(tmux list-panes -t "$SESSION" -F '#{pane_current_command}' 2>/dev/null | head -n 1)"
    case "$pane" in
        python|python3)
            echo "CTF Bridge V5.1: ACTIVO (tmux: $SESSION)"
            echo "Polling GitHub: cada 5 segundos"
            ;;
        *)
            echo "Existe la sesión tmux, pero el worker no parece estar ejecutándose."
            echo "Proceso de la ventana: $pane"
            echo "Último registro:"
            tail -n 20 "$LOG_FILE" 2>/dev/null || true
            return 1
            ;;
    esac
}

case "$ACTION" in
    status)
        command -v tmux >/dev/null 2>&1 || { echo "Falta tmux."; exit 1; }
        status
        exit $?
        ;;
    stop)
        if tmux has-session -t "$SESSION" 2>/dev/null; then
            tmux kill-session -t "$SESSION"
        fi
        if command -v termux-wake-unlock >/dev/null 2>&1; then
            termux-wake-unlock || true
        fi
        echo "CTF Bridge V5.1 detenido."
        exit 0
        ;;
    start) ;;
    *)
        echo "Uso: bash bridge-v51.sh [start|status|stop]"
        exit 2
        ;;
esac

for tool in python tmux; do
    command -v "$tool" >/dev/null 2>&1 || { echo "Falta $tool. No se instaló nada."; exit 1; }
done
[[ -f "$ENV_FILE" ]] || { echo "No existe la configuración V5.1: $ENV_FILE"; exit 1; }

# Load credentials only into this process; never print them or pass them to child commands.
set -a
# shellcheck disable=SC1090
. "$ENV_FILE"
set +a
chmod 600 "$ENV_FILE"
[[ "${CTF_BRIDGE_GITHUB_REPO:-}" == "$PRIVATE_REPO" ]] || {
    echo "El repositorio configurado no coincide con el repositorio privado esperado."
    exit 1
}
[[ -n "${CTF_BRIDGE_GITHUB_TOKEN:-}" ]] || { echo "Falta el token privado de GitHub."; exit 1; }

python - <<'PY'
import json, os, sys, urllib.error, urllib.request
repo = os.environ["CTF_BRIDGE_GITHUB_REPO"]
token = os.environ["CTF_BRIDGE_GITHUB_TOKEN"]
request = urllib.request.Request(
    "https://api.github.com/repos/" + repo,
    headers={
        "Accept": "application/vnd.github+json",
        "Authorization": "Bearer " + token,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ctf-bridge-v5-preflight",
    },
)
try:
    with urllib.request.urlopen(request, timeout=12) as response:
        data = json.loads(response.read(65536).decode("utf-8"))
        if data.get("full_name", "").lower() != repo.lower() or data.get("private") is not True:
            print("ERROR: el repositorio no es el privado esperado.")
            sys.exit(1)
        print("GitHub: autenticación y acceso al repositorio privado OK.")
except urllib.error.HTTPError as exc:
    print(f"ERROR: GitHub respondió HTTP {exc.code}; revisa permisos/token en Termux.")
    sys.exit(1)
except Exception as exc:
    print(f"ERROR: no se pudo verificar GitHub ({type(exc).__name__}).")
    sys.exit(1)
PY

python -c 'import ctf_bridge_v5.worker' >/dev/null 2>&1 || {
    echo "No está instalado el paquete V5.1. No se reinstaló ni modificó nada."
    exit 1
}

mkdir -p "$LOG_DIR" "$WORKSPACE"
chmod 700 "$CONFIG_DIR" "$LOG_DIR" "$WORKSPACE"

if command -v termux-wake-lock >/dev/null 2>&1; then
    termux-wake-lock || true
fi

if tmux has-session -t "$SESSION" 2>/dev/null; then
    status
    exit $?
fi

if [[ -f "$LOG_FILE" && $(wc -c < "$LOG_FILE") -gt 2097152 ]]; then
    mv "$LOG_FILE" "$LOG_FILE.previous"
fi

worker_cmd="set -a; . '$ENV_FILE'; set +a; exec python -u -m ctf_bridge_v5.worker --github --github-poll-seconds 5 --poll-seconds 1 --db '$DB_FILE' --workspace '$WORKSPACE' >> '$LOG_FILE' 2>&1"
printf -v quoted_cmd '%q' "$worker_cmd"
tmux new-session -d -s "$SESSION" "bash -lc $quoted_cmd"

sleep 1
if tmux has-session -t "$SESSION" 2>/dev/null; then
    status
    echo "Registro: $LOG_FILE"
else
    echo "No arrancó el worker. Último registro:"
    tail -n 30 "$LOG_FILE" 2>/dev/null || true
    exit 1
fi
