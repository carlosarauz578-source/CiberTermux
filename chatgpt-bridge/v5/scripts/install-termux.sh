#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail

REPO_URL="https://github.com/carlosarauz578-source/CiberTermux.git"
BRANCH="ctf-bridge-v5.1"
REPO_DIR="$HOME/CiberTermux-V5.1"
CONFIG_DIR="$HOME/.config/ctf-bridge-v5.1"
ENV_FILE="$CONFIG_DIR/worker.env"
DB_FILE="$HOME/.local/share/ctf-bridge-v5.1/state.sqlite3"
WORKSPACE="$HOME/ctf-bridge-v5.1/workspace"
PRIVATE_REPO="carlosarauz578-source/CiberTermux-Private"

printf '\nCTF Bridge V5.1 — instalación en Termux\n'
printf 'V4 no será modificado.\n\n'

pkg update -y
pkg install -y python git tmux

# Termux no publica necesariamente setuptools/wheel como paquetes pkg.
# Comprobar los módulos y usar pip solo si realmente faltan; nunca actualizar pip.
if ! python -c "import setuptools, wheel" >/dev/null 2>&1; then
    printf '\nInstalando herramientas de construcción Python que falten...\n'
    python -m pip install --no-build-isolation --no-warn-script-location setuptools wheel
fi

if [ -d "$REPO_DIR/.git" ]; then
    git -C "$REPO_DIR" fetch origin "$BRANCH"
    git -C "$REPO_DIR" checkout "$BRANCH"
    git -C "$REPO_DIR" reset --hard "origin/$BRANCH"
else
    git clone --depth 1 --branch "$BRANCH" "$REPO_URL" "$REPO_DIR"
fi

python -m pip install --no-build-isolation --no-warn-script-location -e "$REPO_DIR/chatgpt-bridge/v5"

mkdir -p "$CONFIG_DIR" "$(dirname "$DB_FILE")" "$WORKSPACE"
chmod 700 "$CONFIG_DIR"

TOKEN=""
if [ -f "$ENV_FILE" ]; then
    # shellcheck disable=SC1090
    . "$ENV_FILE"
    TOKEN="${CTF_BRIDGE_GITHUB_TOKEN:-}"
fi

if [ -z "$TOKEN" ]; then
    printf 'Pega aquí el fine-grained token de GitHub (no se mostrará y no se enviará a ChatGPT):\n'
    IFS= read -r -s TOKEN
    printf '\n'
fi

if [ -z "$TOKEN" ]; then
    printf 'ERROR: falta el token de GitHub. No se inició el worker.\n' >&2
    exit 1
fi

cat > "$ENV_FILE" <<EOF
export CTF_BRIDGE_GITHUB_REPO="$PRIVATE_REPO"
export CTF_BRIDGE_GITHUB_TOKEN="$TOKEN"
export CTF_BRIDGE_GITHUB_BRANCH="main"
EOF
chmod 600 "$ENV_FILE"
unset TOKEN

if tmux has-session -t ctf-bridge-v51 2>/dev/null; then
    tmux kill-session -t ctf-bridge-v51
fi

tmux new-session -d -s ctf-bridge-v51 \
    "bash -lc 'set -a; source \"$ENV_FILE\"; set +a; exec python -m ctf_bridge_v5.worker --github --github-poll-seconds 15 --db \"$DB_FILE\" --workspace \"$WORKSPACE\"'"

if command -v termux-wake-lock >/dev/null 2>&1; then
    termux-wake-lock || true
fi

printf '\nInstalación completada. Worker iniciado en tmux: ctf-bridge-v51\n'
printf 'Ver estado: tmux attach -t ctf-bridge-v51\n'
printf 'Salir de la vista sin detenerlo: Ctrl+B y luego D\n'
printf 'Detener worker: tmux kill-session -t ctf-bridge-v51\n'
printf 'Configuración privada: %s (permisos 600)\n' "$ENV_FILE"
printf '\nIMPORTANTE: el token necesita Contents: Read and write en %s.\n' "$PRIVATE_REPO"
