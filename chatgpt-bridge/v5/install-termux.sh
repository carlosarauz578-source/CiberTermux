#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail

ROOT="$HOME/ctf-bridge-v5-isolated"
REPO_DIR="$ROOT/repo"
SOURCE="$REPO_DIR/chatgpt-bridge/v5"
DATA="$ROOT/data"
WORKSPACE="$ROOT/workspace"

command -v git >/dev/null 2>&1 || {
  echo "Falta git. Instálalo desde los repositorios oficiales de Termux y vuelve a ejecutar."
  exit 1
}
command -v python >/dev/null 2>&1 || {
  echo "Falta Python. Instálalo desde los repositorios oficiales de Termux y vuelve a ejecutar."
  exit 1
}
python - <<'PY'
import sys
if sys.version_info < (3, 11):
    raise SystemExit("CTF Bridge V5 requiere Python 3.11 o superior.")
print("Python compatible:", sys.version.split()[0])
PY

mkdir -p "$ROOT" "$DATA" "$WORKSPACE"
chmod 700 "$ROOT" "$DATA" "$WORKSPACE"

if [ ! -d "$REPO_DIR/.git" ]; then
  if [ -e "$REPO_DIR" ]; then
    echo "La ruta $REPO_DIR existe y no es un repositorio Git. No se sobrescribirá."
    exit 1
  fi
  git clone --depth 1 --branch ctf-bridge-v5 \
    https://github.com/carlosarauz578-source/CiberTermux.git "$REPO_DIR"
else
  echo "Repositorio existente: no se actualizará ni sobrescribirá automáticamente."
fi

test -f "$SOURCE/pyproject.toml" || {
  echo "No se encontró el código V5 en $SOURCE"
  exit 1
}
python -m pip install -e "$SOURCE"

echo "CTF Bridge V5 instalado."
echo "Base de datos: $DATA/state.sqlite3"
echo "Workspace: $WORKSPACE"
echo "Worker local: python -m ctf_bridge_v5.worker --db $DATA/state.sqlite3 --workspace $WORKSPACE"
echo "Worker GitHub privado: python -m ctf_bridge_v5.worker --github --github-poll-seconds 15 --db $DATA/state.sqlite3 --workspace $WORKSPACE"
echo "MCP: python -m ctf_bridge_v5.mcp_server --db $DATA/state.sqlite3"
echo "No se inició ningún servicio ni se habilitaron permisos Android."
