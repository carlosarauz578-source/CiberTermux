#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail

ROOT="$HOME/ctf-bridge-v5-isolated"
SOURCE="$ROOT/source"
DATA="$ROOT/data"
WORKSPACE="$ROOT/workspace"

mkdir -p "$SOURCE" "$DATA" "$WORKSPACE"
chmod 700 "$ROOT" "$DATA" "$WORKSPACE"

if ! command -v python >/dev/null 2>&1; then
  echo "Python no está instalado. Instálalo primero desde los repositorios oficiales de Termux."
  exit 1
fi

python -m pip install --upgrade pip
python -m pip install -e "$SOURCE"

echo "V5 preparado en $ROOT"
echo "Base de datos: $DATA/state.sqlite3"
echo "Workspace: $WORKSPACE"
echo "No se ha iniciado ningún servicio ni concedido permisos Android."
