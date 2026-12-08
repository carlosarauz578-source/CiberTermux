#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
CONFIG_DIR="$HOME/.config/ctf-bridge-v5.3"
CONFIG_FILE="$CONFIG_DIR/github.env"
mkdir -p "$CONFIG_DIR"
chmod 700 "$CONFIG_DIR"
printf "Create a fine-grained GitHub token for CiberTermux-Private.\n"
printf "Grant Contents: Read and write only. Do not reuse V5.1/V5.2 tokens.\n"
read -r -s -p "Paste the dedicated V5.3 token (input hidden): " TOKEN
printf "\n"
if [[ ! "$TOKEN" =~ ^[A-Za-z0-9_]+$ ]]; then
  unset TOKEN
  echo "ERROR: token format is invalid; no file was written." >&2
  exit 2
fi
umask 077
TEMP="$(mktemp "$CONFIG_DIR/.github.env.XXXXXX")"
printf 'export CTF_BRIDGE_GITHUB_TOKEN=%q\n' "$TOKEN" > "$TEMP"
chmod 600 "$TEMP"
mv -f "$TEMP" "$CONFIG_FILE"
unset TOKEN
echo "Token stored locally with owner-only permissions. It was not displayed or transmitted."
