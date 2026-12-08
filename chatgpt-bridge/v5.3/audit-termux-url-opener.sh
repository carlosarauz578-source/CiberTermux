#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
TARGET="$HOME/.termux/termux-url-opener"
echo "=== CTF Bridge V5.3 URL receiver audit ==="
if [[ ! -e "$TARGET" && ! -L "$TARGET" ]]; then echo "status=missing"; exit 0; fi
[[ -L "$TARGET" ]] && { echo "type=symlink"; readlink "$TARGET"; } || echo "type=regular-file"
if [[ -f "$TARGET" ]]; then
 stat -c 'mode=%a size=%s modified=%y' "$TARGET"
 sha256sum "$TARGET"
 echo "content_begin"
 sed -n '1,120p' "$TARGET"
 echo "content_end"
fi
echo "read_only=true"
