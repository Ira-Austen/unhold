#!/usr/bin/env bash
set -euo pipefail

DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
DESKTOP_DIR="$DATA_HOME/applications"
DESKTOP_FILE="$DESKTOP_DIR/unhold.desktop"
AUTOSTART_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/autostart/unhold.desktop"
ICON_FILE="$DATA_HOME/icons/hicolor/scalable/apps/unhold.svg"
ICON_PNG_64="$DATA_HOME/icons/hicolor/64x64/apps/unhold.png"
ICON_PNG_128="$DATA_HOME/icons/hicolor/128x128/apps/unhold.png"
ICON_FALLBACK_FILE="$DATA_HOME/icons/unhold.svg"
ICON_FALLBACK_PNG="$DATA_HOME/icons/unhold.png"

rm -f "$DESKTOP_FILE" "$AUTOSTART_FILE" "$ICON_FILE" "$ICON_PNG_64" "$ICON_PNG_128" "$ICON_FALLBACK_FILE" "$ICON_FALLBACK_PNG"
if command -v update-desktop-database >/dev/null 2>&1 && [[ -d "$DESKTOP_DIR" ]]; then
    update-desktop-database "$DESKTOP_DIR" >/dev/null 2>&1 || true
fi
echo "已清理 unhold 用户态快捷方式与自启动项。"
