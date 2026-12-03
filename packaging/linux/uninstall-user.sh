#!/usr/bin/env bash
set -euo pipefail

DESKTOP_FILE="${XDG_DATA_HOME:-$HOME/.local/share}/applications/unhold.desktop"
AUTOSTART_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/autostart/unhold.desktop"
ICON_FILE="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/scalable/apps/unhold.svg"

rm -f "$DESKTOP_FILE" "$AUTOSTART_FILE" "$ICON_FILE"
echo "已清理 unhold 用户态快捷方式与自启动项。"
