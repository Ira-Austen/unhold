#!/usr/bin/env bash
set -euo pipefail

# 纯用户态写入桌面菜单快捷方式（完全无需 root 权限，兼容 UOS / 银河麒麟）
APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
DESKTOP_DIR="$DATA_HOME/applications"
ICON_ROOT_DIR="$DATA_HOME/icons"
ICON_DIR="$ICON_ROOT_DIR/hicolor/scalable/apps"

mkdir -p "$DESKTOP_DIR" "$ICON_DIR"

ICON_VALUE="unhold"
if [[ -f "$APP_DIR/icon.svg" ]]; then
    cp "$APP_DIR/icon.svg" "$ICON_DIR/unhold.svg"
    cp "$APP_DIR/icon.svg" "$ICON_ROOT_DIR/unhold.svg"
    ICON_VALUE="$ICON_DIR/unhold.svg"
fi

cat > "$DESKTOP_DIR/unhold.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=unhold (松手)
GenericName=外置存储安全弹出与文件解锁
Comment=写流量实时风控 + 分级温和释放 + 硬件安全弹出/断电
Exec=$APP_DIR/run.sh
Icon=$ICON_VALUE
Terminal=false
Categories=System;Utility;
StartupWMClass=unhold
StartupNotify=false
EOF

chmod +x "$APP_DIR/run.sh"
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$DESKTOP_DIR" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1 && [[ -d "$ICON_ROOT_DIR/hicolor" ]]; then
    gtk-update-icon-cache -f -t "$ICON_ROOT_DIR/hicolor" >/dev/null 2>&1 || true
fi
echo "已为用户 $(whoami) 创建快捷方式: $DESKTOP_DIR/unhold.desktop"
