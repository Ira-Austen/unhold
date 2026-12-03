#!/usr/bin/env bash
set -euo pipefail

# 纯用户态写入桌面菜单快捷方式（完全无需 root 权限，兼容 UOS / 银河麒麟）
APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DESKTOP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
ICON_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/scalable/apps"

mkdir -p "$DESKTOP_DIR" "$ICON_DIR"

if [[ -f "$APP_DIR/icon.svg" ]]; then
    cp "$APP_DIR/icon.svg" "$ICON_DIR/unhold.svg"
fi

cat > "$DESKTOP_DIR/unhold.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=unhold (松手)
GenericName=外置存储安全弹出与文件解锁
Comment=写流量实时风控 + 分级温和释放 + 硬件安全弹出/断电
Exec=$APP_DIR/run.sh
Icon=unhold
Terminal=false
Categories=System;Utility;
StartupNotify=false
EOF

chmod +x "$APP_DIR/run.sh"
echo "已为用户 $(whoami) 创建快捷方式: $DESKTOP_DIR/unhold.desktop"
