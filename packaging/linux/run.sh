#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 强制开启 Slint 纯软件渲染（规避信创机/老集显 OpenGL 驱动崩溃或黑屏）
export SLINT_BACKEND="winit-software"

# 避免部分精简桌面环境变量缺失
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"

exec "$APP_DIR/bin/unhold" "$@"
