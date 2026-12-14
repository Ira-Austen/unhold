#!/usr/bin/env bash
set -euo pipefail

# 用法:
#   bash packaging/linux/build-portable.sh [VERSION] [--target <TRIPLE>] [--arch-label <LABEL>] [--glibc <VER>]
# 示例:
#   bash packaging/linux/build-portable.sh --target x86_64-unknown-linux-gnu --glibc 2.28 --arch-label x86_64
#   bash packaging/linux/build-portable.sh --target aarch64-unknown-linux-gnu --glibc 2.28 --arch-label aarch64
#   bash packaging/linux/build-portable.sh --target loongarch64-unknown-linux-gnu --arch-label loongarch64

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

VERSION=""
TARGET=""
ARCH_LABEL="$(uname -m)"
GLIBC_VER=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)
            TARGET="$2"
            shift 2
            ;;
        --arch-label)
            ARCH_LABEL="$2"
            shift 2
            ;;
        --glibc)
            GLIBC_VER="$2"
            shift 2
            ;;
        *)
            VERSION="$1"
            shift
            ;;
    esac
done

cd "$REPO_ROOT"

if [[ -z "$VERSION" ]]; then
    VERSION="$(awk -F'"' '
        /^\[/ { package_section = ($0 ~ /^\[workspace\.package\]/) }
        package_section && /^version[[:space:]]*=/ { print $2; exit }
    ' Cargo.toml)"
    [[ -n "$VERSION" ]] || { echo "无法读取工作区版本号" >&2; exit 1; }
fi

if [[ -n "$TARGET" ]]; then
    if [[ -n "$GLIBC_VER" ]]; then
        cargo zigbuild --release --target "${TARGET}.${GLIBC_VER}" -p unhold-app -p unhold-cli
    else
        cargo build --release --target "$TARGET" -p unhold-app -p unhold-cli
    fi
    BIN_DIR="$REPO_ROOT/target/${TARGET}/release"
else
    cargo build --release -p unhold-app -p unhold-cli
    BIN_DIR="$REPO_ROOT/target/release"
fi

STAGE_NAME="unhold-v${VERSION}-linux-${ARCH_LABEL}"
STAGE_DIR="$REPO_ROOT/dist/${STAGE_NAME}"

rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR/bin"

cp "$BIN_DIR/unhold" "$STAGE_DIR/bin/unhold"
cp "$BIN_DIR/unhold-cli" "$STAGE_DIR/bin/unhold-cli"
cp packaging/linux/run.sh "$STAGE_DIR/run.sh"
cp packaging/linux/install-user.sh "$STAGE_DIR/install-user.sh"
cp packaging/linux/uninstall-user.sh "$STAGE_DIR/uninstall-user.sh"
cp assets/icon.svg "$STAGE_DIR/icon.svg"
cp LICENSE README.md "$STAGE_DIR/"
chmod +x "$STAGE_DIR/bin/unhold" "$STAGE_DIR/bin/unhold-cli" \
         "$STAGE_DIR/run.sh" "$STAGE_DIR/install-user.sh" "$STAGE_DIR/uninstall-user.sh"

mkdir -p "$REPO_ROOT/dist"
tar -C "$REPO_ROOT/dist" -czf "$REPO_ROOT/dist/${STAGE_NAME}.tar.gz" "$STAGE_NAME"

echo "=== 构建校验 (${ARCH_LABEL}) ==="
file "$STAGE_DIR/bin/unhold" "$STAGE_DIR/bin/unhold-cli" || true
ls -lh "$STAGE_DIR/bin/unhold" "$STAGE_DIR/bin/unhold-cli" "$REPO_ROOT/dist/${STAGE_NAME}.tar.gz"
echo "绿色便携包构建完成: $REPO_ROOT/dist/${STAGE_NAME}.tar.gz"
