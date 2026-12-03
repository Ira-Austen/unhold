#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
ARCH="$(uname -m)"
VERSION="${1:-0.1.0}"
STAGE_DIR="$REPO_ROOT/dist/unhold-v${VERSION}-linux-${ARCH}"

cd "$REPO_ROOT"
cargo build --release -p unhold-app -p unhold-cli

rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR/bin"

cp target/release/unhold "$STAGE_DIR/bin/unhold"
cp target/release/unhold-cli "$STAGE_DIR/bin/unhold-cli"
cp packaging/linux/run.sh "$STAGE_DIR/run.sh"
cp packaging/linux/install-user.sh "$STAGE_DIR/install-user.sh"
cp packaging/linux/uninstall-user.sh "$STAGE_DIR/uninstall-user.sh"
cp assets/icon.svg "$STAGE_DIR/icon.svg"
cp LICENSE README.md "$STAGE_DIR/"
chmod +x "$STAGE_DIR/run.sh" "$STAGE_DIR/install-user.sh" "$STAGE_DIR/uninstall-user.sh"

tar -C "$REPO_ROOT/dist" -czf "$REPO_ROOT/dist/unhold-v${VERSION}-linux-${ARCH}.tar.gz" "unhold-v${VERSION}-linux-${ARCH}"
echo "绿色便携包构建完成: $REPO_ROOT/dist/unhold-v${VERSION}-linux-${ARCH}.tar.gz"
