#!/bin/sh
# HMCM installer (bead baz.2, spec S37.3).
#
# Builds release → strips → ad-hoc codesigns → installs to ~/.local/bin
# (or /usr/local/bin with --system) → registers the launchd service via
# `hmcm service install` (plist content owned by launchd_svc.rs, bead 7ob).
#
# FDA caveat: ad-hoc signatures mean TCC grants (Full Disk Access etc.)
# may NOT survive rebuilds/reinstalls — `hmcm doctor` codesign check
# warns about this. For a persistent FDA grant, sign with a stable
# Developer ID certificate instead (see docs/ or S37 notes).
#
# Usage: ./install.sh [--system] [--no-service] [--prefix DIR]
set -eu

SYSTEM=0
SERVICE=1
PREFIX=""
while [ $# -gt 0 ]; do
    case "$1" in
        --system)   SYSTEM=1; shift ;;
        --no-service) SERVICE=0; shift ;;
        --prefix)   PREFIX="$2"; shift 2 ;;
        *) echo "usage: $0 [--system] [--no-service] [--prefix DIR]" >&2; exit 2 ;;
    esac
done

cd "$(dirname "$0")"

echo "==> building release (macOS 13+ arm64/x86_64, deployment target 13.0)"
MACOSX_DEPLOYMENT_TARGET=13.0 cargo build --release -p hmcm --target aarch64-apple-darwin
MACOSX_DEPLOYMENT_TARGET=13.0 cargo build --release -p hmcm --target x86_64-apple-darwin 2>/dev/null || \
    echo "note: x86_64 toolchain/target not installed — skipping universal binary"

BIN_SRC="target/aarch64-apple-darwin/release/hmcm"
[ -f "$BIN_SRC" ] || BIN_SRC="target/release/hmcm"
[ -f "$BIN_SRC" ] || { echo "build produced no hmcm binary" >&2; exit 1; }

echo "==> stripping"
cp "$BIN_SRC" /tmp/hmcm.install
strip /tmp/hmcm.install 2>/dev/null || true

echo "==> ad-hoc codesign (TCC grants may not persist — see header)"
codesign --force --sign - /tmp/hmcm.install
codesign -dv /tmp/hmcm.install 2>&1 | head -5 || true

if [ -n "$PREFIX" ]; then
    DEST_DIR="$PREFIX"
elif [ "$SYSTEM" -eq 1 ]; then
    DEST_DIR="/usr/local/bin"
else
    DEST_DIR="$HOME/.local/bin"
fi
mkdir -p "$DEST_DIR"
DEST="$DEST_DIR/hmcm"

# If the daemon is running, stop it before replacing the binary.
if "$DEST" service status >/dev/null 2>&1; then
    echo "==> stopping running service"
    "$DEST" service uninstall || true
fi

mv /tmp/hmcm.install "$DEST"
chmod 755 "$DEST"
echo "==> installed $DEST"

if [ "$SERVICE" -eq 1 ]; then
    echo "==> registering launchd service (ai.hmcm.daemon)"
    "$DEST" service install
    echo "==> service status:"
    "$DEST" service status || true
fi

echo "done. Verify with: hmcm doctor"
