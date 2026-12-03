#!/bin/bash
# HMCM installer (bead baz.2, spec S37.3).
#
# Pipeline: release build -> strip -> ad-hoc codesign -> install binary
# to ~/.local/bin (fallback: --system /usr/local/bin) -> register the
# launchd service.
#
# launchd plist: this script delegates to `hmcm service install`, which
# renders the plist via crates/hmcm/src/launchd_svc.rs (bead 7ob, spec
# §40) — single source of truth, absolute paths only, bare
# KeepAlive=true. Do NOT hand-write the plist here.
#
# FDA caveat: ad-hoc signatures mean TCC grants (Full Disk Access etc.)
# may NOT survive rebuilds/reinstalls — `hmcm doctor`'s codesign check
# warns about this. For a persistent FDA grant, sign with a stable
# Developer ID certificate instead (see spec §41 codesign check).
#
# Usage: ./install.sh [--dry-run] [--system] [--no-service] [--prefix DIR]
set -euo pipefail

DRY_RUN=0
SYSTEM=0
SERVICE=1
PREFIX=""
while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run)     DRY_RUN=1; shift ;;
        --system)      SYSTEM=1; shift ;;
        --no-service)  SERVICE=0; shift ;;
        --prefix)      PREFIX="${2:?--prefix needs a dir}"; shift 2 ;;
        -h|--help)     sed -n '2,20p' "$0"; exit 0 ;;
        *) echo "usage: $0 [--dry-run] [--system] [--no-service] [--prefix DIR]" >&2; exit 2 ;;
    esac
done

cd "$(dirname "$0")"

echo "==> plan (dry-run=$DRY_RUN)"
echo "    build:   cargo build --release -p hmcm (aarch64-apple-darwin + x86_64-apple-darwin, MACOSX_DEPLOYMENT_TARGET=13.0)"

if [ "$DRY_RUN" -eq 1 ]; then
    # Show the resolved install destination without building.
    if [ -n "$PREFIX" ]; then
        DEST_DIR="$PREFIX"
    elif [ "$SYSTEM" -eq 1 ]; then
        DEST_DIR="/usr/local/bin"
    else
        DEST_DIR="$HOME/.local/bin"
    fi
    echo "    install: $DEST_DIR/hmcm"
    echo "    sign:    codesign --force --sign - (ad-hoc; TCC/FDA grants may not persist across rebuilds)"
    if [ "$SERVICE" -eq 1 ]; then
        echo "    service: $DEST_DIR/hmcm service install  # writes ~/Library/LaunchAgents/ai.hmcm.daemon.plist + launchctl bootstrap"
        echo "    plist:   rendered by launchd_svc.rs (spec §40): Label=ai.hmcm.daemon, KeepAlive=true, RunAtLoad, ThrottleInterval=10, ExitTimeOut=35, Nice=10, LowPriorityIO, ProcessType=Background, SoftResourceLimits.NumberOfFiles=4096"
    fi
    echo "    verify:  hmcm doctor && hmcm service status"
    exit 0
fi

echo "==> building release (macOS 13+ arm64/x86_64, deployment target 13.0)"
export MACOSX_DEPLOYMENT_TARGET=13.0
cargo build --release -p hmcm --target aarch64-apple-darwin
# x86_64 is best-effort: not all dev machines have the target installed.
cargo build --release -p hmcm --target x86_64-apple-darwin 2>/dev/null || \
    echo "note: x86_64-apple-darwin target not installed — skipping (CI/release matrix should build it)"

BIN_SRC="target/aarch64-apple-darwin/release/hmcm"
[ -f "$BIN_SRC" ] || BIN_SRC="target/release/hmcm"
[ -f "$BIN_SRC" ] || { echo "build produced no hmcm binary" >&2; exit 1; }

echo "==> stripping"
WORK_BIN="$(mktemp -t hmcm.install.XXXXXX)"
trap 'rm -f "$WORK_BIN"' EXIT
cp "$BIN_SRC" "$WORK_BIN"
strip "$WORK_BIN" 2>/dev/null || true

echo "==> ad-hoc codesign (TCC grants may not persist — see header)"
codesign --force --sign - "$WORK_BIN"
codesign -dv "$WORK_BIN" 2>&1 | head -5 || true

# Destination: explicit --prefix > --system (/usr/local/bin) > user dir.
# ~/.local/bin preferred; fall back to /usr/local/bin if home is unset or
# unwritable (e.g. sudo-driven installs).
if [ -n "$PREFIX" ]; then
    DEST_DIR="$PREFIX"
elif [ "$SYSTEM" -eq 1 ]; then
    DEST_DIR="/usr/local/bin"
elif [ -n "${HOME:-}" ] && mkdir -p "$HOME/.local/bin" 2>/dev/null; then
    DEST_DIR="$HOME/.local/bin"
elif mkdir -p /usr/local/bin 2>/dev/null; then
    DEST_DIR="/usr/local/bin"
else
    echo "error: no writable install dir (~/.local/bin and /usr/local/bin both failed)" >&2
    echo "hint: re-run with --prefix DIR or --system (may need sudo)" >&2
    exit 1
fi
DEST="$DEST_DIR/hmcm"

# If the daemon is running, stop it before replacing the binary.
if [ -x "$DEST" ] && "$DEST" service status >/dev/null 2>&1; then
    echo "==> stopping running service"
    "$DEST" service uninstall || true
fi

mkdir -p "$DEST_DIR"
install -m 755 "$WORK_BIN" "$DEST"
echo "==> installed $DEST"

if [ "$SERVICE" -eq 1 ]; then
    echo "==> registering launchd service (ai.hmcm.daemon)"
    # Writes ~/Library/LaunchAgents/ai.hmcm.daemon.plist via
    # launchd_svc.rs::install and runs `launchctl bootstrap gui/$UID`.
    "$DEST" service install
    echo "==> service status:"
    "$DEST" service status || true
fi

echo "done. Verify with: hmcm doctor"
