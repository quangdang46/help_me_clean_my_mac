#!/bin/bash
# Phase-1 soak evidence collector (gate 8q6 exit criteria).
# Run periodically during the 7-day observe soak; archives a timestamped
# snapshot under bench-results/soak/ for later gate evaluation.
#
# Checks: daemon health, mode=observe, RSS<1GB, ledger completeness,
# zero mutating clean_ops, soak_report span progress.
set -euo pipefail

HMCM="${HMCM:-$HOME/.local/bin/hmcm}"
OUT_DIR="${SOAK_OUT:-bench-results/soak}"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT_DIR"
SNAP="$OUT_DIR/soak-$TS.txt"

{
    echo "=== hmcm Phase-1 soak snapshot $TS ==="
    echo "--- service ---"
    "$HMCM" service status 2>&1 || true
    echo "--- daemon status ---"
    "$HMCM" status 2>&1 || true
    echo "--- process rss/cpu ---"
    pgrep -f "hmcm daemon" | head -1 | xargs -I{} ps -p {} -o pid,%cpu,rss,etime 2>/dev/null || echo "daemon not running"
    echo "--- ledger stats ---"
    "$HMCM" ledger stats 2>&1 || true
    echo "--- soak report ---"
    "$HMCM" ledger soak 2>&1 || true
    echo "--- recent stderr ---"
    tail -15 "$HOME/Library/Logs/hmcm/stderr.log" 2>/dev/null || true
} > "$SNAP" 2>&1

echo "snapshot: $SNAP"
grep -E "uptime_secs|\"mode\"|rss|bytes|pass" "$SNAP" | head -10 || true
