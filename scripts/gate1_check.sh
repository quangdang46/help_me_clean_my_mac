#!/usr/bin/env bash
# Phase Gate 1 exit-criteria checker (bead 8q6).
#
# Verbatim criteria: "hmcm scan on real Mac: candidates+verdicts+coverage;
# ZERO mutations; 7d soak, ledger complete, RSS<1GB."
#
# Prints one PASS/FAIL line per criterion with evidence. Exit 0 iff all
# pass. Run on the soak machine while ai.hmcm.daemon is installed.
#
# Usage: ./scripts/gate1_check.sh
set -uo pipefail

HMCM="${HMCM:-$HOME/.local/bin/hmcm}"
DATA="${HMCM_DATA_ROOT:-$HOME/Library/Application Support/hmcm}"
LEDGER_DIR="$DATA/ledger"
QUARANTINE_DIR="$DATA/quarantine"
FAIL=0

say() { printf '%-28s %s\n' "$1" "$2"; }
pass() { say "$1" "PASS  $2"; }
fail() { say "$1" "FAIL  $2"; FAIL=1; }

# --- daemon alive + observe mode -------------------------------------------
STATUS="$("$HMCM" status 2>/dev/null)"
if [ -z "$STATUS" ]; then
  fail "daemon_status" "hmcm status unreachable"
else
  MODE="$(printf '%s' "$STATUS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["daemon"]["mode"])' 2>/dev/null)"
  DEG="$(printf '%s' "$STATUS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["degraded"])' 2>/dev/null)"
  PID="$(printf '%s' "$STATUS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["daemon"]["pid"])' 2>/dev/null)"
  [ "$MODE" = "observe" ] && pass "mode_observe" "mode=$MODE" || fail "mode_observe" "mode=$MODE (want observe)"
  [ "$DEG" = "normal" ] && pass "degraded_normal" "degraded=$DEG" || fail "degraded_normal" "degraded=$DEG"
fi

# --- ledger completeness (soak_report checks) -------------------------------
# soak_report is async: the daemon returns {"accepted","running"} while a
# worker scans the (multi-GB) ledger, then caches the result. Poll until
# a response carrying "checks" arrives; a response without checks must
# FAIL, never pass vacuously.
# The worker decompresses+parses every ledger segment (multi-GB); allow
# up to ~20min before declaring the report unavailable.
SOAK=""
for _ in $(seq 1 120); do
  SOAK="$("$HMCM" ledger soak 2>/dev/null)"
  [ -n "$SOAK" ] && printf '%s' "$SOAK" | grep -q '"checks"' && break
  sleep 10
done
if [ -z "$SOAK" ]; then
  fail "ledger_soak" "hmcm ledger soak produced no output"
else
  SOAK_FILE="$(mktemp)"
  printf '%s' "$SOAK" > "$SOAK_FILE"
  python3 - "$SOAK_FILE" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
checks=d.get("checks")
if not checks:
    print(f"{'':28} FAIL  ledger_soak: response has no checks (status={d.get('status','?')})")
    sys.exit(1)
for c in checks:
    mark="PASS" if c.get("pass") else "FAIL"
    print(f"{'':28} {mark}  {c['name']}: {c['detail']}")
sys.exit(1 if any(not c.get("pass") for c in checks) else 0)
PY
  [ $? -ne 0 ] && FAIL=1
  rm -f "$SOAK_FILE"
fi

# --- ZERO mutations ----------------------------------------------------------
# Observe mode must not move/delete files. Evidence: no quarantine payload
# dirs, and no mutation-flavored ledger kinds.
# Fast byte scan (rg/zgrep). Ledger is multi-GB; Python line loops are too slow.
mut_scan() {
  local pat='"kind":"(exec_result|quarantine_move|restore|delete|mutation)"|"kind": "(exec_result|quarantine_move|restore|delete|mutation)"'
  if command -v rg >/dev/null 2>&1; then
    rg -m1 -q -e "$pat" "$LEDGER_DIR"/*.jsonl "$LEDGER_DIR"/ledger.archive/*.jsonl.gz "$LEDGER_DIR"/*.jsonl.gz 2>/dev/null && return 0
    return 1
  fi
  zgrep -m1 -E "$pat" "$LEDGER_DIR"/*.jsonl "$LEDGER_DIR"/ledger.archive/*.jsonl.gz "$LEDGER_DIR"/*.jsonl.gz >/dev/null 2>&1 && return 0
  return 1
}
MUT_HIT=""
if mut_scan; then MUT_HIT="hit"; fi
if [ -d "$QUARANTINE_DIR" ] && [ -n "$(ls -A "$QUARANTINE_DIR" 2>/dev/null)" ]; then
  fail "zero_mutations" "quarantine dir non-empty: $QUARANTINE_DIR"
elif [ -n "$MUT_HIT" ]; then
  fail "zero_mutations" "mutation ledger kind record found"
else
  pass "zero_mutations" "no quarantine payloads, no mutation ledger kinds"
fi

# --- RSS < 1 GiB --------------------------------------------------------------
if [ -n "${PID:-}" ] && ps -p "$PID" -o rss= >/dev/null 2>&1; then
  RSS_KB="$(ps -p "$PID" -o rss= | tr -d ' ')"
  RSS_GIB=$(python3 -c "print($RSS_KB/1024/1024)")
  if python3 -c "exit(0 if $RSS_KB < 1048576 else 1)"; then
    pass "rss_budget" "daemon RSS ${RSS_GIB} GiB < 1 GiB"
  else
    fail "rss_budget" "daemon RSS ${RSS_GIB} GiB >= 1 GiB"
  fi
else
  fail "rss_budget" "cannot read daemon RSS"
fi

# --- doctor v1 -----------------------------------------------------------------
# doctor exits nonzero on warnings (ad-hoc codesign, disk pressure) — the
# criterion is that the report generates and parses; surface verdict+warnings.
DOC_FILE="$(mktemp)"
"$HMCM" doctor >"$DOC_FILE" 2>/dev/null
if python3 - "$DOC_FILE" <<'PY'
import json,sys
try:
    d=json.load(open(sys.argv[1]))
except Exception:
    sys.exit(1)
print(f"{'':28} info  doctor verdict={d.get('verdict')} warnings={len(d.get('warnings',[]))}")
sys.exit(0)
PY
then
  pass "doctor_v1" "report generated (see verdict/warnings above)"
else
  fail "doctor_v1" "hmcm doctor produced no valid report"
fi
rm -f "$DOC_FILE"

echo "---"
[ $FAIL -eq 0 ] && echo "GATE 1: ALL CHECKS PASS" || echo "GATE 1: NOT READY (see FAIL lines)"
exit $FAIL
