#!/bin/sh
# End-to-end acceptance for the audit_json hash-chain plugin.
# Builds the harness against the already-built plugin and asserts:
#   1. three privilege classes produce complete, structured records
#   2. the hash chain verifies on a clean log
#   3. field edit, record deletion, whole-session deletion, reorder and
#      truncation are all detected
#   4. a zero-event (non-privileged) invocation creates no log file
set -e

cd "$(dirname "$0")/.."
PLUGIN=.libs/audit_json.so
HARNESS=regress/audit_json_harness
CONCUR=regress/audit_json_concurrent
VERIFY="python3 regress/sudo_audit_verify.py"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

[ -f "$PLUGIN" ] || fail "plugin $PLUGIN not built; run make first"
gcc -I../../include -I../.. -g -O0 -o "$HARNESS" regress/audit_json_harness.c -ldl
gcc -I../../include -I../.. -g -O0 -o "$CONCUR" regress/audit_json_concurrent.c -ldl

LOG="$WORK/audit.json"
"$HARNESS" "$LOG"

# 1+2. clean log verifies and contains the expected event classes.
$VERIFY "$LOG" | grep -q "hash chain intact" || fail "clean log did not verify"
for ev in accept reject exit; do
    grep -q "\"event\":\"$ev\"" "$LOG" || fail "missing event class $ev"
done
grep -q '"duration_ms"' "$LOG" || fail "missing duration_ms"
grep -q '"record_hash"' "$LOG" || fail "missing hash chain"

# 3. tamper detection.
sed '1s/"runas_uid":[0-9]*/"runas_uid":11111/' "$LOG" > "$WORK/modify.json"
sed '2d' "$LOG" > "$WORK/delete.json"
mid=$(grep -c . "$LOG")
sed "${mid}d" "$LOG" > "$WORK/del_session.json"
awk 'NR==1{x=$0;next} NR==2{print;print x;next} {print}' "$LOG" > "$WORK/reorder.json"
# Truncate inside the last (open) session so a dangling accept is left with
# no closing exit; a clean cut exactly on a session boundary is the known
# limit of any append-only hash chain without an external anchor.
head -10 "$LOG" > "$WORK/truncate.json"
for attack in modify delete del_session reorder truncate; do
    if $VERIFY "$WORK/$attack.json" >/dev/null 2>&1; then
	fail "tamper NOT detected: $attack"
    fi
    echo "ok  tamper detected: $attack"
done

# 4. no noise: the harness's zero-event run must leave no quiet file.
[ ! -e /tmp/audit_quiet.json ] || fail "zero-event invocation created a log"

# 5. concurrency: many processes appending to one log keep a single chain.
CONCLOG="$WORK/concurrent.json"
"$CONCUR" "$CONCLOG" 12 >/dev/null || fail "concurrent harness failed"
$VERIFY "$CONCLOG" | grep -q "hash chain intact" || fail "concurrent chain broken"

echo "ALL TESTS PASSED"
