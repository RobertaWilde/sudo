#!/bin/sh
#
# Acceptance verification for sudo's one-way capability-set downgrade
# guard (lib/util/capguard.c, include/sudo_capguard.h).
#
# Builds the C acceptance harness directly against the module (no prior
# ./configure or make required), runs every boundary scenario, checks the
# JSON audit trail, verifies the performance gate (100k capability checks
# <= 200 ms) and asserts the production object does not expose the
# test-only table reset symbol or any marker-clearing API.
#
# Usage: sh verify.sh [cc]
#   $1 optional compiler (default: $CC or cc)
#
# Exit status: 0 iff every assertion passes.

set -u

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
UTIL_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
ROOT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/../../../.." && pwd)
SRC="$UTIL_DIR/capguard.c"
HARNESS="$SCRIPT_DIR/capguard_test.c"
HEADER="$ROOT_DIR/include/sudo_capguard.h"

CC_BIN=${1:-${CC:-cc}}
WARN_FLAGS="-Wall -Wextra -Wshadow -Wpointer-arith -Wcast-align -Wstrict-prototypes"
BUILD_CFLAGS=${CFLAGS:-"-O2 -g"}

WORK=$(mktemp -d 2>/dev/null || mktemp -d -t capguard-verify)
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0

ok() {
	echo "PASS: $*"
	PASS=$((PASS + 1))
}

bad() {
	echo "FAIL: $*" >&2
	FAIL=$((FAIL + 1))
}

if [ ! -f "$SRC" ] || [ ! -f "$HARNESS" ] || [ ! -f "$HEADER" ]; then
	echo "error: cannot locate capguard sources relative to $SCRIPT_DIR" >&2
	exit 2
fi

echo "=============================================================="
echo " capguard acceptance verify"
echo " compiler : $CC_BIN"
echo " root     : $ROOT_DIR"
echo "=============================================================="

# ------------------------------------------------------------------
# 1. Build the unit/acceptance harness with the test reset enabled.
# ------------------------------------------------------------------
echo "== build acceptance harness =="
if "$CC_BIN" $BUILD_CFLAGS $WARN_FLAGS -std=gnu17 \
	-DSUDO_CAPGUARD_UNIT_TEST \
	-I"$ROOT_DIR/include" \
	-o "$WORK/capguard_test" "$HARNESS" "$SRC" -lpthread \
	2> "$WORK/build.err"; then
	ok "harness and module compile cleanly with strict warnings"
else
	cat "$WORK/build.err" >&2
	bad "harness build failed"
	exit 1
fi

# Production object must build without the test macro.
if "$CC_BIN" $BUILD_CFLAGS $WARN_FLAGS -std=gnu17 \
	-I"$ROOT_DIR/include" \
	-c "$SRC" -o "$WORK/capguard_prod.o" \
	2>> "$WORK/build.err"; then
	ok "production module object compiles without the test macro"
else
	cat "$WORK/build.err" >&2
	bad "production object build failed"
	exit 1
fi

# ------------------------------------------------------------------
# 2. Run the full scenario suite.
# ------------------------------------------------------------------
echo "== run acceptance scenarios =="
AUDIT_LOG="$WORK/audit.jsonl"
"$WORK/capguard_test" "$AUDIT_LOG" > "$WORK/harness.out" 2>&1
HARNESS_RC=$?
cat "$WORK/harness.out"

if [ "$HARNESS_RC" -eq 0 ] && grep -q '^CAPGUARD_RESULT: PASS' "$WORK/harness.out"; then
	ok "all C scenarios passed (harness exit 0)"
else
	bad "harness reported failures (exit=$HARNESS_RC)"
fi

# Count individual ok/FAIL lines from the harness.
H_OK=$(grep -c '^ok - ' "$WORK/harness.out" || true)
H_FAIL=$(grep -c '^FAIL - ' "$WORK/harness.out" || true)
echo "harness checks: $H_OK passed, $H_FAIL failed"
if [ "${H_FAIL:-0}" -eq 0 ] && [ "${H_OK:-0}" -ge 60 ]; then
	ok "harness assertion count is healthy ($H_OK checks)"
else
	bad "harness assertion count abnormal: $H_OK ok / $H_FAIL fail"
fi

# ------------------------------------------------------------------
# 3. Performance gate: 100k checks <= 200 ms (use the measured line).
# ------------------------------------------------------------------
PERF_LINE=$(grep '^PERF_RESULT ' "$WORK/harness.out" | head -1 || true)
if [ -n "$PERF_LINE" ]; then
	PERF_MS=$(printf '%s\n' "$PERF_LINE" | sed -n 's/.*elapsed_ms=\([0-9][0-9.]*\).*/\1/p')
	if awk -v ms="$PERF_MS" 'BEGIN { exit !(ms+0 <= 200.0) }'; then
		ok "performance gate: 100k checks in ${PERF_MS} ms (limit 200 ms)"
	else
		bad "performance gate failed: ${PERF_MS} ms > 200 ms"
	fi
else
	bad "no PERF_RESULT line found in harness output"
fi

# ------------------------------------------------------------------
# 4. Audit trail: parse the JSONL sink (python3 when available).
# ------------------------------------------------------------------
if [ -s "$AUDIT_LOG" ]; then
	ok "audit JSONL file produced: $(wc -l < "$AUDIT_LOG") records"
else
	bad "audit JSONL file is missing or empty"
fi

if command -v python3 >/dev/null 2>&1; then
	if python3 - "$AUDIT_LOG" <<'PYEOF'
import json
import sys

path = sys.argv[1]
events = []
with open(path, "r", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if line:
            events.append(json.loads(line))

assert events, "no audit events"
for ev in events:
    assert isinstance(ev["seq"], int) and ev["seq"] > 0
    assert ev["pid"] > 0 and ev["time_realtime_ns"] > 0
    assert ev["event"] in {
        "attach", "downgrade", "raise_denied",
        "setuid_denied", "fork_inherit",
    }

downgrades = [e for e in events if e["event"] == "downgrade"]
assert downgrades, "missing downgrade audit event"
d = downgrades[0]
assert "audit-reason-marker-xyz" in d["reason"], d["reason"]
assert d["locked"] == 1, d
assert d["new_mask"] == "0000000000002001", d["new_mask"]  # CHOWN|NET_RAW
assert d["old_mask"] == "000000000020300b", d["old_mask"]   # six-bit INIT_MASK

raise_denied = [e for e in events if e["event"] == "raise_denied"]
assert raise_denied and all(e["status"] == -4 for e in raise_denied)
assert any(e["requested_mask"] == "000000000020100a" for e in raise_denied)  # INIT & ~PARTIAL

setuid_denied = [e for e in events if e["event"] == "setuid_denied"]
assert setuid_denied, "missing setuid_denied audit event"
assert all(e["status"] == -4 and e["target_uid"] == 0 for e in setuid_denied)

print("python audit assertions ok: %d events" % len(events))
PYEOF
	then
		ok "audit JSONL satisfies the full event/mask/reason contract"
	else
		bad "audit JSONL contract verification failed"
	fi
else
	if grep -q '"event":"downgrade"' "$AUDIT_LOG" && \
	   grep -q 'audit-reason-marker-xyz' "$AUDIT_LOG" && \
	   grep -q '"event":"raise_denied"' "$AUDIT_LOG" && \
	   grep -q '"event":"setuid_denied"' "$AUDIT_LOG"; then
		ok "audit JSONL contains downgrade and rejection records (grep)"
	else
		bad "audit JSONL missing expected records (grep)"
	fi
fi

# ------------------------------------------------------------------
# 5. Structural guarantees: the triple exists and the marker cannot
#    be cleared through any production symbol or source transition.
# ------------------------------------------------------------------
if grep -q 'pid_t pid;' "$SRC" && \
   grep -q '_Atomic uint64_t remaining;' "$SRC" && \
   grep -q '_Atomic unsigned int locked;' "$SRC"; then
	ok "implementation maintains the pid / remaining / locked record triple"
else
	bad "record triple (pid, remaining, locked) not found in capguard.c"
fi

if nm "$WORK/capguard_prod.o" 2>/dev/null | grep -q ' T sudo_capguard_test_reset'; then
	bad "test-only reset symbol is present in the production object"
else
	ok "production object exports no sudo_capguard_test_reset symbol"
fi

if grep -Eq 'sudo_capguard_(clear|unlock|set_locked|force_reset|reset_marker)' "$HEADER"; then
	bad "public header exposes a marker-clearing API"
else
	ok "public API has no marker-clearing function"
fi

if grep -nE 'atomic_store(_explicit)?\(&[a-z_]+->locked,\s*0' "$SRC"; then
	bad "source stores 0 into the irreversible locked marker"
else
	ok "no code path clears the locked marker once set"
fi

# The four required boundaries must each have a named scenario in the
# harness so the coverage is explicit and auditable.
for marker in \
	'boundary: setuid after downgrade' \
	'boundary: partial capability set' \
	'boundary: child process inheritance' \
	'boundary: concurrent downgrade'; do
	if grep -Fq "$marker" "$WORK/harness.out"; then
		ok "boundary covered and executed: $marker"
	else
		bad "boundary scenario missing from harness output: $marker"
	fi
done

# ------------------------------------------------------------------
# 6. Optional ThreadSanitizer run (only when the sanitizer is usable).
#    The perf threshold is relaxed under TSan's instrumentation; the
#    functional assertions and race detection still apply.
# ------------------------------------------------------------------
TSAN_OK=0
if echo 'int main(void){return 0;}' | "$CC_BIN" -fsanitize=thread -x c - -o "$WORK/tsan-probe" 2>/dev/null; then
	if "$CC_BIN" -O1 -g -fsanitize=thread \
		-DSUDO_CAPGUARD_UNIT_TEST -I"$ROOT_DIR/include" \
		-o "$WORK/capguard_test_tsan" "$HARNESS" "$SRC" -lpthread \
		2>> "$WORK/build.err"; then
		if CAPGUARD_PERF_LIMIT_MS=5000 "$WORK/capguard_test_tsan" \
			"$WORK/audit-tsan.jsonl" > "$WORK/tsan.out" 2>&1 && \
		   grep -q '^CAPGUARD_RESULT: PASS' "$WORK/tsan.out" && \
		   ! grep -q 'ThreadSanitizer: data race' "$WORK/tsan.out"; then
			ok "ThreadSanitizer run passed with no data races"
			TSAN_OK=1
		else
			bad "ThreadSanitizer run failed or reported a race"
			sed -n '1,80p' "$WORK/tsan.out" >&2
		fi
	else
		echo "SKIP: ThreadSanitizer build failed"
	fi
else
	echo "SKIP: ThreadSanitizer unavailable in this toolchain"
fi

echo "=============================================================="
echo " capguard verify summary: $PASS passed, $FAIL failed"
if [ "$FAIL" -ne 0 ]; then
	echo "CAPGUARD_VERIFY: FAIL" >&2
	exit 1
fi
echo "CAPGUARD_VERIFY: PASS"
exit 0
