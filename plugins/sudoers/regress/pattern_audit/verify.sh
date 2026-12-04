#!/bin/sh
#
# Acceptance verification for the sudoers argument-pattern strictness audit.
#
# Checks the stated acceptance contract:
#   * the three risky rule groups (bare glob, cross-argument glob, broad
#     regex) are detected as danger with stable codes and a tightened,
#     self-safe anchored regex suggestion;
#   * the safe rule set produces zero warn/danger findings.
#
# Usage: verify.sh [path-to-sudoers-audit]
# The C unit test check_pattern_audit is also run when its binary is present.

set -u

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
AUDIT=${1:-"$SCRIPT_DIR/../../sudoers-audit"}
RISKY="$SCRIPT_DIR/risky.sudoers"
SAFE="$SCRIPT_DIR/safe.sudoers"
CHECK="$SCRIPT_DIR/../../check_pattern_audit"
TMPDIR=$(mktemp -d 2>/dev/null || echo /tmp)
RISKY_TXT="$TMPDIR/pa-risky.txt"
SAFE_TXT="$TMPDIR/pa-safe.txt"
RISKY_JSON="$TMPDIR/pa-risky.json"
SAFE_JSON="$TMPDIR/pa-safe.json"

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

if [ ! -x "$AUDIT" ]; then
    echo "error: sudoers-audit binary not found or not executable: $AUDIT" >&2
    echo "Build it first with: make -C plugins/sudoers sudoers-audit" >&2
    exit 2
fi

echo "=============================================================="
echo " Risky rule groups: $RISKY"
echo "=============================================================="
"$AUDIT" --verbose "$RISKY" >"$RISKY_TXT" 2>&1
RC_RISKY=$?
cat "$RISKY_TXT"

echo "=============================================================="
echo " Safe rules: $SAFE"
echo "=============================================================="
"$AUDIT" --verbose "$SAFE" >"$SAFE_TXT" 2>&1
RC_SAFE=$?
cat "$SAFE_TXT"

echo "=============================================================="
echo " Assertions"
echo "=============================================================="

# Exit-code gate: default fail-level is warn; risky must fail, safe must pass.
if [ "$RC_RISKY" -eq 1 ]; then
    ok "risky fixture exits 1 (findings at warn/danger threshold)"
else
    bad "risky fixture exit code was $RC_RISKY (expected 1)"
fi
if [ "$RC_SAFE" -eq 0 ]; then
    ok "safe fixture exits 0 (no warn/danger findings)"
else
    bad "safe fixture exit code was $RC_SAFE (expected 0)"
fi

# The three acceptance groups must carry the expected risk codes.
for code in GLOB_STAR_ANY GLOB_STAR_CROSS_ARGUMENTS REGEX_BROAD_ANY; do
    if grep -q "$code" "$RISKY_TXT"; then
	ok "risky report contains risk code $code"
    else
	bad "risky report missing risk code $code"
    fi
done

# Each risky rule gets a tightened suggestion that is an anchored regex.
SUG_COUNT=$(grep -c 'suggested tightening:' "$RISKY_TXT" || true)
if [ "$SUG_COUNT" -ge 3 ]; then
    ok "at least 3 tightened suggestions emitted (found $SUG_COUNT)"
else
    bad "expected >= 3 tightened suggestions, found $SUG_COUNT"
fi
if grep 'suggested tightening:' "$RISKY_TXT" | grep -Eq '\^.*\$$'; then
    ok "suggested rewrites are anchored ^...\$ patterns"
else
    bad "no anchored regex suggestion found"
fi
if grep 'suggested tightening:' "$RISKY_TXT" | grep -qE '\.\*'; then
    bad "a suggestion still contains a broad '.*' construct"
else
    ok "suggested rewrites contain no broad '.*' construct"
fi
if grep 'suggested tightening:' "$RISKY_TXT" | grep -qE '(^| )\*( |$)'; then
    bad "a suggestion still contains a bare standalone '*' argument"
else
    ok "suggested rewrites contain no bare standalone '*' argument"
fi

# Safe report must not contain any warn/danger rule header.
if grep -E '^\[(warn|danger)\]' "$SAFE_TXT"; then
    bad "safe fixture produced warn/danger rule headers (false positive)"
else
    ok "safe fixture has zero warn/danger rule headers (zero false positives)"
fi

# JSON cross-check with python3 when available.
if command -v python3 >/dev/null 2>&1; then
    "$AUDIT" --json "$RISKY" >"$RISKY_JSON" 2>"$TMPDIR/pa-json.err" || true
    "$AUDIT" --json "$SAFE" >"$SAFE_JSON" 2>>"$TMPDIR/pa-json.err" || true
    python3 - "$RISKY_JSON" "$SAFE_JSON" <<'PYEOF'
import json, sys

failures = []

def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)

risky = load(sys.argv[1])
safe = load(sys.argv[2])
rules = risky["rules"]
if risky["summary"]["danger"] != 3 or risky["summary"]["rules"] != 3:
    failures.append("risky summary wrong: %r" % risky["summary"])
if safe["summary"]["warn"] != 0 or safe["summary"]["danger"] != 0:
    failures.append("safe summary wrong: %r" % safe["summary"])

def find(cmnd_suffix, args_exact=None, args_contains=None):
    for r in rules:
        cmnd = r.get("cmnd") or ""
        args = r.get("args") or ""
        if cmnd.endswith(cmnd_suffix) and (args_exact is None or args == args_exact) \
                and (args_contains is None or args_contains in args):
            return r
    return None

g1 = find("/usr/bin/vim", args_exact="*")
if not g1 or g1["severity"] != "danger":
    failures.append("group1 (vim *) not danger: %r" % (g1,))
elif not any(f["code"] == "GLOB_STAR_ANY" for f in g1["findings"]):
    failures.append("group1 missing GLOB_STAR_ANY")
elif not g1.get("suggested_spec") or "^" not in g1["suggested_spec"]:
    failures.append("group1 missing tightened suggestion")
else:
    print("PASS: json group1 vim * -> danger + %s" % g1["suggested_args"])

g2 = find("/usr/bin/find", args_exact="/var/log -name *.log")
if not g2 or g2["severity"] != "danger":
    failures.append("group2 (find glob) not danger: %r" % (g2,))
elif not any(f["code"] == "GLOB_STAR_CROSS_ARGUMENTS" for f in g2["findings"]):
    failures.append("group2 missing GLOB_STAR_CROSS_ARGUMENTS")
elif not g2.get("suggested_spec"):
    failures.append("group2 missing tightened suggestion")
else:
    print("PASS: json group2 find glob -> danger + %s" % g2["suggested_args"])

g3 = find("/usr/bin/awk", args_contains=".*")
if not g3 or g3["severity"] != "danger":
    failures.append("group3 (awk regex) not danger: %r" % (g3,))
elif not any(f["code"] == "REGEX_BROAD_ANY" for f in g3["findings"]):
    failures.append("group3 missing REGEX_BROAD_ANY")
elif not g3.get("suggested_args") or ".*" in g3["suggested_args"]:
    failures.append("group3 suggestion not tightened: %r" % (g3.get("suggested_args"),))
else:
    print("PASS: json group3 awk regex -> danger + %s" % g3["suggested_args"])

summ = safe["summary"]
if summ["warn"] != 0 or summ["danger"] != 0:
    failures.append("safe fixture summary has warn=%s danger=%s" %
        (summ["warn"], summ["danger"]))
for r in safe["rules"]:
    if r["severity"] in ("warn", "danger"):
        failures.append("safe rule flagged: %s %s -> %s" %
            (r.get("cmnd"), r.get("args"), r["severity"]))
print("PASS: json safe fixture: %d rules, warn=%d danger=%d" %
    (summ["rules"], summ["warn"], summ["danger"]))

if failures:
    for f in failures:
        print("FAIL: " + f, file=sys.stderr)
    sys.exit(1)
PYEOF
    if [ $? -eq 0 ]; then
	ok "JSON acceptance assertions (3 groups + safe set)"
    else
	bad "JSON acceptance assertions failed"
    fi
else
    echo "note: python3 not available; skipped JSON assertions"
fi

# Run the in-repo C unit contract test when built.
if [ -x "$CHECK" ]; then
    if "$CHECK" -v; then
	ok "check_pattern_audit unit contract passed"
    else
	bad "check_pattern_audit unit contract failed"
    fi
else
    echo "note: $CHECK not built; skipping C unit check"
fi

rm -rf "$TMPDIR"

echo "=============================================================="
echo " Result: $PASS passed, $FAIL failed"
echo "=============================================================="
if [ "$FAIL" -ne 0 ]; then
    exit 1
fi
exit 0
