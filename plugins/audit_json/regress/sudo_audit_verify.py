#!/usr/bin/env python3
"""
Verify a sudo audit_json hash-chain log (NDJSON, one record per line).

For every record the plugin stores:
    chain.seq         1-based position within the log file
    chain.prev_hash   record_hash of the previous line (all-zero for line 1)
    chain.record_hash SHA-256 over the exact on-disk payload bytes, i.e. the
                      line with the trailing ",\\"chain\\":{...}" object removed

This tool independently recomputes both hashes from the raw file bytes and
reports the first broken link, if any.  Editing a field, deleting or
reordering any record (including an entire single-record session), or
truncating inside an open session changes a hash or leaves a dangling
accept and is therefore detected.  A cut made exactly on a completed
session boundary leaves an internally consistent prefix; detecting that
requires an external anchor (e.g. shipping records off-host or storing a
head hash), which is outside the self-contained log itself.

Exit status: 0 if the whole file verifies, 1 if a tamper/integrity fault is
found, 2 on usage or parse errors.
"""

import argparse
import hashlib
import json
import sys

GENESIS = "0" * 64


def split_payload(raw_line: str):
    """Return (payload_bytes, chain_dict) for one raw log line."""
    marker = ',"chain":'
    idx = raw_line.rfind(marker)
    if idx < 0:
        raise ValueError("missing chain object")
    # The plugin hashes the record while its top-level object is still open,
    # i.e. the exact bytes preceding the chain object (no closing brace).
    payload = raw_line[:idx]
    # The line ends with the chain object's "}" followed by the top-level
    # object's closing "}"; drop the latter before parsing the chain alone.
    chain_text = raw_line[idx + len(marker):].rstrip("\n")
    if not chain_text.endswith("}}"):
        raise ValueError("malformed record terminator")
    chain_text = chain_text[:-1]
    chain = json.loads(chain_text)
    return payload, chain


def verify_file(path: str) -> int:
    faults = 0
    total = 0
    # The hash chain is global and append-only across the whole file: every
    # record commits the hash of the immediately preceding record regardless
    # of which privilege session it belonged to.  The first record uses the
    # all-zero genesis hash and seq starts at 1.  This makes deletion of even
    # an entire session break a link.
    expected_prev = GENESIS
    expected_seq = 1
    # Track per-session event kinds separately for lifecycle completeness.
    session_kinds = {}

    with open(path, "r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            if raw == "\n":
                continue
            total += 1
            line = raw.rstrip("\n")
            try:
                payload, chain = split_payload(line)
                seq = chain["seq"]
                prev_hash = chain["prev_hash"]
                record_hash = chain["record_hash"]
                full = json.loads(line)
                session_id = full["session"]["uuid"]
                event = full["event"]
            except (ValueError, KeyError, json.JSONDecodeError) as exc:
                print(f"line {lineno}: MALFORMED record: {exc}")
                faults += 1
                continue

            line_faults = []
            calc = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            if calc != record_hash:
                line_faults.append(
                    f"record_hash mismatch (calc {calc[:16]}... "
                    f"!= stored {record_hash[:16]}...)"
                )
            if prev_hash != expected_prev:
                line_faults.append(
                    "prev_hash does not match previous record "
                    f"(expected {expected_prev[:16]}..., "
                    f"got {prev_hash[:16]}...)"
                )
            if seq != expected_seq:
                line_faults.append(
                    f"seq gap/reorder (expected {expected_seq}, got {seq})"
                )

            if line_faults:
                faults += 1
                print(f"line {lineno} session {session_id[:8]} seq {seq}: "
                      "TAMPER " + "; ".join(line_faults))
            else:
                print(f"line {lineno} session {session_id[:8]} seq {seq}: OK "
                      f"hash={record_hash[:16]}...")

            # Advance the global chain only across an intact record.
            if not line_faults:
                expected_prev = record_hash
                expected_seq = seq + 1
                session_kinds.setdefault(session_id, []).append(event)

    # Lifecycle completeness: a session that records an "accept" actually ran
    # a command and must therefore be closed by an "exit" (normal/signal) or
    # terminal "error" event.  A lone surviving accept means its closing
    # record was deleted or the log was truncated.  reject-only sessions are
    # self-contained and need no closing event.
    for session_id, kinds in sorted(session_kinds.items()):
        if "accept" in kinds and not (
                "exit" in kinds or "error" in kinds):
            faults += 1
            print(f"session {session_id[:8]}: TAMPER incomplete session "
                  f"(events {kinds}: accepted command has no exit/error "
                  "record; log truncated or record deleted)")

    if total == 0:
        print(f"{path}: no audit records found")
        return 1
    if faults:
        print(f"FAIL: {faults} of {total} records failed integrity checks")
        return 1
    print(f"OK: {total} records, hash chain intact in {path}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify a sudo audit_json hash-chain audit log.")
    parser.add_argument("logfile", help="path to the NDJSON audit log")
    args = parser.parse_args()
    try:
        return verify_file(args.logfile)
    except OSError as exc:
        print(f"cannot open {args.logfile}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
