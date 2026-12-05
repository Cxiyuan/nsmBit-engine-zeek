#!/usr/bin/env python3
"""Validate the JSON conn.log produced by the engine-zeek smoke test.

Only the Python standard library is used. Every non-empty line must be a JSON
object, and the log must contain exactly one connection record matching the
minimal pcap fixture. Malformed or truncated JSON, extra records, and field
mismatches all fail with exit code 1.
"""

from __future__ import annotations

import json
import sys

EXPECTED_FIELDS = {
    "id.orig_h": "192.0.2.1",
    "id.orig_p": 40000,
    "id.resp_h": "192.0.2.2",
    "id.resp_p": 5353,
    "proto": "udp",
}
EXPECTED_TS = 1704067200.0


def fail(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return 1


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} <conn.log>", file=sys.stderr)
        return 2

    path = argv[1]
    try:
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.readlines()
    except OSError as exc:
        return fail(f"cannot read {path}: {exc}")

    records = []
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            return fail(f"{path}:{lineno}: invalid JSON: {exc}")
        if not isinstance(record, dict):
            return fail(f"{path}:{lineno}: log line is not a JSON object")
        records.append((lineno, record))

    if len(records) != 1:
        return fail(f"{path}: expected exactly 1 connection record, found {len(records)}")

    lineno, record = records[0]
    for field, expected in EXPECTED_FIELDS.items():
        if field not in record:
            return fail(f"{path}:{lineno}: missing field {field!r}")
        actual = record[field]
        if actual != expected or isinstance(actual, bool):
            return fail(
                f"{path}:{lineno}: field {field!r} expected {expected!r}, got {actual!r}"
            )

    uid = record.get("uid")
    if not isinstance(uid, str) or not uid:
        return fail(f"{path}:{lineno}: uid must be a non-empty string, got {uid!r}")

    ts = record.get("ts")
    if isinstance(ts, bool) or not isinstance(ts, (int, float)):
        return fail(f"{path}:{lineno}: ts must be numeric, got {ts!r}")
    if float(ts) != EXPECTED_TS:
        return fail(f"{path}:{lineno}: ts expected {EXPECTED_TS!r}, got {ts!r}")

    print(
        f"conn.log OK: {path}: 1 JSON record, ts={ts}, uid={uid}, "
        f"id.orig_h={record['id.orig_h']}, id.orig_p={record['id.orig_p']}, "
        f"id.resp_h={record['id.resp_h']}, id.resp_p={record['id.resp_p']}, "
        f"proto={record['proto']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
