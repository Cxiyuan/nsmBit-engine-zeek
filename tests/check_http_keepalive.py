#!/usr/bin/env python3
"""Validate per-transaction enrichment on a keep-alive HTTP connection.

The pcap fixture sends two requests on one TCP connection with deliberately
different latency and header sets. Both http.log records must match their own
transaction and must not inherit fields from the other transaction.
"""

from __future__ import annotations

import json
import sys

URI1 = "/keepalive-1"
URI2 = "/keepalive-2"
EXPECTED_LATENCY1 = 0.02
EXPECTED_LATENCY2 = 0.03
LATENCY_TOLERANCE = 0.0005
EXPECTED_HEADER_ORDER1 = [
    "HOST", "USER-AGENT", "X-REAL-IP", "VIA", "UPGRADE", "CONTENT-TYPE",
]
EXPECTED_HEADER_ORDER2 = ["HOST", "USER-AGENT", "CONTENT-TYPE"]
EXPECTED_FIELDS1 = {
    "x_real_ip": "203.0.113.20",
    "via": "1.1 proxy-ka",
    "upgrade": "ka-upgrade",
    "orig_content_type": "text/plain",
    "resp_content_type": "text/plain",
}
EXPECTED_FIELDS2 = {
    "orig_content_type": "application/json",
    "resp_content_type": "application/json",
}
ABSENT_FROM_TRANSACTION2 = ("x_real_ip", "via", "upgrade")


def fail(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return 1


def load_records(path: str) -> tuple[list[tuple[int, dict]], int | None]:
    records = []
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for lineno, line in enumerate(handle, 1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as exc:
                    return [], fail(f"{path}:{lineno}: invalid JSON: {exc}")
                if not isinstance(record, dict):
                    return [], fail(f"{path}:{lineno}: log line is not a JSON object")
                records.append((lineno, record))
    except OSError as exc:
        return [], fail(f"cannot read {path}: {exc}")
    return records, None


def find_one(path: str, records, uri: str) -> tuple[int, dict] | None:
    matches = [(lineno, record) for lineno, record in records if record.get("uri") == uri]
    if len(matches) != 1:
        fail(f"{path}: expected exactly 1 record with uri {uri!r}, found {len(matches)}")
        return None
    return matches[0]


def require_header_order(path: str, lineno: int, record: dict, expected: list[str]) -> bool:
    actual = record.get("header_order")
    if not isinstance(actual, list) or not all(isinstance(name, str) for name in actual):
        fail(f"{path}:{lineno}: header_order must be a JSON array of strings")
        return False
    if actual != expected:
        fail(f"{path}:{lineno}: header_order expected {expected!r}, got {actual!r}")
        return False
    return True


def require_latency(path: str, lineno: int, record: dict, expected: float) -> bool:
    actual = record.get("resp_latency")
    if isinstance(actual, bool) or not isinstance(actual, (int, float)):
        fail(f"{path}:{lineno}: resp_latency must be numeric, got {actual!r}")
        return False
    if abs(float(actual) - expected) > LATENCY_TOLERANCE:
        fail(
            f"{path}:{lineno}: resp_latency expected ~{expected}s "
            f"(tolerance {LATENCY_TOLERANCE}s), got {actual!r}"
        )
        return False
    return True


def require_fields(path: str, lineno: int, record: dict, expected: dict) -> bool:
    for field, expected_value in expected.items():
        actual = record.get(field)
        if actual != expected_value:
            fail(
                f"{path}:{lineno}: field {field!r} expected {expected_value!r}, "
                f"got {actual!r}"
            )
            return False
    return True


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} <http.log>", file=sys.stderr)
        return 2

    path = argv[1]
    records, error = load_records(path)
    if error is not None:
        return error

    first = find_one(path, records, URI1)
    second = find_one(path, records, URI2)
    if first is None or second is None:
        return 1
    lineno1, record1 = first
    lineno2, record2 = second

    if record1.get("uid") != record2.get("uid"):
        return fail(
            f"{path}: {URI1} and {URI2} must share one connection uid, got "
            f"{record1.get('uid')!r} and {record2.get('uid')!r}"
        )
    if record1.get("trans_depth") != 1 or record2.get("trans_depth") != 2:
        return fail(
            f"{path}: trans_depth expected 1 and 2, got "
            f"{record1.get('trans_depth')!r} and {record2.get('trans_depth')!r}"
        )

    if not require_header_order(path, lineno1, record1, EXPECTED_HEADER_ORDER1):
        return 1
    if not require_header_order(path, lineno2, record2, EXPECTED_HEADER_ORDER2):
        return 1
    if not require_fields(path, lineno1, record1, EXPECTED_FIELDS1):
        return 1
    if not require_fields(path, lineno2, record2, EXPECTED_FIELDS2):
        return 1
    for field in ABSENT_FROM_TRANSACTION2:
        if field in record2:
            return fail(
                f"{path}:{lineno2}: field {field!r} must be absent on {URI2} "
                f"(not inherited from {URI1}), got {record2[field]!r}"
            )
    if not require_latency(path, lineno1, record1, EXPECTED_LATENCY1):
        return 1
    if not require_latency(path, lineno2, record2, EXPECTED_LATENCY2):
        return 1

    print(
        f"http.log keep-alive OK: {path}:{lineno1}/{lineno2}: "
        f"uid={record1['uid']}, trans_depth=1/2, "
        f"resp_latency={record1['resp_latency']}/{record2['resp_latency']}, "
        f"header_order1={record1['header_order']!r}, "
        f"header_order2={record2['header_order']!r}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
