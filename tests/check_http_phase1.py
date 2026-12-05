#!/usr/bin/env python3
"""Validate the Phase 1 HTTP enrichment fields in Zeek's JSON http.log.

Every non-empty line must be a JSON object. The log must contain exactly one
transaction for /phase1, and every enriched field must match the exact value
that the deterministic pcap fixture produces.
"""

from __future__ import annotations

import json
import sys

PHASE1_URI = "/phase1"
EXPECTED_FIELDS = {
    "x_real_ip": "203.0.113.10, 203.0.113.11",
    "via": "1.1 proxy1; Forwarded: for=192.0.2.50",
    "orig_content_type": "application/x-www-form-urlencoded",
    "resp_content_type": "text/plain",
    # Zeek's http_request version argument is the request-line version token
    # ("1.1"), which is also what the stock http.log version field contains.
    "raw_http_version": "1.1",
    "upgrade": "nsmbit-test-proto",
}
EXPECTED_HEADER_ORDER = [
    "HOST",
    "USER-AGENT",
    "X-REAL-IP",
    "TRUE-CLIENT-IP",
    "VIA",
    "FORWARDED",
    "CONTENT-TYPE",
    "UPGRADE",
]
EXPECTED_LATENCY = 0.02
LATENCY_TOLERANCE = 0.0005
VERSION_URI = "/version-probe"
EXPECTED_REQUEST_VERSION = "1.0"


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


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} <http.log>", file=sys.stderr)
        return 2

    path = argv[1]
    records, error = load_records(path)
    if error is not None:
        return error

    phase1_records = [
        (lineno, record) for lineno, record in records if record.get("uri") == PHASE1_URI
    ]
    if len(phase1_records) != 1:
        return fail(
            f"{path}: expected exactly 1 record with uri {PHASE1_URI!r}, "
            f"found {len(phase1_records)}"
        )
    lineno, record = phase1_records[0]

    for field, expected in EXPECTED_FIELDS.items():
        if field not in record:
            return fail(f"{path}:{lineno}: field {field!r} is missing")
        actual = record[field]
        if not isinstance(actual, str) or actual != expected:
            return fail(
                f"{path}:{lineno}: field {field!r} expected {expected!r}, got {actual!r}"
            )

    header_order = record.get("header_order")
    if not isinstance(header_order, list) or not all(
        isinstance(name, str) for name in header_order
    ):
        return fail(f"{path}:{lineno}: header_order must be a JSON array of strings")
    if header_order != EXPECTED_HEADER_ORDER:
        return fail(
            f"{path}:{lineno}: header_order expected {EXPECTED_HEADER_ORDER!r}, "
            f"got {header_order!r}"
        )

    latency = record.get("resp_latency")
    if isinstance(latency, bool) or not isinstance(latency, (int, float)):
        return fail(f"{path}:{lineno}: resp_latency must be numeric, got {latency!r}")
    if abs(float(latency) - EXPECTED_LATENCY) > LATENCY_TOLERANCE:
        return fail(
            f"{path}:{lineno}: resp_latency expected ~{EXPECTED_LATENCY}s "
            f"(tolerance {LATENCY_TOLERANCE}s), got {latency!r}"
        )

    version_records = [
        (record_lineno, candidate)
        for record_lineno, candidate in records
        if candidate.get("uri") == VERSION_URI
    ]
    if len(version_records) != 1:
        return fail(
            f"{path}: expected exactly 1 record with uri {VERSION_URI!r}, "
            f"found {len(version_records)}"
        )
    version_lineno, version_record = version_records[0]
    if version_record.get("raw_http_version") != EXPECTED_REQUEST_VERSION:
        return fail(
            f"{path}:{version_lineno}: raw_http_version expected "
            f"{EXPECTED_REQUEST_VERSION!r} (request line; the response is HTTP/1.1), "
            f"got {version_record.get('raw_http_version')!r}"
        )
    # Zeek's stock http.log version field follows the response version once a
    # response is seen. Asserting it stays "1.1" proves raw_http_version really
    # came from the request line rather than from the response.
    if version_record.get("version") != "1.1":
        return fail(
            f"{path}:{version_lineno}: stock version field expected '1.1' "
            f"(response version), got {version_record.get('version')!r}"
        )

    print(
        f"http.log Phase 1 OK: {path}:{lineno}: "
        f"x_real_ip={record['x_real_ip']!r}, via={record['via']!r}, "
        f"orig_content_type={record['orig_content_type']!r}, "
        f"resp_content_type={record['resp_content_type']!r}, "
        f"raw_http_version={record['raw_http_version']!r}, "
        f"upgrade={record['upgrade']!r}, "
        f"header_order={header_order!r}, resp_latency={latency}"
    )
    print(
        f"http.log request version OK: {path}:{version_lineno}: "
        f"raw_http_version={version_record['raw_http_version']!r} "
        f"while stock version={version_record['version']!r} (response)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
