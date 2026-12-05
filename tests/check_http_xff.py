#!/usr/bin/env python3
"""Validate the X-Forwarded-For handling in Zeek's JSON http.log.

Every non-empty line must be a JSON object. The log must contain exactly one
request for /xff-test with the exact expected joined header value, and exactly
one request for /no-xff without an xff field.
"""

from __future__ import annotations

import json
import sys

XFF_URI = "/xff-test"
EXPECTED_XFF = "203.0.113.7, 198.51.100.9, 192.0.2.44"
PLAIN_URI = "/no-xff"
# These fields are enrichment-only: the /no-xff request/response does not
# carry the corresponding headers, so each field must be absent rather than
# logged as an empty string. header_order, resp_latency and raw_http_version
# are present on every request and are intentionally not listed here.
MISSING_ENRICHMENT_FIELDS = (
    "x_real_ip",
    "via",
    "orig_content_type",
    "resp_content_type",
    "upgrade",
)


def fail(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return 1


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} <http.log>", file=sys.stderr)
        return 2

    path = argv[1]
    records = []
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for lineno, line in enumerate(handle, 1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as exc:
                    return fail(f"{path}:{lineno}: invalid JSON: {exc}")
                if not isinstance(record, dict):
                    return fail(f"{path}:{lineno}: log line is not a JSON object")
                records.append((lineno, record))
    except OSError as exc:
        return fail(f"cannot read {path}: {exc}")

    xff_records = [(lineno, record) for lineno, record in records if record.get("uri") == XFF_URI]
    if len(xff_records) != 1:
        return fail(f"{path}: expected exactly 1 record with uri {XFF_URI!r}, found {len(xff_records)}")
    xff_lineno, xff_record = xff_records[0]
    if "xff" not in xff_record:
        return fail(f"{path}:{xff_lineno}: xff field is missing for {XFF_URI}")
    actual = xff_record["xff"]
    if not isinstance(actual, str):
        return fail(f"{path}:{xff_lineno}: xff field is not a string: {actual!r}")
    if actual != EXPECTED_XFF:
        return fail(
            f"{path}:{xff_lineno}: xff expected {EXPECTED_XFF!r}, got {actual!r}"
        )

    plain_records = [(lineno, record) for lineno, record in records if record.get("uri") == PLAIN_URI]
    if len(plain_records) != 1:
        return fail(f"{path}: expected exactly 1 record with uri {PLAIN_URI!r}, found {len(plain_records)}")
    plain_lineno, plain_record = plain_records[0]
    if "xff" in plain_record:
        return fail(
            f"{path}:{plain_lineno}: xff field must be absent for {PLAIN_URI}, got {plain_record['xff']!r}"
        )
    for field in MISSING_ENRICHMENT_FIELDS:
        if field in plain_record:
            return fail(
                f"{path}:{plain_lineno}: field {field!r} must be absent for "
                f"{PLAIN_URI}, got {plain_record[field]!r}"
            )

    print(
        f"http.log OK: {path}: xff={actual!r} for {XFF_URI}; "
        f"{PLAIN_URI} has no xff field and none of "
        f"{list(MISSING_ENRICHMENT_FIELDS)!r}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
