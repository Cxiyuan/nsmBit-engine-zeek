#!/usr/bin/env python3
"""Assert that sensitive HTTP fields are absent when capture is disabled.

The same pcap used by the enabled run is analyzed with
tests/fixtures/disable_sensitive.zeek (capture_sensitive_http = F). The
/sensitive and /binary transactions must still be logged, but none of the raw
sensitive fields may be present.
"""

from __future__ import annotations

import json
import sys

SENSITIVE_URI = "/sensitive"
BINARY_URI = "/binary"
SENSITIVE_FIELDS = ("cookie", "set_cookie", "authorization", "req_body", "resp_body")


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


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} <http.log>", file=sys.stderr)
        return 2

    path = argv[1]
    records, error = load_records(path)
    if error is not None:
        return error

    sensitive = find_one(path, records, SENSITIVE_URI)
    binary = find_one(path, records, BINARY_URI)
    if sensitive is None or binary is None:
        return 1
    sensitive_lineno, sensitive_record = sensitive
    binary_lineno, binary_record = binary

    for field in SENSITIVE_FIELDS:
        if field in sensitive_record:
            return fail(
                f"{path}:{sensitive_lineno}: field {field!r} must be absent when "
                f"capture_sensitive_http=F, got {sensitive_record[field]!r}"
            )
    if "req_body" in binary_record:
        return fail(
            f"{path}:{binary_lineno}: req_body must be absent when "
            f"capture_sensitive_http=F, got {binary_record['req_body']!r}"
        )

    # The transactions themselves must still be logged normally.
    if sensitive_record.get("status_code") != 200:
        return fail(
            f"{path}:{sensitive_lineno}: status_code expected 200, "
            f"got {sensitive_record.get('status_code')!r}"
        )
    if sensitive_record.get("response_body_len") != 3000:
        return fail(
            f"{path}:{sensitive_lineno}: response_body_len expected 3000, "
            f"got {sensitive_record.get('response_body_len')!r}"
        )

    print(
        f"http.log sensitive-disabled OK: {path}:{sensitive_lineno}: "
        f"none of {list(SENSITIVE_FIELDS)!r} present; "
        f"{BINARY_URI} has no req_body; status_code=200, response_body_len=3000"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
