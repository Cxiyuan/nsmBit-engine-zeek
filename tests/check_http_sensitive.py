#!/usr/bin/env python3
"""Validate raw sensitive HTTP fields in Zeek's JSON http.log.

The expected header values and entity bodies are imported from the pcap
generator, so the assertions use the exact bytes that were put on the wire.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures"))
import make_http_pcap  # noqa: E402

SENSITIVE_URI = "/sensitive"
BINARY_URI = "/binary"
EXPECTED_COOKIE = "\n".join(make_http_pcap.SENSITIVE_COOKIE_VALUES)
EXPECTED_SET_COOKIE = "\n".join(make_http_pcap.SENSITIVE_SET_COOKIE_VALUES)
EXPECTED_AUTHORIZATION = "\n".join(make_http_pcap.SENSITIVE_AUTHORIZATION_VALUES)
EXPECTED_REQ_BODY = make_http_pcap.SENSITIVE_REQUEST_BODY[:4096].decode("ascii")
EXPECTED_RESP_BODY = make_http_pcap.SENSITIVE_RESPONSE_BODY[:2048].decode("ascii")


def expected_escaped_body(data: bytes) -> str:
    """Mirror Zeek's JSON HEX escaping for a body that starts with a bad byte.

    Once an invalid/control byte is seen, non-printable bytes are written as
    the literal text ``\\xNN`` (lower-case hex) and printable ASCII is kept
    verbatim. RapidJSON then doubles the backslashes in the JSON text, so a
    JSON parser yields these literal ``\\xNN`` sequences.
    """
    parts = []
    for byte in data:
        if 32 <= byte < 127:
            parts.append(chr(byte))
        else:
            parts.append(f"\\x{byte:02x}")
    return "".join(parts)


EXPECTED_BINARY_REQ_BODY = expected_escaped_body(make_http_pcap.BINARY_REQUEST_BODY)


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

    checks = (
        ("cookie", EXPECTED_COOKIE),
        ("set_cookie", EXPECTED_SET_COOKIE),
        ("authorization", EXPECTED_AUTHORIZATION),
        ("req_body", EXPECTED_REQ_BODY),
        ("resp_body", EXPECTED_RESP_BODY),
    )
    for field, expected in checks:
        if field not in sensitive_record:
            return fail(f"{path}:{sensitive_lineno}: field {field!r} is missing")
        actual = sensitive_record[field]
        if not isinstance(actual, str) or actual != expected:
            return fail(
                f"{path}:{sensitive_lineno}: field {field!r} expected "
                f"{len(expected)} bytes of exact content, got {actual!r}"
            )

    if sensitive_record.get("request_body_len") != len(make_http_pcap.SENSITIVE_REQUEST_BODY):
        return fail(
            f"{path}:{sensitive_lineno}: request_body_len expected "
            f"{len(make_http_pcap.SENSITIVE_REQUEST_BODY)}, "
            f"got {sensitive_record.get('request_body_len')!r}"
        )
    if sensitive_record.get("response_body_len") != len(make_http_pcap.SENSITIVE_RESPONSE_BODY):
        return fail(
            f"{path}:{sensitive_lineno}: response_body_len expected "
            f"{len(make_http_pcap.SENSITIVE_RESPONSE_BODY)}, "
            f"got {sensitive_record.get('response_body_len')!r}"
        )

    if "req_body" not in binary_record:
        return fail(f"{path}:{binary_lineno}: req_body is missing for {BINARY_URI}")
    if binary_record["req_body"] != EXPECTED_BINARY_REQ_BODY:
        return fail(
            f"{path}:{binary_lineno}: req_body expected the exact JSON-escaped "
            f"form {EXPECTED_BINARY_REQ_BODY!r}, got {binary_record['req_body']!r}"
        )
    if binary_record.get("request_body_len") != len(make_http_pcap.BINARY_REQUEST_BODY):
        return fail(
            f"{path}:{binary_lineno}: request_body_len expected "
            f"{len(make_http_pcap.BINARY_REQUEST_BODY)}, "
            f"got {binary_record.get('request_body_len')!r}"
        )

    print(
        f"http.log sensitive OK: {path}:{sensitive_lineno}: "
        f"cookie={EXPECTED_COOKIE!r}, set_cookie={EXPECTED_SET_COOKIE!r}, "
        f"authorization={EXPECTED_AUTHORIZATION!r}, "
        f"req_body={len(EXPECTED_REQ_BODY)}/{len(make_http_pcap.SENSITIVE_REQUEST_BODY)} "
        f"bytes sha256={hashlib.sha256(EXPECTED_REQ_BODY.encode()).hexdigest()}, "
        f"resp_body={len(EXPECTED_RESP_BODY)}/{len(make_http_pcap.SENSITIVE_RESPONSE_BODY)} "
        f"bytes sha256={hashlib.sha256(EXPECTED_RESP_BODY.encode()).hexdigest()}"
    )
    print(
        f"http.log binary body OK: {path}:{binary_lineno}: "
        f"req_body={binary_record['req_body']!r} "
        f"({len(make_http_pcap.BINARY_REQUEST_BODY)} raw bytes)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
