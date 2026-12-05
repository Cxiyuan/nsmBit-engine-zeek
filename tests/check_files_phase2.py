#!/usr/bin/env python3
"""Validate files.log sha256/entropy for the Phase 2 HTTP entity bodies.

http.log's /sensitive record supplies orig_fuids/resp_fuids. The matching
files.log records must carry the SHA256 of the full body and the Shannon
entropy computed by the HTTP-only entropy analyzer.
"""

from __future__ import annotations

import hashlib
import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures"))
import make_http_pcap  # noqa: E402

SENSITIVE_URI = "/sensitive"
ENTROPY_TOLERANCE = 1e-6


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = 0.0
    length = len(data)
    for count in counts:
        if count:
            probability = count / length
            total -= probability * math.log2(probability)
    return total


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


def get_single_fuid(path: str, lineno: int, record: dict, field: str) -> str | None:
    value = record.get(field)
    if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], str):
        fail(
            f"{path}:{lineno}: field {field!r} expected exactly 1 fuid string, "
            f"got {value!r}"
        )
        return None
    return value[0]


def find_by_fuid(path: str, records, fuid: str, kind: str) -> tuple[int, dict] | None:
    matches = [(lineno, record) for lineno, record in records if record.get("fuid") == fuid]
    if len(matches) != 1:
        fail(
            f"{path}: expected exactly 1 files.log record for {kind} fuid {fuid!r}, "
            f"found {len(matches)}"
        )
        return None
    return matches[0]


def check_file(path: str, records, fuid: str, kind: str, body: bytes) -> bool:
    match = find_by_fuid(path, records, fuid, kind)
    if match is None:
        return False
    lineno, record = match

    expected_sha256 = hashlib.sha256(body).hexdigest()
    actual_sha256 = record.get("sha256")
    if actual_sha256 != expected_sha256:
        fail(
            f"{path}:{lineno}: {kind} sha256 expected {expected_sha256!r}, "
            f"got {actual_sha256!r}"
        )
        return False

    expected_entropy = shannon_entropy(body)
    actual_entropy = record.get("entropy")
    if isinstance(actual_entropy, bool) or not isinstance(actual_entropy, (int, float)):
        fail(
            f"{path}:{lineno}: {kind} entropy must be numeric, got {actual_entropy!r}"
        )
        return False
    if abs(float(actual_entropy) - expected_entropy) > ENTROPY_TOLERANCE:
        fail(
            f"{path}:{lineno}: {kind} entropy expected {expected_entropy!r} "
            f"(tolerance {ENTROPY_TOLERANCE}), got {actual_entropy!r}"
        )
        return False

    print(
        f"files.log {kind} OK: {path}:{lineno}: fuid={fuid}, "
        f"sha256={actual_sha256}, entropy={actual_entropy}"
    )
    return True


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(f"usage: {argv[0]} <http.log> <files.log>", file=sys.stderr)
        return 2

    http_path, files_path = argv[1], argv[2]
    http_records, error = load_records(http_path)
    if error is not None:
        return error
    files_records, error = load_records(files_path)
    if error is not None:
        return error

    matches = [
        (lineno, record) for lineno, record in http_records
        if record.get("uri") == SENSITIVE_URI
    ]
    if len(matches) != 1:
        return fail(
            f"{http_path}: expected exactly 1 record with uri {SENSITIVE_URI!r}, "
            f"found {len(matches)}"
        )
    http_lineno, http_record = matches[0]

    request_fuid = get_single_fuid(http_path, http_lineno, http_record, "orig_fuids")
    response_fuid = get_single_fuid(http_path, http_lineno, http_record, "resp_fuids")
    if request_fuid is None or response_fuid is None:
        return 1

    if not check_file(
        files_path, files_records, request_fuid, "request body",
        make_http_pcap.SENSITIVE_REQUEST_BODY,
    ):
        return 1
    if not check_file(
        files_path, files_records, response_fuid, "response body",
        make_http_pcap.SENSITIVE_RESPONSE_BODY,
    ):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
