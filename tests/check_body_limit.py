#!/usr/bin/env python3
"""Validate FileExtract::default_limit cutoff semantics.

The limit run uses a test-only redef of FileExtract::default_limit = 4096.
The /form request body is 8192 bytes, so the extracted file must be the first
4096 bytes, files.log must mark extracted_cutoff=true, and sha256/entropy must
still be computed over the full body.
"""

from __future__ import annotations

import hashlib
import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures"))
import make_http_pcap  # noqa: E402

LIMIT = 4096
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


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(f"usage: {argv[0]} <http.log> <files.log> <extract-root>", file=sys.stderr)
        return 2

    http_path, files_path, extract_root = argv[1], argv[2], argv[3]
    http_records, error = load_records(http_path)
    if error is not None:
        return error
    files_records, error = load_records(files_path)
    if error is not None:
        return error

    full_body = make_http_pcap.FORM_BODY
    matches = [
        (lineno, record) for lineno, record in http_records
        if record.get("uri") == "/form"
    ]
    if len(matches) != 1:
        return fail(f"{http_path}: expected exactly 1 /form record, found {len(matches)}")
    http_lineno, http_record = matches[0]

    if http_record.get("req_body_status") != "ref":
        return fail(
            f"{http_path}:{http_lineno}: req_body_status expected 'ref', "
            f"got {http_record.get('req_body_status')!r}"
        )
    if http_record.get("req_body_size") != len(full_body):
        return fail(
            f"{http_path}:{http_lineno}: req_body_size expected {len(full_body)}, "
            f"got {http_record.get('req_body_size')!r}"
        )
    fuid = http_record.get("req_body_fuid")
    if not isinstance(fuid, str) or not fuid:
        return fail(f"{http_path}:{http_lineno}: req_body_fuid missing")

    file_matches = [
        (lineno, record) for lineno, record in files_records
        if record.get("fuid") == fuid
    ]
    if len(file_matches) != 1:
        return fail(f"{files_path}: expected exactly 1 record for fuid {fuid!r}, got {len(file_matches)}")
    files_lineno, files_record = file_matches[0]

    if files_record.get("extracted_cutoff") is not True:
        return fail(
            f"{files_path}:{files_lineno}: extracted_cutoff expected true, "
            f"got {files_record.get('extracted_cutoff')!r}"
        )
    if files_record.get("extracted_size") != LIMIT:
        return fail(
            f"{files_path}:{files_lineno}: extracted_size expected {LIMIT}, "
            f"got {files_record.get('extracted_size')!r}"
        )

    extracted = files_record.get("extracted")
    if not isinstance(extracted, str) or not extracted:
        return fail(f"{files_path}:{files_lineno}: extracted path missing")
    if extracted.startswith("/"):
        return fail(f"{files_path}:{files_lineno}: extracted path must be relative, got {extracted!r}")
    host_path = Path(extract_root) / extracted
    if not host_path.is_file():
        return fail(f"{files_path}:{files_lineno}: extracted file {host_path} missing")
    actual = host_path.read_bytes()
    if len(actual) != LIMIT:
        return fail(f"{host_path}: expected {LIMIT} bytes, got {len(actual)}")
    if actual != full_body[:LIMIT]:
        return fail(f"{host_path}: extracted bytes do not match the first {LIMIT} bytes of the body")

    expected_sha256 = hashlib.sha256(full_body).hexdigest()
    if files_record.get("sha256") != expected_sha256:
        return fail(
            f"{files_path}:{files_lineno}: sha256 must cover the full body {expected_sha256!r}, "
            f"got {files_record.get('sha256')!r}"
        )
    expected_entropy = shannon_entropy(full_body)
    actual_entropy = files_record.get("entropy")
    if isinstance(actual_entropy, bool) or not isinstance(actual_entropy, (int, float)):
        return fail(f"{files_path}:{files_lineno}: entropy must be numeric, got {actual_entropy!r}")
    if abs(float(actual_entropy) - expected_entropy) > ENTROPY_TOLERANCE:
        return fail(
            f"{files_path}:{files_lineno}: entropy must cover the full body {expected_entropy!r}, "
            f"got {actual_entropy!r}"
        )

    print(
        f"limit OK: fuid={fuid}, extracted_cutoff=true, extracted_size={LIMIT}, "
        f"file_bytes={len(actual)}, full_body={len(full_body)}, "
        f"sha256={expected_sha256}, entropy={actual_entropy}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
