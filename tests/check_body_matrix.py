#!/usr/bin/env python3
"""Validate the full HTTP body-extraction matrix.

Each BODY_CASES entry from tests/fixtures/make_http_pcap.py is checked in both
http.log (fuid/size/status/encoding) and files.log (extracted path, size,
cutoff, sha256, entropy). The extracted file on the host is read and compared
byte-for-byte with the expected body.
"""

from __future__ import annotations

import hashlib
import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures"))
import make_http_pcap  # noqa: E402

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


def find_one(path: str, records, uri: str) -> tuple[int, dict] | None:
    matches = [(lineno, record) for lineno, record in records if record.get("uri") == uri]
    if len(matches) != 1:
        fail(f"{path}: expected exactly 1 record with uri {uri!r}, found {len(matches)}")
        return None
    return matches[0]


def find_files_record(path: str, records, fuid: str) -> tuple[int, dict] | None:
    matches = [(lineno, record) for lineno, record in records if record.get("fuid") == fuid]
    if len(matches) != 1:
        fail(f"{path}: expected exactly 1 files.log record for fuid {fuid!r}, found {len(matches)}")
        return None
    return matches[0]


def extracted_path(extract_root: str, extracted: str) -> Path:
    if extracted.startswith("/"):
        raise ValueError(f"files.log extracted must be relative to FileExtract::prefix, got {extracted!r}")
    return Path(extract_root) / extracted


def check_extracted(prefix: str, files_path: str, files_records, fuid: str,
                    expected: bytes, extract_root: str) -> bool:
    match = find_files_record(files_path, files_records, fuid)
    if match is None:
        return False
    lineno, record = match

    extracted = record.get("extracted")
    if not isinstance(extracted, str) or not extracted:
        fail(f"{files_path}:{lineno}: extracted missing for fuid {fuid!r}: {extracted!r}")
        return False
    try:
        host_path = extracted_path(extract_root, extracted)
    except ValueError as exc:
        fail(f"{files_path}:{lineno}: {exc}")
        return False
    if not host_path.is_file():
        fail(f"{files_path}:{lineno}: extracted file {host_path} does not exist")
        return False
    actual_bytes = host_path.read_bytes()
    if actual_bytes != expected:
        fail(
            f"{files_path}:{lineno}: extracted bytes for fuid {fuid!r} do not match "
            f"the expected {len(expected)}-byte body (got {len(actual_bytes)} bytes)"
        )
        return False

    if record.get("extracted_size") != len(expected):
        fail(
            f"{files_path}:{lineno}: extracted_size expected {len(expected)}, "
            f"got {record.get('extracted_size')!r}"
        )
        return False
    if record.get("extracted_cutoff") is not False:
        fail(
            f"{files_path}:{lineno}: extracted_cutoff expected false, "
            f"got {record.get('extracted_cutoff')!r}"
        )
        return False
    expected_sha256 = hashlib.sha256(expected).hexdigest()
    if record.get("sha256") != expected_sha256:
        fail(
            f"{files_path}:{lineno}: sha256 expected {expected_sha256!r}, "
            f"got {record.get('sha256')!r}"
        )
        return False
    expected_entropy = shannon_entropy(expected)
    actual_entropy = record.get("entropy")
    if isinstance(actual_entropy, bool) or not isinstance(actual_entropy, (int, float)):
        fail(f"{files_path}:{lineno}: entropy must be numeric, got {actual_entropy!r}")
        return False
    if abs(float(actual_entropy) - expected_entropy) > ENTROPY_TOLERANCE:
        fail(
            f"{files_path}:{lineno}: entropy expected {expected_entropy!r}, "
            f"got {actual_entropy!r}"
        )
        return False
    if record.get("missing_bytes") != 0:
        fail(f"{files_path}:{lineno}: missing_bytes expected 0, got {record.get('missing_bytes')!r}")
        return False
    if record.get("overflow_bytes") != 0:
        fail(f"{files_path}:{lineno}: overflow_bytes expected 0, got {record.get('overflow_bytes')!r}")
        return False
    if record.get("timedout") is not False:
        fail(f"{files_path}:{lineno}: timedout expected false, got {record.get('timedout')!r}")
        return False

    print(
        f"{prefix} OK: fuid={fuid}, size={len(expected)}, "
        f"sha256={expected_sha256}, entropy={actual_entropy}, "
        f"extracted={extracted}"
    )
    return True


def check_encoding(path: str, lineno: int, record: dict, field: str,
                   expected: str | None) -> bool:
    if expected is None:
        if field in record:
            fail(f"{path}:{lineno}: field {field!r} must be absent, got {record[field]!r}")
            return False
        return True
    if record.get(field) != expected:
        fail(f"{path}:{lineno}: field {field!r} expected {expected!r}, got {record.get(field)!r}")
        return False
    return True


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

    for case in make_http_pcap.BODY_CASES:
        uri = case["uri"]
        match = find_one(http_path, http_records, uri)
        if match is None:
            return 1
        lineno, record = match
        req_expected = case["expected_req"]
        resp_expected = case["expected_resp"]

        if req_expected is not None:
            if record.get("req_body_status") != "ref":
                return fail(
                    f"{http_path}:{lineno}: req_body_status expected 'ref' for {uri}, "
                    f"got {record.get('req_body_status')!r}"
                )
            req_fuid = record.get("req_body_fuid")
            if not isinstance(req_fuid, str) or not req_fuid:
                return fail(f"{http_path}:{lineno}: req_body_fuid missing for {uri}")
            if record.get("req_body_size") != len(req_expected):
                return fail(
                    f"{http_path}:{lineno}: req_body_size expected {len(req_expected)} for {uri}, "
                    f"got {record.get('req_body_size')!r}"
                )
            if not check_encoding(http_path, lineno, record, "req_content_encoding", case["req_encoding"]):
                return 1
            if not check_extracted("request", files_path, files_records, req_fuid,
                                   req_expected, extract_root):
                return 1
        else:
            if record.get("req_body_status") != "no_body":
                return fail(
                    f"{http_path}:{lineno}: req_body_status expected 'no_body' for {uri}, "
                    f"got {record.get('req_body_status')!r}"
                )
            if "req_body_fuid" in record:
                return fail(f"{http_path}:{lineno}: req_body_fuid must be absent for {uri}")
            if record.get("req_body_size") != 0:
                return fail(f"{http_path}:{lineno}: req_body_size expected 0 for {uri}")

        if resp_expected is not None:
            if record.get("resp_body_status") != "ref":
                return fail(
                    f"{http_path}:{lineno}: resp_body_status expected 'ref' for {uri}, "
                    f"got {record.get('resp_body_status')!r}"
                )
            resp_fuid = record.get("resp_body_fuid")
            if not isinstance(resp_fuid, str) or not resp_fuid:
                return fail(f"{http_path}:{lineno}: resp_body_fuid missing for {uri}")
            if record.get("resp_body_size") != len(resp_expected):
                return fail(
                    f"{http_path}:{lineno}: resp_body_size expected {len(resp_expected)} for {uri}, "
                    f"got {record.get('resp_body_size')!r}"
                )
            if not check_encoding(http_path, lineno, record, "resp_content_encoding", case["resp_encoding"]):
                return 1
            if not check_extracted("response", files_path, files_records, resp_fuid,
                                   resp_expected, extract_root):
                return 1
        else:
            if record.get("resp_body_status") != "no_body":
                return fail(
                    f"{http_path}:{lineno}: resp_body_status expected 'no_body' for {uri}, "
                    f"got {record.get('resp_body_status')!r}"
                )
            if "resp_body_fuid" in record:
                return fail(f"{http_path}:{lineno}: resp_body_fuid must be absent for {uri}")
            if record.get("resp_body_size") != 0:
                return fail(f"{http_path}:{lineno}: resp_body_size expected 0 for {uri}")

        if uri == "/multipart":
            if not check_multipart(http_path, files_path, files_records, lineno, record, extract_root):
                return 1

    return 0


def check_multipart(http_path: str, files_path: str, files_records, lineno: int,
                    record: dict, extract_root: str) -> bool:
    orig_fuids = record.get("orig_fuids")
    if not isinstance(orig_fuids, list) or len(orig_fuids) < 21:
        fail(
            f"{http_path}:{lineno}: orig_fuids expected >=21 entries for 20-part multipart, "
            f"got {orig_fuids!r}"
        )
        return False
    if record.get("req_body_fuid") != orig_fuids[0]:
        fail(
            f"{http_path}:{lineno}: req_body_fuid must be orig_fuids[0], "
            f"got {record.get('req_body_fuid')!r} vs {orig_fuids[0]!r}"
        )
        return False

    expected_hashes = {hashlib.sha256(make_http_pcap.MULTIPART_BODY).hexdigest()}
    expected_hashes |= {
        hashlib.sha256(value).hexdigest() for value in make_http_pcap.MULTIPART_PART_VALUES
    }
    expected_hashes.add(hashlib.sha256(make_http_pcap.MULTIPART_FILE_BODY).hexdigest())

    found_hashes = set()
    for fuid in orig_fuids:
        match = find_files_record(files_path, files_records, fuid)
        if match is None:
            return False
        files_lineno, files_record = match
        extracted = files_record.get("extracted")
        if not isinstance(extracted, str) or not extracted:
            fail(f"{files_path}:{files_lineno}: multipart part fuid {fuid!r} has no extracted path")
            return False
        try:
            host_path = extracted_path(extract_root, extracted)
        except ValueError as exc:
            fail(f"{files_path}:{files_lineno}: {exc}")
            return False
        if not host_path.is_file():
            fail(f"{files_path}:{files_lineno}: multipart extracted file {host_path} missing")
            return False
        found_hashes.add(hashlib.sha256(host_path.read_bytes()).hexdigest())

    missing = expected_hashes - found_hashes
    if missing:
        fail(
            f"{http_path}:{lineno}: multipart extracted hashes missing "
            f"{sorted(missing)!r} (top-level + 20 parts + file part)"
        )
        return False
    print(
        f"multipart OK: fuid={record.get('req_body_fuid')}, "
        f"orig_fuids={len(orig_fuids)}, all 22 expected body hashes extracted"
    )
    return True


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
