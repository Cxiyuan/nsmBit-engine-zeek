#!/usr/bin/env python3
"""Validate the full HTTP body-extraction matrix.

Phase A checks http.log references, sizes, statuses, encodings and MinIO paths
for every BODY_CASES entry. Phase B checks files.log extracted files, sizes,
cutoff flags, sha256 and entropy, and reads the extracted file on the host.

Use --http-only to stop after Phase A (used for the configurable bucket/prefix
run). The default object-store contract is bucket "nsmbit-bodies" and prefix
"bodies/".
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures"))
import make_http_pcap  # noqa: E402

ENTROPY_TOLERANCE = 1e-6
DEFAULT_BUCKET = "nsmbit-bodies"
DEFAULT_PREFIX = "bodies/"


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


def minio_path(bucket: str, prefix: str, fuid: str) -> str:
    return f"s3://{bucket}/{prefix}{fuid}"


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


def check_http_side(path: str, lineno: int, record: dict, case: dict,
                    bucket: str, prefix: str) -> bool:
    uri = case["uri"]
    req_expected = case["expected_req"]
    resp_expected = case["expected_resp"]

    if req_expected is not None:
        if record.get("req_body_status") != "ref":
            fail(
                f"{path}:{lineno}: req_body_status expected 'ref' for {uri}, "
                f"got {record.get('req_body_status')!r}"
            )
            return False
        if record.get("req_body_size") != len(req_expected):
            fail(
                f"{path}:{lineno}: req_body_size expected {len(req_expected)} for {uri}, "
                f"got {record.get('req_body_size')!r}"
            )
            return False
        if uri != "/multipart":
            fuid = record.get("req_body_fuid")
            if not isinstance(fuid, str) or not fuid:
                fail(f"{path}:{lineno}: req_body_fuid missing for {uri}")
                return False
            expected_path = minio_path(bucket, prefix, fuid)
            if record.get("req_body_minio_path") != expected_path:
                fail(
                    f"{path}:{lineno}: req_body_minio_path expected {expected_path!r} for {uri}, "
                    f"got {record.get('req_body_minio_path')!r}"
                )
                return False
        if "req_http_minio_path" in record:
            fail(f"{path}:{lineno}: req_http_minio_path must be absent (body-only contract)")
            return False
        if not check_encoding(path, lineno, record, "req_content_encoding", case["req_encoding"]):
            return False
    else:
        if record.get("req_body_status") != "no_body":
            fail(
                f"{path}:{lineno}: req_body_status expected 'no_body' for {uri}, "
                f"got {record.get('req_body_status')!r}"
            )
            return False
        if "req_body_fuid" in record:
            fail(f"{path}:{lineno}: req_body_fuid must be absent for {uri}")
            return False
        if "req_body_minio_path" in record:
            fail(f"{path}:{lineno}: req_body_minio_path must be absent for {uri}")
            return False
        if record.get("req_body_size") != 0:
            fail(f"{path}:{lineno}: req_body_size expected 0 for {uri}")
            return False

    if resp_expected is not None:
        if record.get("resp_body_status") != "ref":
            fail(
                f"{path}:{lineno}: resp_body_status expected 'ref' for {uri}, "
                f"got {record.get('resp_body_status')!r}"
            )
            return False
        fuid = record.get("resp_body_fuid")
        if not isinstance(fuid, str) or not fuid:
            fail(f"{path}:{lineno}: resp_body_fuid missing for {uri}")
            return False
        if record.get("resp_body_size") != len(resp_expected):
            fail(
                f"{path}:{lineno}: resp_body_size expected {len(resp_expected)} for {uri}, "
                f"got {record.get('resp_body_size')!r}"
            )
            return False
        expected_path = minio_path(bucket, prefix, fuid)
        if record.get("resp_body_minio_path") != expected_path:
            fail(
                f"{path}:{lineno}: resp_body_minio_path expected {expected_path!r} for {uri}, "
                f"got {record.get('resp_body_minio_path')!r}"
            )
            return False
        if "resp_http_minio_path" in record:
            fail(f"{path}:{lineno}: resp_http_minio_path must be absent (body-only contract)")
            return False
        if not check_encoding(path, lineno, record, "resp_content_encoding", case["resp_encoding"]):
            return False
    else:
        if record.get("resp_body_status") != "no_body":
            fail(
                f"{path}:{lineno}: resp_body_status expected 'no_body' for {uri}, "
                f"got {record.get('resp_body_status')!r}"
            )
            return False
        if "resp_body_fuid" in record:
            fail(f"{path}:{lineno}: resp_body_fuid must be absent for {uri}")
            return False
        if "resp_body_minio_path" in record:
            fail(f"{path}:{lineno}: resp_body_minio_path must be absent for {uri}")
            return False
        if record.get("resp_body_size") != 0:
            fail(f"{path}:{lineno}: resp_body_size expected 0 for {uri}")
            return False

    if uri == "/multipart":
        orig_fuids = record.get("orig_fuids")
        if not isinstance(orig_fuids, list) or len(orig_fuids) != 21:
            fail(
                f"{path}:{lineno}: orig_fuids expected 21 part fuids for the 20-part "
                f"multipart fixture, got {orig_fuids!r}"
            )
            return False
        if record.get("req_body_fuids") != orig_fuids:
            fail(
                f"{path}:{lineno}: req_body_fuids must align with orig_fuids, "
                f"got {record.get('req_body_fuids')!r}"
            )
            return False
        expected_paths = [minio_path(bucket, prefix, fuid) for fuid in orig_fuids]
        if record.get("req_body_minio_paths") != expected_paths:
            fail(
                f"{path}:{lineno}: req_body_minio_paths must align with each fuid, "
                f"got {record.get('req_body_minio_paths')!r}"
            )
            return False
        if "req_body_fuid" in record and record["req_body_fuid"] not in orig_fuids:
            fail(
                f"{path}:{lineno}: req_body_fuid must be absent or one of the "
                f"multipart fuids, got {record['req_body_fuid']!r}"
            )
            return False
        resp_fuids = record.get("resp_fuids")
        if record.get("resp_body_fuids") != resp_fuids:
            fail(
                f"{path}:{lineno}: resp_body_fuids must align with resp_fuids, "
                f"got {record.get('resp_body_fuids')!r}"
            )
            return False
        expected_resp_paths = [minio_path(bucket, prefix, fuid) for fuid in resp_fuids]
        if record.get("resp_body_minio_paths") != expected_resp_paths:
            fail(
                f"{path}:{lineno}: resp_body_minio_paths must align with each fuid, "
                f"got {record.get('resp_body_minio_paths')!r}"
            )
            return False

    print(
        f"http OK: {uri}: req={record.get('req_body_status')}/"
        f"{record.get('req_body_size')}, resp={record.get('resp_body_status')}/"
        f"{record.get('resp_body_size')}, "
        f"req_minio={record.get('req_body_minio_path')!r}, "
        f"resp_minio={record.get('resp_body_minio_path')!r}"
    )
    return True


def extracted_path(extract_root: str, extracted: str) -> Path:
    if extracted.startswith("/"):
        raise ValueError(
            f"files.log extracted must be relative to FileExtract::prefix, got {extracted!r}"
        )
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

    if record.get("extracted_size") is not None and record.get("extracted_size") != len(expected):
        fail(
            f"{files_path}:{lineno}: extracted_size expected {len(expected)}, "
            f"got {record.get('extracted_size')!r}"
        )
        return False
    if record.get("source") != "HTTP":
        fail(f"{files_path}:{lineno}: source expected 'HTTP', got {record.get('source')!r}")
        return False
    if "extracted_size" in record:
        fail(
            f"{files_path}:{lineno}: complete extraction must not carry extracted_size "
            f"(stock sets it only on cutoff), got {record['extracted_size']!r}"
        )
        return False
    if record.get("extracted_cutoff") is not False:
        fail(
            f"{files_path}:{lineno}: extracted_cutoff expected false, "
            f"got {record.get('extracted_cutoff')!r}"
        )
        return False
    # Stock FileExtract only sets extracted_size on cutoff. Complete bodies are
    # validated with seen_bytes plus total_bytes when present, and the host
    # file size/hash.
    if record.get("seen_bytes") != len(expected):
        fail(
            f"{files_path}:{lineno}: seen_bytes expected {len(expected)}, "
            f"got {record.get('seen_bytes')!r}"
        )
        return False
    total_bytes = record.get("total_bytes")
    if total_bytes is not None and total_bytes != len(expected):
        fail(
            f"{files_path}:{lineno}: total_bytes expected {len(expected)}, "
            f"got {total_bytes!r}"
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
        f"sha256={expected_sha256}, entropy={actual_entropy}, extracted={extracted}"
    )
    return True


def check_multipart(http_path: str, files_path: str, files_records, lineno: int,
                    record: dict, extract_root: str) -> bool:
    orig_fuids = record.get("orig_fuids")
    # Zeek's HTTP/MIME analyzers create one file per multipart part; the
    # aggregate top-level entity is not a file. The fixture has 20 value parts
    # plus one 4KB file part, so orig_fuids has exactly 21 entries, and
    # req_body_fuid (orig_fuids[0]) is the first part, not the 5808-byte body.
    if not isinstance(orig_fuids, list) or len(orig_fuids) != 21:
        fail(f"{http_path}:{lineno}: orig_fuids expected 21 part fuids, got {orig_fuids!r}")
        return False

    expected_hashes = {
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
        data = host_path.read_bytes()
        if files_record.get("seen_bytes") != len(data):
            fail(
                f"{files_path}:{files_lineno}: part seen_bytes expected {len(data)}, "
                f"got {files_record.get('seen_bytes')!r}"
            )
            return False
        part_total_bytes = files_record.get("total_bytes")
        if part_total_bytes is not None and part_total_bytes != len(data):
            fail(
                f"{files_path}:{files_lineno}: part total_bytes expected {len(data)}, "
                f"got {part_total_bytes!r}"
            )
            return False
        if files_record.get("source") != "HTTP":
            fail(
                f"{files_path}:{files_lineno}: multipart part source expected 'HTTP', "
                f"got {files_record.get('source')!r}"
            )
            return False
        expected_entropy = shannon_entropy(data)
        actual_entropy = files_record.get("entropy")
        if isinstance(actual_entropy, bool) or not isinstance(actual_entropy, (int, float)):
            fail(f"{files_path}:{files_lineno}: multipart part entropy must be numeric")
            return False
        if abs(float(actual_entropy) - expected_entropy) > ENTROPY_TOLERANCE:
            fail(
                f"{files_path}:{files_lineno}: multipart part entropy expected "
                f"{expected_entropy!r}, got {actual_entropy!r}"
            )
            return False
        expected_sha256 = hashlib.sha256(data).hexdigest()
        if files_record.get("sha256") != expected_sha256:
            fail(
                f"{files_path}:{files_lineno}: part sha256 expected {expected_sha256!r}, "
                f"got {files_record.get('sha256')!r}"
            )
            return False
        found_hashes.add(expected_sha256)

    if found_hashes != expected_hashes:
        missing = expected_hashes - found_hashes
        extra = found_hashes - expected_hashes
        fail(
            f"{http_path}:{lineno}: multipart part hashes mismatch; "
            f"missing={sorted(missing)!r}, extra={sorted(extra)!r}"
        )
        return False
    print(
        f"multipart OK: fuid={record.get('req_body_fuid')}, "
        f"orig_fuids={len(orig_fuids)} parts, req_body_size="
        f"{record.get('req_body_size')} (aggregate body not a file)"
    )
    return True


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("http_log")
    parser.add_argument("files_log")
    parser.add_argument("extract_root")
    parser.add_argument("--http-only", action="store_true")
    parser.add_argument("--bucket", default=DEFAULT_BUCKET)
    parser.add_argument("--prefix", default=DEFAULT_PREFIX)
    args = parser.parse_args(argv[1:])

    http_records, error = load_records(args.http_log)
    if error is not None:
        return error
    files_records, error = load_records(args.files_log)
    if error is not None:
        return error

    # Phase A: http.log references, sizes, statuses, encodings and MinIO paths.
    for case in make_http_pcap.BODY_CASES:
        match = find_one(args.http_log, http_records, case["uri"])
        if match is None:
            return 1
        lineno, record = match
        if not check_http_side(args.http_log, lineno, record, case, args.bucket, args.prefix):
            return 1

    if args.http_only:
        return 0

    # Phase B: files.log extracted files, sizes, cutoff, hashes and entropy.
    for case in make_http_pcap.BODY_CASES:
        match = find_one(args.http_log, http_records, case["uri"])
        if match is None:
            return 1
        lineno, record = match
        req_expected = case["expected_req"]
        resp_expected = case["expected_resp"]

        if req_expected is not None and case["uri"] != "/multipart":
            fuid = record.get("req_body_fuid")
            if not isinstance(fuid, str) or not fuid:
                return fail(f"{args.http_log}:{lineno}: req_body_fuid missing")
            if not check_extracted("request", args.files_log, files_records, fuid,
                                   req_expected, args.extract_root):
                return 1
        if resp_expected is not None:
            fuid = record.get("resp_body_fuid")
            if not isinstance(fuid, str) or not fuid:
                return fail(f"{args.http_log}:{lineno}: resp_body_fuid missing")
            if not check_extracted("response", args.files_log, files_records, fuid,
                                   resp_expected, args.extract_root):
                return 1
        if case["uri"] == "/multipart":
            if not check_multipart(args.http_log, args.files_log, files_records,
                                   lineno, record, args.extract_root):
                return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
