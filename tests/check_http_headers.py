#!/usr/bin/env python3
"""Validate complete top-level request/response header blocks in http.log.

req_headers/resp_headers must be the exact wire-order header block rendered as
"Name: Value\\r\\n" lines (without the terminating blank line), header names
using Zeek's original_name (our fixtures send mixed-case names), and must only
contain top-level headers (never multipart nested-part headers).

The expected blocks are derived from the same raw request/response bytes that
tests/fixtures/make_http_pcap.py puts on the wire.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures"))
import make_http_pcap  # noqa: E402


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


def header_block(raw: bytes) -> str:
    """Return the header block (Name: Value\\r\\n ...) without the blank line."""
    head = raw.split(b"\r\n\r\n", 1)[0]
    lines = head.split(b"\r\n")[1:]  # drop the start line
    if not lines:
        return ""
    return "\r\n".join(line.decode("latin-1") for line in lines) + "\r\n"


def find_by_uri(path: str, records, uri: str) -> list[tuple[int, dict]]:
    return [(lineno, record) for lineno, record in records if record.get("uri") == uri]


def expected_pairs():
    pairs = {}
    for case in make_http_pcap.BODY_CASES:
        pairs[case["uri"]] = [
            (1, make_http_pcap.build_case_request(case),
             make_http_pcap.build_case_response(case)),
        ]
    pairs["/xff-test"] = [(1, make_http_pcap.XFF_REQUEST, make_http_pcap.RESPONSE)]
    pairs["/no-xff"] = [(1, make_http_pcap.PLAIN_REQUEST, make_http_pcap.RESPONSE)]
    pairs["/phase1"] = [(1, make_http_pcap.PHASE1_REQUEST, make_http_pcap.PHASE1_RESPONSE)]
    pairs["/header-cap"] = [(1, make_http_pcap.header_cap_request(), make_http_pcap.RESPONSE)]
    pairs["/keepalive-1"] = [
        (1, make_http_pcap.KEEPALIVE_REQUEST_1, make_http_pcap.KEEPALIVE_RESPONSE_1),
    ]
    pairs["/keepalive-2"] = [
        (2, make_http_pcap.KEEPALIVE_REQUEST_2, make_http_pcap.KEEPALIVE_RESPONSE_2),
    ]
    pairs["/version-probe"] = [(1, make_http_pcap.VERSION_REQUEST, make_http_pcap.RESPONSE)]
    return pairs


def check_pairs(path: str, records, uri: str, entries) -> bool:
    matches = find_by_uri(path, records, uri)
    if len(matches) != 1:
        fail(f"{path}: expected exactly 1 record with uri {uri!r}, found {len(matches)}")
        return False
    lineno, record = matches[0]
    trans_depth, raw_request, raw_response = entries[0]
    if record.get("trans_depth") != trans_depth:
        fail(
            f"{path}:{lineno}: trans_depth expected {trans_depth} for {uri}, "
            f"got {record.get('trans_depth')!r}"
        )
        return False
    expected_req = header_block(raw_request)
    expected_resp = header_block(raw_response)
    if record.get("req_headers") != expected_req:
        fail(
            f"{path}:{lineno}: req_headers mismatch for {uri}\n"
            f"expected={expected_req!r}\nactual={record.get('req_headers')!r}"
        )
        return False
    if record.get("resp_headers") != expected_resp:
        fail(
            f"{path}:{lineno}: resp_headers mismatch for {uri}\n"
            f"expected={expected_resp!r}\nactual={record.get('resp_headers')!r}"
        )
        return False
    if "req_http_minio_path" in record or "resp_http_minio_path" in record:
        fail(f"{path}:{lineno}: .http MinIO paths must be absent (body-only contract)")
        return False
    print(
        f"headers OK: {uri}: req_lines={len(expected_req.splitlines())}, "
        f"resp_lines={len(expected_resp.splitlines())}"
    )
    return True


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} <http.log>", file=sys.stderr)
        return 2

    path = argv[1]
    records, error = load_records(path)
    if error is not None:
        return error

    pairs = expected_pairs()
    for uri, entries in pairs.items():
        if not check_pairs(path, records, uri, entries):
            return 1

    # The 70-header fixture must keep all 70 headers in req_headers while the
    # compact header_order vector remains capped at 64.
    cap_matches = find_by_uri(path, records, "/header-cap")
    if len(cap_matches) != 1:
        return fail(f"{path}: expected exactly 1 /header-cap record")
    cap_lineno, cap_record = cap_matches[0]
    req_headers = cap_record.get("req_headers")
    if not isinstance(req_headers, str) or len(req_headers.splitlines()) != 70:
        return fail(
            f"{path}:{cap_lineno}: req_headers for /header-cap expected 70 lines, "
            f"got {len(req_headers.splitlines()) if isinstance(req_headers, str) else req_headers!r}"
        )
    header_order = cap_record.get("header_order")
    if not isinstance(header_order, list) or len(header_order) != 64:
        return fail(
            f"{path}:{cap_lineno}: header_order expected 64 entries for /header-cap, "
            f"got {len(header_order) if isinstance(header_order, list) else header_order!r}"
        )
    print(
        f"header cap OK: /header-cap: req_headers lines=70, header_order length=64"
    )

    multipart_matches = find_by_uri(path, records, "/multipart")
    if len(multipart_matches) != 1:
        return fail(f"{path}: expected exactly 1 /multipart record")
    multipart_lineno, multipart_record = multipart_matches[0]
    req_headers = multipart_record.get("req_headers")
    if not isinstance(req_headers, str):
        return fail(f"{path}:{multipart_lineno}: /multipart req_headers missing")
    if "CONTENT-DISPOSITION" in req_headers:
        return fail(
            f"{path}:{multipart_lineno}: /multipart req_headers contains nested part "
            f"headers (CONTENT-DISPOSITION)"
        )
    print("multipart header scope OK: top-level headers only (no part headers)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
