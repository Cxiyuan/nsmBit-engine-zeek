#!/usr/bin/env python3
"""Validate body extraction and header/extras switch semantics.

Modes:
  noextract - extract_http_bodies=F (status extraction_disabled, no fuid/path)
  noheaders - capture_sensitive_http=F (headers off, extras/body normal)
  noextras  - capture_extra_headers=F (extras off, headers/body normal)
  none      - sensitive headers and extras both off, body extraction normal
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures"))
import make_http_pcap  # noqa: E402


def fail(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return 1


def load_records(path: str):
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


def find_one(path: str, records, key: str, value: str):
    matches = [(lineno, record) for lineno, record in records if record.get(key) == value]
    if len(matches) != 1:
        fail(f"{path}: expected exactly 1 record with {key}={value!r}, found {len(matches)}")
        return None
    return matches[0]


def check_extracted_file(files_path: str, record: dict, fuid: str,
                         expected: bytes, extract_root: str) -> bool:
    extracted = record.get("extracted")
    if not isinstance(extracted, str) or not extracted:
        fail(f"{files_path}: fuid {fuid!r} has no extracted path")
        return False
    if extracted.startswith("/"):
        fail(f"{files_path}: extracted path must be relative, got {extracted!r}")
        return False
    host_path = Path(extract_root) / extracted
    if not host_path.is_file():
        fail(f"{files_path}: extracted file {host_path} does not exist")
        return False
    if host_path.read_bytes() != expected:
        fail(f"{files_path}: extracted file {host_path} does not match the expected body")
        return False
    if record.get("extracted_cutoff") is not False:
        fail(f"{files_path}: extracted_cutoff expected false, got {record.get('extracted_cutoff')!r}")
        return False
    return True


def main(argv: list[str]) -> int:
    if len(argv) != 5:
        print(f"usage: {argv[0]} <noextract|noheaders|noextras|none> <http.log> <files.log> <extract-root>",
              file=sys.stderr)
        return 2

    mode, http_path, files_path, extract_root = argv[1], argv[2], argv[3], argv[4]
    if mode not in ("noextract", "noheaders", "noextras", "none"):
        return fail(f"unknown mode {mode!r}")

    http_records, error = load_records(http_path)
    if error is not None:
        return error
    files_records, error = load_records(files_path)
    if error is not None:
        return error

    form = find_one(http_path, http_records, "uri", "/form")
    text = find_one(http_path, http_records, "uri", "/text")
    if form is None or text is None:
        return 1
    form_lineno, form_record = form
    text_lineno, text_record = text

    sensitive_on = mode not in ("noheaders", "none")
    extras_on = mode not in ("noextras", "none")

    sensitive_fields = {
        "cookie": "session=alpha",
        "authorization": "Auth-Scheme alpha-value",
        "req_proxy_authorization": "Basic cHJveHk6c2VjcmV0",
        "set_cookie": "session=beta; Path=/\ntheme=dark; HttpOnly",
    }
    for field, expected in sensitive_fields.items():
        if sensitive_on:
            if form_record.get(field) != expected:
                return fail(
                    f"{http_path}:{form_lineno}: field {field!r} expected {expected!r}, "
                    f"got {form_record.get(field)!r}"
                )
        elif field in form_record:
            return fail(
                f"{http_path}:{form_lineno}: sensitive field {field!r} must be absent "
                f"in mode {mode}, got {form_record[field]!r}"
            )

    req_extras = form_record.get("req_extra_headers")
    resp_extras = form_record.get("resp_extra_headers")
    if extras_on:
        if not isinstance(req_extras, list) or "X-Api-Key: api-key-secret" not in req_extras:
            return fail(f"{http_path}:{form_lineno}: req extras missing X-Api-Key: {req_extras!r}")
        if not isinstance(resp_extras, list) or "X-Company-Response: company-r1" not in resp_extras:
            return fail(f"{http_path}:{form_lineno}: resp extras missing X-Company-Response: {resp_extras!r}")
    else:
        if "req_extra_headers" in form_record:
            return fail(f"{http_path}:{form_lineno}: req_extra_headers must be absent in mode {mode}")
        if "resp_extra_headers" in form_record:
            return fail(f"{http_path}:{form_lineno}: resp_extra_headers must be absent in mode {mode}")

    if mode == "noextract":
        for prefix, record, lineno, size in (
            ("req", form_record, form_lineno, len(make_http_pcap.FORM_BODY)),
            ("resp", text_record, text_lineno, len(make_http_pcap.TEXT_BODY)),
        ):
            if record.get(f"{prefix}_body_status") != "extraction_disabled":
                return fail(
                    f"{http_path}:{lineno}: {prefix}_body_status expected "
                    f"'extraction_disabled', got {record.get(f'{prefix}_body_status')!r}"
                )
            if f"{prefix}_body_fuid" in record:
                return fail(f"{http_path}:{lineno}: {prefix}_body_fuid must be absent when extraction is disabled")
            if f"{prefix}_body_minio_path" in record:
                return fail(f"{http_path}:{lineno}: {prefix}_body_minio_path must be absent when extraction is disabled")
            if record.get(f"{prefix}_body_size") != size:
                return fail(
                    f"{http_path}:{lineno}: {prefix}_body_size expected {size}, "
                    f"got {record.get(f'{prefix}_body_size')!r}"
                )
        print(f"body mode noextract OK: extraction_disabled, no fuid/path")
        return 0

    for prefix, record, lineno, expected in (
        ("req", form_record, form_lineno, make_http_pcap.FORM_BODY),
        ("resp", text_record, text_lineno, make_http_pcap.TEXT_BODY),
    ):
        if record.get(f"{prefix}_body_status") != "ref":
            return fail(
                f"{http_path}:{lineno}: {prefix}_body_status expected 'ref' in mode {mode}, "
                f"got {record.get(f'{prefix}_body_status')!r}"
            )
        fuid = record.get(f"{prefix}_body_fuid")
        if not isinstance(fuid, str) or not fuid:
            return fail(f"{http_path}:{lineno}: {prefix}_body_fuid missing in mode {mode}")
        expected_path = f"s3://nsmbit-bodies/bodies/{fuid}"
        if record.get(f"{prefix}_body_minio_path") != expected_path:
            return fail(
                f"{http_path}:{lineno}: {prefix}_body_minio_path expected {expected_path!r}, "
                f"got {record.get(f'{prefix}_body_minio_path')!r}"
            )
        matches = [(n, r) for n, r in files_records if r.get("fuid") == fuid]
        if len(matches) != 1:
            return fail(f"{files_path}: expected exactly 1 record for fuid {fuid!r}")
        if not check_extracted_file(files_path, matches[0][1], fuid, expected, extract_root):
            return 1

    print(
        f"body mode {mode} OK: sensitive={'on' if sensitive_on else 'off'}, "
        f"extras={'on' if extras_on else 'off'}, body extraction normal"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
