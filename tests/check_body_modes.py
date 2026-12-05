#!/usr/bin/env python3
"""Validate extract_http_bodies and capture_sensitive_http switch semantics.

Modes:
  noextract  - extract_http_bodies=F, header capture still enabled
  noheaders  - capture_sensitive_http=F, body extraction still enabled
  none       - both disabled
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


def find_one(path: str, records, key: str, value: str) -> tuple[int, dict] | None:
    matches = [(lineno, record) for lineno, record in records if record.get(key) == value]
    if len(matches) != 1:
        fail(f"{path}: expected exactly 1 record with {key}={value!r}, found {len(matches)}")
        return None
    return matches[0]


def check_body_ref(path: str, lineno: int, record: dict, prefix: str,
                   expected_size: int) -> str | None:
    if record.get(f"{prefix}_body_status") != "ref":
        fail(
            f"{path}:{lineno}: {prefix}_body_status expected 'ref', "
            f"got {record.get(f'{prefix}_body_status')!r}"
        )
        return None
    fuid = record.get(f"{prefix}_body_fuid")
    if not isinstance(fuid, str) or not fuid:
        fail(f"{path}:{lineno}: {prefix}_body_fuid missing")
        return None
    if record.get(f"{prefix}_body_size") != expected_size:
        fail(
            f"{path}:{lineno}: {prefix}_body_size expected {expected_size}, "
            f"got {record.get(f'{prefix}_body_size')!r}"
        )
        return None
    return fuid


def files_record(path: str, records, fuid: str) -> dict | None:
    matches = [(lineno, record) for lineno, record in records if record.get("fuid") == fuid]
    if len(matches) != 1:
        fail(f"{path}: expected exactly 1 files.log record for fuid {fuid!r}, found {len(matches)}")
        return None
    return matches[0][1]


def check_extracted_file(files_path: str, record: dict, fuid: str, expected: bytes,
                         extract_root: str) -> bool:
    extracted = record.get("extracted")
    if not isinstance(extracted, str) or not extracted:
        fail(f"{files_path}: fuid {fuid!r} has no extracted path, expected one")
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
    if record.get("extracted_size") is not None and record.get("extracted_size") != len(expected):
        fail(
            f"{files_path}: extracted_size expected {len(expected)}, "
            f"got {record.get('extracted_size')!r}"
        )
        return False
    # The global extracted_size contract is enforced by check_body_matrix.py;
    # this switch checker only requires the file bytes and cutoff state.
    if record.get("extracted_cutoff") is not False:
        fail(f"{files_path}: extracted_cutoff expected false, got {record.get('extracted_cutoff')!r}")
        return False
    return True


def main(argv: list[str]) -> int:
    if len(argv) != 5:
        print(f"usage: {argv[0]} <noextract|noheaders|none> <http.log> <files.log> <extract-root>",
              file=sys.stderr)
        return 2

    mode, http_path, files_path, extract_root = argv[1], argv[2], argv[3], argv[4]
    if mode not in ("noextract", "noheaders", "none"):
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

    headers_expected = mode == "noextract"
    for field, expected in (
        ("cookie", "session=alpha"),
        ("authorization", "Auth-Scheme alpha-value"),
    ):
        if headers_expected:
            if form_record.get(field) != expected:
                return fail(
                    f"{http_path}:{form_lineno}: field {field!r} expected {expected!r}, "
                    f"got {form_record.get(field)!r}"
                )
        elif field in form_record:
            return fail(
                f"{http_path}:{form_lineno}: field {field!r} must be absent in mode {mode}, "
                f"got {form_record[field]!r}"
            )

    form_fuid = check_body_ref(http_path, form_lineno, form_record, "req",
                               len(make_http_pcap.FORM_BODY))
    text_fuid = check_body_ref(http_path, text_lineno, text_record, "resp",
                               len(make_http_pcap.TEXT_BODY))
    if form_fuid is None or text_fuid is None:
        return 1

    form_files = files_record(files_path, files_records, form_fuid)
    text_files = files_record(files_path, files_records, text_fuid)
    if form_files is None or text_files is None:
        return 1

    body_extraction_expected = mode in ("noheaders",)
    for kind, fuid, record, expected in (
        ("request", form_fuid, form_files, make_http_pcap.FORM_BODY),
        ("response", text_fuid, text_files, make_http_pcap.TEXT_BODY),
    ):
        if body_extraction_expected:
            if not check_extracted_file(files_path, record, fuid, expected, extract_root):
                return 1
        else:
            if "extracted" in record:
                return fail(
                    f"{files_path}: fuid {fuid!r} must not have extracted in mode {mode}, "
                    f"got {record['extracted']!r}"
                )
            if record.get("sha256") is None:
                return fail(f"{files_path}: fuid {fuid!r} must still carry sha256 in mode {mode}")
            if record.get("entropy") is None:
                return fail(f"{files_path}: fuid {fuid!r} must still carry entropy in mode {mode}")

    print(
        f"body mode {mode} OK: headers={'present' if headers_expected else 'absent'}, "
        f"refs=present, extracted={'present' if body_extraction_expected else 'absent'}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
