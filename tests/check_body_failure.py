#!/usr/bin/env python3
"""Validate detectable extraction failure with an unwritable FileExtract prefix.

The run redefines FileExtract::prefix to a read-only bind mount. The HTTP file
still gets a fuid and http.log still says req_body_status=ref, but the extracted
file cannot be written. This checker asserts that the failure is detectable by
verifying the documented downstream path: ref exists, extracted is absent or
points to a missing file, while sha256/entropy still cover the full body.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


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
    if len(argv) != 5:
        print(f"usage: {argv[0]} <http.log> <files.log> <extract-root> <stderr-file>",
              file=sys.stderr)
        return 2

    http_path, files_path, extract_root, stderr_path = argv[1], argv[2], argv[3], argv[4]
    http_records, error = load_records(http_path)
    if error is not None:
        return error
    files_records, error = load_records(files_path)
    if error is not None:
        return error

    matches = [
        (lineno, record) for lineno, record in http_records
        if record.get("uri") == "/form"
    ]
    if len(matches) != 1:
        return fail(f"{http_path}: expected exactly 1 /form record, found {len(matches)}")
    http_lineno, http_record = matches[0]

    if http_record.get("req_body_status") != "ref":
        return fail(
            f"{http_path}:{http_lineno}: req_body_status expected 'ref' (fuid assigned, "
            f"write failed later), got {http_record.get('req_body_status')!r}"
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
    if files_record.get("sha256") is None:
        return fail(f"{files_path}:{files_lineno}: sha256 should still cover the full body on write failure")

    extracted = files_record.get("extracted")
    if isinstance(extracted, str) and extracted:
        host_path = Path(extract_root) / extracted
        if host_path.exists():
            return fail(
                f"{files_path}:{files_lineno}: extraction to a read-only prefix unexpectedly "
                f"produced {host_path}"
            )
        print(
            f"extraction failure detectable: fuid={fuid}, extracted={extracted!r} "
            f"but no file exists; no dedicated files.log error field"
        )
    else:
        print(
            f"extraction failure detectable: fuid={fuid}, no extracted field; "
            f"no dedicated files.log error field"
        )

    try:
        stderr_text = Path(stderr_path).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return fail(f"cannot read container stderr {stderr_path}: {exc}")
    print("container stderr (extraction warning evidence):")
    print(stderr_text)
    if not stderr_text.strip():
        return fail("container stderr is empty; extraction failure was silent")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
