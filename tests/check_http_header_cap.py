#!/usr/bin/env python3
"""Validate the 64-entry cap for header_order in Zeek's JSON http.log.

The pcap fixture sends 70 request headers. The implementation must keep the
first 64 in wire order and must not emit the 65th (or later) entries.
"""

from __future__ import annotations

import json
import sys

HEADER_CAP_URI = "/header-cap"
HEADER_CAP = 64
SOURCE_HEADER_COUNT = 70
EXPECTED_HEADER_ORDER = [f"X-CAP-{index:02d}" for index in range(HEADER_CAP)]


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
    if len(argv) != 2:
        print(f"usage: {argv[0]} <http.log>", file=sys.stderr)
        return 2

    path = argv[1]
    records, error = load_records(path)
    if error is not None:
        return error

    matches = [
        (lineno, record) for lineno, record in records
        if record.get("uri") == HEADER_CAP_URI
    ]
    if len(matches) != 1:
        return fail(
            f"{path}: expected exactly 1 record with uri {HEADER_CAP_URI!r}, "
            f"found {len(matches)}"
        )
    lineno, record = matches[0]

    header_order = record.get("header_order")
    if not isinstance(header_order, list) or not all(
        isinstance(name, str) for name in header_order
    ):
        return fail(f"{path}:{lineno}: header_order must be a JSON array of strings")
    if len(header_order) != HEADER_CAP:
        return fail(
            f"{path}:{lineno}: header_order length expected {HEADER_CAP} for "
            f"{SOURCE_HEADER_COUNT} request headers, got {len(header_order)}"
        )
    if header_order != EXPECTED_HEADER_ORDER:
        return fail(
            f"{path}:{lineno}: header_order expected the first {HEADER_CAP} "
            f"headers {EXPECTED_HEADER_ORDER!r}, got {header_order!r}"
        )
    if "X-CAP-64" in header_order:
        return fail(
            f"{path}:{lineno}: header_order contains the 65th header X-CAP-64"
        )

    print(
        f"http.log header cap OK: {path}:{lineno}: "
        f"{SOURCE_HEADER_COUNT} request headers -> header_order length "
        f"{len(header_order)}; first={header_order[0]!r}, last={header_order[-1]!r}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
