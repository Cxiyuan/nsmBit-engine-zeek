#!/usr/bin/env python3
"""Validate conn.log context fields for the Phase 1 HTTP transaction.

The http.log /phase1 record supplies the connection uid. The matching conn.log
record must carry Community ID v1, the link-layer addresses, and the expected
local_orig/local_resp classification from local_nets.zeek.
"""

from __future__ import annotations

import json
import sys

HTTP_URI = "/phase1"
CLIENT_MAC = "02:00:00:00:00:0a"
SERVER_MAC = "02:00:00:00:00:14"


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
    if len(argv) != 3:
        print(f"usage: {argv[0]} <http.log> <conn.log>", file=sys.stderr)
        return 2

    http_path, conn_path = argv[1], argv[2]
    http_records, error = load_records(http_path)
    if error is not None:
        return error
    conn_records, error = load_records(conn_path)
    if error is not None:
        return error

    phase1_records = [
        (lineno, record) for lineno, record in http_records if record.get("uri") == HTTP_URI
    ]
    if len(phase1_records) != 1:
        return fail(
            f"{http_path}: expected exactly 1 record with uri {HTTP_URI!r}, "
            f"found {len(phase1_records)}"
        )
    http_lineno, http_record = phase1_records[0]
    uid = http_record.get("uid")
    if not isinstance(uid, str) or not uid:
        return fail(f"{http_path}:{http_lineno}: uid must be a non-empty string, got {uid!r}")

    conn_matches = [
        (lineno, record) for lineno, record in conn_records if record.get("uid") == uid
    ]
    if len(conn_matches) != 1:
        return fail(
            f"{conn_path}: expected exactly 1 conn record with uid {uid!r}, "
            f"found {len(conn_matches)}"
        )
    conn_lineno, conn_record = conn_matches[0]

    community_id = conn_record.get("community_id")
    if not isinstance(community_id, str) or not community_id.startswith("1:"):
        return fail(
            f"{conn_path}:{conn_lineno}: community_id must be a Community ID v1 "
            f"string starting with '1:', got {community_id!r}"
        )

    if conn_record.get("orig_l2_addr") != CLIENT_MAC:
        return fail(
            f"{conn_path}:{conn_lineno}: orig_l2_addr expected {CLIENT_MAC!r}, "
            f"got {conn_record.get('orig_l2_addr')!r}"
        )
    if conn_record.get("resp_l2_addr") != SERVER_MAC:
        return fail(
            f"{conn_path}:{conn_lineno}: resp_l2_addr expected {SERVER_MAC!r}, "
            f"got {conn_record.get('resp_l2_addr')!r}"
        )

    if conn_record.get("local_orig") is not True:
        return fail(
            f"{conn_path}:{conn_lineno}: local_orig expected true, "
            f"got {conn_record.get('local_orig')!r}"
        )
    if conn_record.get("local_resp") is not False:
        return fail(
            f"{conn_path}:{conn_lineno}: local_resp expected false, "
            f"got {conn_record.get('local_resp')!r}"
        )

    print(
        f"conn.log Phase 1 OK: {conn_path}:{conn_lineno}: uid={uid}, "
        f"community_id={community_id!r}, orig_l2_addr={conn_record['orig_l2_addr']!r}, "
        f"resp_l2_addr={conn_record['resp_l2_addr']!r}, "
        f"local_orig={conn_record['local_orig']!r}, "
        f"local_resp={conn_record['local_resp']!r}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
