#!/usr/bin/env python3
"""Validate Phase 3 conn.log fields and TLS SNI.

- WebSocket connection: ws_frame_count equals the number of frames sent.
- Weird HTTP connection: weird_names contains the exact analyzer weird name.
- Normal HTTP connection: neither field is present.
- TLS with SNI: ssl.log server_name == example.test.
- TLS without SNI: no server_name field.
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


def by_port(path: str, records, port: int):
    matches = [(lineno, record) for lineno, record in records
               if record.get("id.orig_p") == port]
    if len(matches) != 1:
        fail(f"{path}: expected exactly 1 record with id.orig_p={port}, found {len(matches)}")
        return None
    return matches[0]


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(f"usage: {argv[0]} <conn.log> <ssl.log>", file=sys.stderr)
        return 2

    conn_path, ssl_path = argv[1], argv[2]
    conn_records, error = load_records(conn_path)
    if error is not None:
        return error
    ssl_records, error = load_records(ssl_path)
    if error is not None:
        return error

    ws = by_port(conn_path, conn_records, 40200)
    normal = by_port(conn_path, conn_records, 40000)
    weird = by_port(conn_path, conn_records, 40400)
    if ws is None or normal is None or weird is None:
        return 1

    ws_lineno, ws_record = ws
    normal_lineno, normal_record = normal
    weird_lineno, weird_record = weird

    expected_frames = len(make_http_pcap.WS_FRAMES)
    if ws_record.get("ws_frame_count") != expected_frames:
        return fail(
            f"{conn_path}:{ws_lineno}: ws_frame_count expected {expected_frames}, "
            f"got {ws_record.get('ws_frame_count')!r}"
        )
    if "weird_names" in normal_record:
        return fail(f"{conn_path}:{normal_lineno}: normal connection must not log weird_names")
    if "ws_frame_count" in normal_record:
        return fail(f"{conn_path}:{normal_lineno}: normal connection must not log ws_frame_count")

    weird_names = weird_record.get("weird_names")
    if not isinstance(weird_names, list) or not all(
        isinstance(name, str) for name in weird_names
    ):
        return fail(f"{conn_path}:{weird_lineno}: weird_names must be a list of strings")
    if "HTTP_bad_content_length" not in weird_names:
        return fail(
            f"{conn_path}:{weird_lineno}: weird_names missing HTTP_bad_content_length: "
            f"{weird_names!r}"
        )
    if len(weird_names) != len(set(weird_names)):
        return fail(
            f"{conn_path}:{weird_lineno}: weird_names contains duplicates: {weird_names!r}"
        )

    sni = by_port(ssl_path, ssl_records, 40300)
    no_sni = by_port(ssl_path, ssl_records, 40301)
    if sni is None or no_sni is None:
        return 1
    sni_lineno, sni_record = sni
    no_sni_lineno, no_sni_record = no_sni
    if sni_record.get("id.resp_p") != 443:
        return fail(
            f"{ssl_path}:{sni_lineno}: TLS SNI connection must use port 443, "
            f"got id.resp_p={sni_record.get('id.resp_p')!r}"
        )
    if no_sni_record.get("id.resp_p") != 443:
        return fail(
            f"{ssl_path}:{no_sni_lineno}: TLS no-SNI connection must use port 443, "
            f"got id.resp_p={no_sni_record.get('id.resp_p')!r}"
        )
    if sni_record.get("server_name") != "example.test":
        return fail(
            f"{ssl_path}:{sni_lineno}: server_name expected 'example.test', "
            f"got {sni_record.get('server_name')!r}"
        )
    if "server_name" in no_sni_record:
        return fail(
            f"{ssl_path}:{no_sni_lineno}: server_name must be absent for no-SNI ClientHello, "
            f"got {no_sni_record['server_name']!r}"
        )

    print(
        f"phase3 OK: ws_frame_count={expected_frames}, "
        f"weird_names={weird_names}, tls_sni={sni_record['server_name']!r}, "
        f"no-SNI server_name absent"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
