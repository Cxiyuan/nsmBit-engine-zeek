#!/usr/bin/env python3
"""Validate dedicated standard-header fields, extras vectors, and top-level guard.

No full header blocks are expected. Standard headers map to req_*/resp_* fields
(plus the existing host/user_agent/cookie/... fields); unknown headers go to
req_extra_headers/resp_extra_headers as "Original-Name: value" vector entries.
"""

from __future__ import annotations

import json
import sys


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


def assert_fields(path: str, lineno: int, record: dict, expected: dict) -> bool:
    for field, value in expected.items():
        if field not in record:
            fail(f"{path}:{lineno}: missing standard field {field!r}")
            return False
        if record[field] != value:
            fail(
                f"{path}:{lineno}: field {field!r} expected {value!r}, "
                f"got {record[field]!r}"
            )
            return False
    return True


def assert_absent(path: str, lineno: int, record: dict, fields) -> bool:
    for field in fields:
        if field in record:
            fail(f"{path}:{lineno}: field {field!r} must be absent, got {record[field]!r}")
            return False
    return True


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} <http.log>", file=sys.stderr)
        return 2

    path = argv[1]
    records, error = load_records(path)
    if error is not None:
        return error

    form = find_one(path, records, "/form")
    text = find_one(path, records, "/text")
    cap = find_one(path, records, "/header-cap")
    multipart = find_one(path, records, "/multipart")
    redirect = find_one(path, records, "/redirect")
    if None in (form, text, cap, multipart, redirect):
        return 1
    form_lineno, form_record = form
    text_lineno, text_record = text
    cap_lineno, cap_record = cap
    multipart_lineno, multipart_record = multipart
    redirect_lineno, redirect_record = redirect

    # /form request: representative standard fields (multi-value joined with
    # ", "), sensitive headers, and unknown headers in extras.
    if not assert_fields(path, form_lineno, form_record, {
        "req_accept": "text/html",
        "req_accept_encoding": "gzip, deflate",
        "req_cache_control": "no-cache",
        "req_connection": "keep-alive",
        "req_content_length": "8192",
        "req_if_modified_since": "Wed, 01 Jan 2025 00:00:00 GMT",
        "req_if_none_match": "\"etag-req\"",
        "req_range": "bytes=0-99",
        "req_x_forwarded_proto": "https",
        "req_x_requested_with": "XMLHttpRequest",
        "req_sec_fetch_site": "same-origin",
        "cookie": "session=alpha",
        "authorization": "Auth-Scheme alpha-value",
        "req_proxy_authorization": "Basic cHJveHk6c2VjcmV0",
    }):
        return 1
    expected_req_extras = [
        "X-Test-Request: x-value",
        "X-Company-Trace: company-123",
        "X-Custom-Multi: one, two",
        "X-Api-Key: api-key-secret",
    ]
    if form_record.get("req_extra_headers") != expected_req_extras:
        return fail(
            f"{path}:{form_lineno}: req_extra_headers expected {expected_req_extras!r}, "
            f"got {form_record.get('req_extra_headers')!r}"
        )
    for known in ("Accept: ", "Cookie: ", "Authorization: ", "Range: "):
        if any(entry.startswith(known) for entry in form_record["req_extra_headers"]):
            return fail(f"{path}:{form_lineno}: known header {known!r} leaked into extras")

    if not assert_fields(path, form_lineno, form_record, {
        "resp_server": "nsmbit-test",
        "resp_date": "Mon, 01 Jan 2024 00:00:00 GMT",
        "resp_etag": "\"etag-resp\"",
        "resp_vary": "Accept-Encoding",
        "resp_access_control_allow_origin": "https://example.test",
        "resp_access_control_allow_methods": "GET, POST",
        "resp_strict_transport_security": "max-age=31536000",
        "resp_content_security_policy": "default-src 'self'",
        "resp_x_frame_options": "DENY",
        "resp_content_length": "2",
        "resp_content_type": "text/plain",
        "resp_connection": "close",
        "set_cookie": "session=beta; Path=/\ntheme=dark; HttpOnly",
    }):
        return 1
    expected_resp_extras = ["X-Company-Response: company-r1"]
    if form_record.get("resp_extra_headers") != expected_resp_extras:
        return fail(
            f"{path}:{form_lineno}: resp_extra_headers expected {expected_resp_extras!r}, "
            f"got {form_record.get('resp_extra_headers')!r}"
        )
    for known in ("Set-Cookie: ", "Server: ", "ETag: ", "Vary: "):
        if any(entry.startswith(known) for entry in form_record["resp_extra_headers"]):
            return fail(f"{path}:{form_lineno}: known header {known!r} leaked into extras")

    # /text has no unknown headers and none of the representative standard
    # headers; fields must be absent rather than empty strings.
    if not assert_absent(path, text_lineno, text_record, (
        "req_accept", "req_accept_encoding", "req_cache_control",
        "req_connection", "req_content_length", "req_range",
        "req_extra_headers", "resp_server", "resp_date", "resp_etag",
        "resp_extra_headers",
    )):
        return 1

    # /header-cap: 70 unknown X-Cap headers all land in the extras vector; the
    # compact header_order remains capped at 64.
    expected_cap_extras = [f"X-Cap-{index:02d}: cap-{index:02d}" for index in range(70)]
    if cap_record.get("req_extra_headers") != expected_cap_extras:
        return fail(
            f"{path}:{cap_lineno}: req_extra_headers for /header-cap expected 70 "
            f"ordered entries, got {cap_record.get('req_extra_headers')!r}"
        )
    header_order = cap_record.get("header_order")
    if not isinstance(header_order, list) or len(header_order) != 64:
        return fail(
            f"{path}:{cap_lineno}: header_order expected 64 entries, "
            f"got {len(header_order) if isinstance(header_order, list) else header_order!r}"
        )
    if "req_accept" in cap_record:
        return fail(f"{path}:{cap_lineno}: req_accept must be absent for /header-cap")

    # /multipart: top-level only. Nested part Content-Disposition / part
    # Content-Type must not leak into std fields, extras, or header_order.
    if not assert_absent(path, multipart_lineno, multipart_record,
                         ("req_extra_headers", "resp_extra_headers")):
        return 1
    expected_multipart_order = ["HOST", "USER-AGENT", "CONTENT-LENGTH", "CONTENT-TYPE"]
    if multipart_record.get("header_order") != expected_multipart_order:
        return fail(
            f"{path}:{multipart_lineno}: /multipart header_order expected top-level "
            f"{expected_multipart_order!r}, got {multipart_record.get('header_order')!r}"
        )
    if multipart_record.get("orig_content_type") != "multipart/form-data; boundary=nsmbit-boundary":
        return fail(
            f"{path}:{multipart_lineno}: /multipart orig_content_type must contain only "
            f"the top-level Content-Type, got {multipart_record.get('orig_content_type')!r}"
        )

    if redirect_record.get("resp_location") != "/target":
        return fail(
            f"{path}:{redirect_lineno}: resp_location expected '/target', "
            f"got {redirect_record.get('resp_location')!r}"
        )

    print(
        "std headers OK: /form fields+extras, /text absence, "
        "/header-cap 70 extras vs 64 order, /multipart top-level guard, "
        "/redirect Location"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
