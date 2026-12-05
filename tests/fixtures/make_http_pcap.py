#!/usr/bin/env python3
"""Generate a deterministic HTTP pcap for the Phase 1 enrichment tests.

Connections to 192.0.2.20:80:

  * 192.0.2.10:40000 requests /xff-test with two X-Forwarded-For headers;
  * 192.0.2.10:40001 requests /no-xff without any enrichment headers;
  * 192.0.2.10:40002 requests /phase1 with the Phase 1 headers (20ms reply);
  * 192.0.2.10:40003 requests /header-cap with 70 request headers;
  * 192.0.2.10:40004 sends /keepalive-1 then /keepalive-2 on one connection
    (20ms and 30ms reply latencies respectively);
  * 192.0.2.10:40005 sends an HTTP/1.0 request to /version-probe and gets an
    HTTP/1.1 response;
  * 192.0.2.10:40100+ carries the Phase 2 body-extraction matrix: form/JSON/XML,
    text/HTML, static JS/CSS/PNG/font/video, error responses, binary,
    serialized, multipart (20 parts), gzip/deflate/br/zstd, 3xx/204/empty.

Only the Python standard library is used. IPv4/TCP checksums and sequence
numbers are computed so Zeek accepts the packets without -C.
"""

from __future__ import annotations

import gzip
import struct
import sys
import zlib

PCAP_MAGIC = 0xA1B2C3D4
PCAP_VERSION_MAJOR = 2
PCAP_VERSION_MINOR = 4
PCAP_SNAPLEN = 65535
LINKTYPE_ETHERNET = 1

CLIENT_MAC = bytes.fromhex("02000000000a")
SERVER_MAC = bytes.fromhex("020000000014")
CLIENT_IP = bytes([192, 0, 2, 10])
SERVER_IP = bytes([192, 0, 2, 20])
HTTP_PORT = 80

FLAG_FIN = 0x01
FLAG_SYN = 0x02
FLAG_PSH = 0x08
FLAG_ACK = 0x10

BASE_TS_SECONDS = 1704067200  # 2024-01-01T00:00:00Z

XFF_REQUEST = (
    b"GET /xff-test HTTP/1.1\r\n"
    b"Host: example.test\r\n"
    b"User-Agent: nsmbit-test\r\n"
    b"X-Forwarded-For: 203.0.113.7, 198.51.100.9\r\n"
    b"X-Forwarded-For: 192.0.2.44\r\n"
    b"Connection: close\r\n"
    b"\r\n"
)

PLAIN_REQUEST = (
    b"GET /no-xff HTTP/1.1\r\n"
    b"Host: example.test\r\n"
    b"User-Agent: nsmbit-test\r\n"
    b"Connection: close\r\n"
    b"\r\n"
)

RESPONSE = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Length: 2\r\n"
    b"Connection: close\r\n"
    b"\r\n"
    b"OK"
)

# Header order is asserted exactly by tests/check_http_phase1.py. Do not add
# Connection here: it would show up in header_order as an extra entry.
PHASE1_REQUEST = (
    b"GET /phase1 HTTP/1.1\r\n"
    b"Host: example.test\r\n"
    b"User-Agent: nsmbit-test\r\n"
    b"X-Real-IP: 203.0.113.10\r\n"
    b"True-Client-IP: 203.0.113.11\r\n"
    b"Via: 1.1 proxy1\r\n"
    b"Forwarded: for=192.0.2.50\r\n"
    b"Content-Type: application/x-www-form-urlencoded\r\n"
    b"Upgrade: nsmbit-test-proto\r\n"
    b"\r\n"
)

PHASE1_RESPONSE = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Type: text/plain\r\n"
    b"Content-Length: 2\r\n"
    b"Connection: close\r\n"
    b"\r\n"
    b"OK"
)

HEADER_CAP_COUNT = 70


def header_cap_request() -> bytes:
    """Request with more headers than the header_order cap (64)."""
    headers = "".join(
        f"X-Cap-{index:02d}: cap-{index:02d}\r\n" for index in range(HEADER_CAP_COUNT)
    )
    return b"GET /header-cap HTTP/1.1\r\n" + headers.encode("ascii") + b"\r\n"


KEEPALIVE_REQUEST_1 = (
    b"GET /keepalive-1 HTTP/1.1\r\n"
    b"Host: example.test\r\n"
    b"User-Agent: nsmbit-test\r\n"
    b"X-Real-IP: 203.0.113.20\r\n"
    b"Via: 1.1 proxy-ka\r\n"
    b"Upgrade: ka-upgrade\r\n"
    b"Content-Type: text/plain\r\n"
    b"\r\n"
)

KEEPALIVE_RESPONSE_1 = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Type: text/plain\r\n"
    b"Content-Length: 2\r\n"
    b"Connection: keep-alive\r\n"
    b"\r\n"
    b"OK"
)

# The second transaction intentionally omits X-Real-IP, Via and Upgrade so the
# checker can prove per-transaction state is not inherited from transaction 1.
KEEPALIVE_REQUEST_2 = (
    b"GET /keepalive-2 HTTP/1.1\r\n"
    b"Host: example.test\r\n"
    b"User-Agent: nsmbit-test\r\n"
    b"Content-Type: application/json\r\n"
    b"\r\n"
)

KEEPALIVE_RESPONSE_2 = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Type: application/json\r\n"
    b"Content-Length: 2\r\n"
    b"Connection: close\r\n"
    b"\r\n"
    b"OK"
)

# Request line says HTTP/1.0 while the response says HTTP/1.1, so the
# raw_http_version assertion can only pass when the request line is used.
VERSION_REQUEST = (
    b"GET /version-probe HTTP/1.0\r\n"
    b"Host: example.test\r\n"
    b"User-Agent: nsmbit-test\r\n"
    b"\r\n"
)

# ---------------------------------------------------------------------------
# Phase 2 body-extraction matrix.
#
# Every case is a separate TCP connection. The request/response bytes are
# generated here and imported by the checkers, so expected extracted bodies,
# sha256 and entropy are computed from the exact wire bytes.
# ---------------------------------------------------------------------------


def repeat_to_length(seed: bytes, length: int) -> bytes:
    if not seed:
        raise ValueError("seed must be non-empty")
    return (seed * ((length // len(seed)) + 1))[:length]


FORM_BODY = repeat_to_length(b"field=nsmbit-form-value&", 8192)
JSON_BODY = repeat_to_length(b'{"key":"nsmbit-json-value"}\n', 16384)
XML_BODY = repeat_to_length(b"<item>nsmbit-xml-value</item>\n", 16384)
TEXT_BODY = repeat_to_length(b"nsmbit text body 0123456789abcdef\n", 8192)
HTML_BODY = repeat_to_length(b"<p>nsmbit html body</p>\n", 8192)
JS_BODY = repeat_to_length(b"console.log('nsmbit js');\n", 4096)
CSS_BODY = repeat_to_length(b".nsmbit { color: #123456; }\n", 4096)
PNG_BODY = b"\x89PNG\r\n\x1a\n" + repeat_to_length(b"nsmbit-png-", 1024)
FONT_BODY = b"wOF2" + repeat_to_length(b"nsmbit-font-", 1024)
VIDEO_BODY = b"\x00\x00\x00\x18ftypmp42" + repeat_to_length(b"nsmbit-video-", 2048)
ERROR_BODY = repeat_to_length(b"nsmbit internal error body ", 32768)
BINARY_BODY = bytes([0x00, 0xFF, 0x01]) + repeat_to_length(b"nsmbit-binary-", 250)
SERIALIZED_BODY = bytes([0xAC, 0xED, 0x00, 0x05]) + repeat_to_length(b"nsmbit-serialized-", 512)

GZIP_PLAINTEXT = repeat_to_length(b"nsmbit-gzip-plaintext-0123456789abcdef", 8192)
DEFLATE_PLAINTEXT = repeat_to_length(b"nsmbit-deflate-plaintext-0123456789abcdef", 8192)
GZIP_UPLOAD_PLAINTEXT = repeat_to_length(b"nsmbit-gzip-upload-0123456789abcdef", 4096)
GZIP_BODY = gzip.compress(GZIP_PLAINTEXT, mtime=0)
DEFLATE_BODY = zlib.compress(DEFLATE_PLAINTEXT)
GZIP_UPLOAD_BODY = gzip.compress(GZIP_UPLOAD_PLAINTEXT, mtime=0)
BR_BODY = b"\x1b\x2e\x00\x00" + repeat_to_length(b"nsmbit-br-raw-", 1024)
ZSTD_BODY = b"\x28\xb5\x2f\xfd" + repeat_to_length(b"nsmbit-zstd-raw-", 1024)
REDIRECT_BODY = b"nsmbit-redirect-body"

MULTIPART_BOUNDARY = "nsmbit-boundary"
MULTIPART_FILE_BODY = repeat_to_length(b"nsmbit-upload-part-0123456789abcdef", 4096)
MULTIPART_PART_VALUES = [f"value-{index}".encode() for index in range(20)]


def build_multipart_body() -> bytes:
    parts = []
    for index in range(20):
        parts.append(
            (
                f"--{MULTIPART_BOUNDARY}\r\n"
                f'Content-Disposition: form-data; name="field{index}"\r\n'
                f"\r\n"
                f"value-{index}\r\n"
            ).encode()
        )
    parts.insert(
        5,
        (
            f"--{MULTIPART_BOUNDARY}\r\n"
            'Content-Disposition: form-data; name="file"; filename="upload.bin"\r\n'
            "Content-Type: application/octet-stream\r\n"
            "\r\n"
        ).encode()
        + MULTIPART_FILE_BODY
        + b"\r\n",
    )
    parts.append(f"--{MULTIPART_BOUNDARY}--\r\n".encode())
    return b"".join(parts)


MULTIPART_BODY = build_multipart_body()

STATUS_REASONS = {
    200: "OK",
    204: "No Content",
    302: "Found",
    500: "Internal Server Error",
}


def http_request(method: str, uri: str, headers: list[str], body: bytes,
                 content_encoding: str | None = None) -> bytes:
    lines = [f"{method} {uri} HTTP/1.1", "Host: example.test", "User-Agent: nsmbit-test"]
    if body:
        lines.append(f"Content-Length: {len(body)}")
    if content_encoding:
        lines.append(f"Content-Encoding: {content_encoding}")
    lines.extend(headers)
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body


def http_response(status: int, body: bytes, content_type: str = "text/plain",
                  content_encoding: str | None = None,
                  extra_headers: list[str] | None = None) -> bytes:
    lines = [f"HTTP/1.1 {status} {STATUS_REASONS[status]}"]
    if body:
        lines.append(f"Content-Type: {content_type}")
        lines.append(f"Content-Length: {len(body)}")
        if content_encoding:
            lines.append(f"Content-Encoding: {content_encoding}")
    elif status == 200:
        lines.append("Content-Length: 0")
    lines.extend(extra_headers or [])
    lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body


def body_case(name, port, method, uri, request_body, response_status, response_body,
              response_content_type="text/plain", request_headers=None,
              req_encoding=None, resp_encoding=None,
              response_extra_headers=None,
              expected_req=None, expected_resp=None):
    if expected_req is None:
        expected_req = request_body if request_body else None
    if expected_resp is None:
        expected_resp = response_body if response_body else None
    return {
        "name": name,
        "port": port,
        "method": method,
        "uri": uri,
        "request_body": request_body,
        "response_status": response_status,
        "response_body": response_body,
        "response_content_type": response_content_type,
        "request_headers": request_headers or [],
        "response_extra_headers": response_extra_headers or [],
        "req_encoding": req_encoding,
        "resp_encoding": resp_encoding,
        "expected_req": expected_req,
        "expected_resp": expected_resp,
    }


def build_case_request(case: dict) -> bytes:
    return http_request(
        case["method"], case["uri"], case["request_headers"],
        case["request_body"], case["req_encoding"],
    )


def build_case_response(case: dict) -> bytes:
    return http_response(
        case["response_status"], case["response_body"],
        case["response_content_type"], case["resp_encoding"],
        case["response_extra_headers"],
    )


BODY_CASES = [
    body_case("form", 40100, "POST", "/form", FORM_BODY, 200, b"OK",
              request_headers=[
                  "Content-Type: application/x-www-form-urlencoded",
                  "Accept: text/html",
                  "Accept-Encoding: gzip",
                  "Accept-Encoding: deflate",
                  "Cache-Control: no-cache",
                  "Connection: keep-alive",
                  "If-Modified-Since: Wed, 01 Jan 2025 00:00:00 GMT",
                  "If-None-Match: \"etag-req\"",
                  "Range: bytes=0-99",
                  "X-Forwarded-Proto: https",
                  "X-Requested-With: XMLHttpRequest",
                  "Sec-Fetch-Site: same-origin",
                  "X-Test-Request: x-value",
                  "X-Company-Trace: company-123",
                  "X-Custom-Multi: one",
                  "X-Custom-Multi: two",
                  "Cookie: session=alpha",
                  "Authorization: Auth-Scheme alpha-value",
                  "Proxy-Authorization: Basic cHJveHk6c2VjcmV0",
                  "X-Api-Key: api-key-secret",
              ],
              response_extra_headers=[
                  "Server: nsmbit-test",
                  "Date: Mon, 01 Jan 2024 00:00:00 GMT",
                  "ETag: \"etag-resp\"",
                  "Vary: Accept-Encoding",
                  "Access-Control-Allow-Origin: https://example.test",
                  "Access-Control-Allow-Methods: GET, POST",
                  "Strict-Transport-Security: max-age=31536000",
                  "Content-Security-Policy: default-src 'self'",
                  "X-Frame-Options: DENY",
                  "X-Company-Response: company-r1",
                  "Set-Cookie: session=beta; Path=/",
                  "Set-Cookie: theme=dark; HttpOnly",
              ]),
    body_case("json", 40101, "POST", "/json", JSON_BODY, 200, b"OK",
              request_headers=["Content-Type: application/json"]),
    body_case("xml", 40102, "POST", "/xml", XML_BODY, 200, b"OK",
              request_headers=["Content-Type: application/xml"]),
    body_case("text", 40103, "GET", "/text", b"", 200, TEXT_BODY,
              response_content_type="text/plain"),
    body_case("html", 40104, "GET", "/html", b"", 200, HTML_BODY,
              response_content_type="text/html"),
    body_case("js", 40105, "GET", "/app.js", b"", 200, JS_BODY,
              response_content_type="application/javascript"),
    body_case("css", 40106, "GET", "/app.css", b"", 200, CSS_BODY,
              response_content_type="text/css"),
    body_case("png", 40107, "GET", "/image.png", b"", 200, PNG_BODY,
              response_content_type="image/png"),
    body_case("font", 40108, "GET", "/font.woff2", b"", 200, FONT_BODY,
              response_content_type="font/woff2"),
    body_case("video", 40109, "GET", "/video.mp4", b"", 200, VIDEO_BODY,
              response_content_type="video/mp4"),
    body_case("error", 40110, "GET", "/error", b"", 500, ERROR_BODY,
              response_content_type="text/plain"),
    body_case("binary", 40111, "POST", "/binary", BINARY_BODY, 200, b"OK",
              request_headers=["Content-Type: application/octet-stream"]),
    body_case("serialized", 40112, "POST", "/serialized", SERIALIZED_BODY, 200, b"OK",
              request_headers=["Content-Type: application/x-java-serialized-object"]),
    body_case("multipart", 40113, "POST", "/multipart", MULTIPART_BODY, 200, b"OK",
              request_headers=[
                  f"Content-Type: multipart/form-data; boundary={MULTIPART_BOUNDARY}",
              ]),
    body_case("gzip-upload", 40114, "POST", "/gzip-upload", GZIP_UPLOAD_BODY, 200, b"OK",
              request_headers=["Content-Type: application/octet-stream"],
              req_encoding="gzip", expected_req=GZIP_UPLOAD_PLAINTEXT),
    body_case("br-upload", 40115, "POST", "/br-upload", BR_BODY, 200, b"OK",
              request_headers=["Content-Type: application/octet-stream"],
              req_encoding="br", expected_req=BR_BODY),
    body_case("gzip", 40116, "GET", "/gzip", b"", 200, GZIP_BODY,
              response_content_type="text/plain", resp_encoding="gzip",
              expected_resp=GZIP_PLAINTEXT),
    body_case("deflate", 40117, "GET", "/deflate", b"", 200, DEFLATE_BODY,
              response_content_type="text/plain", resp_encoding="deflate",
              expected_resp=DEFLATE_PLAINTEXT),
    body_case("br", 40118, "GET", "/br", b"", 200, BR_BODY,
              response_content_type="application/octet-stream", resp_encoding="br",
              expected_resp=BR_BODY),
    body_case("zstd", 40119, "GET", "/zstd", b"", 200, ZSTD_BODY,
              response_content_type="application/octet-stream", resp_encoding="zstd",
              expected_resp=ZSTD_BODY),
    body_case("redirect", 40120, "GET", "/redirect", b"", 302, REDIRECT_BODY,
              response_content_type="text/plain",
              response_extra_headers=["Location: /target"]),
    body_case("nocontent", 40121, "GET", "/nocontent", b"", 204, b""),
    body_case("empty", 40122, "GET", "/empty", b"", 200, b""),
]

# Per-packet timestamp deltas in microseconds.
NORMAL_DELTAS_US = [
    0, 1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000,
]
# /phase1: request at +102ms, server ACK at +103ms, response at +122ms, so only
# an implementation anchored at the request produces the expected 20ms.
PHASE1_DELTAS_US = [
    0, 1000, 1000, 100000, 1000, 19000, 1000, 1000, 1000, 1000, 1000,
]
# Keep-alive: request 1 at +52ms / response 1 at +72ms (20ms); request 2 at
# +123ms / response 2 at +153ms (30ms).
KEEPALIVE_DELTAS_US = [
    0, 1000, 1000, 50000, 1000, 19000, 1000, 50000, 1000, 29000, 1000,
    1000, 1000, 1000, 1000,
]

_next_ident = 1


def checksum(data: bytes) -> int:
    """Internet checksum (RFC 1071) over a byte string."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for (word,) in struct.iter_unpack("!H", data):
        total += word
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def tcp_frame(src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload):
    global _next_ident
    ident = _next_ident
    _next_ident += 1

    tcp_header = struct.pack(
        "!HHIIBBHHH", src_port, dst_port, seq, ack, 5 << 4, flags, 65535, 0, 0
    )
    pseudo_header = src_ip + dst_ip + struct.pack("!BBH", 0, 6, len(tcp_header) + len(payload))
    tcp_checksum = checksum(pseudo_header + tcp_header + payload)
    tcp_header = struct.pack(
        "!HHIIBBHHH", src_port, dst_port, seq, ack, 5 << 4, flags, 65535, tcp_checksum, 0
    )

    total_length = 20 + len(tcp_header) + len(payload)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_length, ident, 0x4000, 64, 6, 0, src_ip, dst_ip,
    )
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_length, ident, 0x4000, 64, 6, checksum(ip_header), src_ip, dst_ip,
    )

    ethernet_header = dst_mac + src_mac + struct.pack("!H", 0x0800)
    return ethernet_header + ip_header + tcp_header + payload


def client_frame(client_port, seq, ack, flags, payload, server_port=HTTP_PORT):
    return tcp_frame(
        CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, client_port, server_port,
        seq, ack, flags, payload,
    )


def server_frame(client_port, seq, ack, flags, payload, server_port=HTTP_PORT):
    return tcp_frame(
        SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, server_port, client_port,
        seq, ack, flags, payload,
    )


def handshake_frames(client_port, client_isn, server_isn, server_port=HTTP_PORT):
    return [
        client_frame(client_port, client_isn, 0, FLAG_SYN, b"", server_port),
        server_frame(client_port, server_isn, client_isn + 1, FLAG_SYN | FLAG_ACK, b"", server_port),
        client_frame(client_port, client_isn + 1, server_isn + 1, FLAG_ACK, b"", server_port),
    ]


def teardown_frames(client_port, client_seq, server_seq, server_port=HTTP_PORT):
    return [
        client_frame(client_port, client_seq, server_seq, FLAG_FIN | FLAG_ACK, b"", server_port),
        server_frame(client_port, server_seq, client_seq + 1, FLAG_ACK, b"", server_port),
        server_frame(client_port, server_seq, client_seq + 1, FLAG_FIN | FLAG_ACK, b"", server_port),
        client_frame(client_port, client_seq + 1, server_seq + 1, FLAG_ACK, b"", server_port),
    ]


def connection_frames(client_port, client_isn, server_isn, request, response,
                      server_port=HTTP_PORT):
    client_next = client_isn + 1
    server_next = server_isn + 1
    return (
        handshake_frames(client_port, client_isn, server_isn, server_port)
        + [
            client_frame(client_port, client_next, server_next, FLAG_PSH | FLAG_ACK, request, server_port),
            server_frame(client_port, server_next, client_next + len(request), FLAG_ACK, b"", server_port),
            server_frame(client_port, server_next, client_next + len(request), FLAG_PSH | FLAG_ACK, response, server_port),
            client_frame(client_port, client_next + len(request), server_next + len(response), FLAG_ACK, b"", server_port),
        ]
        + teardown_frames(
            client_port,
            client_next + len(request),
            server_next + len(response),
            server_port,
        )
    )


def keepalive_frames(client_port, client_isn, server_isn, request1, response1, request2, response2):
    client_next = client_isn + 1
    server_next = server_isn + 1
    client_after_request1 = client_next + len(request1)
    server_after_response1 = server_next + len(response1)
    client_after_request2 = client_after_request1 + len(request2)
    server_after_response2 = server_after_response1 + len(response2)
    return (
        handshake_frames(client_port, client_isn, server_isn)
        + [
            # Transaction 1.
            client_frame(client_port, client_next, server_next, FLAG_PSH | FLAG_ACK, request1),
            server_frame(client_port, server_next, client_after_request1, FLAG_ACK, b""),
            server_frame(client_port, server_next, client_after_request1, FLAG_PSH | FLAG_ACK, response1),
            client_frame(client_port, client_after_request1, server_after_response1, FLAG_ACK, b""),
            # Transaction 2 on the same TCP connection.
            client_frame(client_port, client_after_request1, server_after_response1, FLAG_PSH | FLAG_ACK, request2),
            server_frame(client_port, server_after_response1, client_after_request2, FLAG_ACK, b""),
            server_frame(client_port, server_after_response1, client_after_request2, FLAG_PSH | FLAG_ACK, response2),
            client_frame(client_port, client_after_request2, server_after_response2, FLAG_ACK, b""),
        ]
        + teardown_frames(client_port, client_after_request2, server_after_response2)
    )


def websocket_frame(opcode: int, payload: bytes, masked: bool) -> bytes:
    mask_key = b"\x01\x02\x03\x04"
    header = bytes([0x80 | opcode, (0x80 if masked else 0) | len(payload)])
    if not masked:
        return header + payload
    masked_payload = bytes(payload[i] ^ mask_key[i % 4] for i in range(len(payload)))
    return header + mask_key + masked_payload


WS_REQUEST = (
    b"GET /ws HTTP/1.1\r\n"
    b"Host: example.test\r\n"
    b"Upgrade: websocket\r\n"
    b"Connection: Upgrade\r\n"
    b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
    b"Sec-WebSocket-Version: 13\r\n"
    b"\r\n"
)

WS_RESPONSE = (
    b"HTTP/1.1 101 Switching Protocols\r\n"
    b"Upgrade: websocket\r\n"
    b"Connection: Upgrade\r\n"
    b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
    b"\r\n"
)

WS_FRAMES = [
    (True, websocket_frame(0x1, b"hello", True)),
    (False, websocket_frame(0x1, b"world", False)),
    (True, websocket_frame(0x9, b"ping", True)),
    (False, websocket_frame(0xA, b"ping", False)),
    (True, websocket_frame(0x8, b"\x03\xe8", True)),
    (False, websocket_frame(0x8, b"\x03\xe8", False)),
]

WEIRD_REQUEST = (
    b"POST /weird HTTP/1.1\r\n"
    b"Host: example.test\r\n"
    b"User-Agent: nsmbit-test\r\n"
    b"Content-Length: not-a-number\r\n"
    b"Connection: close\r\n"
    b"\r\n"
    b"OK"
)


def tls_client_hello(server_name: str | None) -> bytes:
    extensions = b""
    if server_name is not None:
        name = server_name.encode("ascii")
        entry = b"\x00" + struct.pack("!H", len(name)) + name
        sni_data = struct.pack("!H", len(entry)) + entry
        extensions = struct.pack("!HH", 0x0000, len(sni_data)) + sni_data
    body = b"\x03\x03" + bytes(range(32)) + b"\x00" + b"\x00\x02\x00\x2f" + b"\x01\x00"
    if extensions:
        body += struct.pack("!H", len(extensions)) + extensions
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def tls_server_hello() -> bytes:
    body = b"\x03\x03" + bytes(range(32)) + b"\x00" + b"\x00\x2f" + b"\x00"
    handshake = b"\x02" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake


TLS_SNI_REQUEST = tls_client_hello("example.test")
TLS_NO_SNI_REQUEST = tls_client_hello(None)
TLS_RESPONSE = tls_server_hello()


def websocket_frames(client_port, client_isn, server_isn):
    client_next = client_isn + 1
    server_next = server_isn + 1
    frames = handshake_frames(client_port, client_isn, server_isn)
    frames += [
        client_frame(client_port, client_next, server_next, FLAG_PSH | FLAG_ACK, WS_REQUEST),
        server_frame(client_port, server_next, client_next + len(WS_REQUEST), FLAG_ACK, b""),
        server_frame(client_port, server_next, client_next + len(WS_REQUEST),
                     FLAG_PSH | FLAG_ACK, WS_RESPONSE),
        client_frame(client_port, client_next + len(WS_REQUEST),
                     server_next + len(WS_RESPONSE), FLAG_ACK, b""),
    ]
    client_seq = client_next + len(WS_REQUEST)
    server_seq = server_next + len(WS_RESPONSE)
    for is_orig, frame in WS_FRAMES:
        if is_orig:
            frames.append(client_frame(
                client_port, client_seq, server_seq, FLAG_PSH | FLAG_ACK, frame,
            ))
            client_seq += len(frame)
        else:
            frames.append(server_frame(
                client_port, server_seq, client_seq, FLAG_PSH | FLAG_ACK, frame,
            ))
            server_seq += len(frame)
    frames += teardown_frames(client_port, client_seq, server_seq)
    return frames


def build_pcap() -> tuple[bytes, int, int]:
    connections = [
        # (frames, deltas, number of HTTP requests)
        (connection_frames(40000, 1000, 5000, XFF_REQUEST, RESPONSE), NORMAL_DELTAS_US, 1),
        (connection_frames(40001, 2000, 7000, PLAIN_REQUEST, RESPONSE), NORMAL_DELTAS_US, 1),
        (connection_frames(40002, 3000, 9000, PHASE1_REQUEST, PHASE1_RESPONSE), PHASE1_DELTAS_US, 1),
        (connection_frames(40003, 4000, 11000, header_cap_request(), RESPONSE), NORMAL_DELTAS_US, 1),
        (
            keepalive_frames(
                40004, 5000, 13000,
                KEEPALIVE_REQUEST_1, KEEPALIVE_RESPONSE_1,
                KEEPALIVE_REQUEST_2, KEEPALIVE_RESPONSE_2,
            ),
            KEEPALIVE_DELTAS_US,
            2,
        ),
        (connection_frames(40005, 6000, 15000, VERSION_REQUEST, RESPONSE), NORMAL_DELTAS_US, 1),
        (websocket_frames(40200, 70000, 80000), [0] + [1000] * 16, 1),
        (connection_frames(40300, 80000, 90000, TLS_SNI_REQUEST, TLS_RESPONSE,
                           server_port=443),
         NORMAL_DELTAS_US, 0),
        (connection_frames(40301, 81000, 91000, TLS_NO_SNI_REQUEST, TLS_RESPONSE,
                           server_port=443),
         NORMAL_DELTAS_US, 0),
        (connection_frames(40400, 82000, 92000, WEIRD_REQUEST, RESPONSE),
         NORMAL_DELTAS_US, 1),
    ]

    for case in BODY_CASES:
        request = build_case_request(case)
        response = build_case_response(case)
        connections.append((
            connection_frames(
                case["port"], 20000 + case["port"], 30000 + case["port"],
                request, response,
            ),
            NORMAL_DELTAS_US,
            1,
        ))

    packets = []
    start_us = 0
    request_count = 0
    for frames, deltas, connection_requests in connections:
        if len(frames) != len(deltas):
            raise ValueError(
                f"frame/delta length mismatch: {len(frames)} frames, "
                f"{len(deltas)} deltas"
            )
        current_us = start_us
        for frame, delta in zip(frames, deltas):
            current_us += delta
            packets.append((current_us, frame))
        start_us = current_us + 10000  # 10ms idle before the next connection
        request_count += connection_requests

    data = bytearray(struct.pack(
        "<IHHIIII", PCAP_MAGIC, PCAP_VERSION_MAJOR, PCAP_VERSION_MINOR,
        0, 0, PCAP_SNAPLEN, LINKTYPE_ETHERNET,
    ))
    for offset_us, frame in packets:
        ts_sec = BASE_TS_SECONDS + offset_us // 1_000_000
        ts_usec = offset_us % 1_000_000
        data += struct.pack("<IIII", ts_sec, ts_usec, len(frame), len(frame))
        data += frame
    return bytes(data), len(packets), request_count


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} <output.pcap>", file=sys.stderr)
        return 2

    output_path = argv[1]
    data, packet_count, request_count = build_pcap()
    with open(output_path, "wb") as handle:
        handle.write(data)

    with open(output_path, "rb") as handle:
        written = handle.read()
    if written != data:
        print(f"error: {output_path} does not match the generated bytes", file=sys.stderr)
        return 1
    magic, = struct.unpack("<I", written[:4])
    if magic != PCAP_MAGIC:
        print(f"error: bad pcap magic 0x{magic:08x}", file=sys.stderr)
        return 1

    print(
        f"wrote {output_path}: {len(written)} bytes, magic=0x{magic:08x}, "
        f"{packet_count} packets, {request_count} HTTP requests"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
