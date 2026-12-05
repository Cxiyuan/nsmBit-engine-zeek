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
  * 192.0.2.10:40006 POSTs /sensitive with raw cookie/authorization headers,
    a 5000-byte request body, two Set-Cookie headers and a 3000-byte response
    body;
  * 192.0.2.10:40007 POSTs /binary with non-UTF-8 request-body bytes.

Only the Python standard library is used. IPv4/TCP checksums and sequence
numbers are computed so Zeek accepts the packets without -C.
"""

from __future__ import annotations

import struct
import sys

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

# Phase 2 sensitive HTTP material. The bodies and header values are shared
# with the checkers so they can assert exact bytes without duplicating values.
def repeat_to_length(seed: bytes, length: int) -> bytes:
    if not seed:
        raise ValueError("seed must be non-empty")
    return (seed * ((length // len(seed)) + 1))[:length]


SENSITIVE_REQUEST_LENGTH = 5000
SENSITIVE_RESPONSE_LENGTH = 3000
SENSITIVE_REQUEST_BODY = repeat_to_length(
    b"nsmbit-sensitive-request-body-0123456789ABCDEF", SENSITIVE_REQUEST_LENGTH
)
SENSITIVE_RESPONSE_BODY = repeat_to_length(
    b"nsmbit-sensitive-response-body-0123456789abcdef", SENSITIVE_RESPONSE_LENGTH
)
SENSITIVE_COOKIE_VALUES = ("session=alpha; theme=dark", "tracking=beta")
SENSITIVE_AUTHORIZATION_VALUES = ("Auth-Scheme alpha-value", "Auth-Scheme beta-value")
SENSITIVE_SET_COOKIE_VALUES = ("alpha=one; Path=/", "beta=two; HttpOnly")
BINARY_REQUEST_BODY = (
    bytes([0x00, 0xFF, 0x01]) + b"nsmbit-binary-body" + bytes([0x80, 0x81, 0xFE, 0xFD])
)


def sensitive_request() -> bytes:
    headers = [
        "POST /sensitive HTTP/1.1",
        "Host: example.test",
        "User-Agent: nsmbit-test",
        f"Cookie: {SENSITIVE_COOKIE_VALUES[0]}",
        f"Cookie: {SENSITIVE_COOKIE_VALUES[1]}",
        f"Authorization: {SENSITIVE_AUTHORIZATION_VALUES[0]}",
        f"Authorization: {SENSITIVE_AUTHORIZATION_VALUES[1]}",
        "Content-Type: application/x-www-form-urlencoded",
        f"Content-Length: {len(SENSITIVE_REQUEST_BODY)}",
    ]
    return ("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + SENSITIVE_REQUEST_BODY


def sensitive_response() -> bytes:
    headers = [
        "HTTP/1.1 200 OK",
        "Content-Type: text/plain",
        f"Content-Length: {len(SENSITIVE_RESPONSE_BODY)}",
        f"Set-Cookie: {SENSITIVE_SET_COOKIE_VALUES[0]}",
        f"Set-Cookie: {SENSITIVE_SET_COOKIE_VALUES[1]}",
        "Connection: close",
    ]
    return ("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + SENSITIVE_RESPONSE_BODY


def binary_request() -> bytes:
    headers = [
        "POST /binary HTTP/1.1",
        "Host: example.test",
        "User-Agent: nsmbit-test",
        "Content-Type: application/octet-stream",
        f"Content-Length: {len(BINARY_REQUEST_BODY)}",
        "Connection: close",
    ]
    return ("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + BINARY_REQUEST_BODY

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


def client_frame(client_port, seq, ack, flags, payload):
    return tcp_frame(
        CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, client_port, HTTP_PORT,
        seq, ack, flags, payload,
    )


def server_frame(client_port, seq, ack, flags, payload):
    return tcp_frame(
        SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, HTTP_PORT, client_port,
        seq, ack, flags, payload,
    )


def handshake_frames(client_port, client_isn, server_isn):
    return [
        client_frame(client_port, client_isn, 0, FLAG_SYN, b""),
        server_frame(client_port, server_isn, client_isn + 1, FLAG_SYN | FLAG_ACK, b""),
        client_frame(client_port, client_isn + 1, server_isn + 1, FLAG_ACK, b""),
    ]


def teardown_frames(client_port, client_seq, server_seq):
    return [
        client_frame(client_port, client_seq, server_seq, FLAG_FIN | FLAG_ACK, b""),
        server_frame(client_port, server_seq, client_seq + 1, FLAG_ACK, b""),
        server_frame(client_port, server_seq, client_seq + 1, FLAG_FIN | FLAG_ACK, b""),
        client_frame(client_port, client_seq + 1, server_seq + 1, FLAG_ACK, b""),
    ]


def connection_frames(client_port, client_isn, server_isn, request, response):
    client_next = client_isn + 1
    server_next = server_isn + 1
    return (
        handshake_frames(client_port, client_isn, server_isn)
        + [
            client_frame(client_port, client_next, server_next, FLAG_PSH | FLAG_ACK, request),
            server_frame(client_port, server_next, client_next + len(request), FLAG_ACK, b""),
            server_frame(client_port, server_next, client_next + len(request), FLAG_PSH | FLAG_ACK, response),
            client_frame(client_port, client_next + len(request), server_next + len(response), FLAG_ACK, b""),
        ]
        + teardown_frames(
            client_port,
            client_next + len(request),
            server_next + len(response),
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
        (connection_frames(40006, 7000, 17000, sensitive_request(), sensitive_response()), NORMAL_DELTAS_US, 1),
        (connection_frames(40007, 8000, 19000, binary_request(), RESPONSE), NORMAL_DELTAS_US, 1),
    ]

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
