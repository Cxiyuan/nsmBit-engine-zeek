#!/usr/bin/env python3
"""Generate a deterministic HTTP pcap that exercises X-Forwarded-For and
Phase 1 HTTP enrichment logging.

Three TCP connections to 192.0.2.20:80 are included:

  * 192.0.2.10:40000 requests /xff-test with two X-Forwarded-For headers;
  * 192.0.2.10:40001 requests /no-xff without any X-Forwarded-For header;
  * 192.0.2.10:40002 requests /phase1 with the Phase 1 enrichment headers.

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

# Per-packet timestamp deltas in microseconds. The Phase 1 response follows
# its request by 20ms (request at +3ms, server ACK at +4ms, response at +23ms),
# which is what the resp_latency assertion expects.
CONNECTION_DELTAS_US = [
    0, 1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000,
]
PHASE1_DELTAS_US = [
    0, 1000, 1000, 1000, 1000, 19000, 1000, 1000, 1000, 1000, 1000,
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


def connection_frames(client_port, client_isn, server_isn, request, response):
    client_next = client_isn + 1
    server_next = server_isn + 1
    return [
        # Three-way handshake.
        tcp_frame(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, client_port, HTTP_PORT,
                  client_isn, 0, FLAG_SYN, b""),
        tcp_frame(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, HTTP_PORT, client_port,
                  server_isn, client_isn + 1, FLAG_SYN | FLAG_ACK, b""),
        tcp_frame(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, client_port, HTTP_PORT,
                  client_next, server_next, FLAG_ACK, b""),
        # Request, response, and the acknowledgements around them.
        tcp_frame(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, client_port, HTTP_PORT,
                  client_next, server_next, FLAG_PSH | FLAG_ACK, request),
        tcp_frame(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, HTTP_PORT, client_port,
                  server_next, client_next + len(request), FLAG_ACK, b""),
        tcp_frame(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, HTTP_PORT, client_port,
                  server_next, client_next + len(request), FLAG_PSH | FLAG_ACK, response),
        tcp_frame(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, client_port, HTTP_PORT,
                  client_next + len(request), server_next + len(response), FLAG_ACK, b""),
        # FIN/ACK teardown from each side.
        tcp_frame(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, client_port, HTTP_PORT,
                  client_next + len(request), server_next + len(response), FLAG_FIN | FLAG_ACK, b""),
        tcp_frame(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, HTTP_PORT, client_port,
                  server_next + len(response), client_next + len(request) + 1, FLAG_ACK, b""),
        tcp_frame(SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, HTTP_PORT, client_port,
                  server_next + len(response), client_next + len(request) + 1, FLAG_FIN | FLAG_ACK, b""),
        tcp_frame(CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, client_port, HTTP_PORT,
                  client_next + len(request) + 1, server_next + len(response) + 1, FLAG_ACK, b""),
    ]


def build_pcap() -> bytes:
    connections = [
        (connection_frames(40000, 1000, 5000, XFF_REQUEST, RESPONSE), CONNECTION_DELTAS_US),
        (connection_frames(40001, 2000, 7000, PLAIN_REQUEST, RESPONSE), CONNECTION_DELTAS_US),
        (connection_frames(40002, 3000, 9000, PHASE1_REQUEST, PHASE1_RESPONSE), PHASE1_DELTAS_US),
    ]

    packets = []
    start_us = 0
    for frames, deltas in connections:
        current_us = start_us
        for frame, delta in zip(frames, deltas):
            current_us += delta
            packets.append((current_us, frame))
        start_us = current_us + 10000  # 10ms idle before the next connection

    data = bytearray(struct.pack(
        "<IHHIIII", PCAP_MAGIC, PCAP_VERSION_MAJOR, PCAP_VERSION_MINOR,
        0, 0, PCAP_SNAPLEN, LINKTYPE_ETHERNET,
    ))
    for offset_us, frame in packets:
        ts_sec = BASE_TS_SECONDS + offset_us // 1_000_000
        ts_usec = offset_us % 1_000_000
        data += struct.pack("<IIII", ts_sec, ts_usec, len(frame), len(frame))
        data += frame
    return bytes(data)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} <output.pcap>", file=sys.stderr)
        return 2

    output_path = argv[1]
    data = build_pcap()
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
        f"33 packets, 3 HTTP requests"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
