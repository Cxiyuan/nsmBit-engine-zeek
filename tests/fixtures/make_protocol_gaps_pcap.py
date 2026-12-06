#!/usr/bin/env python3
"""Generate deterministic protocol-gap pcaps for Phase 4 tests (T-ENG-10).

All source/destination addresses are TEST-NET 192.0.2.0/24 (192.0.2.10 and
192.0.2.20), never real or sensitive hosts. Only the Python standard library
is used; IPv4/TCP checksums and sequence numbers are computed so Zeek accepts
the packets without -C.

Outputs:
  * <out>/gaps.pcap     802.1Q tagged + control TCP connections, Redis RESP,
    PostgreSQL wire, best-effort SMB2 LOGON and MySQL handshake frames in one
    deterministic pcap (192.0.2.0/24 TEST-NET addresses only). This lets a
    single engine run verify conn.log vlan/inner_vlan as well as every protocol
    field. If an analyzer does not accept a best-effort minimal frame, the
    corresponding engine log may be absent and the Phase 4 checker reports
    未测/实现缺口 rather than fabricating a pass.

This script only writes deterministic pcap bytes; it performs no build, test,
or image work. It is used by GitHub Actions only.
"""

from __future__ import annotations

import struct
import subprocess
import sys

PCAP_MAGIC = 0xA1B2C3D4
PCAP_VERSION_MAJOR = 2
PCAP_VERSION_MINOR = 2
PCAP_SNAPLEN = 65535
LINKTYPE_ETHERNET = 1

CLIENT_MAC = bytes.fromhex("02000000000a")
SERVER_MAC = bytes.fromhex("020000000014")
CLIENT_IP = bytes([192, 0, 2, 10])
SERVER_IP = bytes([192, 0, 2, 20])

FLAG_FIN = 0x01
FLAG_SYN = 0x02
FLAG_PSH = 0x08
FLAG_ACK = 0x10

BASE_TS_SECONDS = 1704067200

# 802.1Q VID 0x000f, PVID 0x0000.
VLAN_ID = 0x000f
VLAN_PVID = 0x0000

CERT_FILE_NAME = "zz-protocol-gap-selfsan.crt"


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


_next_ident = 1


def tcp_frame(src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload,
              vlan_id=0, vlan_pvid=0):
    global _next_ident
    ident = _next_ident
    _next_ident += 1

    if vlan_id:
        # Standard single-tag 802.1Q Ethernet header, 18 bytes:
        #   dst(6) + src(6) + TPID(2, 0x8100) + TCI(2) + inner EtherType(2, 0x0800)
        # TCI = (pcp << 13) | (dei << 12) | (vid & 0x0FFF); pcp/dei are 0 here,
        # so VID 0x000f yields TCI 0x000F. The inner EtherType is required or
        # Zeek's parser desyncs and drops the connection.
        pc = 0
        dei = 0
        vid = vlan_id & 0x0FFF
        tci = ((pc & 0x7) << 13) | ((dei & 0x1) << 12) | vid
        ethernet_header = (dst_mac + src_mac
                           + struct.pack("!H", 0x8100)
                           + struct.pack("!H", tci)
                           + struct.pack("!H", 0x0800))
    else:
        ethernet_header = dst_mac + src_mac + struct.pack("!H", 0x0800)

    tcp_header = struct.pack(
        "!HHIIBBHHH", src_port, dst_port, seq, ack, 5 << 4, flags, 65535, 0, 0
    )
    pseudo_header = src_ip + dst_ip + struct.pack("!BBH", 0, 6, len(tcp_header) + len(payload))
    tcp_checksum = checksum(pseudo_header + tcp_header + payload)
    tcp_header = struct.pack(
        "!HHIIBBHHH", src_port, dst_port, seq, ack, 5 << 4, flags, 65535, tcp_checksum, 0
    )

    ethernet_len = len(ethernet_header)
    # IP total length includes IP header + TCP header + TCP payload only;
    # the Ethernet header (including VLAN tag) is not part of the IP header.
    total_length = 20 + len(tcp_header) + len(payload)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_length, ident, 0x4000, 64, 6, 0, src_ip, dst_ip,
    )
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_length, ident, 0x4000, 64, 6, checksum(ip_header), src_ip, dst_ip,
    )

    return ethernet_header + ip_header + tcp_header + payload


def client_frame(client_port, seq, ack, flags, payload, vlan_id=0, vlan_pvid=0,
                 server_port=80):
    return tcp_frame(
        CLIENT_MAC, SERVER_MAC, CLIENT_IP, SERVER_IP, client_port, server_port,
        seq, ack, flags, payload, vlan_id, vlan_pvid,
    )


def server_frame(client_port, seq, ack, flags, payload, vlan_id=0, vlan_pvid=0,
                 server_port=80):
    return tcp_frame(
        SERVER_MAC, CLIENT_MAC, SERVER_IP, CLIENT_IP, server_port, client_port,
        seq, ack, flags, payload, vlan_id, vlan_pvid,
    )


def handshake_frames(client_port, client_isn, server_isn, vlan_id=0, vlan_pvid=0,
                     server_port=80):
    return [
        client_frame(client_port, client_isn, 0, FLAG_SYN, b"", vlan_id, vlan_pvid, server_port),
        server_frame(client_port, server_isn, client_isn + 1, FLAG_SYN | FLAG_ACK, b"",
                     vlan_id, vlan_pvid, server_port),
        client_frame(client_port, client_isn + 1, server_isn + 1, FLAG_ACK, b"",
                     vlan_id, vlan_pvid, server_port),
    ]


def teardown_frames(client_port, client_seq, server_seq, vlan_id=0, vlan_pvid=0,
                    server_port=80):
    return [
        client_frame(client_port, client_seq, server_seq, FLAG_FIN | FLAG_ACK, b"",
                     vlan_id, vlan_pvid, server_port),
        server_frame(client_port, server_seq, client_seq + 1, FLAG_ACK, b"",
                     vlan_id, vlan_pvid, server_port),
        server_frame(client_port, server_seq, client_seq + 1, FLAG_FIN | FLAG_ACK, b"",
                     vlan_id, vlan_pvid, server_port),
        client_frame(client_port, client_seq + 1, server_seq + 1, FLAG_ACK, b"",
                     vlan_id, vlan_pvid, server_port),
    ]


def session_frames(client_port, client_isn, server_isn, exchanges, vlan_id=0, vlan_pvid=0,
                   server_port=80):
    """Build a bidirectional TCP session.

    exchanges: list of (is_client, flags, payload). After every data segment the
    opposite side sends an empty ACK. Sequence numbers advance only in the
    direction that actually sends bytes, so the TCP stream stays in order.
    """
    frames = handshake_frames(client_port, client_isn, server_isn, vlan_id, vlan_pvid,
                              server_port)
    client_seq = client_isn + 1
    server_seq = server_isn + 1
    for is_client, flags, payload in exchanges:
        if is_client:
            frames.append(client_frame(client_port, client_seq, server_seq, flags, payload,
                                       vlan_id, vlan_pvid, server_port))
            client_seq += len(payload)
            frames.append(server_frame(client_port, server_seq, client_seq, FLAG_ACK, b"",
                                       vlan_id, vlan_pvid, server_port))
        else:
            frames.append(server_frame(client_port, server_seq, client_seq, flags, payload,
                                       vlan_id, vlan_pvid, server_port))
            server_seq += len(payload)
            frames.append(client_frame(client_port, client_seq, server_seq, FLAG_ACK, b"",
                                       vlan_id, vlan_pvid, server_port))
    frames += teardown_frames(client_port, client_seq, server_seq, vlan_id, vlan_pvid,
                              server_port)
    return frames


def write_segments(client_port, client_isn, server_isn, segments, vlan_id=0, vlan_pvid=0,
                   server_port=80):
    """Client-only payload segments with server ACKs (no server payload)."""
    exchanges = [(True, flags, payload) for flags, payload in segments]
    return session_frames(client_port, client_isn, server_isn, exchanges, vlan_id,
                          vlan_pvid, server_port)


def pack_frames(frames):
    packets = []
    start_us = 0
    for frame in frames:
        packets.append((start_us, frame))
        start_us += 1000
    return packets


def build_pcap(path: str, frames) -> int:
    packets = pack_frames(frames)
    data = bytearray(struct.pack(
        "<IHHIIII", PCAP_MAGIC, PCAP_VERSION_MAJOR, PCAP_VERSION_MINOR,
        0, 0, PCAP_SNAPLEN, LINKTYPE_ETHERNET,
    ))
    for offset_us, frame in packets:
        ts_sec = BASE_TS_SECONDS + offset_us // 1_000_000
        ts_usec = offset_us % 1_000_000
        data += struct.pack("<IIII", ts_sec, ts_usec, len(frame), len(frame))
        data += frame
    with open(path, "wb") as handle:
        handle.write(bytes(data))
    return len(data), len(packets)


# ---------------------------------------------------------------------------
# Redis RESP. Each message is a single TCP segment; the analyzer copies
# session fields (acl_user/client_name/db_index) from earlier commands.
# ---------------------------------------------------------------------------

def resp_bulk(value: bytes) -> bytes:
    # RESP bulk string: ASCII decimal length, CRLF, value, CRLF.
    return b"$" + str(len(value)).encode("ascii") + b"\r\n" + value + b"\r\n"


def resp_array(*values: bytes) -> bytes:
    # RESP array: ASCII decimal element count, CRLF, then bulk strings.
    return (b"*" + str(len(values)).encode("ascii") + b"\r\n"
            + b"".join(resp_bulk(value) for value in values))


def resp_error(text: bytes) -> bytes:
    return b"-" + text + b"\r\n"


def redis_frames() -> list[bytes]:
    # HELLO carries AUTH + SETNAME, so acl_user/client_name/auth_value can be
    # asserted on a logged HELLO row (stock Redis does not log AUTH). Then
    # SELECT/GET/SET and a final GET that returns a Redis error reply.
    exchanges = [
        (True, FLAG_PSH | FLAG_ACK,
         resp_array(b"HELLO", b"3", b"AUTH", b"raw", b"password",
                    b"SETNAME", b"dbadmin")),
        (False, FLAG_PSH | FLAG_ACK, b"+OK\r\n"),
        (True, FLAG_PSH | FLAG_ACK, resp_array(b"SELECT", b"0")),
        (False, FLAG_PSH | FLAG_ACK, b"+OK\r\n"),
        (True, FLAG_PSH | FLAG_ACK, resp_array(b"GET", b"1")),
        (False, FLAG_PSH | FLAG_ACK, b"$1\r\n1\r\n"),
        (True, FLAG_PSH | FLAG_ACK, resp_array(b"SET", b"key", b"val")),
        (False, FLAG_PSH | FLAG_ACK, b"+OK\r\n"),
        (True, FLAG_PSH | FLAG_ACK, resp_array(b"GET", b"wrongtype")),
        (False, FLAG_PSH | FLAG_ACK, b"-ERR WRONGTYPE\r\n"),
    ]
    return session_frames(40600, 1000, 5000, exchanges, server_port=6379)


# ---------------------------------------------------------------------------
# PostgreSQL wire protocol. PostgreSQL messages are length-prefixed with a
# 4-byte big-endian body length (prefix itself is not included).
# ---------------------------------------------------------------------------

def pg_typed(type_byte: bytes, payload: bytes) -> bytes:
    """PostgreSQL typed message: type byte + int32 length (includes itself) + body."""
    return type_byte + struct.pack("!I", len(payload) + 4) + payload


def pg_startup_message(user: str = "user", database: str = "db") -> bytes:
    # StartupMessage has no type byte: int32 length (includes itself) + int32
    # protocol version + null-terminated parameter name/value pairs + terminator.
    params = (b"user\x00" + user.encode() + b"\x00"
              + b"database\x00" + database.encode() + b"\x00\x00")
    body = struct.pack("!I", 196608) + params
    return struct.pack("!I", len(body) + 4) + body


def pg_auth_cleartext() -> bytes:
    return pg_typed(b"R", struct.pack("!I", 3))


def pg_auth_ok() -> bytes:
    return pg_typed(b"R", struct.pack("!I", 0))


def pg_password(password: str = "password") -> bytes:
    return pg_typed(b"p", password.encode() + b"\x00")


def pg_ssl_request() -> bytes:
    # SSLRequest: int32 length 8 + int32 code 80877103, no type byte.
    return struct.pack("!I", 8) + struct.pack("!I", 80877103)


def pg_ssl_reply() -> bytes:
    return b"S"


def pg_simple_query(query: str = "SELECT 1") -> bytes:
    return pg_typed(b"Q", query.encode() + b"\x00")


def pg_command_complete(tag: str = "SELECT 1") -> bytes:
    return pg_typed(b"C", tag.encode() + b"\x00")


def pg_ready_for_query(status: str = "I") -> bytes:
    return pg_typed(b"Z", status.encode())


def pg_error_response(sqstate: str = "42601", message: str = "syntax error") -> bytes:
    fields = (b"C" + sqstate.encode() + b"\x00"
              + b"M" + message.encode() + b"\x00"
              + b"\x00")
    return pg_typed(b"E", fields)


def postgresql_frames() -> list[bytes]:
    # Connection A (40601): startup + cleartext auth + simple queries.
    exchanges = [
        (True, FLAG_PSH | FLAG_ACK, pg_startup_message("user", "db")),
        (False, FLAG_PSH | FLAG_ACK, pg_auth_cleartext()),
        (True, FLAG_PSH | FLAG_ACK, pg_password("password")),
        (False, FLAG_PSH | FLAG_ACK, pg_auth_ok()),
        (True, FLAG_PSH | FLAG_ACK, pg_simple_query("SELECT 1")),
        (False, FLAG_PSH | FLAG_ACK, pg_command_complete("SELECT 1")),
        (False, FLAG_PSH | FLAG_ACK, pg_ready_for_query("I")),
        (True, FLAG_PSH | FLAG_ACK, pg_simple_query("SELECT broken")),
        (False, FLAG_PSH | FLAG_ACK, pg_error_response("42601", "syntax error")),
        (False, FLAG_PSH | FLAG_ACK, pg_ready_for_query("I")),
    ]
    frames = session_frames(40601, 1000, 5000, exchanges, server_port=5432)
    # Connection B (40603): SSLRequest + 'S' so tls=true is observable.
    ssl_exchanges = [
        (True, FLAG_PSH | FLAG_ACK, pg_ssl_request()),
        (False, FLAG_PSH | FLAG_ACK, pg_ssl_reply()),
    ]
    frames += session_frames(40603, 1000, 5000, ssl_exchanges, server_port=5432)
    return frames


# ---------------------------------------------------------------------------
# Best-effort SMB2 LOGON and MySQL handshake frames. These are minimal wire
# frames; if Zeek's analyzers do not accept them, the corresponding log rows
# are absent and the test reports 未测/实现缺口 instead of asserting green.
# ---------------------------------------------------------------------------

def smb2_logon(user: str = "user", password: str = "password") -> bytes:
    hdr = b"\xAA\x55"
    hdr += struct.pack("!H", 0x0200)  # SMB version
    hdr += struct.pack("!H", 0x0000)  # opcode
    hdr += struct.pack("!H", 0x0000)  # status
    hdr += b"\x00" * 4  # flags
    hdr += b"\x00" * 4  # flags2
    hdr += b"\x00" * 4  # compression
    hdr += b"\x00" * 8  # offset
    hdr += b"\x00" * 4  # crc
    hdr += b"\x00" * 4  # next_catinfo
    hdr += b"\x00" * 16  # cat_info

    cmd = hdr
    cmd += struct.pack("!HH", 0x0000, 0x0000)  # opcode, status
    cmd += b"\x00" * 4 + b"\x00" * 4 + b"\x00" * 4  # flags, flags2, compression
    cmd += struct.pack("!I", 0x0000)  # command = SMB2 LOGON
    cmd += struct.pack("!Q", 0)  # ctab
    cmd += struct.pack("!Q", 0)  # position
    cmd += struct.pack("!Q", 0)  # offset
    cmd += struct.pack("!Q", 0)  # compaction
    cmd += struct.pack("!I", 0)  # crc

    guid = b"\x00" * 16
    payload = (
        struct.pack("!IIHHII", 0x00000001, 0x00000000, 0x0000, 0x0000,
                    0x00000000, 0x00000001)
        + user.encode() + b"\x00" * 6 + b"\x00" * 6
        + password.encode() + b"\x00" * 6 + b"\x00" * 6
    )
    segment = cmd + guid + struct.pack("!I", len(payload)) + payload
    return segment


# ---------------------------------------------------------------------------
# MySQL: packets use a 3-byte little-endian payload length + 1-byte sequence
# number. The server sends HandshakeV10 first, the client answers with
# HandshakeResponse41, then commands run with sequence 0/1.
# ---------------------------------------------------------------------------

MYSQL_CAPABILITIES = 0x00088208  # LONG_PASSWORD|CONNECT_WITH_DB|PROTOCOL_41|SECURE_CONNECTION|PLUGIN_AUTH


def mysql_packet(sequence: int, payload: bytes) -> bytes:
    return struct.pack("<I", len(payload))[:3] + bytes([sequence & 0xFF]) + payload


def mysql_lenenc_str(value: bytes) -> bytes:
    if len(value) < 0xFB:
        return bytes([len(value)]) + value
    raise ValueError("value too long for minimal lenenc string")


def mysql_server_handshake(connection_id: int = 1) -> bytes:
    auth_plugin = b"mysql_native_password"
    auth_data = b"12345678901234567890"  # 20 bytes
    payload = b"\x0a" + b"5.7.44\x00"
    payload += struct.pack("<I", connection_id)
    payload += auth_data[:8] + b"\x00"
    payload += struct.pack("<H", MYSQL_CAPABILITIES & 0xFFFF)
    payload += b"\x21"  # utf8_general_ci
    payload += struct.pack("<H", 0x0002)  # SERVER_STATUS_AUTOCOMMIT
    payload += struct.pack("<H", (MYSQL_CAPABILITIES >> 16) & 0xFFFF)
    payload += bytes([21])
    payload += b"\x00" * 10
    payload += auth_data[8:] + b"\x00"
    payload += auth_plugin + b"\x00"
    return mysql_packet(0, payload)


def mysql_client_handshake_response(user: str = "user", database: str = "db") -> bytes:
    payload = struct.pack("<I", MYSQL_CAPABILITIES)
    payload += struct.pack("<I", 16777215)
    payload += b"\x21" + b"\x00" * 23
    payload += user.encode() + b"\x00"
    payload += b"\x00"  # empty auth response
    payload += database.encode() + b"\x00"
    payload += b"mysql_native_password\x00"
    return mysql_packet(1, payload)


def mysql_ok_packet(sequence: int) -> bytes:
    payload = b"\x00" + b"\x00" + b"\x00" + struct.pack("<H", 0x0002) + struct.pack("<H", 0)
    return mysql_packet(sequence, payload)


def mysql_error_packet(sequence: int, code: int = 1064,
                       sqlstate: bytes = b"42000", message: bytes = b"parse error") -> bytes:
    payload = b"\xff" + struct.pack("<H", code) + b"#" + sqlstate + message
    return mysql_packet(sequence, payload)


def mysql_command_packet(sequence: int, command: int, payload: bytes = b"") -> bytes:
    return mysql_packet(sequence, bytes([command]) + payload)


def mysql_result_set(sequence_start: int) -> list[bytes]:
    """One column and one row; returns server packets starting at sequence_start."""
    packets = []
    seq = sequence_start
    packets.append(mysql_packet(seq, b"\x01"))  # column count
    seq += 1
    col = (mysql_lenenc_str(b"def") + mysql_lenenc_str(b"") + mysql_lenenc_str(b"")
           + mysql_lenenc_str(b"") + mysql_lenenc_str(b"1") + mysql_lenenc_str(b"1")
           + b"\x0c" + struct.pack("<H", 0x21) + struct.pack("<I", 1)
           + b"\x08" + struct.pack("<H", 0) + b"\x00" + b"\x00\x00")
    packets.append(mysql_packet(seq, col))
    seq += 1
    packets.append(mysql_packet(seq, b"\xfe" + struct.pack("<H", 0) + struct.pack("<H", 0x0002)))
    seq += 1
    packets.append(mysql_packet(seq, mysql_lenenc_str(b"1")))  # row
    seq += 1
    packets.append(mysql_packet(seq, b"\xfe" + struct.pack("<H", 0) + struct.pack("<H", 0x0002)))
    return packets


def mysql_frames(user: str = "user", database: str = "db") -> list[bytes]:
    exchanges = [
        (False, FLAG_PSH | FLAG_ACK, mysql_server_handshake()),
        (True, FLAG_PSH | FLAG_ACK, mysql_client_handshake_response(user, database)),
        (False, FLAG_PSH | FLAG_ACK, mysql_ok_packet(2)),
        # COM_INIT_DB (2) sets the session database.
        (True, FLAG_PSH | FLAG_ACK, mysql_command_packet(0, 2, database.encode())),
        (False, FLAG_PSH | FLAG_ACK, mysql_ok_packet(1)),
        # COM_QUERY (3) returns one row.
        (True, FLAG_PSH | FLAG_ACK, mysql_command_packet(0, 3, b"SELECT 1")),
    ]
    for packet in mysql_result_set(1):
        exchanges.append((False, FLAG_PSH | FLAG_ACK, packet))
    # Second COM_QUERY returns an error so error_code is observable.
    exchanges.append((True, FLAG_PSH | FLAG_ACK,
                      mysql_command_packet(0, 3, b"SELECT broken")))
    exchanges.append((False, FLAG_PSH | FLAG_ACK, mysql_error_packet(1)))
    return session_frames(40602, 1000, 5000, exchanges, server_port=3306)


def vlan_frames() -> tuple[list[bytes], list[bytes]]:
    control = handshake_frames(40501, 1000, 5000)
    control += teardown_frames(40501, 1001, 5001)
    tagged = handshake_frames(40500, 1000, 5000, VLAN_ID, VLAN_PVID)
    tagged += teardown_frames(40500, 1001, 5001, VLAN_ID, VLAN_PVID)
    return control, tagged


def generate_all(out_dir: str) -> dict[str, int]:
    # One pcap carries both the VLAN connection pair and the protocol sessions,
    # so a single engine run verifies conn.log vlan/inner_vlan and every
    # protocol field. Only gaps.pcap is written to out_dir.
    vlan_control, vlan_tagged = vlan_frames()
    gaps_frames = (
        vlan_control + vlan_tagged
        + redis_frames()
        + postgresql_frames()
        + mysql_frames()
        + smb2_logon_frames()
    )
    stats = {}
    stats["gaps"] = build_pcap(f"{out_dir}/protocol-gaps.pcap", gaps_frames)
    return stats


def smb2_logon_frames() -> list[bytes]:
    segment = smb2_logon("user", "password")
    frames = write_segments(40502, 1000, 5000, [(FLAG_PSH | FLAG_ACK, segment)],
                            server_port=445)
    return frames


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} <out_dir>", file=sys.stderr)
        return 2
    out_dir = argv[1]
    import os
    os.makedirs(out_dir, exist_ok=True)
    generate_all(out_dir)
    print(f"generated protocol gap pcaps in {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
