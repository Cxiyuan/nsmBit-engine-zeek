#!/usr/bin/env python3
"""Diagnostic helper: inspect 802.1Q/QinQ frames in a generated pcap.

Used by ci.sh in the Phase 4 protocol-gap coverage section only. It prints
the raw bytes of VLAN-tagged Ethernet frames so a missing or malformed
single-tag/QinQ connection can be inspected instead of silently passed. This
only inspects the test fixture pcap, never the application or its logs.
"""

from __future__ import annotations

import struct
import sys

# TPIDs forwarded to the stock VLAN analyzer (Ethernet -> VLAN for the outer
# tag, VLAN -> VLAN for an inner 0x8100 tag).
VLAN_TPIDS = {"8100", "88a8", "9100"}


def find_vlan_frames(pcap_path: str) -> int:
    with open(pcap_path, "rb") as handle:
        data = handle.read()
    if len(data) < 24:
        return 0
    magic, ver_major, ver_minor, _, _, snaplen, linktype = struct.unpack_from(
        "<IHHIIII", data, 0
    )
    print(f"diagnostic pcap: magic=0x{magic:08x} snaplen={snaplen} linktype={linktype}")
    off = 24
    found = 0
    while off + 16 <= len(data):
        ts, usec, origlen, caplen = struct.unpack_from("<IIII", data, off)
        frame_start = off + 16
        frame = data[frame_start:frame_start + min(caplen, origlen)]
        off = frame_start + min(caplen, origlen)
        if len(frame) < 18 or frame[12:14].hex() not in VLAN_TPIDS:
            continue
        outer_tci = struct.unpack("!H", frame[14:16])[0]
        next_ethertype = struct.unpack("!H", frame[16:18])[0]
        detail = (f"outer_tpid=0x{frame[12:14].hex()} "
                  f"outer_tci=0x{outer_tci:04x} (vid={outer_tci & 0x0FFF})")
        if next_ethertype == 0x8100 and len(frame) >= 22:
            inner_tci = struct.unpack("!H", frame[18:20])[0]
            innermost = struct.unpack("!H", frame[20:22])[0]
            detail += (f" inner_tpid=0x8100 inner_tci=0x{inner_tci:04x} "
                       f"(inner_vid={inner_tci & 0x0FFF}) "
                       f"innermost_ethertype=0x{innermost:04x}")
        else:
            detail += f" inner_ethertype=0x{next_ethertype:04x}"
        print(
            f"diagnostic VLAN frame offset={frame_start} len={len(frame)} "
            f"{detail} hex={frame.hex()}"
        )
        found += 1
        if found >= 3:
            break
    if found == 0:
        print("diagnostic: no 802.1Q frame found in pcap")
    return found


def main(argv: list[str]) -> int:
    # argv[0] is the script path; the pcap path is argv[1].
    if len(argv) != 2:
        print(f"usage: {argv[0]} <pcap>", file=sys.stderr)
        return 2
    find_vlan_frames(argv[1])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
