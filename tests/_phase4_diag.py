#!/usr/bin/env python3
"""Diagnostic helper: inspect 802.1Q frames in a generated pcap.

Used by ci.sh in the Phase 4 protocol-gap coverage section only. It prints
the raw bytes of VLAN-tagged Ethernet frames so the missing 802.1Q connection
can be inspected instead of silently passed. This only inspects the test
fixture pcap, never the application or its logs.
"""

from __future__ import annotations

import struct
import sys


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
    while off + 14 < len(data):
        ts, usec, origlen, caplen = struct.unpack_from("<IIII", data, off)
        frame = data[off + 14:off + 14 + min(caplen, origlen)]
        off += 16
        if len(frame) >= 16 and frame[12:14].hex() == "8100":
            print(
                f"diagnostic VLAN frame offset={off - 16} len={len(frame)} hex={frame.hex()}"
            )
            found += 1
            if found >= 2:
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
