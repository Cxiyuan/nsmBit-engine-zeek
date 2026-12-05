#!/bin/sh
# nsmBit engine-zeek entrypoint.
#
# Arguments are passed through verbatim to the Zeek binary, for example:
#   docker run ... engine-zeek -r /pcaps/trace.pcap nsmbit
# With no arguments, ZEEK_INTERFACE selects the interface to capture from and
# ZEEK_SCRIPT selects the policy script to load (default: nsmbit).
set -eu

ZEEK_BIN="${ZEEK_BIN:-/usr/local/zeek/bin/zeek}"

if [ "$#" -gt 0 ]; then
    exec "$ZEEK_BIN" "$@"
fi

if [ -n "${ZEEK_INTERFACE:-}" ]; then
    exec "$ZEEK_BIN" -i "$ZEEK_INTERFACE" "${ZEEK_SCRIPT:-nsmbit}"
fi

cat >&2 <<'EOF'
engine-zeek: no Zeek arguments given and ZEEK_INTERFACE is not set.

Usage:
  Capture from a host interface (requires --network host and NET_RAW):
    docker run --rm --network host --cap-add NET_RAW --cap-add NET_ADMIN \
      -e ZEEK_INTERFACE=eth0 engine-zeek

  Analyze a pcap from a mounted directory:
    docker run --rm -v "$PWD/pcaps:/pcaps:ro" \
      -v "$PWD/logs:/usr/local/zeek/logs" engine-zeek -r /pcaps/trace.pcap nsmbit

  All Zeek arguments are passed through unchanged, e.g. -i, -r, -C, -v.
EOF
exit 64
