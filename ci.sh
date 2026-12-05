#!/usr/bin/env bash
# engine-zeek image CI: build the container image and run behavioral smoke
# tests against it.
#
# This script is executed by .github/workflows/ci.yml on GitHub Actions
# (ubuntu-24.04) from the repository root. It must not be run locally.
#
# Every assertion below fails the job with a non-zero exit code. There is no
# skip/retry/continue-on-error path, and build or runtime failures are never
# converted into success.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"

IMAGE="${IMAGE:-engine-zeek}"
ZEEK_VERSION="${ZEEK_VERSION:-9.0.1}"
IMAGE_REF="${IMAGE}:${ZEEK_VERSION}"
IMAGE_LATEST="${IMAGE}:latest"

fail() {
    echo "::error::$*" >&2
    echo "FAILED: $*" >&2
    exit 1
}

section() {
    printf '\n=== %s ===\n' "$*"
}

tmpdir="$(mktemp -d)"
cleanup() {
    rm -rf "$tmpdir"
}
trap cleanup EXIT

# 1. Build the image through the project Makefile, which produces both
#    engine-zeek:9.0.1 and engine-zeek:latest.
section "Build image (make image)"
make image

# 2. Both image tags must exist.
section "Assert image tags exist"
docker image inspect "$IMAGE_REF" >/dev/null
docker image inspect "$IMAGE_LATEST" >/dev/null
docker image ls "$IMAGE"

# 3. The image must run Zeek and report the expected version. The version may
#    be printed on stdout or stderr, so capture both.
section "Assert Zeek version output"
if ! version_output="$(docker run --rm "$IMAGE_REF" -v 2>&1)"; then
    fail "docker run ${IMAGE_REF} -v exited non-zero"
fi
printf '%s\n' "$version_output"
grep -Fq "$ZEEK_VERSION" <<<"$version_output" \
    || fail "zeek -v output does not contain ${ZEEK_VERSION}"

# 4. With no arguments and no ZEEK_INTERFACE the entrypoint must print usage
#    and exit with code 64. Run it in an explicit if/else so the expected
#    non-zero status is captured without disabling set -e.
section "Assert no-argument run exits with code 64"
if docker run --rm "$IMAGE_REF" >"$tmpdir/noargs.out" 2>"$tmpdir/noargs.err"; then
    cat "$tmpdir/noargs.out" "$tmpdir/noargs.err" >&2
    fail "expected exit code 64 without arguments and ZEEK_INTERFACE, but the container exited 0"
else
    noargs_rc=$?
fi
if [ "$noargs_rc" -ne 64 ]; then
    cat "$tmpdir/noargs.out" "$tmpdir/noargs.err" >&2
    fail "expected exit code 64 without arguments and ZEEK_INTERFACE, got ${noargs_rc}"
fi
grep -Fq "ZEEK_INTERFACE" "$tmpdir/noargs.err" \
    || fail "no-argument stderr does not explain that ZEEK_INTERFACE is required"
cat "$tmpdir/noargs.err"

# 5. pcap smoke test: generate a deterministic minimal Ethernet/IPv4/UDP pcap,
#    analyze it with the image's site policy, and require JSON conn.log output.
section "Generate minimal pcap fixture"
python3 tests/fixtures/make_minimal_pcap.py tests/fixtures/minimal.pcap
[ -s tests/fixtures/minimal.pcap ] || fail "tests/fixtures/minimal.pcap is empty"

section "Run Zeek against minimal pcap (JSON logs)"
rm -rf tests/out
mkdir -p tests/out
if docker run --rm \
    -v "$REPO_ROOT/tests/fixtures:/fixtures:ro" \
    -v "$REPO_ROOT/tests/out:/usr/local/zeek/logs" \
    "$IMAGE_REF" -r /fixtures/minimal.pcap -C local \
    >"$tmpdir/zeek.out" 2>"$tmpdir/zeek.err"; then
    :
else
    zeek_rc=$?
    cat "$tmpdir/zeek.out" "$tmpdir/zeek.err" >&2
    fail "Zeek pcap smoke run exited with code ${zeek_rc}"
fi
cat "$tmpdir/zeek.out" "$tmpdir/zeek.err"

conn_log="$REPO_ROOT/tests/out/conn.log"
if [ ! -f "$conn_log" ]; then
    ls -la "$REPO_ROOT/tests/out" >&2
    fail "conn.log was not created in the mounted log directory"
fi
[ -s "$conn_log" ] || fail "conn.log is empty"

section "Assert conn.log is JSON"
first_line="$(awk 'NF { print; exit }' "$conn_log")"
[ -n "$first_line" ] || fail "conn.log has no non-empty lines"
if [[ "$first_line" != "{"* ]]; then
    printf '%s\n' "$first_line" >&2
    fail "conn.log is not JSON: first non-empty line does not start with '{'"
fi
grep -Fq '"uid"' "$conn_log" || fail 'conn.log JSON is missing the "uid" field'
grep -Fq '"id.orig_h"' "$conn_log" || fail 'conn.log JSON is missing the "id.orig_h" field'
grep -Fq '"id.orig_h":"192.0.2.1"' "$conn_log" \
    || fail "conn.log JSON does not record source host 192.0.2.1"
grep -Fq '"id.resp_h":"192.0.2.2"' "$conn_log" \
    || fail "conn.log JSON does not record destination host 192.0.2.2"
grep -Fq '"proto":"udp"' "$conn_log" \
    || fail "conn.log JSON does not record the UDP transport"

# 6. Print the evidence needed to review this run from the CI log.
section "Evidence"
docker image ls "$IMAGE"
printf 'zeek -v: %s\n' "$(head -n 1 <<<"$version_output")"
printf 'no-argument exit code: %s\n' "$noargs_rc"
printf 'conn.log line count: %s\n' "$(wc -l < "$conn_log")"
printf 'conn.log contents:\n'
cat "$conn_log"

printf '\nengine-zeek image CI passed.\n'
