#!/usr/bin/env bash
# engine-zeek image CI: build the container image and run behavioral smoke
# tests against it.
#
# Executed by .github/workflows/ci.yml on GitHub Actions (ubuntu-24.04) from
# the repository root. It must not be run locally.
#
# Every assertion fails the job with a non-zero exit code. There is no
# skip/retry/continue-on-error path, and build or runtime failures are never
# converted into success.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"

IMAGE="${IMAGE:-engine-zeek}"
ZEEK_VERSION="${ZEEK_VERSION:-9.0.1}"
IMAGE_REF="${IMAGE}:${ZEEK_VERSION}"
IMAGE_LATEST="${IMAGE}:latest"

SITE_DIR="/usr/local/zeek/share/zeek/site"
# sha256 of the stock site/local.zeek shipped in zeek/zeek:9.0.1 (amd64 layer).
STOCK_LOCAL_ZEEK_SHA256="5b050a5b9239f775b893bf3eeeafd7f6b3de04caee43859f9aa7b8ef8b8fddba"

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

# 2. Both image tags must exist and point at the same image with the expected
#    platform architecture.
section "Assert image tags, image ID, and architecture"
docker image inspect "$IMAGE_REF" >/dev/null
docker image inspect "$IMAGE_LATEST" >/dev/null

version_id="$(docker image inspect --format '{{.Id}}' "$IMAGE_REF")"
latest_id="$(docker image inspect --format '{{.Id}}' "$IMAGE_LATEST")"
[ -n "$version_id" ] || fail "empty image ID for ${IMAGE_REF}"
[ "$version_id" = "$latest_id" ] \
    || fail "${IMAGE_REF} and ${IMAGE_LATEST} point to different images: ${version_id} vs ${latest_id}"

arch="$(docker image inspect --format '{{.Architecture}}' "$IMAGE_REF")"
[ "$arch" = "amd64" ] || fail "expected image architecture amd64, got ${arch}"

docker image ls "$IMAGE"
printf 'image ID (both tags): %s\n' "$version_id"
printf 'architecture: %s\n' "$arch"

# 3. The image must run Zeek and report exactly the expected version. Token
#    comparison avoids accidentally accepting "9.0.10" for "9.0.1".
section "Assert Zeek version output"
if ! version_output="$(docker run --rm "$IMAGE_REF" -v 2>&1)"; then
    fail "docker run ${IMAGE_REF} -v exited non-zero"
fi
printf '%s\n' "$version_output"
if ! awk -v want="$ZEEK_VERSION" \
    '{ for (i = 1; i < NF; i++) if ($i == "version" && $(i + 1) == want) found = 1 }
     END { exit(found ? 0 : 1) }' <<<"$version_output"; then
    fail "zeek -v output does not contain the exact token sequence 'version ${ZEEK_VERSION}'"
fi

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
grep -Fq "Usage:" "$tmpdir/noargs.err" \
    || fail "no-argument stderr does not include the usage text"
cat "$tmpdir/noargs.err"

# 5. pcap smoke test: generate a deterministic minimal Ethernet/IPv4/UDP pcap,
#    analyze it with the nsmbit site policy (which loads the stock local.zeek
#    and JSON logging), and validate the resulting conn.log strictly.
section "Generate minimal pcap fixture"
python3 tests/fixtures/make_minimal_pcap.py tests/fixtures/minimal.pcap
[ -s tests/fixtures/minimal.pcap ] || fail "tests/fixtures/minimal.pcap is empty"

section "Run Zeek against minimal pcap with the nsmbit policy"
rm -rf tests/out
mkdir -p tests/out
if docker run --rm \
    -v "$REPO_ROOT/tests/fixtures:/fixtures:ro" \
    -v "$REPO_ROOT/tests/out:/usr/local/zeek/logs" \
    "$IMAGE_REF" -r /fixtures/minimal.pcap nsmbit \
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

section "Assert conn.log is exactly one valid JSON connection record"
first_line="$(awk 'NF { print; exit }' "$conn_log")"
[ -n "$first_line" ] || fail "conn.log has no non-empty lines"
if [[ "$first_line" != "{"* ]]; then
    printf '%s\n' "$first_line" >&2
    fail "conn.log is not JSON: first non-empty line does not start with '{'"
fi
if ! python3 tests/check_conn_log.py "$conn_log"; then
    fail "conn.log does not match the expected single JSON connection record"
fi

# 6. The stock local.zeek (all 24 defaults) and the nsmbit policy must both be
#    loaded by name, and the base image's local.zeek must remain untouched.
section "Assert stock local.zeek and nsmbit.zeek are loaded"
loaded_scripts="$REPO_ROOT/tests/out/loaded_scripts.log"
if [ ! -f "$loaded_scripts" ]; then
    ls -la "$REPO_ROOT/tests/out" >&2
    fail "loaded_scripts.log was not created in the mounted log directory"
fi
grep -Fq "${SITE_DIR}/local.zeek" "$loaded_scripts" \
    || fail "loaded_scripts.log does not contain the stock site policy ${SITE_DIR}/local.zeek"
grep -Fq "${SITE_DIR}/nsmbit.zeek" "$loaded_scripts" \
    || fail "loaded_scripts.log does not contain the nsmBit policy ${SITE_DIR}/nsmbit.zeek"
# The expert-reviewed policy keeps hash-all-files and still loads the MHR
# framework (with external lookups disabled by the redef checked below).
grep -Fq "/usr/local/zeek/share/zeek/policy/frameworks/files/hash-all-files.zeek" "$loaded_scripts" \
    || fail "loaded_scripts.log does not contain hash-all-files.zeek"
grep -Fq "/usr/local/zeek/share/zeek/policy/frameworks/files/detect-MHR.zeek" "$loaded_scripts" \
    || fail "loaded_scripts.log does not contain detect-MHR.zeek"
grep -F -e "${SITE_DIR}/local.zeek" -e "${SITE_DIR}/nsmbit.zeek" "$loaded_scripts"

section "Assert the stock local.zeek is not overridden"
if ! local_hash_line="$(docker run --rm --entrypoint /bin/sh "$IMAGE_REF" -c \
    "sha256sum ${SITE_DIR}/local.zeek")"; then
    fail "could not compute the sha256 of ${SITE_DIR}/local.zeek inside the image"
fi
printf '%s\n' "$local_hash_line"
local_hash="$(awk '{print $1}' <<<"$local_hash_line")"
[ "$local_hash" = "$STOCK_LOCAL_ZEEK_SHA256" ] \
    || fail "stock local.zeek sha256 mismatch: expected ${STOCK_LOCAL_ZEEK_SHA256}, got ${local_hash}"

section "Assert MHR external lookups are disabled by default in nsmbit.zeek"
mhr_pattern="TeamCymruMalwareHashRegistry::match_file_types = /a^/"
if ! mhr_line="$(docker run --rm --entrypoint /bin/sh "$IMAGE_REF" -c \
    "grep -F '${mhr_pattern}' ${SITE_DIR}/nsmbit.zeek")"; then
    fail "nsmbit.zeek does not contain the MHR default-off redef: ${mhr_pattern}"
fi
printf '%s\n' "$mhr_line"

# 7. Print the evidence needed to review this run from the CI log.
section "Evidence"
docker image ls "$IMAGE"
printf 'image ID (both tags): %s\n' "$version_id"
printf 'architecture: %s\n' "$arch"
printf 'zeek -v: %s\n' "$version_output"
printf 'no-argument exit code: %s\n' "$noargs_rc"
printf 'stock local.zeek sha256: %s\n' "$local_hash"
printf 'MHR redef: %s\n' "$mhr_line"
printf 'loaded scripts of interest:\n'
grep -F \
    -e "${SITE_DIR}/local.zeek" \
    -e "${SITE_DIR}/nsmbit.zeek" \
    -e "/usr/local/zeek/share/zeek/policy/frameworks/files/hash-all-files.zeek" \
    -e "/usr/local/zeek/share/zeek/policy/frameworks/files/detect-MHR.zeek" \
    "$loaded_scripts"
printf 'conn.log line count: %s\n' "$(wc -l < "$conn_log")"
printf 'conn.log contents:\n'
cat "$conn_log"

printf '\nengine-zeek image CI passed.\n'
