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

# Count data lines in a Zeek log: non-empty lines that are not TSV comments.
count_log_data_lines() {
    local log_file="$1"
    if [ ! -f "$log_file" ]; then
        printf '0\n'
        return 0
    fi
    awk 'NF && $0 !~ /^#/ { count++ } END { print count + 0 }' "$log_file"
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

section "Assert image notice-suppression runtime markers"
notice_label="$(docker image inspect --format '{{index .Config.Labels "org.nsmbit.notice-suppression"}}' "$IMAGE_REF")"
[ "$notice_label" = "enabled" ] \
    || fail "image label org.nsmbit.notice-suppression must be 'enabled', got '${notice_label}'"
image_env="$(docker image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$IMAGE_REF")"
printf '%s\n' "$image_env"
grep -Fxq "NSMBIT_NOTICE_SUPPRESSION=enabled" <<<"$image_env" \
    || fail "image env does not contain NSMBIT_NOTICE_SUPPRESSION=enabled"
printf 'notice-suppression label: %s\n' "$notice_label"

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

# 7. Notice suppression: the synthetic notice must be captured for every
#    action under the stock local policy (log, alarm, email) and must produce
#    no output at all under the nsmbit policy. The control proves the notice
#    is real; the suppression assertions only mean something because the
#    control can produce the same outputs.
#
#    The fixture pre-populates $email_dest, which is delivered by the base
#    priority -5 send hook even when ACTION_EMAIL is deleted. This exercises
#    the nsmbit priority -4 clear hook: without it, the suppressed run would
#    still send mail.
#
#    Zeek's Notice::email_notice_to() returns early while reading traces, so
#    email cannot be produced in a -r run. The email control/suppression runs
#    therefore use a script-only Zeek invocation (no -r/-i), which is the same
#    mode Zeek's own notice email btest uses. The fixture schedules terminate()
#    so the script-only run exits despite periodic site-policy timers.
notice_msg="nsmbit notice suppression test"
control_dir="$REPO_ROOT/tests/out-control"
suppressed_dir="$REPO_ROOT/tests/out-suppressed"

section "Notice control: log and alarm are captured with the stock local policy"
rm -rf "$control_dir"
mkdir -p "$control_dir"
if docker run --rm \
    -v "$REPO_ROOT/tests/fixtures:/fixtures:ro" \
    -v "$control_dir:/usr/local/zeek/logs" \
    "$IMAGE_REF" -r /fixtures/minimal.pcap local /fixtures/raise-notice.zeek \
    >"$tmpdir/notice-control.out" 2>"$tmpdir/notice-control.err"; then
    :
else
    control_rc=$?
    cat "$tmpdir/notice-control.out" "$tmpdir/notice-control.err" >&2
    fail "notice control run (stock local policy) exited with code ${control_rc}"
fi
cat "$tmpdir/notice-control.out" "$tmpdir/notice-control.err"

control_notice_log="$control_dir/notice.log"
if [ ! -f "$control_notice_log" ]; then
    ls -la "$control_dir" >&2
    fail "control run did not create notice.log; the synthetic notice was not captured"
fi
if ! grep -Fq "$notice_msg" "$control_notice_log"; then
    cat "$control_notice_log" >&2
    fail "control notice.log does not contain the synthetic notice message"
fi
grep -F "$notice_msg" "$control_notice_log"

control_alarm_log="$control_dir/notice_alarm.log"
if [ ! -f "$control_alarm_log" ]; then
    ls -la "$control_dir" >&2
    fail "control run did not create notice_alarm.log; ACTION_ALARM was not captured"
fi
if ! grep -Fq "$notice_msg" "$control_alarm_log"; then
    cat "$control_alarm_log" >&2
    fail "control notice_alarm.log does not contain the synthetic notice message"
fi
grep -F "$notice_msg" "$control_alarm_log"

section "Notice control: email is sent with the stock local policy"
if docker run --rm \
    -v "$REPO_ROOT/tests/fixtures:/fixtures:ro" \
    -v "$control_dir:/email-out" \
    "$IMAGE_REF" local /fixtures/raise-notice.zeek \
    >"$tmpdir/notice-email-control.out" 2>"$tmpdir/notice-email-control.err"; then
    :
else
    email_control_rc=$?
    cat "$tmpdir/notice-email-control.out" "$tmpdir/notice-email-control.err" >&2
    fail "email control run (stock local policy) exited with code ${email_control_rc}"
fi
cat "$tmpdir/notice-email-control.out" "$tmpdir/notice-email-control.err"

control_email_marker="$control_dir/email-marker"
if [ ! -f "$control_email_marker" ]; then
    ls -la "$control_dir" >&2
    fail "email control run did not invoke the fake sendmail (email-marker absent)"
fi
[ -s "$control_email_marker" ] || fail "control email-marker is empty"
if ! grep -Fq "$notice_msg" "$control_email_marker"; then
    cat "$control_email_marker" >&2
    fail "control email-marker does not contain the synthetic notice message"
fi
printf 'pre-set email_dest was delivered by the send hook (control email-marker written)\n'

section "Notice suppression: nsmbit policy produces no log, alarm, or email output"
rm -rf "$suppressed_dir"
mkdir -p "$suppressed_dir"
if docker run --rm \
    -v "$REPO_ROOT/tests/fixtures:/fixtures:ro" \
    -v "$suppressed_dir:/usr/local/zeek/logs" \
    "$IMAGE_REF" -r /fixtures/minimal.pcap nsmbit /fixtures/raise-notice.zeek \
    >"$tmpdir/notice-suppressed.out" 2>"$tmpdir/notice-suppressed.err"; then
    :
else
    suppressed_rc=$?
    cat "$tmpdir/notice-suppressed.out" "$tmpdir/notice-suppressed.err" >&2
    fail "notice suppression run (nsmbit policy) exited with code ${suppressed_rc}"
fi
cat "$tmpdir/notice-suppressed.out" "$tmpdir/notice-suppressed.err"

# Script-only run: under the stock policy this mode would send email. Only
# /email-out is mounted so it cannot overwrite the pcap run's log files.
if docker run --rm \
    -v "$REPO_ROOT/tests/fixtures:/fixtures:ro" \
    -v "$suppressed_dir:/email-out" \
    "$IMAGE_REF" nsmbit /fixtures/raise-notice.zeek \
    >"$tmpdir/notice-email-suppressed.out" 2>"$tmpdir/notice-email-suppressed.err"; then
    :
else
    email_suppressed_rc=$?
    cat "$tmpdir/notice-email-suppressed.out" "$tmpdir/notice-email-suppressed.err" >&2
    fail "email suppression run (nsmbit policy) exited with code ${email_suppressed_rc}"
fi
cat "$tmpdir/notice-email-suppressed.out" "$tmpdir/notice-email-suppressed.err"

suppressed_email_marker="$suppressed_dir/email-marker"
if [ -e "$suppressed_email_marker" ]; then
    ls -la "$suppressed_dir" >&2
    cat "$suppressed_email_marker" >&2
    fail "nsmbit policy invoked the fake sendmail (email-marker exists)"
fi
printf 'email-marker does not exist under the nsmbit policy\n'
printf 'pre-set email_dest was cleared before send hook\n'

for log_name in notice.log notice_alarm.log; do
    log_path="$suppressed_dir/$log_name"
    data_lines="$(count_log_data_lines "$log_path")"
    if [ "$data_lines" -ne 0 ]; then
        cat "$log_path" >&2
        fail "${log_name} contains ${data_lines} data line(s) under the nsmbit policy"
    fi
    if [ -f "$log_path" ]; then
        printf '%s exists but has no data lines\n' "$log_name"
    else
        printf '%s does not exist\n' "$log_name"
    fi
done

if leak_files="$(grep -r -F -l -- "$notice_msg" "$suppressed_dir")"; then
    printf 'synthetic notice message leaked into:\n%s\n' "$leak_files" >&2
    fail "the synthetic notice message leaked into a log under the nsmbit policy"
else
    leak_rc=$?
fi
[ "$leak_rc" -eq 1 ] \
    || fail "directory-wide grep for the notice message failed with exit code ${leak_rc}"

suppressed_conn_log="$suppressed_dir/conn.log"
if [ ! -f "$suppressed_conn_log" ]; then
    ls -la "$suppressed_dir" >&2
    fail "nsmbit run with the synthetic notice did not create conn.log"
fi
[ -s "$suppressed_conn_log" ] || fail "suppressed-run conn.log is empty"
suppressed_first_line="$(awk 'NF { print; exit }' "$suppressed_conn_log")"
[ -n "$suppressed_first_line" ] || fail "suppressed-run conn.log has no non-empty lines"
if [[ "$suppressed_first_line" != "{"* ]]; then
    printf '%s\n' "$suppressed_first_line" >&2
    fail "suppressed-run conn.log is not JSON: first non-empty line does not start with '{'"
fi
if ! python3 tests/check_conn_log.py "$suppressed_conn_log"; then
    fail "suppressed-run conn.log is not the expected JSON connection record"
fi

# 9. HTTP X-Forwarded-For: a deterministic HTTP pcap with two XFF headers on
#    one request and no XFF on a second connection. The checker asserts the
#    exact joined value and that the non-XFF request has no xff field.
section "Generate HTTP X-Forwarded-For pcap fixture"
python3 tests/fixtures/make_http_pcap.py tests/fixtures/http.pcap
[ -s tests/fixtures/http.pcap ] || fail "tests/fixtures/http.pcap is empty"

section "Run Zeek against HTTP pcap with the nsmbit policy"
http_out="$REPO_ROOT/tests/out-http"
rm -rf "$http_out"
mkdir -p "$http_out"
if docker run --rm \
    -v "$REPO_ROOT/tests/fixtures:/fixtures:ro" \
    -v "$http_out:/usr/local/zeek/logs" \
    "$IMAGE_REF" -r /fixtures/http.pcap nsmbit \
    >"$tmpdir/http.out" 2>"$tmpdir/http.err"; then
    :
else
    http_rc=$?
    cat "$tmpdir/http.out" "$tmpdir/http.err" >&2
    fail "HTTP pcap run exited with code ${http_rc}"
fi
cat "$tmpdir/http.out" "$tmpdir/http.err"

http_log="$http_out/http.log"
if [ ! -f "$http_log" ]; then
    ls -la "$http_out" >&2
    fail "http.log was not created in the mounted log directory"
fi
[ -s "$http_log" ] || fail "http.log is empty"
http_first_line="$(awk 'NF { print; exit }' "$http_log")"
[ -n "$http_first_line" ] || fail "http.log has no non-empty lines"
if [[ "$http_first_line" != "{"* ]]; then
    printf '%s\n' "$http_first_line" >&2
    fail "http.log is not JSON: first non-empty line does not start with '{'"
fi
if ! python3 tests/check_http_xff.py "$http_log"; then
    fail "http.log does not contain the expected X-Forwarded-For field values"
fi

# 10. Phase 1 HTTP enrichment: the /phase1 transaction exercises the new
#     http.log fields, while local_nets.zeek makes only the client address
#     local so conn.log local_orig/local_resp are independently observable.
section "Run Zeek against HTTP pcap with Phase 1 site nets"
phase1_out="$REPO_ROOT/tests/out-phase1"
rm -rf "$phase1_out"
mkdir -p "$phase1_out"
if docker run --rm \
    -v "$REPO_ROOT/tests/fixtures:/fixtures:ro" \
    -v "$phase1_out:/usr/local/zeek/logs" \
    "$IMAGE_REF" -r /fixtures/http.pcap nsmbit /fixtures/local_nets.zeek \
    >"$tmpdir/phase1.out" 2>"$tmpdir/phase1.err"; then
    :
else
    phase1_rc=$?
    cat "$tmpdir/phase1.out" "$tmpdir/phase1.err" >&2
    fail "Phase 1 HTTP enrichment run exited with code ${phase1_rc}"
fi
cat "$tmpdir/phase1.out" "$tmpdir/phase1.err"

phase1_http_log="$phase1_out/http.log"
phase1_conn_log="$phase1_out/conn.log"
for log_file in "$phase1_http_log" "$phase1_conn_log"; do
    log_name="$(basename "$log_file")"
    if [ ! -f "$log_file" ]; then
        ls -la "$phase1_out" >&2
        fail "${log_name} was not created in the mounted log directory"
    fi
    [ -s "$log_file" ] || fail "${log_name} is empty"
    first_line="$(awk 'NF { print; exit }' "$log_file")"
    [ -n "$first_line" ] || fail "${log_name} has no non-empty lines"
    if [[ "$first_line" != "{"* ]]; then
        printf '%s\n' "$first_line" >&2
        fail "${log_name} is not JSON: first non-empty line does not start with '{'"
    fi
done
if ! python3 tests/check_http_phase1.py "$phase1_http_log"; then
    fail "http.log does not contain the expected Phase 1 enrichment fields"
fi
if ! python3 tests/check_http_header_cap.py "$phase1_http_log"; then
    fail "http.log header_order does not enforce the 64-entry cap"
fi
if ! python3 tests/check_http_keepalive.py "$phase1_http_log"; then
    fail "http.log keep-alive transactions do not have independent enrichment fields"
fi
if ! python3 tests/check_conn_phase1.py "$phase1_http_log" "$phase1_conn_log"; then
    fail "conn.log does not contain the expected Phase 1 connection context fields"
fi

# 11. Phase 2: full HTTP body extraction, references, hashes, entropy,
#     encodings, multipart, switches, limit cutoff, and write-failure detection.
assert_json_log() {
    local log_path="$1"
    local log_name
    log_name="$(basename "$log_path")"
    if [ ! -f "$log_path" ]; then
        ls -la "$(dirname "$log_path")" >&2
        fail "${log_name} was not created"
    fi
    [ -s "$log_path" ] || fail "${log_name} is empty"
    local first_line
    first_line="$(awk 'NF { print; exit }' "$log_path")"
    [ -n "$first_line" ] || fail "${log_name} has no non-empty lines"
    if [[ "$first_line" != "{"* ]]; then
        printf '%s\n' "$first_line" >&2
        fail "${log_name} is not JSON"
    fi
}

run_body_case() {
    local name="$1"; shift
    local root="$REPO_ROOT/tests/out-body/$name"
    rm -rf "$root"
    mkdir -p "$root/logs" "$root/extract"
    local stderr_file="$tmpdir/body-$name.err"
    if docker run --rm \
        -v "$REPO_ROOT/tests/fixtures:/fixtures:ro" \
        -v "$root/logs:/usr/local/zeek/logs" \
        -v "$root/extract:/usr/local/zeek/extract_files" \
        "$IMAGE_REF" -r /fixtures/http.pcap nsmbit "$@" \
        >"$tmpdir/body-$name.out" 2>"$stderr_file"; then
        :
    else
        local rc=$?
        cat "$tmpdir/body-$name.out" "$stderr_file" >&2
        fail "body extraction case '${name}' exited with code ${rc}"
    fi
    cat "$tmpdir/body-$name.out" "$stderr_file"
    BODY_LOGS="$root/logs"
    BODY_EXTRACT="$root/extract"
    BODY_STDERR="$stderr_file"
}

section "Extract full HTTP bodies (baseline)"
run_body_case baseline
assert_json_log "$BODY_LOGS/http.log"
assert_json_log "$BODY_LOGS/files.log"
printf 'body baseline http.log contents:\n'
cat "$BODY_LOGS/http.log"
printf 'body baseline files.log contents:\n'
cat "$BODY_LOGS/files.log"
if ! python3 tests/check_http_std_headers.py "$BODY_LOGS/http.log"; then
    fail "standard header fields / extras / top-level guard failed"
fi

section "Configurable MinIO body paths"
run_body_case minio_paths /fixtures/minio_path.zeek
assert_json_log "$BODY_LOGS/http.log"
if ! python3 tests/check_body_matrix.py --http-only \
    --bucket nsmbit-test-bucket --prefix test/prefix/ \
    "$BODY_LOGS/http.log" "$BODY_LOGS/files.log" "$BODY_EXTRACT"; then
    fail "configurable MinIO bucket/prefix paths failed"
fi

section "Body extraction switches"
run_body_case noextract /fixtures/disable_body_extract.zeek
assert_json_log "$BODY_LOGS/http.log"
assert_json_log "$BODY_LOGS/files.log"
if ! python3 tests/check_body_modes.py noextract \
    "$BODY_LOGS/http.log" "$BODY_LOGS/files.log" "$BODY_EXTRACT"; then
    fail "extract_http_bodies=F semantics failed"
fi

run_body_case noheaders /fixtures/disable_sensitive_headers.zeek
assert_json_log "$BODY_LOGS/http.log"
assert_json_log "$BODY_LOGS/files.log"
if ! python3 tests/check_body_modes.py noheaders \
    "$BODY_LOGS/http.log" "$BODY_LOGS/files.log" "$BODY_EXTRACT"; then
    fail "capture_sensitive_http=F semantics failed"
fi

run_body_case noextras /fixtures/disable_extra_headers.zeek
assert_json_log "$BODY_LOGS/http.log"
assert_json_log "$BODY_LOGS/files.log"
if ! python3 tests/check_body_modes.py noextras \
    "$BODY_LOGS/http.log" "$BODY_LOGS/files.log" "$BODY_EXTRACT"; then
    fail "capture_extra_headers=F semantics failed"
fi

run_body_case none /fixtures/disable_sensitive_headers.zeek /fixtures/disable_extra_headers.zeek
assert_json_log "$BODY_LOGS/http.log"
assert_json_log "$BODY_LOGS/files.log"
if ! python3 tests/check_body_modes.py none \
    "$BODY_LOGS/http.log" "$BODY_LOGS/files.log" "$BODY_EXTRACT"; then
    fail "sensitive headers and extras both disabled semantics failed"
fi

section "Invalid body_store_prefix is rejected"
bad_root="$REPO_ROOT/tests/out-body/badprefix"
rm -rf "$bad_root"
mkdir -p "$bad_root/logs" "$bad_root/extract"
if docker run --rm \
    -v "$REPO_ROOT/tests/fixtures:/fixtures:ro" \
    -v "$bad_root/logs:/usr/local/zeek/logs" \
    -v "$bad_root/extract:/usr/local/zeek/extract_files" \
    "$IMAGE_REF" -r /fixtures/http.pcap nsmbit /fixtures/bad_prefix.zeek \
    >"$tmpdir/badprefix.out" 2>"$tmpdir/badprefix.err"; then
    cat "$tmpdir/badprefix.err" >&2
    fail "Zeek accepted body_store_prefix without a trailing slash"
else
    badprefix_rc=$?
fi
cat "$tmpdir/badprefix.out" "$tmpdir/badprefix.err"
printf 'bad prefix exit code: %s\n' "$badprefix_rc"

section "Body extraction limit cutoff"
run_body_case limit /fixtures/extract_limit.zeek
assert_json_log "$BODY_LOGS/http.log"
assert_json_log "$BODY_LOGS/files.log"
if ! python3 tests/check_body_limit.py \
    "$BODY_LOGS/http.log" "$BODY_LOGS/files.log" "$BODY_EXTRACT"; then
    fail "FileExtract cutoff semantics failed"
fi

section "Body extraction write failure is detectable"
failure_root="$REPO_ROOT/tests/out-body/failure"
rm -rf "$failure_root"
mkdir -p "$failure_root/logs" "$failure_root/readonly"
failure_stderr="$tmpdir/body-failure.err"
if docker run --rm \
    -v "$REPO_ROOT/tests/fixtures:/fixtures:ro" \
    -v "$failure_root/logs:/usr/local/zeek/logs" \
    -v "$failure_root/readonly:/readonly-extract:ro" \
    "$IMAGE_REF" -r /fixtures/http.pcap nsmbit /fixtures/extract_prefix_readonly.zeek \
    >"$tmpdir/body-failure.out" 2>"$failure_stderr"; then
    failure_rc=0
else
    failure_rc=$?
fi
cat "$tmpdir/body-failure.out" "$failure_stderr"
printf 'body failure run exit code: %s\n' "$failure_rc"
assert_json_log "$failure_root/logs/http.log"
assert_json_log "$failure_root/logs/files.log"
if ! python3 tests/check_body_failure.py \
    "$failure_root/logs/http.log" "$failure_root/logs/files.log" \
    "$failure_root/readonly" "$failure_stderr"; then
    fail "body extraction write failure was not detectable"
fi

section "Full body matrix (http.log + files.log)"
baseline_logs="$REPO_ROOT/tests/out-body/baseline/logs"
baseline_extract="$REPO_ROOT/tests/out-body/baseline/extract"
if ! python3 tests/check_body_matrix.py \
    "$baseline_logs/http.log" "$baseline_logs/files.log" "$baseline_extract"; then
    fail "full HTTP body extraction matrix failed"
fi

section "Phase 3 WebSocket/weird/TLS context"
phase3_logs="$REPO_ROOT/tests/out-phase3"
rm -rf "$phase3_logs"
mkdir -p "$phase3_logs"
if docker run --rm \
    -v "$REPO_ROOT/tests/fixtures:/fixtures:ro" \
    -v "$phase3_logs:/usr/local/zeek/logs" \
    "$IMAGE_REF" -r /fixtures/http.pcap nsmbit \
    >"$tmpdir/phase3.out" 2>"$tmpdir/phase3.err"; then
    :
else
    phase3_rc=$?
    cat "$tmpdir/phase3.out" "$tmpdir/phase3.err" >&2
    fail "Phase 3 run exited with code ${phase3_rc}"
fi
cat "$tmpdir/phase3.out" "$tmpdir/phase3.err"
assert_json_log "$phase3_logs/conn.log"
assert_json_log "$phase3_logs/ssl.log"
if ! python3 tests/check_phase3.py "$phase3_logs/conn.log" "$phase3_logs/ssl.log"; then
    fail "Phase 3 WebSocket/weird/TLS assertions failed"
fi
printf 'phase3 conn.log selected records:\n'
grep -E '"id.orig_p":(40200|40300|40301|40400)' "$phase3_logs/conn.log"
printf 'phase3 ssl.log selected records:\n'
grep -E '"id.orig_p":(40300|40301)' "$phase3_logs/ssl.log"

# 14. Phase 4: P1 protocol-field gaps (VLAN, MySQL, PostgreSQL, Redis, TLS
#     certificate-chain fields). The pcap is generated here from
#     tests/fixtures/make_protocol_gaps_pcap.py and mounted read-only into
#     the container; expected engine logs are under tests/out-phase4. SMB is
#     covered separately below by the upstream Zeek btest traces.
section "Phase 4 protocol-field-gap coverage"
# Generate the deterministic protocol-gap pcap into tests/out-phase4 (gitignored)
# and mount it read-only into the container as /fixtures/protocol-gaps.pcap.
phase4_out="$REPO_ROOT/tests/out-phase4"
python3 tests/fixtures/make_protocol_gaps_pcap.py "$REPO_ROOT/tests/out-phase4"
cp "$REPO_ROOT/tests/out-phase4/protocol-gaps.pcap" "$REPO_ROOT/tests/fixtures/protocol-gaps.pcap"
rm -rf "$phase4_out"
if docker run --rm \
    -v "$REPO_ROOT/tests/fixtures:/fixtures:ro" \
    -v "$phase4_out:/usr/local/zeek/logs" \
    "$IMAGE_REF" -r /fixtures/protocol-gaps.pcap nsmbit \
    >"$tmpdir/phase4.out" 2>"$tmpdir/phase4.err"; then
    :
else
    phase4_rc=$?
    cat "$tmpdir/phase4.out" "$tmpdir/phase4.err" >&2
    fail "Phase 4 protocol-gap run exited with code ${phase4_rc}"
fi
cat "$tmpdir/phase4.out" "$tmpdir/phase4.err"
assert_json_log "$phase4_out/conn.log"
# Diagnostic (test-side): dump the raw 802.1Q frame bytes from the generated
# pcap so the missing tagged connection can be inspected instead of silently
# passed. This only inspects the test fixture, never the application.
python3 tests/_phase4_diag.py "$REPO_ROOT/tests/fixtures/protocol-gaps.pcap"
printf 'phase4 conn.log redis connection record:\n'
awk '/"id.orig_p":40600/' "$phase4_out/conn.log"
printf 'phase4 logs directory:\n'
ls -la "$phase4_out"
printf 'phase4 redis analyzer scripts:\n'
awk 'tolower($0) ~ /redis/' "$phase4_out/loaded_scripts.log"
if ! python3 tests/check_protocol_gaps.py --vlan "$phase4_out/conn.log"; then
    fail "Phase 4 conn.log VLAN/inner_vlan assertions failed"
fi
if ! python3 tests/check_protocol_gaps.py --engine "$phase4_out/conn.log" "$phase4_out"; then
    fail "Phase 4 protocol-field assertions failed"
fi
printf 'phase4 conn.log selected records:\n'
grep -E '"id.orig_p":40500' "$phase4_out/conn.log"
grep -E '"id.orig_p":40501' "$phase4_out/conn.log"
grep -E '"id.orig_p":40502' "$phase4_out/conn.log"
printf 'phase4 postgresql.log cleartext/SCRAM auth rows:\n'
if [ -f "$phase4_out/postgresql.log" ]; then
    awk '/"id.orig_p":(40601|40604)/' "$phase4_out/postgresql.log"
else
    printf '(postgresql.log not created)\n'
fi
printf 'phase4 engine logs (generated by nsmBit policy):\n'
for f in mysql.log postgresql.log redis.log ssl.log; do
    if [ -f "$phase4_out/$f" ]; then
        printf '%s:\n' "$f"
        cat "$phase4_out/$f"
    else
        printf '%s: (not created)\n' "$f"
    fi
done
printf 'phase4 redis capture_redis_auth=F run: see Phase 5 below (auth_value must be absent while acl_user/client_name/db_index/error_code stay)\n'

# 14b. Phase 4 SMB coverage: hand-built SMB frames never reached the stock
#      analyzer reliably (SMB1 produced no row, SMB2 NTLM did not trigger), so
#      SMB1/SMB2 use the upstream Zeek v9.0.1 btest traces committed under
#      tests/fixtures/. Each trace gets its own Zeek run and log directory, and
#      the checker treats missing SMB fields as hard failures. The traces carry
#      NIC-offload checksums (Zeek warns and drops them by default), so both
#      runs use -C like the upstream btest harness; -C only ignores checksums.
section "Phase 4 SMB1 trace coverage (raw_ntlm_in_smb.pcap)"
smb1_out="$REPO_ROOT/tests/out-phase4-smb1"
rm -rf "$smb1_out"
mkdir -p "$smb1_out"
if docker run --rm \
    -v "$REPO_ROOT/tests/fixtures:/fixtures:ro" \
    -v "$smb1_out:/usr/local/zeek/logs" \
    "$IMAGE_REF" -C -r /fixtures/raw_ntlm_in_smb.pcap nsmbit \
    >"$tmpdir/phase4-smb1.out" 2>"$tmpdir/phase4-smb1.err"; then
    :
else
    smb1_rc=$?
    cat "$tmpdir/phase4-smb1.out" "$tmpdir/phase4-smb1.err" >&2
    fail "Phase 4 SMB1 trace run exited with code ${smb1_rc}"
fi
cat "$tmpdir/phase4-smb1.out" "$tmpdir/phase4-smb1.err"
assert_json_log "$smb1_out/conn.log"
printf 'phase4 SMB1 smb_cmd.log (full):\n'
if [ -f "$smb1_out/smb_cmd.log" ]; then
    cat "$smb1_out/smb_cmd.log"
else
    printf '(smb_cmd.log not created)\n'
fi
if ! python3 tests/check_protocol_gaps.py --smb1 "$smb1_out"; then
    fail "Phase 4 SMB1 smb_cmd.log P1 field assertions failed"
fi

section "Phase 4 SMB2 trace coverage (smb2_100_small_files.pcap)"
smb2_out="$REPO_ROOT/tests/out-phase4-smb2"
rm -rf "$smb2_out"
mkdir -p "$smb2_out"
if docker run --rm \
    -v "$REPO_ROOT/tests/fixtures:/fixtures:ro" \
    -v "$smb2_out:/usr/local/zeek/logs" \
    "$IMAGE_REF" -C -r /fixtures/smb2_100_small_files.pcap nsmbit \
    >"$tmpdir/phase4-smb2.out" 2>"$tmpdir/phase4-smb2.err"; then
    :
else
    smb2_rc=$?
    cat "$tmpdir/phase4-smb2.out" "$tmpdir/phase4-smb2.err" >&2
    fail "Phase 4 SMB2 trace run exited with code ${smb2_rc}"
fi
cat "$tmpdir/phase4-smb2.out" "$tmpdir/phase4-smb2.err"
assert_json_log "$smb2_out/conn.log"
printf 'phase4 SMB2 smb_cmd.log (full):\n'
if [ -f "$smb2_out/smb_cmd.log" ]; then
    cat "$smb2_out/smb_cmd.log"
else
    printf '(smb_cmd.log not created)\n'
fi
if ! python3 tests/check_protocol_gaps.py --smb2 "$smb2_out"; then
    fail "Phase 4 SMB2 smb_cmd.log P1 field assertions failed"
fi

# 15. Phase 5: Redis capture_redis_auth=F run, asserting auth_value absent while
#     the other Redis fields stay. Reuses the same protocol-gap pcap and logs
#     mount; only the site policy adds capture_redis_auth=F.
phase5_out="$REPO_ROOT/tests/out-phase5"
rm -rf "$phase5_out"
mkdir -p "$phase5_out/logs"
phase5_out="$phase5_out/logs"
if docker run --rm \
    -v "$REPO_ROOT/tests/fixtures:/fixtures:ro" \
    -v "$phase5_out:/usr/local/zeek/logs" \
    "$IMAGE_REF" -r /fixtures/protocol-gaps.pcap nsmbit /fixtures/capture_redis_auth_f.zeek \
    >"$tmpdir/phase5.out" 2>"$tmpdir/phase5.err"; then
    :
else
    phase5_rc=$?
    cat "$tmpdir/phase5.out" "$tmpdir/phase5.err" >&2
    fail "Phase 5 protocol-gap run exited with code ${phase5_rc}"
fi
cat "$tmpdir/phase5.out" "$tmpdir/phase5.err"
if ! python3 tests/check_protocol_gaps.py --redis-auth-off "$phase5_out/conn.log"; then
    fail "Phase 5 Redis capture_redis_auth=F assertions failed"
fi
printf 'phase5 conn.log selected records:\n'
grep -E '"id.orig_p":40600' "$phase5_out/conn.log"

# 16. Print the evidence needed to review this run from the CI log.
section "Evidence"
docker image ls "$IMAGE"
printf 'image ID (both tags): %s\n' "$version_id"
printf 'architecture: %s\n' "$arch"
printf 'zeek -v: %s\n' "$version_output"
printf 'no-argument exit code: %s\n' "$noargs_rc"
printf 'stock local.zeek sha256: %s\n' "$local_hash"
printf 'MHR redef: %s\n' "$mhr_line"
printf 'notice-suppression label: %s\n' "$notice_label"
printf 'notice-suppression env:\n'
grep -Fx "NSMBIT_NOTICE_SUPPRESSION=enabled" <<<"$image_env"
printf 'notice control notice.log match:\n'
grep -F "$notice_msg" "$control_notice_log"
printf 'notice control notice_alarm.log match:\n'
grep -F "$notice_msg" "$control_alarm_log"
printf 'notice control email marker:\n'
cat "$control_email_marker"
printf 'suppressed notice.log data lines: %s\n' "$(count_log_data_lines "$suppressed_dir/notice.log")"
printf 'suppressed notice_alarm.log data lines: %s\n' "$(count_log_data_lines "$suppressed_dir/notice_alarm.log")"
printf 'suppressed email-marker exists: no\n'
printf 'suppressed conn.log contents:\n'
cat "$suppressed_conn_log"
printf 'http.log contents:\n'
cat "$http_log"
printf 'phase1 http.log contents:\n'
cat "$phase1_http_log"
printf 'phase1 conn.log contents:\n'
cat "$phase1_conn_log"
printf 'body baseline files.log record count: %s\n' \
    "$(wc -l < "$REPO_ROOT/tests/out-body/baseline/logs/files.log")"
printf 'body baseline extracted file count: %s\n' \
    "$(find "$REPO_ROOT/tests/out-body/baseline/extract" -type f | wc -l)"
printf 'body limit extracted file count: %s\n' \
    "$(find "$REPO_ROOT/tests/out-body/limit/extract" -type f | wc -l)"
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
