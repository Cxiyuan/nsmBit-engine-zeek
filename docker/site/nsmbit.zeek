# nsmBit engine-zeek site policy.
#
# Load the stock Zeek 9.0.1 site policy first (capture-loss, stats,
# known-hosts/services, protocol detections, etc.), then enable JSON logs
# for downstream collectors. Do not copy the stock local.zeek here: it is
# installed by the base image and must keep receiving upstream updates.

@load local
# Explicitly load the base HTTP analyzer so HTTP::Info (and the http_header
# event used below) is defined even if the stock local.zeek policy changes.
@load base/protocols/http
# File analysis framework: Files::Info and Files::add_analyzer. The entropy
# analyzer itself is a built-in file analyzer (Files::ANALYZER_ENTROPY), no
# entropy policy needs to be loaded.
@load base/frameworks/files
# File extraction framework: writes complete HTTP entity bodies to
# FileExtract::prefix and adds extracted/extracted_size/extracted_cutoff to
# files.log.
@load base/files/extract
@load policy/tuning/json-logs.zeek

# Phase 2: full HTTP body extraction.
#
# engine-zeek is a pure full-traffic data source. It must not judge which
# bodies matter, and it must not drop, skip, or truncate body bytes by
# Content-Type or value: bytes discarded here cannot be recovered downstream.
# Every HTTP entity body (static JS/CSS/images/fonts/video, uploads, multipart
# parts, binaries, serialized objects) is extracted in full to its own file.
# http.log carries only fuid/size/status references; files.log carries
# sha256/entropy/extracted*; Flink reads the body via
# FileExtract::prefix + files.log.extracted.
#
# Do NOT cap the number of HTTP files per direction. The stock limit of 15
# files would drop multipart parts and multi-file responses from
# orig_fuids/resp_fuids. A value of 0 is not usable here (it skips all files),
# so this uses a large value. Tune it for 1G deployments only after measuring
# memory and log volume.
redef HTTP::max_files_orig = 100000;
redef HTTP::max_files_resp = 100000;

# Extract every HTTP file with no size limit. The stock default_limit is
# 100MB, which would silently cut large uploads/downloads. 0 means unlimited.
# Deployments that choose a limit must set FileExtract::default_limit
# explicitly and accept that files.log extracted_cutoff=true is a known blind
# spot; truncation must never be silent.
redef FileExtract::default_limit = 0;

# Disable the gzip/deflate decompression size limit (stock 128MB) so the
# extracted file is the complete decompressed body; 0 disables the limit.
# A malicious compressed body can then expand without bound. Disk/CPU
# protection is the deployment's responsibility (volume quota, retention,
# cleanup). Set a non-zero value to re-impose a cap, accepting that oversized
# compressed bodies will be incomplete.
redef HTTP::max_uncompressed_size = 0;

# Extracted files live on a dedicated volume. Deployments MUST mount a
# persistent volume here and own its disk quota, retention, and cleanup.
# files.log.extracted is relative to this prefix.
redef FileExtract::prefix = "/usr/local/zeek/extract_files/";

# Raw sensitive headers are on by default (user-approved), but can be turned
# off independently from body extraction.
const capture_sensitive_http: bool = T &redef;
# Extract complete HTTP bodies. Keep T for the full-traffic data-source model.
const extract_http_bodies: bool = T &redef;

# MinIO/S3 object contract for extracted bodies:
#   s3://<body_store_bucket>/<body_store_prefix><fuid>
# The uploader sidecar MUST use the same bucket and prefix; body_store_prefix
# must end with "/". http.log only publishes the path. Objects may appear after
# the http.log record is written (the sidecar uploads asynchronously), so
# consumers such as Flink must retry when an object is not yet present.
# Credentials never live in Zeek config; they are supplied to the uploader via
# env/Secrets only.
const body_store_bucket: string = "nsmbit-bodies" &redef;
const body_store_prefix: string = "bodies/" &redef;

# The data contract is "many logs, one row per protocol detail, joined
# downstream by uid/flow". Keep connection- and link-layer context in conn.log
# rather than duplicating it into http.log.
#
# Community ID is a standard flow hash (bundled Zeek policy, not a custom
# implementation) and is logged in conn.log for the downstream join.
@load policy/protocols/conn/community-id-logging
# Link-layer (MAC) addresses, when the capture can see them, are logged in
# conn.log for the same join. mac-logging adds orig_l2_addr/resp_l2_addr.
@load policy/protocols/conn/mac-logging

# Do not send file hashes to Team Cymru's malware hash registry by default.
# This is an external DNS lookup; opt in with a site-specific redef when
# privacy/compliance approval exists and outbound DNS is explicitly allowed.
redef TeamCymruMalwareHashRegistry::match_file_types = /a^/;

# Temporarily suppress every Zeek notice (alert) output. Detection scripts
# still run and keep their state, but no notice is logged, alarmed, emailed,
# or dropped. Remove this block to re-enable notices.
#
# User instruction (2026-12-05): disable all notice/alert output for now;
# the container image will not be pushed until the remaining features are
# added. This is not a substitute for engine detection/FP-FN acceptance.
hook Notice::policy(n: Notice::Info) &priority=-100000
    {
    delete n$actions[Notice::ACTION_LOG];
    delete n$actions[Notice::ACTION_ALARM];
    delete n$actions[Notice::ACTION_EMAIL];
    delete n$actions[Notice::ACTION_DROP];
    }

# Belt-and-suspenders: even a direct write to the notice streams produces no
# notice.log / notice_alarm.log. The streams are created by the base Notice
# framework in zeek_init, so this handler runs afterwards.
event zeek_init() &priority=-100000
    {
    Log::disable_stream(Notice::LOG);
    Log::disable_stream(Notice::ALARM_LOG);
    }

# Clear all email destinations after the priority-0 hooks (base email action,
# email_admin/page) have populated them, and before the priority -5 send hook.
# Assigning a fresh set avoids modifying the set while iterating over it.
hook Notice::notice(n: Notice::Info) &priority=-4
    {
    n$email_dest = set();
    }

# Phase 1 http.log enrichment.
#
# Data contract: many logs, one row per protocol detail, joined downstream by
# uid/flow. http.log carries only HTTP-transaction fields; connection context
# (community_id, orig_l2_addr, local_orig/local_resp) stays in conn.log, file
# context in files.log, and TLS context in ssl.log.
#
# Every field added below is &log &optional and additive: it is only emitted
# when the corresponding header/value is observed, and none of it changes
# detection semantics. The existing xff behavior is unchanged.
#
# Trust boundaries:
#   * xff, x_real_ip and via come from client-supplied headers. They are
#     attacker-controllable, may be missing, duplicated or forged, and must
#     never be treated as authoritative client identity.
#   * raw_http_version is the version token from the request line; it is not
#     the response version.
redef record HTTP::Info += {
    # Raw X-Forwarded-For value(s), joined with ", " in arrival order.
    xff:                string  &log &optional;
    # Raw X-Real-IP / True-Client-IP value(s), joined with ", ".
    x_real_ip:          string  &log &optional;
    # Raw Via and Forwarded values. Forwarded entries are prefixed with
    # "Forwarded: "; all entries are joined with "; " in arrival order.
    via:                string  &log &optional;
    # Request and response Content-Type values, joined with ", ".
    orig_content_type:  string  &log &optional;
    resp_content_type:  string  &log &optional;
    # Request-header names in wire order (upper case), capped at 64 entries.
    header_order:       vector of string &log &optional;
    # Request ts -> http_reply event time for this transaction, in seconds.
    # For a response without a matching request, Zeek creates the record at
    # response time and this is therefore not a true round-trip time.
    resp_latency:       interval &log &optional;
    # Version token from the request line (e.g. "1.1"), not the response
    # version.
    raw_http_version:   string  &log &optional;
    # Raw request Upgrade value(s), joined with ", ".
    upgrade:            string  &log &optional;
};

# Phase 2 http.log enrichment: raw sensitive headers and body references.
#
# USER-APPROVED RISK (2026-12-05): raw Cookie / Set-Cookie / Authorization
# header values are captured verbatim and may contain live session tokens,
# credentials, API keys, or personal data. Nothing below parses, redacts, or
# sanitizes them. Deployments that do not accept this exposure MUST disable
# header capture:
#
#   redef capture_sensitive_http = F;
#
# Body bytes are NOT written to http.log. They are extracted in full to the
# FileExtract volume; http.log keeps only fuid/size/status references.
const max_sensitive_header_bytes: count = 8192 &redef;

redef record HTTP::Info += {
    # Raw Cookie request header value(s), joined with "\n" in arrival order.
    cookie:         string &log &optional;
    # Raw Set-Cookie response header value(s), joined with "\n".
    set_cookie:     string &log &optional;
    # Raw Authorization request header value. Not parsed or redacted.
    authorization:  string &log &optional;
    # Raw Content-Encoding request/response header value(s), joined with ", ".
    # Zeek decompresses gzip/deflate before file extraction, so the extract
    # file holds the decompressed body for those values. For br/zstd/other
    # unsupported values the extract file holds the original compressed bytes
    # and downstream must decode using this field. The header is recorded
    # as-is; no filtering or decoding decision is made here.
    req_content_encoding:  string &log &optional;
    resp_content_encoding: string &log &optional;
    # File fuid of the request/response entity body. This is the first entry
    # of orig_fuids/resp_fuids (the top-level entity); orig_fuids/resp_fuids
    # keep the complete list for multipart/nested files. Flink reads the body
    # from FileExtract::prefix + files.log.extracted for this fuid.
    req_body_fuid:  string &log &optional;
    resp_body_fuid: string &log &optional;
    # Full entity body length, matching request_body_len/response_body_len.
    req_body_size:  count &log &optional;
    resp_body_size: count &log &optional;
    # Body reference status as known when http.log is written:
    #   ref            - fuid present; final status is in files.log
    #   no_body        - entity had no body
    #   extract_failed - body length > 0 but no fuid was assigned
    # Downstream MUST resolve "ref" against files.log: a missing extracted
    # file, a size mismatch, or a sha256 mismatch is an extraction error, not
    # "no body". Files.log extracted_cutoff=true is a known gap (deployment
    # re-imposed a limit); it is never silent.
    req_body_status:  string &log &optional;
    resp_body_status: string &log &optional;
    # Object-store path of the extracted body:
    #   s3://<body_store_bucket>/<body_store_prefix><fuid>
    # Set only when the entity has a body and a fuid. The uploader sidecar
    # uploads asynchronously, so the object may not exist yet when http.log is
    # read; consumers must retry. The path is omitted for no-body entities.
    req_body_minio_path:  string &log &optional;
    resp_body_minio_path: string &log &optional;
    # Full top-level request/response header lines, each terminated by CRLF,
    # in wire order (original_name, falling back to name). Values are parsed,
    # not byte-exact wire: header names may be upper-case and folded lines are
    # unfolded. The terminating blank line is NOT included; a consumer
    # reconstructs a message as start line + req_headers/resp_headers + CRLF +
    # body. These blocks include raw Cookie/Set-Cookie/Authorization values
    # (user-approved) and make http.log noticeably larger. header_order remains
    # the compact name-only view.
    req_headers:  string &log &optional;
    resp_headers: string &log &optional;
};

# Join one more occurrence of a sensitive header onto the value already
# captured, separated by "\n", and truncate the result at limit bytes.
function join_sensitive_header(has_existing: bool, existing: string,
                               value: string, limit: count): string
    {
    local joined = has_existing ? fmt("%s\n%s", existing, value) : value;
    if ( |joined| > limit )
        return sub_bytes(joined, 1, limit);
    return joined;
    }

event http_request(c: connection, method: string, original_URI: string,
                   unescaped_URI: string, version: string) &priority=0
    {
    # base/protocols/http/main.zeek creates the per-transaction c$http record
    # at priority 5, so it is available here.
    if ( ! c?$http )
        return;

    c$http$raw_http_version = version;
    }

event http_header(c: connection, is_orig: bool, name: string, value: string) &priority=0
    {
    if ( ! c?$http )
        return;

    # Zeek's HTTP analyzer normalizes header names to upper case.
    if ( ! is_orig )
        {
        # Response direction: Set-Cookie is captured only when raw sensitive
        # capture is enabled. Response Content-Type is always captured.
        if ( capture_sensitive_http && name == "SET-COOKIE" )
            c$http$set_cookie = join_sensitive_header(
                c$http?$set_cookie, c$http?$set_cookie ? c$http$set_cookie : "",
                value, max_sensitive_header_bytes);

        # Response Content-Encoding is metadata for interpreting the extracted
        # body, so it is always captured (not gated by the sensitive switch).
        if ( name == "CONTENT-ENCODING" )
            {
            if ( c$http?$resp_content_encoding )
                c$http$resp_content_encoding = fmt("%s, %s", c$http$resp_content_encoding, value);
            else
                c$http$resp_content_encoding = value;
            }

        if ( name != "CONTENT-TYPE" )
            return;

        if ( c$http?$resp_content_type )
            c$http$resp_content_type = fmt("%s, %s", c$http$resp_content_type, value);
        else
            c$http$resp_content_type = value;
        return;
        }

    if ( capture_sensitive_http && name == "COOKIE" )
        {
        c$http$cookie = join_sensitive_header(
            c$http?$cookie, c$http?$cookie ? c$http$cookie : "",
            value, max_sensitive_header_bytes);
        }
    else if ( capture_sensitive_http && name == "AUTHORIZATION" )
        {
        c$http$authorization = join_sensitive_header(
            c$http?$authorization, c$http?$authorization ? c$http$authorization : "",
            value, max_sensitive_header_bytes);
        }
    else if ( name == "X-FORWARDED-FOR" )
        {
        if ( c$http?$xff )
            c$http$xff = fmt("%s, %s", c$http$xff, value);
        else
            c$http$xff = value;
        }
    else if ( name == "X-REAL-IP" || name == "TRUE-CLIENT-IP" )
        {
        if ( c$http?$x_real_ip )
            c$http$x_real_ip = fmt("%s, %s", c$http$x_real_ip, value);
        else
            c$http$x_real_ip = value;
        }
    else if ( name == "VIA" )
        {
        if ( c$http?$via )
            c$http$via = fmt("%s; %s", c$http$via, value);
        else
            c$http$via = value;
        }
    else if ( name == "FORWARDED" )
        {
        local forwarded_value = fmt("Forwarded: %s", value);
        if ( c$http?$via )
            c$http$via = fmt("%s; %s", c$http$via, forwarded_value);
        else
            c$http$via = forwarded_value;
        }
    else if ( name == "CONTENT-TYPE" )
        {
        if ( c$http?$orig_content_type )
            c$http$orig_content_type = fmt("%s, %s", c$http$orig_content_type, value);
        else
            c$http$orig_content_type = value;
        }
    else if ( name == "CONTENT-ENCODING" )
        {
        if ( c$http?$req_content_encoding )
            c$http$req_content_encoding = fmt("%s, %s", c$http$req_content_encoding, value);
        else
            c$http$req_content_encoding = value;
        }
    else if ( name == "UPGRADE" )
        {
        if ( c$http?$upgrade )
            c$http$upgrade = fmt("%s, %s", c$http$upgrade, value);
        else
            c$http$upgrade = value;
        }

    # Preserve request-header order for downstream heuristics. Cap the vector
    # at 64 entries so a malicious request cannot grow the log without bound.
    if ( ! c$http?$header_order )
        c$http$header_order = vector();
    if ( |c$http$header_order| < 64 )
        c$http$header_order += name;
    }

# Serialize the complete top-level header block. http_all_headers is also
# raised for headers of nested body entities (multipart parts), so only the
# message-level entity is accepted: http_begin_entity runs when the top-level
# message is constructed (depth 1), while nested entities are at depth >= 2.
# A second guard on the field being unset keeps the first set per direction.
event http_all_headers(c: connection, is_orig: bool, hlist: mime_header_list) &priority=0
    {
    if ( ! c?$http )
        return;

    if ( is_orig )
        {
        if ( c$http$orig_mime_depth != 1 || c$http?$req_headers )
            return;
        }
    else
        {
        if ( c$http$resp_mime_depth != 1 || c$http?$resp_headers )
            return;
        }

    local lines: vector of string = vector();
    local i: count = 1;
    local n: count = |hlist|;
    # ToHeaderTable() assigns contiguous keys 1..n, so this preserves the
    # original header order even though mime_header_list is a table.
    while ( i <= n )
        {
        if ( i in hlist )
            {
            local h = hlist[i];
            local header_name = |h$original_name| > 0 ? h$original_name : h$name;
            lines += fmt("%s: %s\r\n", header_name, h$value);
            }
        ++i;
        }

    local block = join_string_vec(lines, "");
    if ( is_orig )
        c$http$req_headers = block;
    else
        c$http$resp_headers = block;
    }

# Record body references before base HTTP writes http.log at priority -5.
# base/protocols/http/main.zeek sets request_body_len/response_body_len at
# priority 5, and http entity files exist (with fuids) by the time a message
# completes, so both are available here.
event http_message_done(c: connection, is_orig: bool, stat: http_message_stat) &priority=0
    {
    if ( ! c?$http )
        return;

    if ( is_orig )
        {
        c$http$req_body_size = stat$body_length;
        if ( c$http?$orig_fuids && |c$http$orig_fuids| > 0 )
            {
            c$http$req_body_fuid = c$http$orig_fuids[0];
            if ( stat$body_length > 0 )
                {
                c$http$req_body_status = "ref";
                c$http$req_body_minio_path =
                    fmt("s3://%s/%s%s", body_store_bucket, body_store_prefix,
                        c$http$orig_fuids[0]);
                }
            else
                c$http$req_body_status = "no_body";
            }
        else
            c$http$req_body_status = stat$body_length == 0 ? "no_body" : "extract_failed";
        }
    else
        {
        c$http$resp_body_size = stat$body_length;
        if ( c$http?$resp_fuids && |c$http$resp_fuids| > 0 )
            {
            c$http$resp_body_fuid = c$http$resp_fuids[0];
            if ( stat$body_length > 0 )
                {
                c$http$resp_body_status = "ref";
                c$http$resp_body_minio_path =
                    fmt("s3://%s/%s%s", body_store_bucket, body_store_prefix,
                        c$http$resp_fuids[0]);
                }
            else
                c$http$resp_body_status = "no_body";
            }
        else
            c$http$resp_body_status = stat$body_length == 0 ? "no_body" : "extract_failed";
        }
    }

event http_reply(c: connection, version: string, code: count, reason: string) &priority=0
    {
    if ( ! c?$http || ! c$http?$ts )
        return;

    # c$http$ts is the start of the matching request, so each transaction on a
    # keep-alive connection gets its own latency.
    c$http$resp_latency = network_time() - c$http$ts;
    }

# files.log enrichment: full HTTP body extraction, hashes, and entropy.
#
# FileExtract (loaded above) extracts every HTTP file and adds:
#   extracted         - relative filename under FileExtract::prefix
#   extracted_size    - only set when a limit cuts the file off; absent for
#                       complete extraction (see note below)
#   extracted_cutoff  - true only if a deployment re-imposed a limit
# Flink's read path is FileExtract::prefix + files.log.extracted.
#
# NOTE: the stock extract policy sets extracted_size only in
# file_extraction_limit (i.e. extracted_cutoff=true). With default_limit=0 and
# a complete body it is absent. Do not fabricate it: validate a complete body
# using total_bytes/seen_bytes and the host file's actual size, plus sha256.
# For a cutoff file, extracted_size is the limit that was applied.
#
# Files::Info$sha256 already holds the SHA256 of every file, including HTTP
# request and response bodies, because the stock local.zeek loads
# policy/frameworks/files/hash-all-files.zeek. No second hash analyzer is
# added here. Base files.log also carries missing_bytes/overflow_bytes/
# timedout for gap/timeout context.
#
# Entropy is enabled only for HTTP-sourced files to avoid the CPU cost of
# running the entropy analyzer on every file. Files::ANALYZER_ENTROPY is a
# built-in file analyzer, so this does not load
# policy/frameworks/files/entropy-test-all-files.zeek (that policy would enable
# the analyzer for all files).
#
# Disk-full or write-failure is not surfaced as a files.log field by the
# built-in extract analyzer (it only emits a warning). Downstream MUST verify
# that FileExtract::prefix + extracted exists and that its extracted_size and
# sha256 match; otherwise mark the body as extraction_error. "No file" must
# never be treated as "no body".
redef record Files::Info += {
    # Shannon entropy (bits per byte) of the HTTP entity body.
    entropy: double &log &optional;
};

event file_new(f: fa_file) &priority=0
    {
    # f$source is the analyzer component name and is set before file_new is
    # raised, so "HTTP" identifies HTTP entities (request and response bodies,
    # multipart/nested files). Extract every HTTP body regardless of
    # Content-Type or perceived value; static, binary, serialized, uploads and
    # multipart parts are all retained.
    if ( f$source == "HTTP" )
        {
        Files::add_analyzer(f, Files::ANALYZER_ENTROPY);
        if ( extract_http_bodies )
            Files::add_analyzer(f, Files::ANALYZER_EXTRACT);
        }
    }

event file_entropy(f: fa_file, ent: entropy_test_result) &priority=0
    {
    if ( ! f?$info )
        return;
    f$info$entropy = ent$entropy;
    }
