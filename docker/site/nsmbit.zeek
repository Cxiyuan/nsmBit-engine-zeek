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
@load policy/tuning/json-logs.zeek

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

# Phase 2 http.log enrichment: raw sensitive HTTP material and entity bodies.
#
# USER-APPROVED RISK (2026-12-05): raw Cookie / Set-Cookie / Authorization
# header values and raw request/response entity bodies are captured verbatim.
# These routinely contain live session tokens, credentials, API keys, personal
# data, and possibly binary or compressed content. Nothing below parses,
# redacts, or sanitizes them. Deployments that do not accept this exposure MUST
# turn the capture off:
#
#   redef capture_sensitive_http = F;
#
# The byte caps bound the log volume: a malicious peer cannot make a single
# http.log record grow past these budgets. Excess bytes are dropped; the stock
# request_body_len/response_body_len fields still report the full entity
# length, so truncation is detectable downstream.
const capture_sensitive_http: bool = T &redef;
const max_sensitive_header_bytes: count = 8192 &redef;
const max_req_body_bytes: count = 4096 &redef;
const max_resp_body_bytes: count = 2048 &redef;

redef record HTTP::Info += {
    # Raw Cookie request header value(s), joined with "\n" in arrival order.
    cookie:         string &log &optional;
    # Raw Set-Cookie response header value(s), joined with "\n".
    set_cookie:     string &log &optional;
    # Raw Authorization request header value. Not parsed or redacted.
    authorization:  string &log &optional;
    # Raw request entity bytes, up to max_req_body_bytes.
    req_body:       string &log &optional;
    # Raw response entity bytes, up to max_resp_body_bytes.
    resp_body:      string &log &optional;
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

# Capture raw HTTP entity (body) bytes without buffering past the configured
# caps. http_entity_data is raised per delivered chunk for both directions.
# The bytes are whatever Zeek's HTTP analyzer delivers (decompressed for
# gzip/deflate bodies); they may be arbitrary binary or text. Zeek's JSON log
# writer must therefore be able to encode non-printable/UTF-8-invalid bytes;
# that encoding behavior is covered by the tester's assertions.
event http_entity_data(c: connection, is_orig: bool, length: count, data: string) &priority=0
    {
    if ( ! capture_sensitive_http || ! c?$http )
        return;

    local limit = is_orig ? max_req_body_bytes : max_resp_body_bytes;
    local existing = is_orig
        ? (c$http?$req_body ? c$http$req_body : "")
        : (c$http?$resp_body ? c$http$resp_body : "");

    local current = |existing|;
    if ( current >= limit )
        return;

    # Keep only the bytes that fit in the remaining budget so the in-memory
    # string never exceeds the cap; drop the rest of this chunk.
    local room = limit - current;
    local chunk = |data| > room ? sub_bytes(data, 1, room) : data;
    local combined = fmt("%s%s", existing, chunk);

    if ( is_orig )
        c$http$req_body = combined;
    else
        c$http$resp_body = combined;
    }

event http_reply(c: connection, version: string, code: count, reason: string) &priority=0
    {
    if ( ! c?$http || ! c$http?$ts )
        return;

    # c$http$ts is the start of the matching request, so each transaction on a
    # keep-alive connection gets its own latency.
    c$http$resp_latency = network_time() - c$http$ts;
    }

# files.log enrichment: HTTP entity hashes and entropy, kept out of http.log.
#
# Files::Info$sha256 already holds the SHA256 of every file, including HTTP
# request and response bodies, because the stock local.zeek loads
# policy/frameworks/files/hash-all-files.zeek. No second hash analyzer is added
# here; downstream joins http.log orig_fuids/resp_fuids to files.log.
#
# Entropy is enabled only for HTTP-sourced files to avoid the CPU cost of
# running the entropy analyzer on every file. Files::ANALYZER_ENTROPY is a
# built-in file analyzer, so this does not load
# policy/frameworks/files/entropy-test-all-files.zeek (that policy would enable
# the analyzer for all files).
redef record Files::Info += {
    # Shannon entropy (bits per byte) of the HTTP entity body.
    entropy: double &log &optional;
};

event file_new(f: fa_file) &priority=0
    {
    # f$source is the analyzer component name and is set before file_new is
    # raised, so "HTTP" identifies HTTP entities (request and response bodies).
    if ( f$source == "HTTP" )
        Files::add_analyzer(f, Files::ANALYZER_ENTROPY);
    }

event file_entropy(f: fa_file, ent: entropy_test_result) &priority=0
    {
    if ( ! f?$info )
        return;
    f$info$entropy = ent$entropy;
    }
