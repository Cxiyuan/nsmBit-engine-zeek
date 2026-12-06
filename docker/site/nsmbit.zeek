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
# Ensure the WebSocket analyzer (and the websocket_frame event used for
# ws_frame_count) is active even if the stock init-default set changes.
@load base/protocols/websocket
# P1 stock protocol coverage: SMB command log, conn VLAN fields, and explicit
# base analyzers for MySQL/PostgreSQL/Redis/SSL record types and events.
@load base/protocols/mysql
@load base/protocols/postgresql
@load base/protocols/redis
@load base/protocols/ssl
@load policy/protocols/smb/log-cmds.zeek
@load policy/protocols/conn/vlan-logging.zeek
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

# Raw sensitive headers (Cookie/Set-Cookie/Authorization/Proxy-Authorization)
# are on by default (user-approved) and can be turned off independently from
# body extraction. Turning this off does NOT disable extras; use
# capture_extra_headers=F for that.
const capture_sensitive_http: bool = T &redef;
# Unknown/unlisted headers into req_extra_headers/resp_extra_headers. Disabled
# independently of capture_sensitive_http.
const capture_extra_headers: bool = T &redef;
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

# Validate the object-path contract at startup. The uploader uses the same
# bucket/prefix; a malformed prefix would produce paths no uploader can match.
# An empty prefix is allowed (bucket root), matching the uploader's S3_PREFIX
# validation; any non-empty prefix must end with "/".
event zeek_init() &priority=0
    {
    if ( |body_store_bucket| == 0 )
        {
        Reporter::error("body_store_bucket must not be empty");
        terminate();
        return;
        }
    if ( |body_store_prefix| > 0 &&
         sub_bytes(body_store_prefix, |body_store_prefix|, 1) != "/" )
        {
        Reporter::error("body_store_prefix must end with '/' and match the uploader S3_PREFIX");
        terminate();
        }
    }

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
    # Body file references. req_body_fuids/resp_body_fuids are aligned with
    # the stock orig_fuids/resp_fuids lists (multipart/multiple files
    # included). The single req_body_fuid/resp_body_fuid fields are set ONLY
    # when exactly one fuid exists; for multiple files consumers MUST use the
    # vector or orig_fuids/resp_fuids.
    req_body_fuids:  vector of string &log &optional;
    resp_body_fuids: vector of string &log &optional;
    req_body_fuid:   string &log &optional;
    resp_body_fuid:  string &log &optional;
    # Aggregate HTTP entity body length, matching request_body_len/
    # response_body_len. It is NOT the size of a single part in a multipart
    # body; use the per-fuid files.log entry for individual file sizes.
    req_body_size:  count &log &optional;
    resp_body_size: count &log &optional;
    # Body reference status as known when http.log is written:
    #   ref                 - fuid(s) present; final status is in files.log
    #   no_body             - entity had no body
    #   extract_failed      - body length > 0 but no fuid was assigned
    #   extraction_disabled - extract_http_bodies=F; no fuid/path emitted
    # Downstream MUST resolve "ref" against files.log: a missing extracted
    # file, a size mismatch, or a sha256 mismatch is an extraction error, not
    # "no body". Files.log extracted_cutoff=true is a known gap (deployment
    # re-imposed a limit); it is never silent.
    req_body_status:  string &log &optional;
    resp_body_status: string &log &optional;
    # Object-store paths aligned with req_body_fuids/resp_body_fuids:
    #   s3://<body_store_bucket>/<body_store_prefix><fuid>
    # The single req_body_minio_path/resp_body_minio_path is set ONLY when
    # exactly one fuid exists. Multi-file bodies use the vector. Paths are
    # omitted for no-body entities and when extraction is disabled.
    req_body_minio_paths:  vector of string &log &optional;
    resp_body_minio_paths: vector of string &log &optional;
    req_body_minio_path:   string &log &optional;
    resp_body_minio_path:  string &log &optional;

    # Standard/common top-level request headers. Names are direction-prefixed
    # so request and response headers that share a name (Cache-Control,
    # Connection, Content-Length, Transfer-Encoding) do not collide. Missing
    # headers leave the field unset; repeated occurrences are joined with ", ".
    # Nested multipart part headers are excluded (top-level only).
    req_accept:                       string &log &optional;
    req_accept_charset:               string &log &optional;
    req_accept_encoding:              string &log &optional;
    req_accept_language:              string &log &optional;
    req_access_control_request_headers: string &log &optional;
    req_access_control_request_method:  string &log &optional;
    req_cache_control:                string &log &optional;
    req_connection:                   string &log &optional;
    req_content_length:               string &log &optional;
    req_dnt:                          string &log &optional;
    req_expect:                       string &log &optional;
    req_forwarded:                    string &log &optional;
    req_if_match:                     string &log &optional;
    req_if_modified_since:            string &log &optional;
    req_if_none_match:                string &log &optional;
    req_if_range:                     string &log &optional;
    req_if_unmodified_since:          string &log &optional;
    req_max_forwards:                 string &log &optional;
    req_pragma:                       string &log &optional;
    req_proxy_authorization:          string &log &optional;
    req_range:                        string &log &optional;
    req_te:                           string &log &optional;
    req_trailer:                      string &log &optional;
    req_transfer_encoding:            string &log &optional;
    req_upgrade_insecure_requests:    string &log &optional;
    req_x_forwarded_host:             string &log &optional;
    req_x_forwarded_port:             string &log &optional;
    req_x_forwarded_proto:            string &log &optional;
    req_x_requested_with:             string &log &optional;
    req_sec_fetch_dest:               string &log &optional;
    req_sec_fetch_mode:               string &log &optional;
    req_sec_fetch_site:               string &log &optional;
    req_sec_fetch_user:               string &log &optional;
    req_sec_ch_ua:                    string &log &optional;
    req_sec_ch_ua_mobile:             string &log &optional;
    req_sec_ch_ua_platform:           string &log &optional;
    req_sec_websocket_key:            string &log &optional;
    req_sec_websocket_version:        string &log &optional;
    req_sec_websocket_protocol:       string &log &optional;
    req_sec_websocket_extensions:     string &log &optional;

    # Standard/common top-level response headers. Same naming/join/optionality
    # rules as the request side.
    resp_accept_ranges:                   string &log &optional;
    resp_access_control_allow_credentials: string &log &optional;
    resp_access_control_allow_headers:     string &log &optional;
    resp_access_control_allow_methods:     string &log &optional;
    resp_access_control_allow_origin:      string &log &optional;
    resp_access_control_expose_headers:    string &log &optional;
    resp_access_control_max_age:           string &log &optional;
    resp_age:                             string &log &optional;
    resp_alt_svc:                         string &log &optional;
    resp_cache_control:                   string &log &optional;
    resp_connection:                      string &log &optional;
    resp_content_length:                  string &log &optional;
    resp_content_range:                   string &log &optional;
    resp_content_security_policy:         string &log &optional;
    resp_date:                            string &log &optional;
    resp_etag:                            string &log &optional;
    resp_expires:                         string &log &optional;
    resp_last_modified:                   string &log &optional;
    resp_link:                            string &log &optional;
    resp_location:                        string &log &optional;
    resp_permissions_policy:              string &log &optional;
    resp_proxy_authenticate:              string &log &optional;
    resp_referrer_policy:                 string &log &optional;
    resp_retry_after:                     string &log &optional;
    resp_server:                          string &log &optional;
    resp_strict_transport_security:       string &log &optional;
    resp_transfer_encoding:               string &log &optional;
    resp_vary:                            string &log &optional;
    resp_www_authenticate:                string &log &optional;
    resp_x_aspnet_version:                string &log &optional;
    resp_x_content_type_options:          string &log &optional;
    resp_x_frame_options:                 string &log &optional;
    resp_x_generator:                     string &log &optional;
    resp_x_powered_by:                    string &log &optional;
    resp_x_xss_protection:                string &log &optional;
    resp_sec_websocket_accept:            string &log &optional;

    # Unknown/unlisted top-level headers. Only populated when
    # capture_extra_headers=T. Zeek 9.0.1 cannot log table values, so these
    # are logged as a vector of "Original-Name: value" entries (split at the
    # first ": "). The key keeps the original case (falling back to the
    # upper-case name); repeated same-name values are merged into one entry
    # with ", ". The vector is unset when no unknown header was seen. The
    # total header block is naturally bounded by MIME::max_header_bytes
    # (64 KiB stock default); no additional per-entry cap is applied.
    req_extra_headers:  vector of string &log &optional;
    resp_extra_headers: vector of string &log &optional;
};

# Names (upper case) that must not be copied into the extra-header maps. This
# covers every dedicated field plus the headers already captured by stock Zeek
# or Phase 1/2 (which are not duplicated as dedicated fields).
global handled_headers: set[string] = set(
    # stock HTTP::Info fields
    "HOST", "USER-AGENT", "REFERER", "ORIGIN",
    # existing Phase 1/2 dedicated fields
    "CONTENT-TYPE", "CONTENT-ENCODING", "COOKIE", "SET-COOKIE", "AUTHORIZATION",
    "VIA", "FORWARDED", "X-FORWARDED-FOR", "X-REAL-IP", "TRUE-CLIENT-IP",
    "UPGRADE",
    # request dedicated fields
    "ACCEPT", "ACCEPT-CHARSET", "ACCEPT-ENCODING", "ACCEPT-LANGUAGE",
    "ACCESS-CONTROL-REQUEST-HEADERS", "ACCESS-CONTROL-REQUEST-METHOD",
    "CACHE-CONTROL", "CONNECTION", "CONTENT-LENGTH", "DNT", "EXPECT",
    "IF-MATCH", "IF-MODIFIED-SINCE", "IF-NONE-MATCH", "IF-RANGE",
    "IF-UNMODIFIED-SINCE", "MAX-FORWARDS", "PRAGMA", "PROXY-AUTHORIZATION",
    "RANGE", "TE", "TRAILER", "TRANSFER-ENCODING",
    "UPGRADE-INSECURE-REQUESTS", "X-FORWARDED-HOST", "X-FORWARDED-PORT",
    "X-FORWARDED-PROTO", "X-REQUESTED-WITH", "SEC-FETCH-DEST",
    "SEC-FETCH-MODE", "SEC-FETCH-SITE", "SEC-FETCH-USER", "SEC-CH-UA",
    "SEC-CH-UA-MOBILE", "SEC-CH-UA-PLATFORM", "SEC-WEBSOCKET-KEY",
    "SEC-WEBSOCKET-VERSION", "SEC-WEBSOCKET-PROTOCOL",
    "SEC-WEBSOCKET-EXTENSIONS",
    # response dedicated fields
    "ACCEPT-RANGES", "ACCESS-CONTROL-ALLOW-CREDENTIALS",
    "ACCESS-CONTROL-ALLOW-HEADERS", "ACCESS-CONTROL-ALLOW-METHODS",
    "ACCESS-CONTROL-ALLOW-ORIGIN", "ACCESS-CONTROL-EXPOSE-HEADERS",
    "ACCESS-CONTROL-MAX-AGE", "AGE", "ALT-SVC", "CONTENT-RANGE",
    "CONTENT-SECURITY-POLICY", "DATE", "ETAG", "EXPIRES", "LAST-MODIFIED",
    "LINK", "LOCATION", "PERMISSIONS-POLICY", "PROXY-AUTHENTICATE",
    "REFERRER-POLICY", "RETRY-AFTER", "SERVER", "STRICT-TRANSPORT-SECURITY",
    "VARY", "WWW-AUTHENTICATE", "X-ASPNET-VERSION",
    "X-CONTENT-TYPE-OPTIONS", "X-FRAME-OPTIONS", "X-GENERATOR",
    "X-POWERED-BY", "X-XSS-PROTECTION", "SEC-WEBSOCKET-ACCEPT"
    );

# Join one more occurrence of a header value with ", ".
function append_header_value(has_existing: bool, existing: string,
                             value: string): string
    {
    return has_existing ? fmt("%s, %s", existing, value) : value;
    }

# Add an unknown header to the loggable extra-header vector, merging repeated
# same-name entries with ", ". Entries are "Original-Name: value"; the prefix
# check includes the ": " separator so one name cannot match a longer name.
function add_extra_header(extra: vector of string, header_name: string,
                          value: string): bool
    {
    local prefix = fmt("%s: ", header_name);
    for ( i in extra )
        {
        if ( strstr(extra[i], prefix) == 1 )
            {
            extra[i] = fmt("%s, %s", extra[i], value);
            return T;
            }
        }
    extra += fmt("%s: %s", header_name, value);
    return T;
    }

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

event http_header(c: connection, is_orig: bool, original_name: string, name: string,
                  value: string) &priority=0
    {
    if ( ! c?$http )
        return;

    # Only the top-level message headers. http_header is also raised for
    # nested body entity (multipart part) headers; http_begin_entity has
    # already run for the top-level entity (depth 1), while nested entities
    # are at depth >= 2. Nested part headers must not pollute the dedicated
    # fields, extras, or header_order.
    if ( is_orig )
        {
        if ( c$http$orig_mime_depth != 1 )
            return;
        }
    else
        {
        if ( c$http$resp_mime_depth != 1 )
            return;
        }

    if ( is_orig )
        {
        switch ( name )
            {
            case "COOKIE":
                if ( capture_sensitive_http )
                    c$http$cookie = join_sensitive_header(
                        c$http?$cookie, c$http?$cookie ? c$http$cookie : "",
                        value, max_sensitive_header_bytes);
                break;
            case "AUTHORIZATION":
                if ( capture_sensitive_http )
                    c$http$authorization = join_sensitive_header(
                        c$http?$authorization, c$http?$authorization ? c$http$authorization : "",
                        value, max_sensitive_header_bytes);
                break;
            case "X-FORWARDED-FOR":
                c$http$xff = append_header_value(c$http?$xff,
                    c$http?$xff ? c$http$xff : "", value);
                break;
            case "X-REAL-IP":
                c$http$x_real_ip = append_header_value(c$http?$x_real_ip,
                    c$http?$x_real_ip ? c$http$x_real_ip : "", value);
                break;
            case "TRUE-CLIENT-IP":
                c$http$x_real_ip = append_header_value(c$http?$x_real_ip,
                    c$http?$x_real_ip ? c$http$x_real_ip : "", value);
                break;
            case "VIA":
                if ( c$http?$via )
                    c$http$via = fmt("%s; %s", c$http$via, value);
                else
                    c$http$via = value;
                break;
            case "FORWARDED":
                local forwarded_value = fmt("Forwarded: %s", value);
                if ( c$http?$via )
                    c$http$via = fmt("%s; %s", c$http$via, forwarded_value);
                else
                    c$http$via = forwarded_value;
                c$http$req_forwarded = append_header_value(c$http?$req_forwarded,
                    c$http?$req_forwarded ? c$http$req_forwarded : "", value);
                break;
            case "CONTENT-TYPE":
                c$http$orig_content_type = append_header_value(c$http?$orig_content_type,
                    c$http?$orig_content_type ? c$http$orig_content_type : "", value);
                break;
            case "CONTENT-ENCODING":
                c$http$req_content_encoding = append_header_value(c$http?$req_content_encoding,
                    c$http?$req_content_encoding ? c$http$req_content_encoding : "", value);
                break;
            case "UPGRADE":
                c$http$upgrade = append_header_value(c$http?$upgrade,
                    c$http?$upgrade ? c$http$upgrade : "", value);
                break;
            case "ACCEPT":
                c$http$req_accept = append_header_value(c$http?$req_accept,
                    c$http?$req_accept ? c$http$req_accept : "", value);
                break;
            case "ACCEPT-CHARSET":
                c$http$req_accept_charset = append_header_value(c$http?$req_accept_charset,
                    c$http?$req_accept_charset ? c$http$req_accept_charset : "", value);
                break;
            case "ACCEPT-ENCODING":
                c$http$req_accept_encoding = append_header_value(c$http?$req_accept_encoding,
                    c$http?$req_accept_encoding ? c$http$req_accept_encoding : "", value);
                break;
            case "ACCEPT-LANGUAGE":
                c$http$req_accept_language = append_header_value(c$http?$req_accept_language,
                    c$http?$req_accept_language ? c$http$req_accept_language : "", value);
                break;
            case "ACCESS-CONTROL-REQUEST-HEADERS":
                c$http$req_access_control_request_headers = append_header_value(
                    c$http?$req_access_control_request_headers,
                    c$http?$req_access_control_request_headers ? c$http$req_access_control_request_headers : "", value);
                break;
            case "ACCESS-CONTROL-REQUEST-METHOD":
                c$http$req_access_control_request_method = append_header_value(
                    c$http?$req_access_control_request_method,
                    c$http?$req_access_control_request_method ? c$http$req_access_control_request_method : "", value);
                break;
            case "CACHE-CONTROL":
                c$http$req_cache_control = append_header_value(c$http?$req_cache_control,
                    c$http?$req_cache_control ? c$http$req_cache_control : "", value);
                break;
            case "CONNECTION":
                c$http$req_connection = append_header_value(c$http?$req_connection,
                    c$http?$req_connection ? c$http$req_connection : "", value);
                break;
            case "CONTENT-LENGTH":
                c$http$req_content_length = append_header_value(c$http?$req_content_length,
                    c$http?$req_content_length ? c$http$req_content_length : "", value);
                break;
            case "DNT":
                c$http$req_dnt = append_header_value(c$http?$req_dnt,
                    c$http?$req_dnt ? c$http$req_dnt : "", value);
                break;
            case "EXPECT":
                c$http$req_expect = append_header_value(c$http?$req_expect,
                    c$http?$req_expect ? c$http$req_expect : "", value);
                break;
            case "IF-MATCH":
                c$http$req_if_match = append_header_value(c$http?$req_if_match,
                    c$http?$req_if_match ? c$http$req_if_match : "", value);
                break;
            case "IF-MODIFIED-SINCE":
                c$http$req_if_modified_since = append_header_value(c$http?$req_if_modified_since,
                    c$http?$req_if_modified_since ? c$http$req_if_modified_since : "", value);
                break;
            case "IF-NONE-MATCH":
                c$http$req_if_none_match = append_header_value(c$http?$req_if_none_match,
                    c$http?$req_if_none_match ? c$http$req_if_none_match : "", value);
                break;
            case "IF-RANGE":
                c$http$req_if_range = append_header_value(c$http?$req_if_range,
                    c$http?$req_if_range ? c$http$req_if_range : "", value);
                break;
            case "IF-UNMODIFIED-SINCE":
                c$http$req_if_unmodified_since = append_header_value(c$http?$req_if_unmodified_since,
                    c$http?$req_if_unmodified_since ? c$http$req_if_unmodified_since : "", value);
                break;
            case "MAX-FORWARDS":
                c$http$req_max_forwards = append_header_value(c$http?$req_max_forwards,
                    c$http?$req_max_forwards ? c$http$req_max_forwards : "", value);
                break;
            case "PRAGMA":
                c$http$req_pragma = append_header_value(c$http?$req_pragma,
                    c$http?$req_pragma ? c$http$req_pragma : "", value);
                break;
            case "PROXY-AUTHORIZATION":
                if ( capture_sensitive_http )
                    c$http$req_proxy_authorization = append_header_value(c$http?$req_proxy_authorization,
                        c$http?$req_proxy_authorization ? c$http$req_proxy_authorization : "", value);
                break;
            case "RANGE":
                c$http$req_range = append_header_value(c$http?$req_range,
                    c$http?$req_range ? c$http$req_range : "", value);
                break;
            case "TE":
                c$http$req_te = append_header_value(c$http?$req_te,
                    c$http?$req_te ? c$http$req_te : "", value);
                break;
            case "TRAILER":
                c$http$req_trailer = append_header_value(c$http?$req_trailer,
                    c$http?$req_trailer ? c$http$req_trailer : "", value);
                break;
            case "TRANSFER-ENCODING":
                c$http$req_transfer_encoding = append_header_value(c$http?$req_transfer_encoding,
                    c$http?$req_transfer_encoding ? c$http$req_transfer_encoding : "", value);
                break;
            case "UPGRADE-INSECURE-REQUESTS":
                c$http$req_upgrade_insecure_requests = append_header_value(
                    c$http?$req_upgrade_insecure_requests,
                    c$http?$req_upgrade_insecure_requests ? c$http$req_upgrade_insecure_requests : "", value);
                break;
            case "X-FORWARDED-HOST":
                c$http$req_x_forwarded_host = append_header_value(c$http?$req_x_forwarded_host,
                    c$http?$req_x_forwarded_host ? c$http$req_x_forwarded_host : "", value);
                break;
            case "X-FORWARDED-PORT":
                c$http$req_x_forwarded_port = append_header_value(c$http?$req_x_forwarded_port,
                    c$http?$req_x_forwarded_port ? c$http$req_x_forwarded_port : "", value);
                break;
            case "X-FORWARDED-PROTO":
                c$http$req_x_forwarded_proto = append_header_value(c$http?$req_x_forwarded_proto,
                    c$http?$req_x_forwarded_proto ? c$http$req_x_forwarded_proto : "", value);
                break;
            case "X-REQUESTED-WITH":
                c$http$req_x_requested_with = append_header_value(c$http?$req_x_requested_with,
                    c$http?$req_x_requested_with ? c$http$req_x_requested_with : "", value);
                break;
            case "SEC-FETCH-DEST":
                c$http$req_sec_fetch_dest = append_header_value(c$http?$req_sec_fetch_dest,
                    c$http?$req_sec_fetch_dest ? c$http$req_sec_fetch_dest : "", value);
                break;
            case "SEC-FETCH-MODE":
                c$http$req_sec_fetch_mode = append_header_value(c$http?$req_sec_fetch_mode,
                    c$http?$req_sec_fetch_mode ? c$http$req_sec_fetch_mode : "", value);
                break;
            case "SEC-FETCH-SITE":
                c$http$req_sec_fetch_site = append_header_value(c$http?$req_sec_fetch_site,
                    c$http?$req_sec_fetch_site ? c$http$req_sec_fetch_site : "", value);
                break;
            case "SEC-FETCH-USER":
                c$http$req_sec_fetch_user = append_header_value(c$http?$req_sec_fetch_user,
                    c$http?$req_sec_fetch_user ? c$http$req_sec_fetch_user : "", value);
                break;
            case "SEC-CH-UA":
                c$http$req_sec_ch_ua = append_header_value(c$http?$req_sec_ch_ua,
                    c$http?$req_sec_ch_ua ? c$http$req_sec_ch_ua : "", value);
                break;
            case "SEC-CH-UA-MOBILE":
                c$http$req_sec_ch_ua_mobile = append_header_value(c$http?$req_sec_ch_ua_mobile,
                    c$http?$req_sec_ch_ua_mobile ? c$http$req_sec_ch_ua_mobile : "", value);
                break;
            case "SEC-CH-UA-PLATFORM":
                c$http$req_sec_ch_ua_platform = append_header_value(c$http?$req_sec_ch_ua_platform,
                    c$http?$req_sec_ch_ua_platform ? c$http$req_sec_ch_ua_platform : "", value);
                break;
            case "SEC-WEBSOCKET-KEY":
                c$http$req_sec_websocket_key = append_header_value(c$http?$req_sec_websocket_key,
                    c$http?$req_sec_websocket_key ? c$http$req_sec_websocket_key : "", value);
                break;
            case "SEC-WEBSOCKET-VERSION":
                c$http$req_sec_websocket_version = append_header_value(c$http?$req_sec_websocket_version,
                    c$http?$req_sec_websocket_version ? c$http$req_sec_websocket_version : "", value);
                break;
            case "SEC-WEBSOCKET-PROTOCOL":
                c$http$req_sec_websocket_protocol = append_header_value(c$http?$req_sec_websocket_protocol,
                    c$http?$req_sec_websocket_protocol ? c$http$req_sec_websocket_protocol : "", value);
                break;
            case "SEC-WEBSOCKET-EXTENSIONS":
                c$http$req_sec_websocket_extensions = append_header_value(c$http?$req_sec_websocket_extensions,
                    c$http?$req_sec_websocket_extensions ? c$http$req_sec_websocket_extensions : "", value);
                break;
            default:
                if ( capture_extra_headers && name !in handled_headers )
                    {
                    local req_extra_key = |original_name| > 0 ? original_name : name;
                    if ( ! c$http?$req_extra_headers )
                        c$http$req_extra_headers = vector();
                    add_extra_header(c$http$req_extra_headers, req_extra_key, value);
                    }
                break;
            }

        # Preserve request-header order (top-level only), capped at 64 names.
        if ( ! c$http?$header_order )
            c$http$header_order = vector();
        if ( |c$http$header_order| < 64 )
            c$http$header_order += name;
        }
    else
        {
        switch ( name )
            {
            case "SET-COOKIE":
                if ( capture_sensitive_http )
                    c$http$set_cookie = join_sensitive_header(
                        c$http?$set_cookie, c$http?$set_cookie ? c$http$set_cookie : "",
                        value, max_sensitive_header_bytes);
                break;
            case "CONTENT-TYPE":
                c$http$resp_content_type = append_header_value(c$http?$resp_content_type,
                    c$http?$resp_content_type ? c$http$resp_content_type : "", value);
                break;
            case "CONTENT-ENCODING":
                c$http$resp_content_encoding = append_header_value(c$http?$resp_content_encoding,
                    c$http?$resp_content_encoding ? c$http$resp_content_encoding : "", value);
                break;
            case "ACCEPT-RANGES":
                c$http$resp_accept_ranges = append_header_value(c$http?$resp_accept_ranges,
                    c$http?$resp_accept_ranges ? c$http$resp_accept_ranges : "", value);
                break;
            case "ACCESS-CONTROL-ALLOW-CREDENTIALS":
                c$http$resp_access_control_allow_credentials = append_header_value(
                    c$http?$resp_access_control_allow_credentials,
                    c$http?$resp_access_control_allow_credentials ? c$http$resp_access_control_allow_credentials : "", value);
                break;
            case "ACCESS-CONTROL-ALLOW-HEADERS":
                c$http$resp_access_control_allow_headers = append_header_value(
                    c$http?$resp_access_control_allow_headers,
                    c$http?$resp_access_control_allow_headers ? c$http$resp_access_control_allow_headers : "", value);
                break;
            case "ACCESS-CONTROL-ALLOW-METHODS":
                c$http$resp_access_control_allow_methods = append_header_value(
                    c$http?$resp_access_control_allow_methods,
                    c$http?$resp_access_control_allow_methods ? c$http$resp_access_control_allow_methods : "", value);
                break;
            case "ACCESS-CONTROL-ALLOW-ORIGIN":
                c$http$resp_access_control_allow_origin = append_header_value(
                    c$http?$resp_access_control_allow_origin,
                    c$http?$resp_access_control_allow_origin ? c$http$resp_access_control_allow_origin : "", value);
                break;
            case "ACCESS-CONTROL-EXPOSE-HEADERS":
                c$http$resp_access_control_expose_headers = append_header_value(
                    c$http?$resp_access_control_expose_headers,
                    c$http?$resp_access_control_expose_headers ? c$http$resp_access_control_expose_headers : "", value);
                break;
            case "ACCESS-CONTROL-MAX-AGE":
                c$http$resp_access_control_max_age = append_header_value(
                    c$http?$resp_access_control_max_age,
                    c$http?$resp_access_control_max_age ? c$http$resp_access_control_max_age : "", value);
                break;
            case "AGE":
                c$http$resp_age = append_header_value(c$http?$resp_age,
                    c$http?$resp_age ? c$http$resp_age : "", value);
                break;
            case "ALT-SVC":
                c$http$resp_alt_svc = append_header_value(c$http?$resp_alt_svc,
                    c$http?$resp_alt_svc ? c$http$resp_alt_svc : "", value);
                break;
            case "CACHE-CONTROL":
                c$http$resp_cache_control = append_header_value(c$http?$resp_cache_control,
                    c$http?$resp_cache_control ? c$http$resp_cache_control : "", value);
                break;
            case "CONNECTION":
                c$http$resp_connection = append_header_value(c$http?$resp_connection,
                    c$http?$resp_connection ? c$http$resp_connection : "", value);
                break;
            case "CONTENT-LENGTH":
                c$http$resp_content_length = append_header_value(c$http?$resp_content_length,
                    c$http?$resp_content_length ? c$http$resp_content_length : "", value);
                break;
            case "CONTENT-RANGE":
                c$http$resp_content_range = append_header_value(c$http?$resp_content_range,
                    c$http?$resp_content_range ? c$http$resp_content_range : "", value);
                break;
            case "CONTENT-SECURITY-POLICY":
                c$http$resp_content_security_policy = append_header_value(c$http?$resp_content_security_policy,
                    c$http?$resp_content_security_policy ? c$http$resp_content_security_policy : "", value);
                break;
            case "DATE":
                c$http$resp_date = append_header_value(c$http?$resp_date,
                    c$http?$resp_date ? c$http$resp_date : "", value);
                break;
            case "ETAG":
                c$http$resp_etag = append_header_value(c$http?$resp_etag,
                    c$http?$resp_etag ? c$http$resp_etag : "", value);
                break;
            case "EXPIRES":
                c$http$resp_expires = append_header_value(c$http?$resp_expires,
                    c$http?$resp_expires ? c$http$resp_expires : "", value);
                break;
            case "LAST-MODIFIED":
                c$http$resp_last_modified = append_header_value(c$http?$resp_last_modified,
                    c$http?$resp_last_modified ? c$http$resp_last_modified : "", value);
                break;
            case "LINK":
                c$http$resp_link = append_header_value(c$http?$resp_link,
                    c$http?$resp_link ? c$http$resp_link : "", value);
                break;
            case "LOCATION":
                c$http$resp_location = append_header_value(c$http?$resp_location,
                    c$http?$resp_location ? c$http$resp_location : "", value);
                break;
            case "PERMISSIONS-POLICY":
                c$http$resp_permissions_policy = append_header_value(c$http?$resp_permissions_policy,
                    c$http?$resp_permissions_policy ? c$http$resp_permissions_policy : "", value);
                break;
            case "PROXY-AUTHENTICATE":
                c$http$resp_proxy_authenticate = append_header_value(c$http?$resp_proxy_authenticate,
                    c$http?$resp_proxy_authenticate ? c$http$resp_proxy_authenticate : "", value);
                break;
            case "REFERRER-POLICY":
                c$http$resp_referrer_policy = append_header_value(c$http?$resp_referrer_policy,
                    c$http?$resp_referrer_policy ? c$http$resp_referrer_policy : "", value);
                break;
            case "RETRY-AFTER":
                c$http$resp_retry_after = append_header_value(c$http?$resp_retry_after,
                    c$http?$resp_retry_after ? c$http$resp_retry_after : "", value);
                break;
            case "SERVER":
                c$http$resp_server = append_header_value(c$http?$resp_server,
                    c$http?$resp_server ? c$http$resp_server : "", value);
                break;
            case "STRICT-TRANSPORT-SECURITY":
                c$http$resp_strict_transport_security = append_header_value(c$http?$resp_strict_transport_security,
                    c$http?$resp_strict_transport_security ? c$http$resp_strict_transport_security : "", value);
                break;
            case "TRANSFER-ENCODING":
                c$http$resp_transfer_encoding = append_header_value(c$http?$resp_transfer_encoding,
                    c$http?$resp_transfer_encoding ? c$http$resp_transfer_encoding : "", value);
                break;
            case "VARY":
                c$http$resp_vary = append_header_value(c$http?$resp_vary,
                    c$http?$resp_vary ? c$http$resp_vary : "", value);
                break;
            case "WWW-AUTHENTICATE":
                c$http$resp_www_authenticate = append_header_value(c$http?$resp_www_authenticate,
                    c$http?$resp_www_authenticate ? c$http$resp_www_authenticate : "", value);
                break;
            case "X-ASPNET-VERSION":
                c$http$resp_x_aspnet_version = append_header_value(c$http?$resp_x_aspnet_version,
                    c$http?$resp_x_aspnet_version ? c$http$resp_x_aspnet_version : "", value);
                break;
            case "X-CONTENT-TYPE-OPTIONS":
                c$http$resp_x_content_type_options = append_header_value(c$http?$resp_x_content_type_options,
                    c$http?$resp_x_content_type_options ? c$http$resp_x_content_type_options : "", value);
                break;
            case "X-FRAME-OPTIONS":
                c$http$resp_x_frame_options = append_header_value(c$http?$resp_x_frame_options,
                    c$http?$resp_x_frame_options ? c$http$resp_x_frame_options : "", value);
                break;
            case "X-GENERATOR":
                c$http$resp_x_generator = append_header_value(c$http?$resp_x_generator,
                    c$http?$resp_x_generator ? c$http$resp_x_generator : "", value);
                break;
            case "X-POWERED-BY":
                c$http$resp_x_powered_by = append_header_value(c$http?$resp_x_powered_by,
                    c$http?$resp_x_powered_by ? c$http$resp_x_powered_by : "", value);
                break;
            case "X-XSS-PROTECTION":
                c$http$resp_x_xss_protection = append_header_value(c$http?$resp_x_xss_protection,
                    c$http?$resp_x_xss_protection ? c$http$resp_x_xss_protection : "", value);
                break;
            case "SEC-WEBSOCKET-ACCEPT":
                c$http$resp_sec_websocket_accept = append_header_value(c$http?$resp_sec_websocket_accept,
                    c$http?$resp_sec_websocket_accept ? c$http$resp_sec_websocket_accept : "", value);
                break;
            default:
                if ( capture_extra_headers && name !in handled_headers )
                    {
                    local resp_extra_key = |original_name| > 0 ? original_name : name;
                    if ( ! c$http?$resp_extra_headers )
                        c$http$resp_extra_headers = vector();
                    add_extra_header(c$http$resp_extra_headers, resp_extra_key, value);
                    }
                break;
            }
        }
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
        if ( ! extract_http_bodies )
            c$http$req_body_status = "extraction_disabled";
        else if ( stat$body_length == 0 )
            c$http$req_body_status = "no_body";
        else if ( c$http?$orig_fuids && |c$http$orig_fuids| > 0 )
            {
            c$http$req_body_fuids = c$http$orig_fuids;
            local req_paths: vector of string = vector();
            local req_i: count = 0;
            while ( req_i < |c$http$orig_fuids| )
                {
                req_paths += fmt("s3://%s/%s%s", body_store_bucket,
                    body_store_prefix, c$http$orig_fuids[req_i]);
                ++req_i;
                }
            c$http$req_body_minio_paths = req_paths;
            if ( |c$http$orig_fuids| == 1 )
                {
                c$http$req_body_fuid = c$http$orig_fuids[0];
                c$http$req_body_minio_path = req_paths[0];
                }
            c$http$req_body_status = "ref";
            }
        else
            c$http$req_body_status = "extract_failed";
        }
    else
        {
        c$http$resp_body_size = stat$body_length;
        if ( ! extract_http_bodies )
            c$http$resp_body_status = "extraction_disabled";
        else if ( stat$body_length == 0 )
            c$http$resp_body_status = "no_body";
        else if ( c$http?$resp_fuids && |c$http$resp_fuids| > 0 )
            {
            c$http$resp_body_fuids = c$http$resp_fuids;
            local resp_paths: vector of string = vector();
            local resp_i: count = 0;
            while ( resp_i < |c$http$resp_fuids| )
                {
                resp_paths += fmt("s3://%s/%s%s", body_store_bucket,
                    body_store_prefix, c$http$resp_fuids[resp_i]);
                ++resp_i;
                }
            c$http$resp_body_minio_paths = resp_paths;
            if ( |c$http$resp_fuids| == 1 )
                {
                c$http$resp_body_fuid = c$http$resp_fuids[0];
                c$http$resp_body_minio_path = resp_paths[0];
                }
            c$http$resp_body_status = "ref";
            }
        else
            c$http$resp_body_status = "extract_failed";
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

# Phase 3: tunnel/session context in conn.log, plus TLS SNI mapping.
#
# Conn::Info is additive: both fields are &log &optional and are emitted only
# when the connection actually observed WebSocket frames or conn_weird events.
# Connections without them do not log a misleading 0 or empty set.
redef record Conn::Info += {
    # Total number of WebSocket frames in both directions (no payload parsing).
    ws_frame_count: count &log &optional;
    # Deduplicated names of conn_weird events observed on this connection.
    weird_names:    set[string] &log &optional;
};

# Keyed by connection UID. Entries are removed when conn.log is written.
global ws_frame_counts: table[string] of count;
global conn_weird_names: table[string] of set[string];

event websocket_frame(c: connection, is_orig: bool, fin: bool, rsv: count,
                      opcode: count, payload_len: count) &priority=0
    {
    if ( c$uid in ws_frame_counts )
        ws_frame_counts[c$uid] += 1;
    else
        ws_frame_counts[c$uid] = 1;
    }

event conn_weird(name: string, c: connection, addl: string, source: string) &priority=0
    {
    if ( c$uid !in conn_weird_names )
        conn_weird_names[c$uid] = set();
    add conn_weird_names[c$uid][name];
    }

# base/protocols/conn/main.zeek calls set_conn at priority 5 and Log::write at
# priority -5; priority 0 runs between them, so these fields reach the conn.log
# row. If the stock priorities change, adjust this handler accordingly.
event connection_state_remove(c: connection) &priority=0
    {
    if ( c$uid in ws_frame_counts )
        {
        c$conn$ws_frame_count = ws_frame_counts[c$uid];
        delete ws_frame_counts[c$uid];
        }
    if ( c$uid in conn_weird_names )
        {
        c$conn$weird_names = conn_weird_names[c$uid];
        delete conn_weird_names[c$uid];
        }
    }

# TLS SNI: no new field is added. Zeek's native ssl.log server_name is the SNI
# (SSL::Info$server_name, populated from the first ssl_extension_server_name),
# so downstream uses ssl.log.server_name as tls_sni. JA4 fingerprinting is
# deferred pending legal review and is not implemented here. conn_weird only
# covers active connections; expired_conn_weird fires after conn.log is written
# and is therefore not included in weird_names.

# ---------------------------------------------------------------------------
# Protocol field gaps (P1 stock protocols).
#
# Additive enrichment of stock Zeek 9.0.1 protocol logs only. No P2/P3
# protocols, no plugins, and no pcap-only fields. Every added field is
# &log &optional: it is omitted when the underlying event/value is unavailable
# rather than filled with a fabricated default.
#
# Privacy: raw values are retained by user decision. No masking or hashing.
# MySQL arguments/queries, PostgreSQL user/database/query text, and Redis AUTH
# passwords are conditionally P0; production access to these logs must be
# restricted. capture_redis_auth only gates the Redis AUTH password field
# (default T = raw, per user approval).
const capture_redis_auth: bool = T &redef;

# SMB command log and conn VLAN fields come from the stock policies loaded at
# the top: policy/protocols/smb/log-cmds.zeek (smb_cmd.log with SMB::CmdInfo)
# and policy/protocols/conn/vlan-logging.zeek (Conn::Info vlan/inner_vlan).
# No new log stream is created here and the stock log-cmds policy is neither
# copied nor modified. Only missing SMB::CmdInfo fields are filled.
#
# Stock ordering (Zeek 9.0.1), which drives how fields must be propagated:
#   * The SMB analyzer raises smb2_message/smb1_message as soon as the PDU
#     header is parsed, before the body-specific events (for example
#     smb2_tree_connect_response). The body is parsed afterwards.
#   * base/protocols/smb/smb2-main.zeek sets current_cmd/current_tree at
#     smb2_message &priority=5. policy/protocols/smb/log-cmds.zeek writes the
#     smb_cmd row at smb2_message &priority=-5, for responses only.
#   * Therefore the TREE_CONNECT response row is written before the response
#     body carrying the real share_type is parsed. A TREE_CONNECT row itself
#     cannot get tree_service under the stock ordering; later CREATE/WRITE/
#     READ/CLOSE rows can, because the share type is cached when the response
#     body is parsed and propagated on the following messages.
#   * NEGOTIATE, SESSION_SETUP_ANDX and TREE_CONNECT_ANDX are in the stock
#     deferred_logging_cmds set and produce no smb_cmd row on success. Later
#     non-deferred SMB1 commands (TRANS2, NT_CREATE_ANDX, ...) do. Stock
#     smb1_message &priority=5 already copies current_tree$path/$service to
#     current_cmd$tree/$tree_service, so SMB1 tree fields are not recreated
#     here; only the connection-level NTLM username is propagated.
#   * SMB::TreeInfo$share_type has &default="DISK". That default is not proof
#     that a TREE_CONNECT response was parsed, so it is never used here as a
#     real share type. Only SMB2::share_types[response$share_type], extracted
#     from a parsed response body, is cached below.
#   * Every filled field is &optional in SMB::CmdInfo: when the source value
#     is absent the field stays absent instead of being fabricated.
#
# SMB2 has no subcommand concept: sub_command remains SMB1-only (set by the
# stock SMB1 TRANS2/TRANS handlers); SMB2 sub_command is not applicable.

# Connection-level cache of real SMB2 share types. SMB2 tree ids are scoped to
# a session, so the key is "session_id:tree_id" (SMB3 may multiplex sessions on
# one TCP connection). The cache is kept on the connection rather than in
# SMB::CmdInfo so the stock log schema is not polluted. It is populated only
# from a parsed TREE_CONNECT response body.
redef record connection += {
    nsmbit_smb2_tree_share_types: table[string] of string &optional;
};

function nsmbit_smb2_tree_key(hdr: SMB2::Header): string
    {
    return fmt("%d:%d", hdr$session_id, hdr$tree_id);
    }

# TREE_CONNECT request body: record the share path on the in-flight command so
# the TREE_CONNECT row still carries tree. Stock smb2_tree_connect_request
# runs at &priority=5 and only sets current_tree$path.
event smb2_tree_connect_request(c: connection, hdr: SMB2::Header, path: string) &priority=0
    {
    if ( c?$smb_state && c$smb_state?$current_cmd )
        c$smb_state$current_cmd$tree = path;
    }

# TREE_CONNECT response body: cache the share type that was actually parsed
# from the response. The stock handler at &priority=5 maps response$share_type
# into current_tree$share_type; this handler runs after it. The row for this
# response was already written by smb2_message &priority=-5, which is the stock
# ordering limitation described above. Do not fall back to
# TreeInfo$share_type, whose &default="DISK" would fabricate a value.
event smb2_tree_connect_response(c: connection, hdr: SMB2::Header,
                                 response: SMB2::TreeConnectResponse) &priority=-10
    {
    if ( ! c?$nsmbit_smb2_tree_share_types )
        c$nsmbit_smb2_tree_share_types = table();

    c$nsmbit_smb2_tree_share_types[nsmbit_smb2_tree_key(hdr)] =
        SMB2::share_types[response$share_type];
    }

# Remove the cached share type when the tree is disconnected. A later
# TREE_CONNECT response for the same session/tree key would overwrite it, but
# deleting here keeps the table bounded on long-lived connections. The stock
# SMB2 analyzer emits no LOGOFF body event in Zeek 9.0.1, so TREE_DISCONNECT is
# the cleanup point available to policy scripts.
event smb2_tree_disconnect_request(c: connection, hdr: SMB2::Header) &priority=0
    {
    if ( c?$nsmbit_smb2_tree_share_types )
        delete c$nsmbit_smb2_tree_share_types[nsmbit_smb2_tree_key(hdr)];
    }

# Per-command SMB2 propagation, between stock &priority=5 (current_cmd and
# current_tree are ready) and stock &priority=-5 (the row is written). Copy
# connection state only when it exists; absent values stay absent.
event smb2_message(c: connection, hdr: SMB2::Header, is_orig: bool) &priority=0
    {
    if ( ! c?$smb_state || ! c$smb_state?$current_cmd )
        return;

    if ( c?$ntlm && c$ntlm?$username )
        c$smb_state$current_cmd$username = c$ntlm$username;

    if ( c$smb_state?$current_tree && c$smb_state$current_tree?$path )
        c$smb_state$current_cmd$tree = c$smb_state$current_tree$path;

    local key = nsmbit_smb2_tree_key(hdr);
    if ( c?$nsmbit_smb2_tree_share_types &&
         key in c$nsmbit_smb2_tree_share_types )
        c$smb_state$current_cmd$tree_service =
            c$nsmbit_smb2_tree_share_types[key];
    }

# Per-command SMB1 username propagation. Stock smb1_message &priority=5 already
# sets current_cmd$tree/$tree_service from the connection's current tree, so
# those are not recreated here. Only the connection-level NTLM username is
# copied, so later non-deferred SMB1 rows carry the authenticated user.
event smb1_message(c: connection, hdr: SMB1::Header, is_orig: bool) &priority=0
    {
    if ( ! c?$smb_state || ! c$smb_state?$current_cmd )
        return;

    if ( c?$ntlm && c$ntlm?$username )
        c$smb_state$current_cmd$username = c$ntlm$username;
    }

# NTLM Type3 sets c$ntlm$username in stock base/protocols/ntlm/main.zeek at
# &priority=5; this handler runs after it. It only fills the command that is in
# flight during SESSION_SETUP, so that row can carry the user immediately.
# Later commands are filled by the smb2_message/smb1_message handlers above.
event ntlm_authenticate(c: connection, request: NTLM::Authenticate) &priority=-5
    {
    if ( c?$smb_state && c$smb_state?$current_cmd && c?$ntlm && c$ntlm?$username )
        c$smb_state$current_cmd$username = c$ntlm$username;
    }

# --- MySQL ------------------------------------------------------------------
type NsmbitMySQLSession: record {
    user: string &optional;
    database: string &optional;
    tls: bool &default=F;
    auth_success: bool &optional;
};

redef record connection += {
    nsmbit_mysql_session: NsmbitMySQLSession &optional;
};

redef record MySQL::Info += {
    # Session-level values copied onto each command row.
    user: string &log &optional;
    database: string &log &optional;
    tls: bool &log &optional;
    # Login result, when OK/error/EOF for the login command is observable.
    auth_success: bool &log &optional;
    # Error code for this command, when the server returned an error.
    error_code: count &log &optional;
    # Result-set row count and sum of row field bytes, only when rows are seen.
    result_rows: count &log &optional;
    result_bytes: count &log &optional;
};

function get_mysql_session(c: connection): NsmbitMySQLSession
    {
    if ( ! c?$nsmbit_mysql_session )
        c$nsmbit_mysql_session = NsmbitMySQLSession();
    return c$nsmbit_mysql_session;
    }

event mysql_handshake(c: connection, username: string) &priority=-5
    {
    local session = get_mysql_session(c);
    session$user = username;
    if ( c?$mysql )
        {
        c$mysql$user = username;
        c$mysql$tls = session$tls;
        if ( session?$auth_success )
            c$mysql$auth_success = session$auth_success;
        }
    }

event mysql_change_user(c: connection, username: string) &priority=-5
    {
    local session = get_mysql_session(c);
    session$user = username;
    if ( c?$mysql )
        c$mysql$user = username;
    }

event mysql_ssl_request(c: connection) &priority=0
    {
    local session = get_mysql_session(c);
    session$tls = T;
    if ( c?$mysql )
        c$mysql$tls = T;
    }

event mysql_command_request(c: connection, command: count, arg: string) &priority=0
    {
    if ( ! c?$mysql )
        return;

    local session = get_mysql_session(c);
    if ( session?$user )
        c$mysql$user = session$user;
    if ( session?$database )
        c$mysql$database = session$database;
    c$mysql$tls = session$tls;
    if ( session?$auth_success )
        c$mysql$auth_success = session$auth_success;

    # COM_INIT_DB (2): argument is the database name. The stock script strips
    # a trailing NUL; do the same for the session copy.
    if ( command == 2 )
        {
        local database = sub(arg, /\0$/, "");
        c$mysql$database = database;
        session$database = database;
        }
    }

event mysql_ok(c: connection, affected_rows: count) &priority=0
    {
    if ( ! c?$mysql || ! c$mysql?$cmd || c$mysql$cmd != "login" )
        return;
    c$mysql$auth_success = T;
    local session = get_mysql_session(c);
    session$auth_success = T;
    }

event mysql_error(c: connection, code: count, msg: string) &priority=0
    {
    if ( ! c?$mysql )
        return;
    c$mysql$error_code = code;
    if ( c$mysql?$cmd && c$mysql$cmd == "login" )
        {
        c$mysql$auth_success = F;
        local session = get_mysql_session(c);
        session$auth_success = F;
        }
    }

event mysql_eof(c: connection, is_intermediate: bool) &priority=0
    {
    if ( is_intermediate || ! c?$mysql || ! c$mysql?$cmd || c$mysql$cmd != "login" )
        return;
    if ( ! c$mysql?$auth_success )
        {
        c$mysql$auth_success = T;
        local session = get_mysql_session(c);
        session$auth_success = T;
        }
    }

event mysql_result_row(c: connection, row: string_vec) &priority=0
    {
    if ( ! c?$mysql )
        return;
    if ( ! c$mysql?$result_rows )
        c$mysql$result_rows = 0;
    if ( ! c$mysql?$result_bytes )
        c$mysql$result_bytes = 0;
    c$mysql$result_rows += 1;

    local i: count = 0;
    while ( i < |row| )
        {
        c$mysql$result_bytes += |row[i]|;
        ++i;
        }
    }

# --- PostgreSQL -------------------------------------------------------------
redef record PostgreSQL::State += {
    auth_pending: bool &default=F;
    # Set once authentication has begun: the first authentication_request has
    # selected the method, or an error_response has ended the attempt. Later
    # steps of multi-step authentication (SASLContinue/SASLFinal,
    # GSSAPIContinue) must not overwrite the selected method.
    auth_started: bool &default=F;
    query_start: time &optional;
    # Authentication context persists across records so every postgresql.log
    # row for this connection can carry auth_method/auth_success.
    auth_method: string &optional;
    auth_success: bool &optional;
};

redef record PostgreSQL::Info += {
    # SSL negotiation result: true if the server accepted TLS ("S").
    tls: bool &log &optional;
    # Authentication method selected by the initial authentication request.
    auth_method: string &log &optional;
    # Authentication result, when authentication_ok/error is observable.
    auth_success: bool &log &optional;
    # SQLSTATE from the ErrorResponse field with code "C".
    error_code: string &log &optional;
    # SimpleQuery -> ReadyForQuery duration; absent for other query paths.
    query_duration: interval &log &optional;
};

# Copy persisted authentication context onto the current postgresql record.
# Stock emit_log() deletes c$postgresql after each row, so auth fields set on
# the startup/auth row would otherwise be lost for subsequent query rows.
function copy_pg_auth(c: connection)
    {
    if ( ! c?$postgresql || ! c?$postgresql_state )
        return;
    if ( c$postgresql_state?$auth_method )
        c$postgresql$auth_method = c$postgresql_state$auth_method;
    if ( c$postgresql_state?$auth_success )
        c$postgresql$auth_success = c$postgresql_state$auth_success;
    }

event PostgreSQL::ssl_reply(c: connection, b: string) &priority=5
    {
    # ssl_request (stock, priority 0) creates c$postgresql first. If it is not
    # present, skip rather than fabricate a record.
    if ( c?$postgresql )
        {
        c$postgresql$tls = (b == "S");
        copy_pg_auth(c);
        }
    }

event PostgreSQL::authentication_request(c: connection, identifier: count, data: string) &priority=-1
    {
    if ( ! c?$postgresql || ! c?$postgresql_state )
        return;
    # Multi-step authentication raises one request per step: SCRAM-SHA-256 is
    # SASL(10) -> SASLContinue(11) -> SASLFinal(12), GSSAPI is GSSAPI(7) ->
    # GSSAPIContinue(8). Only the first request selects the authentication
    # method; continuation steps must not replace it, otherwise every later
    # postgresql.log row would report SASLFinal/SASLContinue instead of the
    # real method. auth_started also stays set after a failed attempt so a
    # later request cannot overwrite what was actually attempted.
    if ( c$postgresql_state$auth_started )
        {
        c$postgresql_state$auth_pending = T;
        return;
        }
    local method = PostgreSQL::auth_ids[identifier];
    c$postgresql$auth_method = method;
    c$postgresql_state$auth_method = method;
    c$postgresql_state$auth_started = T;
    c$postgresql_state$auth_pending = T;
    }

event PostgreSQL::authentication_ok(c: connection) &priority=-1
    {
    if ( ! c?$postgresql || ! c?$postgresql_state )
        return;
    c$postgresql$auth_success = T;
    c$postgresql_state$auth_success = T;
    c$postgresql_state$auth_pending = F;
    c$postgresql_state$auth_started = T;
    }

event PostgreSQL::error_response_identified_field(c: connection, code: string, value: string) &priority=-1
    {
    if ( c?$postgresql && code == "C" )
        c$postgresql$error_code = value;
    }

event PostgreSQL::error_response(c: connection) &priority=5
    {
    if ( ! c?$postgresql || ! c?$postgresql_state )
        return;
    copy_pg_auth(c);
    # A failed authentication ends the attempt; keep auth_started set so a
    # later authentication_request cannot replace the attempted method.
    c$postgresql_state$auth_started = T;
    if ( c$postgresql_state$auth_pending )
        {
        c$postgresql$auth_success = F;
        c$postgresql_state$auth_success = F;
        c$postgresql_state$auth_pending = F;
        }
    }

event PostgreSQL::simple_query(c: connection, query: string) &priority=-5
    {
    if ( c?$postgresql_state )
        c$postgresql_state$query_start = network_time();
    copy_pg_auth(c);
    }

event PostgreSQL::ready_for_query(c: connection, transaction_status: string) &priority=5
    {
    if ( c?$postgresql )
        copy_pg_auth(c);
    if ( c?$postgresql && c?$postgresql_state && c$postgresql_state?$query_start )
        {
        c$postgresql$query_duration = network_time() - c$postgresql_state$query_start;
        delete c$postgresql_state$query_start;
        }
    }

event PostgreSQL::terminate(c: connection) &priority=5
    {
    copy_pg_auth(c);
    }

# --- Redis ------------------------------------------------------------------
type NsmbitRedisSession: record {
    acl_user: string &optional;
    client_name: string &optional;
    db_index: string &optional;
    # AUTH password is remembered for exactly one following command row so it
    # remains observable when a consumer ignores the first log line.
    pending_auth_value: string &optional;
};

redef record connection += {
    nsmbit_redis_session: NsmbitRedisSession &optional;
};

redef record Redis::Info += {
    # ACL user from AUTH/HELLO, copied onto subsequent command rows.
    acl_user: string &log &optional;
    # Client name from CLIENT SETNAME / HELLO SETNAME.
    client_name: string &log &optional;
    # DB index from SELECT, as the raw argument string.
    db_index: string &log &optional;
    # True if the connection has SSL state; Redis-over-TLS is usually not
    # parsed by the Redis analyzer, so this is only set on parsed records.
    tls: bool &log &optional;
    # Redis error code (first token of the error reply, e.g. ERR/WRONGTYPE).
    error_code: string &log &optional;
    # Raw AUTH password/value. Set on the AUTH/HELLO row and also attached to
    # the next command row (stock Redis logs HELLO, but some consumers only
    # process later rows). Gated by capture_redis_auth. The analyzer caps event
    # strings at Redis::max_value_size (250 bytes stock), so longer secrets may
    # truncate.
    auth_value: string &log &optional;
};

function get_redis_session(c: connection): NsmbitRedisSession
    {
    if ( ! c?$nsmbit_redis_session )
        c$nsmbit_redis_session = NsmbitRedisSession();
    return c$nsmbit_redis_session;
    }

event Redis::command(c: connection, cmd: Redis::Command) &priority=-5
    {
    if ( ! c?$redis )
        return;

    local session = get_redis_session(c);
    if ( session?$acl_user )
        c$redis$acl_user = session$acl_user;
    if ( session?$client_name )
        c$redis$client_name = session$client_name;
    if ( session?$db_index )
        c$redis$db_index = session$db_index;
    c$redis$tls = c?$ssl;

    # Attach the AUTH password to exactly one following command row.
    if ( session?$pending_auth_value )
        {
        c$redis$auth_value = session$pending_auth_value;
        delete session$pending_auth_value;
        }

    if ( |cmd$raw| == 0 )
        return;

    local verb = to_lower(cmd$raw[0]);

    if ( verb == "auth" )
        {
        if ( |cmd$raw| >= 3 )
            {
            session$acl_user = cmd$raw[1];
            c$redis$acl_user = cmd$raw[1];
            if ( capture_redis_auth )
                {
                c$redis$auth_value = cmd$raw[2];
                session$pending_auth_value = cmd$raw[2];
                }
            }
        else if ( |cmd$raw| == 2 )
            {
            if ( capture_redis_auth )
                {
                c$redis$auth_value = cmd$raw[1];
                session$pending_auth_value = cmd$raw[1];
                }
            }
        }
    else if ( verb == "hello" )
        {
        local i: count = 1;
        local token: string;
        while ( i < |cmd$raw| )
            {
            token = to_lower(cmd$raw[i]);
            if ( token == "auth" && i + 2 < |cmd$raw| )
                {
                session$acl_user = cmd$raw[i + 1];
                c$redis$acl_user = cmd$raw[i + 1];
                if ( capture_redis_auth )
                    {
                    c$redis$auth_value = cmd$raw[i + 2];
                    session$pending_auth_value = cmd$raw[i + 2];
                    }
                i += 3;
                }
            else if ( token == "setname" && i + 1 < |cmd$raw| )
                {
                session$client_name = cmd$raw[i + 1];
                c$redis$client_name = cmd$raw[i + 1];
                i += 2;
                }
            else
                ++i;
            }
        }
    else if ( verb == "client" && |cmd$raw| >= 3 && to_lower(cmd$raw[1]) == "setname" )
        {
        session$client_name = cmd$raw[2];
        c$redis$client_name = cmd$raw[2];
        }
    else if ( verb == "select" && |cmd$raw| >= 2 )
        {
        session$db_index = cmd$raw[1];
        c$redis$db_index = cmd$raw[1];
        }
    }

event Redis::error(c: connection, data: Redis::ReplyData) &priority=5
    {
    if ( ! c?$redis )
        return;

    # Redis error replies carry a leading '-' in the wire format. Strip it if
    # present and take the first token as the error code.
    local value = data$value;
    if ( |value| > 0 && sub_bytes(value, 1, 1) == "-" )
        value = sub_bytes(value, 2, |value| - 1);
    local space = strstr(value, " ");
    if ( space > 1 )
        c$redis$error_code = sub_bytes(value, 1, space - 1);
    else if ( |value| > 0 )
        c$redis$error_code = value;
    }

# --- TLS certificate chains -------------------------------------------------
# Zeek 9.0.1 ssl.log already has validation_status (stock local.zeek loads
# policy/protocols/ssl/validate-certs.zeek) and cert_chain_fps/
# client_cert_chain_fps. It does NOT have cert_chain_fuids/
# client_cert_chain_fuids, so derive them from the existing
# SSL::Info$cert_chain / client_cert_chain (vector of Files::Info) before the
# SSL record is written.
redef record SSL::Info += {
    cert_chain_fuids: vector of string &log &optional;
    client_cert_chain_fuids: vector of string &log &optional;
};

# ssl/files.zeek's ssl_finishing hook runs at priority 20 and fills the fps
# vectors; this hook runs after it and before ssl_established's priority -5
# finish()/Log::write. If the certificate files were not parsed, the vectors
# stay unset (pcap/plugin limitation).
hook SSL::ssl_finishing(c: connection) &priority=15
    {
    if ( c?$ssl && c$ssl?$cert_chain )
        {
        local cert_fuids: vector of string = vector();
        local cert_i: count = 0;
        while ( cert_i < |c$ssl$cert_chain| )
            {
            cert_fuids += c$ssl$cert_chain[cert_i]$fuid;
            ++cert_i;
            }
        if ( |cert_fuids| > 0 )
            c$ssl$cert_chain_fuids = cert_fuids;
        }

    if ( c?$ssl && c$ssl?$client_cert_chain )
        {
        local client_fuids: vector of string = vector();
        local client_i: count = 0;
        while ( client_i < |c$ssl$client_cert_chain| )
            {
            client_fuids += c$ssl$client_cert_chain[client_i]$fuid;
            ++client_i;
            }
        if ( |client_fuids| > 0 )
            c$ssl$client_cert_chain_fuids = client_fuids;
        }
    }

# Known P1 limitations (reported, not faked):
#   * MySQL over TLS: mysql_ssl_request is observed, but the encrypted handshake
#     may not be parsed, so no mysql.log row (and no tls/auth_success) may exist.
#   * MySQL result-set bytes/rows: result_rows/result_bytes come from
#     mysql_result_row; an empty result set leaves them unset.
#   * PostgreSQL query duration is only available for SimpleQuery ->
#     ReadyForQuery; extended-protocol queries have no start event here.
#     Result-set byte size has no stock event; stock rows counts rows.
#   * Redis-over-TLS is generally not parsed by the Redis analyzer; tls is only
#     emitted on parsed Redis rows. Redis::max_value_size (250) may truncate
#     long AUTH values. Pipelined error replies may attach error_code to the
#     record currently being logged.
#   * SSL cert chain fuids require the certificate files to be parsed; empty
#     chains leave the vectors unset.
