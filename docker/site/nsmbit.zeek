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
        # Response direction: only the response Content-Type is captured.
        if ( name != "CONTENT-TYPE" )
            return;

        if ( c$http?$resp_content_type )
            c$http$resp_content_type = fmt("%s, %s", c$http$resp_content_type, value);
        else
            c$http$resp_content_type = value;
        return;
        }

    if ( name == "X-FORWARDED-FOR" )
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

event http_reply(c: connection, version: string, code: count, reason: string) &priority=0
    {
    if ( ! c?$http || ! c$http?$ts )
        return;

    # c$http$ts is the start of the matching request, so each transaction on a
    # keep-alive connection gets its own latency.
    c$http$resp_latency = network_time() - c$http$ts;
    }
