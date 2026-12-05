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

# Expose the raw client X-Forwarded-For request header as a dedicated
# http.log field. The value is attacker-controllable and must be treated as
# untrusted; multiple XFF headers are joined with ", " in arrival order.
redef record HTTP::Info += {
    xff: string &log &optional;
};

event http_header(c: connection, is_orig: bool, name: string, value: string) &priority=0
    {
    if ( ! is_orig || ! c?$http )
        return;

    # Zeek's HTTP analyzer normalizes header names to upper case.
    if ( name != "X-FORWARDED-FOR" )
        return;

    if ( c$http?$xff )
        c$http$xff = fmt("%s, %s", c$http$xff, value);
    else
        c$http$xff = value;
    }
