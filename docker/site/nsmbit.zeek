# nsmBit engine-zeek site policy.
#
# Load the stock Zeek 9.0.1 site policy first (capture-loss, stats,
# known-hosts/services, protocol detections, etc.), then enable JSON logs
# for downstream collectors. Do not copy the stock local.zeek here: it is
# installed by the base image and must keep receiving upstream updates.

@load local
@load policy/tuning/json-logs.zeek
