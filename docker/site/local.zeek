# nsmBit engine-zeek site policy.
#
# Loaded by default by the engine-zeek entrypoint: ZEEK_SCRIPT defaults to
# "local", which resolves to this site script.
#
# Emit logs as JSON so downstream collectors can consume them without a
# Zeek-specific parser. Heavier file extraction and hashing frameworks are
# intentionally not loaded here.

@load policy/tuning/json-logs.zeek
