# Test fixture: disable the Redis raw AUTH password field capture.
#
# capture_redis_auth gates only the Redis AUTH/HELLO auth_value field.
# Turning it off keeps the Redis session and acl_user/client_name/db_index intact
# but must leave auth_value absent, which the Phase 4 checker asserts.
const capture_redis_auth: bool = F &redef;
