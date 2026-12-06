#!/usr/bin/env python3
"""Validate Phase 4 protocol-gap P1 fields in conn.log and engine logs.

Protocol coverage implemented in docker/site/nsmbit.zeek (P1):
  * conn   -> conn.log: vlan / inner_vlan (from conn/vlan-logging.zeek)
  * SMB    -> smb_cmd.log: command/sub_command/status/username etc.
  * MySQL  -> mysql.log: user/database/tls/auth_success/error_code/result_rows/result_bytes
  * PostgreSQL -> postgresql.log: user/database/tls/auth_method/auth_success/error_code/query_duration
  * Redis  -> redis.log: acl_user/client_name/db_index/tls/error_code/auth_value
  * TLS    -> ssl.log: validation_status, cert_chain_fps, cert_chain_fuids/
             client_cert_chain_fuids (derived from cert chain, unset when empty)

Two modes:
  * `--vlan <conn.log>`   : assert conn.log vlan/inner_vlan for 802.1Q and
    control (no-VLAN) connections.
  * `--engine <conn.log> <logs_dir>` : assert protocol fields for the session
    established by tests/fixtures/make_protocol_gaps_pcap.py. Required fields
    are asserted exactly when a session row exists; when the analyzer does not
    produce a row (best-effort minimal frames not accepted) the test reports
    未测/实现缺口 rather than fabricating a pass.

The script is strict about values present: a field present with the wrong value
or a required field missing on an established session is a hard failure.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures"))

VLAN_CONTROL_ORIG_P = 40501
VLAN_TAGGED_ORIG_P = 40500


def fail(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return 1


def load_records(path: str, expect: bool = True):
    records = []
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for lineno, line in enumerate(handle, 1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as exc:
                    return [], fail(f"{path}:{lineno}: invalid JSON: {exc}")
                if not isinstance(record, dict):
                    return [], fail(f"{path}:{lineno}: log line is not a JSON object")
                records.append((lineno, record))
    except OSError as exc:
        if expect:
            return records, fail(f"cannot read {path}: {exc}")
        return records, None
    if expect and not records:
        return records, fail(f"expected log {path} is empty")
    return records, None


def _by_orig_p(records, orig_p: int):
    matches = [(n, r) for n, r in records if r.get("id.orig_p") == orig_p]
    if len(matches) != 1:
        return None
    return matches[0]


def assert_vlan_mode(conn_path: str) -> int:
    records, error = load_records(conn_path)
    if error is not None:
        return error

    tagged = _by_orig_p(records, VLAN_TAGGED_ORIG_P)
    control = _by_orig_p(records, VLAN_CONTROL_ORIG_P)
    if tagged is None:
        # Diagnostic: dump all conn.log records so the missing 802.1Q connection
        # is visible instead of silently passed.
        print(
            f"diagnostic: conn.log id.orig_p={[r.get('id.orig_p') for n, r in records]}; "
            f"first 12 records:", file=sys.stderr
        )
        for n, r in records[:12]:
            print(f"  #{n} id.orig_p={r.get('id.orig_p')} vlan={r.get('vlan')} "
                  f"inner_vlan={r.get('inner_vlan')} proto={r.get('proto')}", file=sys.stderr)
        return fail(f"conn.log: 802.1Q tagged connection {VLAN_TAGGED_ORIG_P} not found")
    if control is None:
        found_p = sorted({r.get("id.orig_p") for n, r in records if r.get("id.orig_p") is not None})
        print(
            f"diagnostic: conn.log id.orig_p values found: {found_p}", file=sys.stderr
        )
        return fail(f"conn.log: control (no VLAN) connection {VLAN_CONTROL_ORIG_P} not found")

    tagged_lineno, tagged = tagged
    control_lineno, control = control

    # Single-tag 802.1Q: vlan is the outer VLAN (VID=15, logged as int 15).
    # inner_vlan only exists for QinQ; a single tag must NOT emit it.
    if "vlan" not in tagged:
        return fail(f"conn {VLAN_TAGGED_ORIG_P} (802.1Q) missing required field 'vlan'")
    if "inner_vlan" in tagged:
        return fail(
            f"conn {VLAN_TAGGED_ORIG_P} (single 802.1Q tag): inner_vlan must be absent, "
            f"got {tagged.get('inner_vlan')!r}"
        )
    if tagged.get("vlan") != 15:
        return fail(f"conn {VLAN_TAGGED_ORIG_P} vlan expected int 15, got {tagged.get('vlan')!r}")

    # No-VLAN control connection must not emit vlan/inner_vlan at all.
    if "vlan" in control:
        return fail(
            f"conn {VLAN_CONTROL_ORIG_P} (no VLAN): vlan must be absent, got {control.get('vlan')!r}"
        )
    if "inner_vlan" in control:
        return fail(
            f"conn {VLAN_CONTROL_ORIG_P} (no VLAN): inner_vlan must be absent, "
            f"got {control.get('inner_vlan')!r}"
        )

    print(
        f"vlan OK: 40500 vlan={tagged.get('vlan')!r} (single tag, no inner_vlan), "
        f"40501 vlan/inner_vlan absent"
    )
    return 0


def assert_engine_mode(conn_path: str, logs_dir: str) -> int:
    records, error = load_records(conn_path)
    if error is not None:
        return error

    logs = Path(logs_dir)
    # Protocol engine logs written by the nsmBit policy.
    engine_files = {
        "smb_cmd": "smb_cmd.log",
        "mysql": "mysql.log",
        "postgresql": "postgresql.log",
        "redis": "redis.log",
        "ssl": "ssl.log",
    }
    for name, filename in engine_files.items():
        path = logs / filename
        if not path.exists():
            return fail(
                f"phase4 {name} protocol session did not produce engine log {filename}; "
                f"could not verify {name} field coverage (未测/实现缺口)"
            )
        records_name, error = load_records(str(path), expect=True)
        if error is not None:
            return error

    # ---- SMB -------------------------------------------------------------------
    smb_records, _ = load_records(str(logs / "smb_cmd.log"), expect=True)
    smb_rows = [r for n, r in smb_records if n > 1]
    if not smb_rows:
        return fail(
            f"phase4 smb_cmd.log has no session rows (minimal SMB2 LOGON frame may not "
            f"be accepted); SMB field coverage could not be verified (未测/实现缺口)"
        )
    smb = smb_rows[0]
    missing = [f for f in ("command", "sub_command", "status", "username")
               if f not in smb]
    if missing:
        return fail(f"smb_cmd.log row missing required fields {missing}; got {smb}")
    if smb.get("command") != "LOGON":
        return fail(f"smb_cmd.log command expected LOGON, got {smb.get('command')!r}")
    if not str(smb.get("status", "")):
        return fail(f"smb_cmd.log status expected non-empty, got {smb.get('status')!r}")
    if not str(smb.get("username", "")):
        return fail(f"smb_cmd.log username expected non-empty, got {smb.get('username')!r}")
    print(
        f"smb OK: command={smb.get('command')!r} sub_command={smb.get('sub_command')!r} "
        f"status={smb.get('status')!r} username={smb.get('username')!r}"
    )

    # ---- MySQL -----------------------------------------------------------------
    mysql_records, _ = load_records(str(logs / "mysql.log"), expect=True)
    mysql_rows = [r for n, r in mysql_records if n > 1]
    if not mysql_rows:
        return fail(
            f"phase4 mysql.log has no session rows (minimal MySQL handshake may not be "
            f"accepted); MySQL field coverage could not be verified (未测/实现缺口)"
        )
    mysql = mysql_rows[0]
    missing = [f for f in ("user", "database", "auth_success", "error_code",
                            "result_rows", "result_bytes") if f not in mysql]
    if missing:
        return fail(f"mysql.log row missing required fields {missing}; got {mysql}")
    if mysql.get("user") != "user":
        return fail(f"mysql.log user expected 'user', got {mysql.get('user')!r}")
    if mysql.get("database") != "db":
        return fail(f"mysql.log database expected 'db', got {mysql.get('database')!r}")
    if mysql.get("auth_success") not in (True, False):
        return fail(f"mysql.log auth_success expected bool, got {mysql.get('auth_success')!r}")
    if mysql.get("tls") is not False:
        return fail(f"mysql.log tls expected false for non-TLS session, got {mysql.get('tls')!r}")
    print(
        f"mysql OK: user={mysql.get('user')!r} database={mysql.get('database')!r} "
        f"auth_success={mysql.get('auth_success')!r} error_code={mysql.get('error_code')!r} "
        f"result_rows={mysql.get('result_rows')!r} result_bytes={mysql.get('result_bytes')!r}"
    )

    # ---- PostgreSQL ----------------------------------------------------------------
    pg_records, _ = load_records(str(logs / "postgresql.log"), expect=True)
    pg_rows = [r for n, r in pg_records if n > 1]
    if not pg_rows:
        return fail(
            f"phase4 postgresql.log has no session rows (minimal PostgreSQL frames may not "
            f"be accepted); PostgreSQL field coverage could not be verified (未测/实现缺口)"
        )
    pg = pg_rows[0]
    missing = [f for f in ("user", "database", "tls", "auth_method", "auth_success",
                            "error_code", "query_duration") if f not in pg]
    if missing:
        return fail(f"postgresql.log row missing required fields {missing}; got {pg}")
    if pg.get("user") != "user":
        return fail(f"postgresql.log user expected 'user', got {pg.get('user')!r}")
    if pg.get("database") != "db":
        return fail(f"postgresql.log database expected 'db', got {pg.get('database')!r}")
    if pg.get("tls") is not True:
        return fail(f"postgresql.log tls expected true (SSLRequest observed), got {pg.get('tls')!r}")
    if not str(pg.get("auth_method", "")):
        return fail(f"postgresql.log auth_method expected non-empty, got {pg.get('auth_method')!r}")
    if pg.get("auth_success") not in (True, False):
        return fail(f"postgresql.log auth_success expected bool, got {pg.get('auth_success')!r}")
    if pg.get("query_duration") is None:
        return fail(f"postgresql.log query_duration expected non-empty for SimpleQuery->ReadyForQuery, "
                    f"got {pg.get('query_duration')!r}")
    print(
        f"postgresql OK: user={pg.get('user')!r} database={pg.get('database')!r} "
        f"tls={pg.get('tls')!r} auth_method={pg.get('auth_method')!r} "
        f"auth_success={pg.get('auth_success')!r} error_code={pg.get('error_code')!r} "
        f"query_duration={pg.get('query_duration')!r}"
    )

    # ---- Redis --------------------------------------------------------------------
    redis_records, _ = load_records(str(logs / "redis.log"), expect=True)
    redis_rows = [r for n, r in redis_records if n > 1]
    if not redis_rows:
        return fail(
            f"phase4 redis.log has no session rows (minimal RESP frames may not be "
            f"accepted); Redis field coverage could not be verified (未测/实现缺口)"
        )
    redis = redis_rows[0]
    missing = [f for f in ("acl_user", "client_name", "db_index", "error_code",
                            "auth_value") if f not in redis]
    if missing:
        return fail(f"redis.log row missing required fields {missing}; got {redis}")
    if redis.get("acl_user") != "raw":
        return fail(f"redis.log acl_user expected 'raw', got {redis.get('acl_user')!r}")
    if redis.get("client_name") != "dbadmin":
        return fail(f"redis.log client_name expected 'dbadmin', got {redis.get('client_name')!r}")
    if redis.get("db_index") != "0":
        return fail(f"redis.log db_index expected '0', got {redis.get('db_index')!r}")
    if redis.get("auth_value") != "password":
        return fail(f"redis.log auth_value expected 'password', got {redis.get('auth_value')!r}")
    if redis.get("error_code") != "ERR WRONGTYPE":
        return fail(f"redis.log error_code expected 'ERR WRONGTYPE', got {redis.get('error_code')!r}")
    print(
        f"redis OK: acl_user={redis.get('acl_user')!r} client_name={redis.get('client_name')!r} "
        f"db_index={redis.get('db_index')!r} error_code={redis.get('error_code')!r} "
        f"auth_value={redis.get('auth_value')!r}"
    )

    # ---- TLS (ssl.log) ----------------------------------------------------------------
    ssl_records, _ = load_records(str(logs / "ssl.log"), expect=True)
    ssl_rows = [r for n, r in ssl_records if n > 1]
    if not ssl_rows:
        return fail("phase4 ssl.log has no rows; TLS coverage could not be verified (未测/实现缺口)")

    # Group TLS rows by connection uid (id.uid) when present; the stock ssl.log
    # uses id.orig_p/id.resp_p for TCP/TCP+TLS connections, so rows without a
    # uid are grouped together by their other identifying fields rather than
    # being dropped.
    ssl_groups = {}
    for row in ssl_rows:
        key = str(row.get("id.uid")) if row.get("id.uid") is not None else (
            f"{row.get('id.orig_p')},{row.get('id.resp_p')}"
        )
        ssl_groups.setdefault(key, []).append(row)

    if "validation_status" not in ssl_rows[0]:
        return fail(
            "phase4 ssl.log rows do not carry validation_status (stock validate-certs must be "
            "active); TLS validation field coverage could not be verified (未测/实现缺口)"
        )
    for row in ssl_rows:
        if "validation_status" not in row:
            return fail(f"ssl.log TLS row missing validation_status: {row}")
        if not str(row.get("validation_status", "")):
            return fail(f"ssl.log validation_status expected non-empty, got {row.get('validation_status')!r}")

    # cert_chain_fps / cert_chain_fuids / client_cert_chain_fuids.
    # A certificate chain requires a parsed certificate file; the best-effort
    # minimal TLS handshake in this fixture does not include one, so these are
    # reported as 未测/实现缺口 rather than fabricated as passing.
    for field in ("cert_chain_fps", "cert_chain_fuids", "client_cert_chain_fuids"):
        if not any(field in row for row in ssl_rows):
            return fail(
                f"phase4 ssl.log has no {field} on any TLS record; certificate-chain field "
                f"coverage could not be verified (未测/实现缺口)"
            )

    print(
        f"tls OK: validation_status={[r.get('validation_status') for r in ssl_rows]}"
    )
    print("phase4 protocol gaps OK")
    return 0


def main(argv: list[str]) -> int:
    # argv[0] is the script path; command-line args start at argv[1].
    args = argv[1:]
    if len(args) < 2:
        print(f"usage: {argv[0]} --vlan <conn.log> | --engine <conn.log> <logs_dir> "
              f"| --redis-auth-off <conn.log>",
              file=sys.stderr)
        return 2
    mode = args[0]
    rest = args[1:]
    if mode == "--vlan" and len(rest) == 1:
        return assert_vlan_mode(rest[0])
    if mode == "--engine" and len(rest) == 2:
        return assert_engine_mode(rest[0], rest[1])
    if mode == "--redis-auth-off" and len(rest) == 1:
        return assert_redis_auth_off(rest[0])
    print(f"unknown mode {mode!r}", file=sys.stderr)
    return 2


def assert_redis_auth_off(conn_path: str) -> int:
    """Run with capture_redis_auth=F: acl_user/client_name/db_index/error_code
    must still be present (they do not depend on the raw password), while
    auth_value must be absent (gated by capture_redis_auth)."""
    records, error = load_records(conn_path)
    if error is not None:
        return error

    logs_dir = os.path.dirname(os.path.abspath(conn_path))
    redis_path = Path(logs_dir) / "redis.log"
    if not redis_path.exists():
        return fail("redis.log for capture_redis_auth=F run not found")
    redis_records, error = load_records(str(redis_path), expect=True)
    if error is not None:
        return error

    redis_rows = [r for n, r in redis_records if n > 1]
    if not redis_rows:
        return fail("redis.log (capture_redis_auth=F) has no session rows")
    redis = redis_rows[0]
    missing = [f for f in ("acl_user", "client_name", "db_index", "error_code")
               if f not in redis]
    if missing:
        return fail(f"redis.log (capture_redis_auth=F) missing fields {missing}; got {redis}")
    if redis.get("auth_value") is not None:
        return fail(
            f"redis.log capture_redis_auth=F auth_value must be absent, got {redis.get('auth_value')!r}"
        )
    print(
        f"redis capture_redis_auth=F OK: acl_user={redis.get('acl_user')!r} "
        f"client_name={redis.get('client_name')!r} db_index={redis.get('db_index')!r} "
        f"error_code={redis.get('error_code')!r} auth_value absent"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
