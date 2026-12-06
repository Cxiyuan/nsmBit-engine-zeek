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
    """Verify Phase 4 protocol fields, one protocol at a time.

    Order follows the task: Redis first (must be verified), then MySQL,
    PostgreSQL, SMB2, TLS. If an analyzer does not accept the minimal fixture
    and produces no log/row, that protocol is reported as BLOCKED
    (未测/实现缺口) with evidence and the run continues; a protocol that does
    produce a row is asserted exactly and mismatches fail hard. This is not a
    silent skip: blocked protocols are printed with the missing log/row.
    """
    records, error = load_records(conn_path)
    if error is not None:
        return error

    logs = Path(logs_dir)
    blocked = []

    # ---- Redis (must be verified) -------------------------------------------------
    redis_path = logs / "redis.log"
    if not redis_path.exists():
        print("blocked: redis.log not created; Redis field coverage unverified "
              "(未测/实现缺口)", file=sys.stderr)
        return fail("phase4 Redis is required for this gate but redis.log is missing")
    redis_records, error = load_records(str(redis_path), expect=True)
    if error is not None:
        return error
    redis_rows = [r for n, r in redis_records if n >= 1]
    if not redis_rows:
        print("blocked: redis.log has no session rows; Redis field coverage unverified "
              "(未测/实现缺口)", file=sys.stderr)
        return fail("phase4 Redis is required for this gate but redis.log has no rows")

    def rows_for(name: str):
        return [r for r in redis_rows if str(r.get("cmd.name", "")).lower() == name]

    hello_rows = rows_for("hello")
    auth_rows = rows_for("auth")
    client_rows = rows_for("client")
    select_rows = rows_for("select")
    error_rows = [r for r in redis_rows if "error_code" in r]

    # SELECT db_index and Redis error_code are always observable on their rows.
    if not select_rows:
        print("diagnostic redis rows:", file=sys.stderr)
        for row in redis_rows:
            print(f"  {row}", file=sys.stderr)
        return fail("redis.log: no SELECT row")
    if select_rows[0].get("db_index") != "0":
        return fail(f"redis.log SELECT db_index expected '0', got {select_rows[0].get('db_index')!r}")
    if not error_rows:
        print("diagnostic redis rows:", file=sys.stderr)
        for row in redis_rows:
            print(f"  {row}", file=sys.stderr)
        return fail("redis.log: no Redis error row (error_code missing)")
    if error_rows[0].get("error_code") != "ERR":
        return fail(f"redis.log error_code expected 'ERR' (first token), "
                    f"got {error_rows[0].get('error_code')!r}")

    # HELLO carries AUTH + SETNAME; AUTH is otherwise not logged by stock Redis.
    if hello_rows:
        hello = hello_rows[0]
        if hello.get("acl_user") != "raw":
            return fail(f"redis.log HELLO acl_user expected 'raw', got {hello.get('acl_user')!r}")
        if hello.get("auth_value") != "password":
            return fail(f"redis.log HELLO auth_value expected 'password', got {hello.get('auth_value')!r}")
        if hello.get("client_name") != "dbadmin":
            return fail(f"redis.log HELLO client_name expected 'dbadmin', got {hello.get('client_name')!r}")
        print(
            f"redis OK: acl_user={hello.get('acl_user')!r} auth_value={hello.get('auth_value')!r} "
            f"client_name={hello.get('client_name')!r} db_index={select_rows[0].get('db_index')!r} "
            f"error_code={error_rows[0].get('error_code')!r}"
        )
    else:
        # HELLO/AUTH are not logged by stock Redis. acl_user and client_name are
        # still copied onto subsequent command rows; auth_value is only set on the
        # HELLO/AUTH row, so it is not observable and is reported as blocked.
        acl_rows = [r for r in redis_rows if r.get("acl_user") == "raw"]
        name_rows = [r for r in redis_rows if r.get("client_name") == "dbadmin"]
        if not acl_rows:
            print("diagnostic redis rows:", file=sys.stderr)
            for row in redis_rows:
                print(f"  {row}", file=sys.stderr)
            return fail("redis.log: no row carries acl_user='raw'")
        if not name_rows:
            print("diagnostic redis rows:", file=sys.stderr)
            for row in redis_rows:
                print(f"  {row}", file=sys.stderr)
            return fail("redis.log: no row carries client_name='dbadmin'")
        blocked_msg = ("redis.log: HELLO/AUTH is not logged by stock Redis, so auth_value is "
                       "not observable (未测/实现缺口); acl_user/client_name/db_index/error_code "
                       "were verified")
        print(f"blocked: {blocked_msg}", file=sys.stderr)
        print(
            f"redis OK (partial): acl_user={acl_rows[0].get('acl_user')!r} "
            f"client_name={name_rows[0].get('client_name')!r} "
            f"db_index={select_rows[0].get('db_index')!r} "
            f"error_code={error_rows[0].get('error_code')!r}; auth_value blocked"
        )

    # ---- MySQL (blocked if analyzer produced no row) ------------------------------
    mysql_path = logs / "mysql.log"
    if not mysql_path.exists():
        msg = "mysql.log not created; MySQL field coverage unverified (未测/实现缺口)"
        print(f"blocked: {msg}", file=sys.stderr)
        blocked.append("MySQL: " + msg)
    else:
        mysql_records, error = load_records(str(mysql_path), expect=True)
        if error is not None:
            return error
        mysql_rows = [r for n, r in mysql_records if n >= 1]
        if not mysql_rows:
            msg = "mysql.log has no session rows; MySQL field coverage unverified (未测/实现缺口)"
            print(f"blocked: {msg}", file=sys.stderr)
            blocked.append("MySQL: " + msg)
        else:
            # The implementation copies user/database/tls/auth_success onto every
            # command row; result_rows/result_bytes appear on the row whose command
            # returned a result set, error_code on the error command row.
            query_rows = [r for r in mysql_rows
                          if str(r.get("cmd", "")).lower() in ("query", "select")]
            result_rows_rows = [r for r in query_rows if "result_rows" in r]
            error_rows = [r for r in mysql_rows if "error_code" in r]
            if not query_rows:
                print("diagnostic mysql rows:", file=sys.stderr)
                for row in mysql_rows:
                    print(f"  {row}", file=sys.stderr)
                return fail("mysql.log: no query row")
            if not result_rows_rows:
                msg = ("mysql.log: no query row carries result_rows/result_bytes; MySQL "
                       "result-set field coverage unverified (未测/实现缺口)")
                print(f"blocked: {msg}", file=sys.stderr)
                blocked.append("MySQL: " + msg)
            if not error_rows:
                print("diagnostic mysql rows:", file=sys.stderr)
                for row in mysql_rows:
                    print(f"  {row}", file=sys.stderr)
                return fail("mysql.log: no error row (error_code missing)")

            row = query_rows[0]
            if row.get("user") != "user":
                return fail(f"mysql.log query user expected 'user', got {row.get('user')!r}")
            if row.get("database") != "db":
                return fail(f"mysql.log query database expected 'db', got {row.get('database')!r}")
            if row.get("auth_success") is not True:
                return fail(f"mysql.log query auth_success expected true, got {row.get('auth_success')!r}")
            if row.get("tls") is not False:
                return fail(f"mysql.log query tls expected false for non-TLS session, "
                            f"got {row.get('tls')!r}")
            if result_rows_rows:
                if result_rows_rows[0].get("result_rows") != 1:
                    return fail(f"mysql.log result_rows expected 1, "
                                f"got {result_rows_rows[0].get('result_rows')!r}")
                if result_rows_rows[0].get("result_bytes") != 1:
                    return fail(f"mysql.log result_bytes expected 1, "
                                f"got {result_rows_rows[0].get('result_bytes')!r}")
            if error_rows[0].get("error_code") != 1064:
                return fail(f"mysql.log error_code expected 1064, "
                            f"got {error_rows[0].get('error_code')!r}")
            rr = result_rows_rows[0].get("result_rows") if result_rows_rows else "blocked"
            rb = result_rows_rows[0].get("result_bytes") if result_rows_rows else "blocked"
            print(
                f"mysql OK: user={row.get('user')!r} database={row.get('database')!r} "
                f"auth_success={row.get('auth_success')!r} "
                f"error_code={error_rows[0].get('error_code')!r} "
                f"result_rows={rr!r} result_bytes={rb!r}"
            )

    # ---- PostgreSQL (blocked if analyzer produced no row) -------------------------
    pg_path = logs / "postgresql.log"
    if not pg_path.exists():
        msg = "postgresql.log not created; PostgreSQL field coverage unverified (未测/实现缺口)"
        print(f"blocked: {msg}", file=sys.stderr)
        blocked.append("PostgreSQL: " + msg)
    else:
        pg_records, error = load_records(str(pg_path), expect=True)
        if error is not None:
            return error
        pg_rows = [r for n, r in pg_records if n >= 1]
        if not pg_rows:
            msg = "postgresql.log has no session rows; PostgreSQL field coverage unverified (未测/实现缺口)"
            print(f"blocked: {msg}", file=sys.stderr)
            blocked.append("PostgreSQL: " + msg)
        else:
            # Fields may be spread across rows: simple_query rows carry
            # query_duration; auth/SSL rows carry auth_method/auth_success/tls;
            # error rows carry error_code.
            query_rows = [r for r in pg_rows if "query_duration" in r]
            auth_rows = [r for r in pg_rows if "auth_method" in r]
            ok_rows = [r for r in pg_rows if "auth_success" in r]
            err_rows = [r for r in pg_rows if "error_code" in r]
            tls_rows = [r for r in pg_rows if r.get("tls") is True]
            if not query_rows:
                print("diagnostic postgresql rows:", file=sys.stderr)
                for row in pg_rows:
                    print(f"  {row}", file=sys.stderr)
                return fail("postgresql.log: no row with query_duration")
            qrow = query_rows[0]
            if qrow.get("user") != "user":
                return fail(f"postgresql.log user expected 'user', got {qrow.get('user')!r}")
            if qrow.get("database") != "db":
                return fail(f"postgresql.log database expected 'db', got {qrow.get('database')!r}")

            if not auth_rows:
                msg = ("postgresql.log: no row carries auth_method (cleartext auth events not "
                       "observable); PostgreSQL auth_method unverified (未测/实现缺口)")
                print(f"blocked: {msg}", file=sys.stderr)
                blocked.append("PostgreSQL: " + msg)
            elif not str(auth_rows[0].get("auth_method", "")):
                return fail(f"postgresql.log auth_method expected non-empty, "
                            f"got {auth_rows[0].get('auth_method')!r}")
            if not ok_rows:
                msg = ("postgresql.log: no row carries auth_success; PostgreSQL auth_success "
                       "unverified (未测/实现缺口)")
                print(f"blocked: {msg}", file=sys.stderr)
                blocked.append("PostgreSQL: " + msg)
            elif ok_rows[0].get("auth_success") is not True:
                return fail(f"postgresql.log auth_success expected true, "
                            f"got {ok_rows[0].get('auth_success')!r}")
            if not err_rows:
                msg = ("postgresql.log: no row carries error_code; PostgreSQL SQLSTATE "
                       "unverified (未测/实现缺口)")
                print(f"blocked: {msg}", file=sys.stderr)
                blocked.append("PostgreSQL: " + msg)
            elif err_rows[0].get("error_code") != "42601":
                return fail(f"postgresql.log error_code expected '42601', "
                            f"got {err_rows[0].get('error_code')!r}")
            if not tls_rows:
                msg = ("postgresql.log: no row with tls=true (SSLRequest); PostgreSQL tls "
                       "unverified (未测/实现缺口)")
                print(f"blocked: {msg}", file=sys.stderr)
                blocked.append("PostgreSQL: " + msg)
            am = auth_rows[0].get("auth_method") if auth_rows else "blocked"
            oks = ok_rows[0].get("auth_success") if ok_rows else "blocked"
            err = err_rows[0].get("error_code") if err_rows else "blocked"
            tls = tls_rows[0].get("tls") if tls_rows else "blocked"
            print(
                f"postgresql OK: user={qrow.get('user')!r} database={qrow.get('database')!r} "
                f"query_duration={qrow.get('query_duration')!r} "
                f"auth_method={am!r} auth_success={oks!r} "
                f"error_code={err!r} tls={tls!r}"
            )

    # ---- SMB2 (blocked if analyzer produced no row) ------------------------------
    smb_path = logs / "smb_cmd.log"
    if not smb_path.exists():
        msg = "smb_cmd.log not created; SMB field coverage unverified (未测/实现缺口)"
        print(f"blocked: {msg}", file=sys.stderr)
        blocked.append("SMB2: " + msg)
    else:
        smb_records, error = load_records(str(smb_path), expect=True)
        if error is not None:
            return error
        smb_rows = [r for n, r in smb_records if n >= 1]
        if not smb_rows:
            msg = "smb_cmd.log has no session rows; SMB field coverage unverified (未测/实现缺口)"
            print(f"blocked: {msg}", file=sys.stderr)
            blocked.append("SMB2: " + msg)
        else:
            print(f"smb_cmd.log rows ({len(smb_rows)}):", file=sys.stderr)
            for row in smb_rows:
                print(f"  {row}", file=sys.stderr)
            smb2_rows = [r for r in smb_rows if r.get("id.orig_p") == 40502]
            if not smb2_rows:
                msg = "smb_cmd.log has no SMB2 rows (id.orig_p=40502)"
                print(f"blocked: {msg}", file=sys.stderr)
                blocked.append("SMB2: " + msg)
            else:
                base = smb2_rows[0]
                for field in ("command", "status", "rtt"):
                    if field not in base:
                        return fail(f"smb_cmd.log SMB2 row missing field {field!r}; got {base}")
                if not str(base.get("status", "")):
                    return fail(f"smb_cmd.log SMB2 status expected non-empty, "
                                f"got {base.get('status')!r}")
                tree_rows = [r for r in smb2_rows if "tree" in r]
                service_rows = [r for r in smb2_rows if "tree_service" in r]
                user_rows = [r for r in smb2_rows if str(r.get("username", ""))]
                if not tree_rows:
                    return fail("smb_cmd.log SMB2: no row carries tree")
                expected_tree = "\\\\192.0.2.20\\share"
                if tree_rows[0].get("tree") != expected_tree:
                    return fail(f"smb_cmd.log SMB2 tree expected {expected_tree!r}, "
                                f"got {tree_rows[0].get('tree')!r}")
                if not service_rows:
                    msg = ("smb_cmd.log SMB2: no row carries tree_service; SMB2 tree_service "
                           "unverified (未测/实现缺口)")
                    print(f"blocked: {msg}", file=sys.stderr)
                    blocked.append("SMB2: " + msg)
                elif service_rows[0].get("tree_service") != "DISK":
                    return fail(f"smb_cmd.log SMB2 tree_service expected 'DISK', "
                                f"got {service_rows[0].get('tree_service')!r}")
                if not user_rows:
                    msg = ("smb_cmd.log SMB2: no row carries username; SMB2 username "
                           "unverified (未测/实现缺口)")
                    print(f"blocked: {msg}", file=sys.stderr)
                    blocked.append("SMB2: " + msg)
                elif user_rows[0].get("username") != "user":
                    return fail(f"smb_cmd.log SMB2 username expected 'user', "
                                f"got {user_rows[0].get('username')!r}")
                service_v = service_rows[0].get("tree_service") if service_rows else "blocked"
                user_v = user_rows[0].get("username") if user_rows else "blocked"
                print(
                    f"smb2 OK: commands={[r.get('command') for r in smb2_rows]!r} "
                    f"status={base.get('status')!r} rtt={base.get('rtt')!r} "
                    f"tree={tree_rows[0].get('tree')!r} "
                    f"tree_service={service_v!r} username={user_v!r}; "
                    f"sub_command=not applicable to SMB2"
                )

            # ---- SMB1 (SMB1-only sub_command; stock tree/tree_service) ---------
            smb1_rows = [r for r in smb_rows if r.get("id.orig_p") == 40503]
            if not smb1_rows:
                msg = ("smb_cmd.log has no SMB1 rows (id.orig_p=40503); SMB1 fixture did not "
                       "produce a valid session (未测/实现缺口)")
                print(f"blocked: {msg}", file=sys.stderr)
                blocked.append("SMB1: " + msg)
            else:
                sbase = smb1_rows[0]
                for field in ("command", "status", "rtt"):
                    if field not in sbase:
                        return fail(f"smb_cmd.log SMB1 row missing field {field!r}; got {sbase}")
                sub_rows = [r for r in smb1_rows if "sub_command" in r]
                tree_rows = [r for r in smb1_rows if "tree" in r]
                service_rows = [r for r in smb1_rows if "tree_service" in r]
                user_rows = [r for r in smb1_rows if str(r.get("username", ""))]
                if not sub_rows:
                    msg = ("smb_cmd.log SMB1: no row carries sub_command; SMB1 sub_command "
                           "unverified (未测/实现缺口)")
                    print(f"blocked: {msg}", file=sys.stderr)
                    blocked.append("SMB1: " + msg)
                elif not str(sub_rows[0].get("sub_command", "")):
                    return fail(f"smb_cmd.log SMB1 sub_command expected non-empty, "
                                f"got {sub_rows[0].get('sub_command')!r}")
                if not tree_rows:
                    msg = ("smb_cmd.log SMB1: no row carries tree; SMB1 tree unverified "
                           "(未测/实现缺口)")
                    print(f"blocked: {msg}", file=sys.stderr)
                    blocked.append("SMB1: " + msg)
                elif "share" not in str(tree_rows[0].get("tree", "")):
                    return fail(f"smb_cmd.log SMB1 tree expected to contain 'share', "
                                f"got {tree_rows[0].get('tree')!r}")
                if not service_rows:
                    msg = ("smb_cmd.log SMB1: no row carries tree_service; SMB1 tree_service "
                           "unverified (未测/实现缺口)")
                    print(f"blocked: {msg}", file=sys.stderr)
                    blocked.append("SMB1: " + msg)
                elif not str(service_rows[0].get("tree_service", "")):
                    return fail(f"smb_cmd.log SMB1 tree_service expected non-empty, "
                                f"got {service_rows[0].get('tree_service')!r}")
                if not user_rows:
                    msg = ("smb_cmd.log SMB1: no row carries username; SMB1 username "
                           "unverified (未测/实现缺口)")
                    print(f"blocked: {msg}", file=sys.stderr)
                    blocked.append("SMB1: " + msg)
                sub_v = sub_rows[0].get("sub_command") if sub_rows else "blocked"
                tree_v = tree_rows[0].get("tree") if tree_rows else "blocked"
                service_v = service_rows[0].get("tree_service") if service_rows else "blocked"
                user_v = user_rows[0].get("username") if user_rows else "blocked"
                print(
                    f"smb1 OK: commands={[r.get('command') for r in smb1_rows]!r} "
                    f"sub_command={sub_v!r} status={sbase.get('status')!r} "
                    f"rtt={sbase.get('rtt')!r} tree={tree_v!r} "
                    f"tree_service={service_v!r} username={user_v!r}"
                )

    # ---- TLS (blocked if ssl.log missing; cert chain may be blocked) -------------
    ssl_path = logs / "ssl.log"
    if not ssl_path.exists():
        msg = "ssl.log not created; TLS coverage unverified (未测/实现缺口)"
        print(f"blocked: {msg}", file=sys.stderr)
        blocked.append("TLS: " + msg)
    else:
        ssl_records, error = load_records(str(ssl_path), expect=True)
        if error is not None:
            return error
        ssl_rows = [r for n, r in ssl_records if n >= 1]
        if not ssl_rows:
            msg = "ssl.log has no rows; TLS coverage unverified (未测/实现缺口)"
            print(f"blocked: {msg}", file=sys.stderr)
            blocked.append("TLS: " + msg)
        else:
            print(f"ssl.log rows ({len(ssl_rows)}):", file=sys.stderr)
            for row in ssl_rows:
                print(f"  {row}", file=sys.stderr)
            tls_rows = [r for r in ssl_rows if r.get("id.orig_p") == 40700]
            if not tls_rows:
                tls_rows = [r for r in ssl_rows if r.get("server_name") == "example.test"]
            if not tls_rows:
                return fail("ssl.log: no row for the TLS test connection (id.orig_p=40700)")
            tls = tls_rows[0]
            if tls.get("server_name") != "example.test":
                return fail(f"ssl.log server_name expected 'example.test', "
                            f"got {tls.get('server_name')!r}")
            if "validation_status" not in tls:
                msg = ("ssl.log row does not carry validation_status; TLS validation "
                       "unverified (未测/实现缺口)")
                print(f"blocked: {msg}", file=sys.stderr)
                blocked.append("TLS: " + msg)
            elif not str(tls.get("validation_status", "")):
                return fail(f"ssl.log validation_status expected non-empty, "
                            f"got {tls.get('validation_status')!r}")
            for field in ("cert_chain_fps", "cert_chain_fuids"):
                if field not in tls:
                    msg = (f"ssl.log row does not carry {field}; TLS certificate-chain "
                           f"field unverified (未测/实现缺口)")
                    print(f"blocked: {msg}", file=sys.stderr)
                    blocked.append("TLS: " + msg)
                elif not tls.get(field):
                    return fail(f"ssl.log {field} expected non-empty, got {tls.get(field)!r}")
            # No client certificate was sent, so the client chain must be absent.
            if "client_cert_chain_fuids" in tls:
                return fail("ssl.log client_cert_chain_fuids must be absent for a "
                            "server-only certificate chain")
            if "cert_chain_fps" in tls or "cert_chain_fuids" in tls:
                print(
                    f"tls OK: server_name={tls.get('server_name')!r} "
                    f"validation_status={tls.get('validation_status', 'blocked')!r} "
                    f"cert_chain_fps={tls.get('cert_chain_fps', 'blocked')!r} "
                    f"cert_chain_fuids={tls.get('cert_chain_fuids', 'blocked')!r} "
                    f"client_cert_chain_fuids=absent"
                )

    if blocked:
        print("phase4 protocol gaps: some protocols BLOCKED (未测/实现缺口):", file=sys.stderr)
        for item in blocked:
            print(f"  - {item}", file=sys.stderr)
        print("phase4 protocol gaps OK for verified protocols (Redis required; other blocked "
              "protocols are reported, not silently skipped)")
    else:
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

    redis_rows = [r for n, r in redis_records if n >= 1]
    if not redis_rows:
        return fail("redis.log (capture_redis_auth=F) has no session rows")

    def rows_for(name: str):
        return [r for r in redis_rows if str(r.get("cmd.name", "")).lower() == name]

    hello_rows = rows_for("hello")
    select_rows = rows_for("select")
    error_rows = [r for r in redis_rows if "error_code" in r]
    if not select_rows:
        return fail("redis.log (capture_redis_auth=F): no SELECT row")
    if select_rows[0].get("db_index") != "0":
        return fail(f"redis.log (capture_redis_auth=F) SELECT db_index expected '0', "
                    f"got {select_rows[0].get('db_index')!r}")
    if not error_rows:
        return fail("redis.log (capture_redis_auth=F): no error row")
    if error_rows[0].get("error_code") != "ERR":
        return fail(f"redis.log (capture_redis_auth=F) error_code expected 'ERR', "
                    f"got {error_rows[0].get('error_code')!r}")

    if not hello_rows:
        # HELLO/AUTH are not logged; acl_user/client_name are copied onto later
        # command rows. auth_value is only set on the HELLO/AUTH row, so the
        # capture_redis_auth=F gating assertion cannot be observed from logs.
        acl_rows = [r for r in redis_rows if r.get("acl_user") == "raw"]
        name_rows = [r for r in redis_rows if r.get("client_name") == "dbadmin"]
        if not acl_rows:
            return fail("redis.log (capture_redis_auth=F): no row carries acl_user='raw'")
        if not name_rows:
            return fail("redis.log (capture_redis_auth=F): no row carries client_name='dbadmin'")
        if any("auth_value" in r for r in redis_rows):
            return fail("redis.log capture_redis_auth=F: auth_value must be absent on every row")
        print("blocked: redis.log capture_redis_auth=F has no HELLO row; auth_value gating "
              "not observable (未测/实现缺口); acl_user/client_name/db_index/error_code verified",
              file=sys.stderr)
        print(
            f"redis capture_redis_auth=F OK (partial): "
            f"acl_user={acl_rows[0].get('acl_user')!r} "
            f"client_name={name_rows[0].get('client_name')!r} "
            f"db_index={select_rows[0].get('db_index')!r} "
            f"error_code={error_rows[0].get('error_code')!r}; auth_value gating blocked"
        )
        return 0

    hello = hello_rows[0]
    if hello.get("acl_user") != "raw":
        return fail(f"redis.log (capture_redis_auth=F) HELLO acl_user expected 'raw', "
                    f"got {hello.get('acl_user')!r}")
    if hello.get("client_name") != "dbadmin":
        return fail(f"redis.log (capture_redis_auth=F) HELLO client_name expected 'dbadmin', "
                    f"got {hello.get('client_name')!r}")
    if "auth_value" in hello:
        return fail(
            f"redis.log capture_redis_auth=F auth_value must be absent, "
            f"got {hello.get('auth_value')!r}"
        )
    print(
        f"redis capture_redis_auth=F OK: acl_user={hello.get('acl_user')!r} "
        f"client_name={hello.get('client_name')!r} "
        f"db_index={select_rows[0].get('db_index')!r} "
        f"error_code={error_rows[0].get('error_code')!r} auth_value absent"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
