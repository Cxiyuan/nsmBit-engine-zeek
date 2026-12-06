#!/usr/bin/env python3
"""Validate Phase 4 protocol-gap P1 fields in conn.log and engine logs.

Protocol coverage (P1):
  * conn   -> conn.log: vlan / inner_vlan (from conn/vlan-logging.zeek)
  * SMB    -> smb_cmd.log: command/sub_command/status/rtt/version/tree/
             tree_service/username, verified from the upstream Zeek v9.0.1
             btest traces committed in tests/fixtures/.
  * MySQL  -> mysql.log: user/database/tls/auth_success/error_code/result_rows/result_bytes
  * PostgreSQL -> postgresql.log: user/database/tls/auth_method/auth_success/error_code/query_duration
  * Redis  -> redis.log: acl_user/client_name/db_index/tls/error_code/auth_value
  * TLS    -> ssl.log: validation_status, cert_chain_fps, cert_chain_fuids/
             client_cert_chain_fuids (unset when empty)

Modes:
  * `--vlan <conn.log>`   : assert conn.log vlan/inner_vlan for 802.1Q and
    control (no-VLAN) connections.
  * `--engine <conn.log> <logs_dir>` : assert MySQL/PostgreSQL/Redis/TLS fields
    for the sessions established by
    tests/fixtures/make_protocol_gaps_pcap.py.
  * `--smb1 <logs_dir>` / `--smb2 <logs_dir>` : assert SMB1/SMB2 fields from
    the smb_cmd.log produced by the upstream Zeek btest traces
    (raw_ntlm_in_smb.pcap / smb2_100_small_files.pcap).
  * `--redis-auth-off <conn.log>` : assert capture_redis_auth=F.

Every required field is a hard failure. A missing log, missing row, missing
required field, or wrong value exits non-zero with row diagnostics. There is no
blocked-success path: a green CI run means the fields really exist in the logs.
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



def _print_rows(label: str, rows) -> None:
    print(f"diagnostic {label} rows ({len(rows)}):", file=sys.stderr)
    for idx, row in enumerate(rows):
        print(f"  row {idx}: {row}", file=sys.stderr)


def assert_engine_mode(conn_path: str, logs_dir: str) -> int:
    """Verify the deterministic Phase 4 DB/TLS protocol fields.

    Every required field is a hard failure: a missing log, missing row, or
    missing/wrong required field exits non-zero with row diagnostics. There is
    no blocked-success path, so a green engine-ci run means the fields really
    exist in the logs. SMB is verified from the upstream Zeek btest traces in
    separate modes (--smb1/--smb2), not from this synthetic pcap.
    """
    records, error = load_records(conn_path)
    if error is not None:
        return error

    logs = Path(logs_dir)

    # ---- Redis ------------------------------------------------------------------
    redis_path = logs / "redis.log"
    if not redis_path.exists():
        return fail(f"{redis_path}: redis.log not created; Redis P1 fields cannot be verified")
    redis_records, error = load_records(str(redis_path))
    if error is not None:
        return error
    redis_rows = [r for n, r in redis_records]
    if not redis_rows:
        return fail(f"{redis_path}: no session rows")

    def rows_for(name: str):
        return [r for r in redis_rows if str(r.get("cmd.name", "")).lower() == name]

    hello_rows = rows_for("hello")
    select_rows = rows_for("select")
    error_rows = [r for r in redis_rows if "error_code" in r]

    # SELECT db_index and Redis error_code are always observable on their rows.
    if not select_rows:
        _print_rows("redis.log", redis_rows)
        return fail(f"{redis_path}: no SELECT row")
    if select_rows[0].get("db_index") != "0":
        return fail(f"{redis_path}: SELECT db_index expected '0', "
                    f"got {select_rows[0].get('db_index')!r}")
    if not error_rows:
        _print_rows("redis.log", redis_rows)
        return fail(f"{redis_path}: no Redis error row (error_code missing)")
    if error_rows[0].get("error_code") != "ERR":
        return fail(f"{redis_path}: error_code expected 'ERR' (first token), "
                    f"got {error_rows[0].get('error_code')!r}")

    # HELLO carries AUTH + SETNAME. auth_value is a required P1 field and is
    # only observable on the HELLO row (stock Redis does not log a standalone
    # AUTH), so a missing HELLO row is a hard failure, not a partial pass.
    if not hello_rows:
        _print_rows("redis.log", redis_rows)
        return fail(f"{redis_path}: no HELLO row; auth_value/acl_user/client_name "
                    f"cannot be verified")
    hello = hello_rows[0]
    if hello.get("acl_user") != "raw":
        return fail(f"{redis_path}: HELLO acl_user expected 'raw', "
                    f"got {hello.get('acl_user')!r}")
    if hello.get("auth_value") != "password":
        return fail(f"{redis_path}: HELLO auth_value expected 'password', "
                    f"got {hello.get('auth_value')!r}")
    if hello.get("client_name") != "dbadmin":
        return fail(f"{redis_path}: HELLO client_name expected 'dbadmin', "
                    f"got {hello.get('client_name')!r}")
    print(
        f"redis OK: acl_user={hello.get('acl_user')!r} auth_value={hello.get('auth_value')!r} "
        f"client_name={hello.get('client_name')!r} db_index={select_rows[0].get('db_index')!r} "
        f"error_code={error_rows[0].get('error_code')!r}"
    )

    # ---- MySQL ------------------------------------------------------------------
    mysql_path = logs / "mysql.log"
    if not mysql_path.exists():
        return fail(f"{mysql_path}: mysql.log not created; MySQL P1 fields cannot be verified")
    mysql_records, error = load_records(str(mysql_path))
    if error is not None:
        return error
    mysql_rows = [r for n, r in mysql_records]
    if not mysql_rows:
        return fail(f"{mysql_path}: no session rows")
    # The implementation copies user/database/tls/auth_success onto every
    # command row; result_rows/result_bytes appear on the row whose command
    # returned a result set, error_code on the error command row.
    query_rows = [r for r in mysql_rows
                  if str(r.get("cmd", "")).lower() in ("query", "select")]
    result_rows_rows = [r for r in query_rows if "result_rows" in r]
    error_rows = [r for r in mysql_rows if "error_code" in r]
    if not query_rows:
        _print_rows("mysql.log", mysql_rows)
        return fail(f"{mysql_path}: no query row")
    if not result_rows_rows:
        _print_rows("mysql.log", mysql_rows)
        return fail(f"{mysql_path}: no query row carries result_rows/result_bytes; "
                    f"MySQL result-set P1 fields cannot be verified")
    if not error_rows:
        _print_rows("mysql.log", mysql_rows)
        return fail(f"{mysql_path}: no error row (error_code missing)")

    row = query_rows[0]
    if row.get("user") != "user":
        return fail(f"{mysql_path}: query user expected 'user', got {row.get('user')!r}")
    if row.get("database") != "db":
        return fail(f"{mysql_path}: query database expected 'db', got {row.get('database')!r}")
    if row.get("auth_success") is not True:
        return fail(f"{mysql_path}: query auth_success expected true, "
                    f"got {row.get('auth_success')!r}")
    if row.get("tls") is not False:
        return fail(f"{mysql_path}: query tls expected false for non-TLS session, "
                    f"got {row.get('tls')!r}")
    if result_rows_rows[0].get("result_rows") != 1:
        return fail(f"{mysql_path}: result_rows expected 1, "
                    f"got {result_rows_rows[0].get('result_rows')!r}")
    if result_rows_rows[0].get("result_bytes") != 1:
        return fail(f"{mysql_path}: result_bytes expected 1, "
                    f"got {result_rows_rows[0].get('result_bytes')!r}")
    if error_rows[0].get("error_code") != 1064:
        return fail(f"{mysql_path}: error_code expected 1064, "
                    f"got {error_rows[0].get('error_code')!r}")
    print(
        f"mysql OK: user={row.get('user')!r} database={row.get('database')!r} "
        f"auth_success={row.get('auth_success')!r} "
        f"error_code={error_rows[0].get('error_code')!r} "
        f"result_rows={result_rows_rows[0].get('result_rows')!r} "
        f"result_bytes={result_rows_rows[0].get('result_bytes')!r}"
    )

    # ---- PostgreSQL -------------------------------------------------------------
    pg_path = logs / "postgresql.log"
    if not pg_path.exists():
        return fail(f"{pg_path}: postgresql.log not created; "
                    f"PostgreSQL P1 fields cannot be verified")
    pg_records, error = load_records(str(pg_path))
    if error is not None:
        return error
    pg_rows = [r for n, r in pg_records]
    if not pg_rows:
        return fail(f"{pg_path}: no session rows")
    # Fields may be spread across rows: simple_query rows carry query_duration;
    # auth/SSL rows carry auth_method/auth_success/tls; error rows carry
    # error_code.
    query_rows = [r for r in pg_rows if "query_duration" in r]
    auth_rows = [r for r in pg_rows if "auth_method" in r]
    ok_rows = [r for r in pg_rows if "auth_success" in r]
    err_rows = [r for r in pg_rows if "error_code" in r]
    tls_rows = [r for r in pg_rows if r.get("tls") is True]
    if not query_rows:
        _print_rows("postgresql.log", pg_rows)
        return fail(f"{pg_path}: no row with query_duration")
    qrow = query_rows[0]
    if qrow.get("user") != "user":
        return fail(f"{pg_path}: user expected 'user', got {qrow.get('user')!r}")
    if qrow.get("database") != "db":
        return fail(f"{pg_path}: database expected 'db', got {qrow.get('database')!r}")
    if not auth_rows:
        _print_rows("postgresql.log", pg_rows)
        return fail(f"{pg_path}: no row carries auth_method; "
                    f"PostgreSQL auth_method cannot be verified")
    if not str(auth_rows[0].get("auth_method") or ""):
        return fail(f"{pg_path}: auth_method expected non-empty, "
                    f"got {auth_rows[0].get('auth_method')!r}")
    if not ok_rows:
        _print_rows("postgresql.log", pg_rows)
        return fail(f"{pg_path}: no row carries auth_success; "
                    f"PostgreSQL auth_success cannot be verified")
    if ok_rows[0].get("auth_success") is not True:
        return fail(f"{pg_path}: auth_success expected true, "
                    f"got {ok_rows[0].get('auth_success')!r}")
    if not err_rows:
        _print_rows("postgresql.log", pg_rows)
        return fail(f"{pg_path}: no row carries error_code; "
                    f"PostgreSQL SQLSTATE cannot be verified")
    if err_rows[0].get("error_code") != "42601":
        return fail(f"{pg_path}: error_code expected '42601', "
                    f"got {err_rows[0].get('error_code')!r}")
    if not tls_rows:
        _print_rows("postgresql.log", pg_rows)
        return fail(f"{pg_path}: no row with tls=true (SSLRequest); "
                    f"PostgreSQL tls cannot be verified")
    print(
        f"postgresql OK: user={qrow.get('user')!r} database={qrow.get('database')!r} "
        f"query_duration={qrow.get('query_duration')!r} "
        f"auth_method={auth_rows[0].get('auth_method')!r} "
        f"auth_success={ok_rows[0].get('auth_success')!r} "
        f"error_code={err_rows[0].get('error_code')!r} "
        f"tls={tls_rows[0].get('tls')!r}"
    )

    # ---- TLS certificate chain --------------------------------------------------
    ssl_path = logs / "ssl.log"
    if not ssl_path.exists():
        return fail(f"{ssl_path}: ssl.log not created; TLS P1 fields cannot be verified")
    ssl_records, error = load_records(str(ssl_path))
    if error is not None:
        return error
    ssl_rows = [r for n, r in ssl_records]
    if not ssl_rows:
        return fail(f"{ssl_path}: no rows")
    tls_rows = [r for r in ssl_rows if r.get("id.orig_p") == 40700]
    if not tls_rows:
        tls_rows = [r for r in ssl_rows if r.get("server_name") == "example.test"]
    if not tls_rows:
        _print_rows("ssl.log", ssl_rows)
        return fail(f"{ssl_path}: no row for the TLS test connection (id.orig_p=40700)")
    tls = tls_rows[0]
    if tls.get("server_name") != "example.test":
        return fail(f"{ssl_path}: server_name expected 'example.test', "
                    f"got {tls.get('server_name')!r}")
    if "validation_status" not in tls:
        return fail(f"{ssl_path}: row does not carry validation_status: {tls}")
    if not str(tls.get("validation_status") or ""):
        return fail(f"{ssl_path}: validation_status expected non-empty, "
                    f"got {tls.get('validation_status')!r}")
    for field in ("cert_chain_fps", "cert_chain_fuids"):
        if field not in tls:
            return fail(f"{ssl_path}: row does not carry {field}: {tls}")
        if not tls.get(field):
            return fail(f"{ssl_path}: {field} expected non-empty, got {tls.get(field)!r}")
    # No client certificate was sent, so the client chain must be absent.
    if "client_cert_chain_fuids" in tls:
        return fail(f"{ssl_path}: client_cert_chain_fuids must be absent for a "
                    f"server-only certificate chain, got {tls.get('client_cert_chain_fuids')!r}")
    print(
        f"tls OK: server_name={tls.get('server_name')!r} "
        f"validation_status={tls.get('validation_status')!r} "
        f"cert_chain_fps={tls.get('cert_chain_fps')!r} "
        f"cert_chain_fuids={tls.get('cert_chain_fuids')!r} "
        f"client_cert_chain_fuids=absent"
    )

    print("phase4 protocol gaps OK")
    return 0


def assert_smb_mode(logs_dir: str, version_prefix: str) -> int:
    """Verify SMB fields on the upstream Zeek btest SMB1/SMB2 traces.

    ``version_prefix`` is "SMB1" or "SMB2"; rows are filtered by the smb_cmd.log
    ``version`` field. Every required field is a hard failure: a missing log,
    missing row, missing base field, or missing protocol field exits non-zero
    with the offending row/value in the message.
    """
    label = "SMB1" if version_prefix == "SMB1" else "SMB2"
    smb_path = Path(logs_dir) / "smb_cmd.log"
    if not smb_path.exists():
        listing = sorted(p.name for p in Path(logs_dir).iterdir()) \
            if Path(logs_dir).is_dir() else []
        print(f"diagnostic: {logs_dir} contents: {listing}", file=sys.stderr)
        return fail(f"{smb_path}: smb_cmd.log not created; "
                    f"{label} P1 fields cannot be verified")

    records, error = load_records(str(smb_path))
    if error is not None:
        return error
    rows = [r for n, r in records]
    filtered = [r for r in rows
                if str(r.get("version", "")).upper().startswith(version_prefix)]
    if not filtered:
        versions = sorted({str(r.get("version")) for r in rows})
        _print_rows(f"{label} smb_cmd.log (all rows)", rows)
        return fail(f"{smb_path}: no {label} rows (version starts with "
                    f"{version_prefix!r}); versions found: {versions}")

    _print_rows(f"{label} smb_cmd.log", filtered)

    required_fields = ("command", "status", "rtt", "version")
    for idx, row in enumerate(filtered):
        for field in required_fields:
            if field not in row:
                return fail(f"{smb_path}: {label} row {idx} missing required field "
                            f"{field!r}: {row}")
        if not str(row.get("command") or ""):
            return fail(f"{smb_path}: {label} row {idx} command is empty: {row}")
        if not str(row.get("version") or ""):
            return fail(f"{smb_path}: {label} row {idx} version is empty: {row}")

    if version_prefix == "SMB2":
        # The trace connects both \\127.0.0.1\IPC$ (PIPE) and
        # \\127.0.0.1\public (DISK). The TREE_CONNECT response row is written
        # before the response body is parsed, so it may lack tree_service; the
        # later CREATE/WRITE/READ/CLOSE rows must carry it.
        trees = sorted({str(r.get("tree") or "") for r in filtered
                        if str(r.get("tree") or "")})
        public_rows = [r for r in filtered if "public" in str(r.get("tree") or "")]
        if not public_rows:
            return fail(f"{smb_path}: no SMB2 row has tree containing 'public'; "
                        f"trees found: {trees}")
        expected_tree = "\\\\127.0.0.1\\public"
        exact_rows = [r for r in public_rows if r.get("tree") == expected_tree]
        if not exact_rows:
            return fail(f"{smb_path}: no SMB2 row has tree == {expected_tree!r}; "
                        f"trees found: {trees}")
        disk_rows = [r for r in filtered
                     if "public" in str(r.get("tree") or "")
                     and r.get("tree_service") == "DISK"]
        if not disk_rows:
            pairs = sorted({(str(r.get("tree")), str(r.get("tree_service")))
                            for r in filtered})
            return fail(f"{smb_path}: no SMB2 row has tree containing 'public' with "
                        f"tree_service == 'DISK'; (tree, tree_service) pairs: {pairs}")
        user_rows = [r for r in filtered if r.get("username") == "zeek"]
        if not user_rows:
            usernames = sorted({str(r.get("username")) for r in filtered})
            return fail(f"{smb_path}: no SMB2 row has username == 'zeek'; "
                        f"usernames found: {usernames}")
        print(
            f"smb2 OK: commands={[r.get('command') for r in filtered]!r} "
            f"status={filtered[0].get('status')!r} rtt={filtered[0].get('rtt')!r} "
            f"tree={exact_rows[0].get('tree')!r} "
            f"tree_service={disk_rows[0].get('tree_service')!r} "
            f"username={user_rows[0].get('username')!r}; "
            f"sub_command=not applicable to SMB2"
        )
        return 0

    # SMB1: the trace authenticates NTLMSSP Type1/Type2/Type3 (user "test") and
    # connects \\192.168.56.101\IPC$ / \\192.168.56.101\MY PICTURES. NEGOTIATE,
    # SESSION_SETUP_ANDX and TREE_CONNECT_ANDX are in the stock
    # deferred_logging_cmds set, so there may be no SESSION_SETUP row; username
    # is asserted on any later command row, not on SESSION_SETUP.
    # SMB1 subcommands must be real TRANS2 mappings, not the stock
    # "unknown-trans-sub-cmd-0" fallback. This trace contains FIND_FIRST2,
    # QUERY_FS_INFORMATION and QUERY_PATH_INFORMATION on TRANSACTION2 rows.
    mapped_subcommands = {
        "FIND_FIRST2",
        "QUERY_FS_INFORMATION",
        "QUERY_PATH_INFORMATION",
    }
    mapped_sub_rows = [
        r for r in filtered
        if r.get("command") == "TRANSACTION2"
        and r.get("sub_command") in mapped_subcommands
    ]
    if not mapped_sub_rows:
        observed = sorted({(str(r.get("command")), str(r.get("sub_command")))
                           for r in filtered})
        return fail(f"{smb_path}: no SMB1 TRANSACTION2 row has a mapped sub_command "
                    f"in {sorted(mapped_subcommands)}; observed (command, sub_command): "
                    f"{observed}")
    tree_rows = [r for r in filtered
                 if "192.168.56.101" in str(r.get("tree") or "")]
    if not tree_rows:
        return fail(f"{smb_path}: no SMB1 row has tree containing "
                    f"'192.168.56.101'; trees found: "
                    f"{sorted({str(r.get('tree')) for r in filtered})}")
    pairs = sorted({(str(r.get("tree")), str(r.get("tree_service")))
                    for r in filtered})
    ipc_rows = [r for r in filtered
                if "IPC$" in str(r.get("tree") or "")
                and r.get("tree_service") == "IPC"]
    if not ipc_rows:
        return fail(f"{smb_path}: no SMB1 row has tree containing 'IPC$' with "
                    f"tree_service == 'IPC'; (tree, tree_service) pairs: {pairs}")
    disk_rows = [r for r in filtered
                 if "MY PICTURES" in str(r.get("tree") or "")
                 and r.get("tree_service") == "A:"]
    if not disk_rows:
        return fail(f"{smb_path}: no SMB1 row has tree containing 'MY PICTURES' with "
                    f"tree_service == 'A:'; (tree, tree_service) pairs: {pairs}")
    service_rows = [r for r in filtered if str(r.get("tree_service") or "")]
    if not service_rows:
        return fail(f"{smb_path}: no SMB1 row carries a non-empty tree_service; "
                    f"services found: "
                    f"{sorted({str(r.get('tree_service')) for r in filtered})}")
    user_rows = [r for r in filtered if r.get("username") == "test"]
    if not user_rows:
        return fail(f"{smb_path}: no SMB1 row has username == 'test'; "
                    f"usernames found: "
                    f"{sorted({str(r.get('username')) for r in filtered})}")
    print(
        f"smb1 OK: commands={[r.get('command') for r in filtered]!r} "
        f"sub_command={mapped_sub_rows[0].get('sub_command')!r} "
        f"status={filtered[0].get('status')!r} rtt={filtered[0].get('rtt')!r} "
        f"tree={disk_rows[0].get('tree')!r} "
        f"tree_service={disk_rows[0].get('tree_service')!r} "
        f"ipc_tree={ipc_rows[0].get('tree')!r} "
        f"ipc_service={ipc_rows[0].get('tree_service')!r} "
        f"username={user_rows[0].get('username')!r}"
    )
    return 0


def main(argv: list[str]) -> int:
    # argv[0] is the script path; command-line args start at argv[1].
    args = argv[1:]
    if len(args) < 2:
        print(f"usage: {argv[0]} --vlan <conn.log> | --engine <conn.log> <logs_dir> "
              f"| --smb1 <logs_dir> | --smb2 <logs_dir> "
              f"| --redis-auth-off <conn.log>",
              file=sys.stderr)
        return 2
    mode = args[0]
    rest = args[1:]
    if mode == "--vlan" and len(rest) == 1:
        return assert_vlan_mode(rest[0])
    if mode == "--engine" and len(rest) == 2:
        return assert_engine_mode(rest[0], rest[1])
    if mode == "--smb1" and len(rest) == 1:
        return assert_smb_mode(rest[0], "SMB1")
    if mode == "--smb2" and len(rest) == 1:
        return assert_smb_mode(rest[0], "SMB2")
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
        # auth_value is emitted on the HELLO/AUTH row. Without that row the
        # capture_redis_auth=F gating cannot be observed, so this is a hard
        # failure, not a partial pass.
        _print_rows("redis.log (capture_redis_auth=F)", redis_rows)
        return fail("redis.log (capture_redis_auth=F): no HELLO row; "
                    "acl_user/client_name/auth_value cannot be verified")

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
