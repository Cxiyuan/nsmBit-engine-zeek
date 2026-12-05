#!/usr/bin/env python3
"""nsmBit MinIO/S3 body uploader sidecar.

Watches Zeek files.log for extracted HTTP bodies, verifies each local extract
file against files.log, and uploads it to S3/MinIO at:

    s3://<S3_BUCKET>/<S3_PREFIX><fuid>

http.log publishes the same URI in req_body_minio_path/resp_body_minio_path,
so S3_BUCKET/S3_PREFIX MUST match the Zeek body_store_bucket/body_store_prefix
redefs (S3_PREFIX must end with "/").

Completeness and size semantics:
  * The stock extract policy sets files.log extracted_size ONLY when a limit
    cuts the file off (extracted_cutoff=true). For a complete body extracted
    with FileExtract::default_limit=0, extracted_size is absent. This uploader
    deliberately does not depend on it.
  * Expected size is total_bytes when present, else seen_bytes, else the local
    extract file size. The local file size must match the expected size, and
    its SHA256 must match files.log sha256.
  * Records with extracted_cutoff=true, missing_bytes>0, overflow_bytes>0, or
    timedout=true are incomplete and are NOT uploaded; they are written to
    failures.log. A partial body is never published as if it were complete.

Operational behaviour:
  * Startup scan of existing files.log and rotated files.log.* (including .gz),
    then tailing of new JSON lines. A single uploader must own a log/extract
    volume pair; do not run replicas against the same state directory.
  * Uploaded fuids are persisted in uploaded.txt to avoid duplicate uploads.
    CHECK_REMOTE=true also compares an existing object's size before upload.
  * Transient failures retry with exponential backoff; each failure is
    appended to failures.log and logged. UPLOAD_MAX_ATTEMPTS=0 retries forever.
  * Local extract files are kept until a verified upload succeeds.
    DELETE_AFTER_UPLOAD=true removes them afterwards; the default keeps them.
    Deletion needs write permission on the extract volume for the uploader
    UID; otherwise run with a matching --user or leave the default.
  * Credentials come only from env/Secrets and are never logged.

Environment:
  S3_ENDPOINT             required, e.g. http://minio:9000
  S3_BUCKET               default nsmbit-bodies (must match Zeek)
  S3_PREFIX               default bodies/ (must match Zeek; must end with "/")
  S3_ACCESS_KEY           required (Secret)
  S3_SECRET_KEY           required (Secret)
  S3_REGION               default us-east-1
  S3_SECURE               default true (used only if S3_ENDPOINT has no scheme)
  S3_VERIFY               default true; false disables TLS verification
  S3_CA_BUNDLE            optional CA bundle path
  ZEEK_LOG_DIR            default /usr/local/zeek/logs
  EXTRACT_DIR             default /usr/local/zeek/extract_files
  STATE_DIR               default /var/lib/nsmbit-uploader
  POLL_INTERVAL           default 2 (seconds)
  CHECK_REMOTE            default true
  DELETE_AFTER_UPLOAD     default false
  SCAN_ROTATED            default true
  UPLOAD_BASE_BACKOFF     default 1 (seconds)
  UPLOAD_MAX_BACKOFF      default 60 (seconds)
  UPLOAD_MAX_ATTEMPTS     default 0 (0 = retry forever)
  LOG_LEVEL               default INFO
"""

from __future__ import annotations

import glob
import gzip
import hashlib
import json
import logging
import os
import re
import signal
import sys
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import boto3
import urllib3
from boto3.exceptions import S3UploadFailedError
from botocore.config import Config as BotoConfig
from botocore.exceptions import BotoCoreError, ClientError

LOG = logging.getLogger("nsmbit-uploader")

FUID_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

# files.log records that are final and cannot become uploadable on retry.
PERMANENT_REASONS = {
    "extracted_cutoff",
    "missing_bytes",
    "overflow_bytes",
    "timedout",
    "missing_sha256",
    "unsafe_path",
}


class ConfigError(Exception):
    """Raised for unusable uploader configuration (no secret values inside)."""


class TransientError(Exception):
    """Raised for retryable verify/upload errors."""


def env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer") from exc


def env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be a number") from exc


class Config:
    def __init__(self) -> None:
        self.log_dir = os.environ.get("ZEEK_LOG_DIR", "/usr/local/zeek/logs")
        self.extract_dir = os.environ.get(
            "EXTRACT_DIR", "/usr/local/zeek/extract_files"
        )
        self.state_dir = os.environ.get(
            "STATE_DIR", "/var/lib/nsmbit-uploader"
        )
        self.poll_interval = env_float("POLL_INTERVAL", 2.0)

        self.endpoint = os.environ.get("S3_ENDPOINT", "").strip()
        self.bucket = os.environ.get("S3_BUCKET", "nsmbit-bodies").strip()
        self.prefix = os.environ.get("S3_PREFIX", "bodies/").strip()
        self.region = os.environ.get("S3_REGION", "us-east-1").strip()
        self.access_key = os.environ.get("S3_ACCESS_KEY", "").strip()
        self.secret_key = os.environ.get("S3_SECRET_KEY", "").strip()
        self.secure = env_bool("S3_SECURE", True)

        ca_bundle = os.environ.get("S3_CA_BUNDLE", "").strip()
        if ca_bundle:
            self.verify: Any = ca_bundle
        else:
            self.verify = env_bool("S3_VERIFY", True)

        self.check_remote = env_bool("CHECK_REMOTE", True)
        self.delete_after_upload = env_bool("DELETE_AFTER_UPLOAD", False)
        self.scan_rotated = env_bool("SCAN_ROTATED", True)
        self.base_backoff = env_float("UPLOAD_BASE_BACKOFF", 1.0)
        self.max_backoff = env_float("UPLOAD_MAX_BACKOFF", 60.0)
        self.max_attempts = env_int("UPLOAD_MAX_ATTEMPTS", 0)
        self.log_level = os.environ.get("LOG_LEVEL", "INFO").upper()

        missing = []
        if not self.endpoint:
            missing.append("S3_ENDPOINT")
        if not self.access_key:
            missing.append("S3_ACCESS_KEY")
        if not self.secret_key:
            missing.append("S3_SECRET_KEY")
        if missing:
            raise ConfigError(
                "missing required environment variable(s): " + ", ".join(missing)
            )
        if not self.bucket:
            raise ConfigError("S3_BUCKET is empty")
        if self.prefix and not self.prefix.endswith("/"):
            raise ConfigError("S3_PREFIX must end with '/'")
        if self.base_backoff <= 0 or self.max_backoff <= 0:
            raise ConfigError("backoff values must be positive")
        if self.max_backoff < self.base_backoff:
            raise ConfigError("UPLOAD_MAX_BACKOFF must be >= UPLOAD_BASE_BACKOFF")

        if "://" not in self.endpoint:
            scheme = "https://" if self.secure else "http://"
            self.endpoint = scheme + self.endpoint

    def object_key(self, fuid: str) -> str:
        return self.prefix + fuid


@dataclass
class PendingUpload:
    fuid: str
    record: dict
    local_path: str
    expected_size: int | None
    sha256: str
    attempts: int = 0
    next_attempt: float = field(default=0.0)


def setup_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def make_client(cfg: Config):
    boto_config = BotoConfig(
        signature_version="s3v4",
        s3={"addressing_style": "path"},
        # The outer retry loop below owns backoff; keep one attempt per call.
        retries={"max_attempts": 1, "mode": "standard"},
    )
    kwargs = {
        "endpoint_url": cfg.endpoint,
        "aws_access_key_id": cfg.access_key,
        "aws_secret_access_key": cfg.secret_key,
        "region_name": cfg.region,
        "config": boto_config,
    }
    if cfg.verify is False:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        kwargs["verify"] = False
    elif isinstance(cfg.verify, str):
        kwargs["verify"] = cfg.verify
    return boto3.client("s3", **kwargs)


def sha256_file(path: str) -> str:
    with open(path, "rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def safe_extract_path(extract_dir: str, extracted: str) -> str:
    """Resolve files.log.extracted and refuse anything outside EXTRACT_DIR.

    realpath resolves symlinks, so a symlink whose target escapes the extract
    root is rejected by the commonpath check. Absolute paths and NUL bytes are
    rejected up front.
    """
    if not extracted or extracted.startswith("/") or "\x00" in extracted:
        raise ValueError("extracted path is empty or absolute")
    root = os.path.realpath(extract_dir)
    candidate = os.path.realpath(os.path.join(root, extracted))
    if os.path.commonpath([root, candidate]) != root:
        raise ValueError("extracted path escapes EXTRACT_DIR")
    return candidate


def as_count(value: Any) -> int:
    """Return an int count, or 0 for missing/float/string/bool values.

    files.log counts are normally ints. Unexpected encodings fall back to 0 so
    a malformed record does not crash the uploader; callers then rely on the
    host file size / sha256 checks.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return value


def redact_endpoint(endpoint: str) -> str:
    """Return endpoint without userinfo so credentials never appear in logs."""
    parts = urlsplit(endpoint)
    if not (parts.username or parts.password):
        return endpoint
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = "***@" + host
    if parts.port is not None:
        netloc += f":{parts.port}"
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


class Uploader:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.client = make_client(cfg)
        os.makedirs(cfg.state_dir, exist_ok=True)

        self.uploaded_path = os.path.join(cfg.state_dir, "uploaded.txt")
        self.failures_path = os.path.join(cfg.state_dir, "failures.log")

        self.uploaded: set[str] = set()
        self.rejected: set[str] = set()
        self.pending: dict[str, PendingUpload] = {}
        self.rotated_done: dict[str, tuple[int, int, int]] = {}
        self.current_offset = 0
        self.current_inode: int | None = None
        self.current_buf = b""
        self.invalid_lines = 0
        self.stop = False

        self._load_state()

    # ------------------------------------------------------------------ state
    def _load_state(self) -> None:
        try:
            with open(self.uploaded_path, "r", encoding="utf-8") as handle:
                for line in handle:
                    fuid = line.strip()
                    if fuid:
                        self.uploaded.add(fuid)
        except FileNotFoundError:
            pass
        except OSError as exc:
            LOG.warning("cannot read uploaded state %s: %s", self.uploaded_path, exc)

        try:
            with open(self.failures_path, "r", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    fuid = entry.get("fuid")
                    reason = entry.get("reason")
                    if isinstance(fuid, str) and reason in PERMANENT_REASONS:
                        self.rejected.add(fuid)
        except FileNotFoundError:
            pass
        except OSError as exc:
            LOG.warning("cannot read failures state %s: %s", self.failures_path, exc)

    def _mark_uploaded(self, fuid: str) -> None:
        if fuid in self.uploaded:
            return
        self.uploaded.add(fuid)
        try:
            with open(self.uploaded_path, "a", encoding="utf-8") as handle:
                handle.write(fuid + "\n")
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            # The remote object is already verified; on restart CHECK_REMOTE
            # will still prevent a duplicate upload.
            LOG.error("cannot persist uploaded state for %s: %s", fuid, exc)

    def _record_failure(self, record: dict, reason: str, detail: str) -> None:
        entry = {
            "ts": time.time(),
            "fuid": record.get("fuid"),
            "reason": reason,
            "detail": detail,
            "extracted": record.get("extracted"),
            "extracted_size": record.get("extracted_size"),
            "total_bytes": record.get("total_bytes"),
            "seen_bytes": record.get("seen_bytes"),
            "sha256": record.get("sha256"),
            "missing_bytes": record.get("missing_bytes"),
            "overflow_bytes": record.get("overflow_bytes"),
            "extracted_cutoff": record.get("extracted_cutoff"),
            "timedout": record.get("timedout"),
        }
        try:
            with open(self.failures_path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            LOG.error("cannot append to failures.log: %s", exc)

        level = logging.WARNING if reason == "upload_error" else logging.ERROR
        LOG.log(
            level,
            "body upload failure fuid=%s reason=%s detail=%s",
            entry["fuid"],
            reason,
            detail,
        )

    def _reject(self, record: dict, reason: str, detail: str) -> None:
        fuid = record.get("fuid")
        if isinstance(fuid, str):
            self.rejected.add(fuid)
        self._record_failure(record, reason, detail)

    # --------------------------------------------------------------- records
    @staticmethod
    def _incomplete_reason(record: dict) -> str | None:
        if record.get("extracted_cutoff") is True:
            return "extracted_cutoff"
        if as_count(record.get("missing_bytes")) > 0:
            return "missing_bytes"
        if as_count(record.get("overflow_bytes")) > 0:
            return "overflow_bytes"
        if record.get("timedout") is True:
            return "timedout"
        return None

    @staticmethod
    def _expected_size(record: dict) -> int | None:
        # Do not use extracted_size here: stock only sets it on cutoff. For a
        # complete body it is absent by design.
        for key in ("total_bytes", "seen_bytes"):
            value = record.get(key)
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                return value
        return None

    def process_record(self, record: dict) -> None:
        if record.get("source") != "HTTP":
            return
        fuid = record.get("fuid")
        if not isinstance(fuid, str) or not FUID_RE.match(fuid):
            LOG.debug("skipping record without a usable fuid")
            return
        if fuid in self.uploaded or fuid in self.rejected or fuid in self.pending:
            return

        extracted = record.get("extracted")
        if not isinstance(extracted, str) or not extracted:
            # Not an extracted file (extraction disabled for this record).
            return

        incomplete = self._incomplete_reason(record)
        if incomplete is not None:
            self._reject(
                record,
                incomplete,
                "body is not complete; refusing to publish a partial object",
            )
            return

        sha256 = record.get("sha256")
        if not isinstance(sha256, str) or not SHA256_RE.match(sha256):
            self._reject(record, "missing_sha256", "files.log has no valid sha256")
            return

        try:
            local_path = safe_extract_path(self.cfg.extract_dir, extracted)
        except ValueError as exc:
            self._reject(record, "unsafe_path", str(exc))
            return

        self.pending[fuid] = PendingUpload(
            fuid=fuid,
            record=record,
            local_path=local_path,
            expected_size=self._expected_size(record),
            sha256=sha256.lower(),
        )

    # ---------------------------------------------------------------- upload
    def _remote_size(self, key: str) -> int | None:
        try:
            response = self.client.head_object(Bucket=self.cfg.bucket, Key=key)
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code in {"404", "NoSuchKey", "NotFound"}:
                return None
            raise TransientError(f"head_object failed: {exc}") from exc
        except BotoCoreError as exc:
            raise TransientError(f"head_object failed: {exc}") from exc
        return int(response["ContentLength"])

    def _maybe_delete_local(self, pending: PendingUpload) -> None:
        if not self.cfg.delete_after_upload:
            return
        try:
            os.remove(pending.local_path)
            LOG.info("deleted local extract after upload: %s", pending.local_path)
        except OSError as exc:
            LOG.warning(
                "uploaded but could not delete local file %s: %s",
                pending.local_path,
                exc,
            )

    def _attempt(self, pending: PendingUpload) -> None:
        try:
            actual_size = os.path.getsize(pending.local_path)
        except OSError as exc:
            raise TransientError(f"cannot stat local extract: {exc}") from exc
        if pending.expected_size is not None and actual_size != pending.expected_size:
            raise TransientError(
                f"local size {actual_size} != files.log expected "
                f"{pending.expected_size} (total_bytes/seen_bytes)"
            )
        try:
            actual_sha256 = sha256_file(pending.local_path)
        except OSError as exc:
            raise TransientError(f"cannot hash local extract: {exc}") from exc
        if actual_sha256 != pending.sha256:
            raise TransientError(
                f"local sha256 {actual_sha256} != files.log {pending.sha256}"
            )

        key = self.cfg.object_key(pending.fuid)
        if self.cfg.check_remote:
            existing = self._remote_size(key)
            if existing is not None:
                if existing == actual_size:
                    LOG.info(
                        "object already present, skipping upload: fuid=%s key=%s",
                        pending.fuid,
                        key,
                    )
                    self._mark_uploaded(pending.fuid)
                    self._maybe_delete_local(pending)
                    return
                LOG.warning(
                    "remote size %d != local %d; re-uploading fuid=%s",
                    existing,
                    actual_size,
                    pending.fuid,
                )

        try:
            self.client.upload_file(
                pending.local_path,
                self.cfg.bucket,
                key,
                ExtraArgs={
                    "ContentType": "application/octet-stream",
                    "Metadata": {
                        "sha256": pending.sha256,
                        "fuid": pending.fuid,
                    },
                },
            )
        except (ClientError, BotoCoreError, S3UploadFailedError, OSError) as exc:
            raise TransientError(f"upload failed: {exc}") from exc

        if self.cfg.check_remote:
            remote_size = self._remote_size(key)
            if remote_size != actual_size:
                raise TransientError(
                    f"remote size {remote_size} != local {actual_size} after upload"
                )

        LOG.info(
            "uploaded fuid=%s size=%d key=%s", pending.fuid, actual_size, key
        )
        self._mark_uploaded(pending.fuid)
        self._maybe_delete_local(pending)

    def run_pending(self) -> None:
        now = time.monotonic()
        for fuid in list(self.pending):
            pending = self.pending[fuid]
            if pending.next_attempt > now:
                continue
            try:
                self._attempt(pending)
            except TransientError as exc:
                pending.attempts += 1
                exponent = min(pending.attempts - 1, 20)
                delay = min(
                    self.cfg.max_backoff,
                    self.cfg.base_backoff * (2.0 ** exponent),
                )
                pending.next_attempt = time.monotonic() + delay
                self._record_failure(
                    pending.record,
                    "upload_error",
                    f"{exc}; attempt={pending.attempts}; retry_in={delay:.1f}s",
                )
                if self.cfg.max_attempts > 0 and pending.attempts >= self.cfg.max_attempts:
                    LOG.error(
                        "giving up on fuid=%s after %d attempts",
                        fuid,
                        pending.attempts,
                    )
                    del self.pending[fuid]
            else:
                del self.pending[fuid]

    # -------------------------------------------------------------- log tail
    def _handle_line(self, raw: bytes) -> None:
        if not raw.strip():
            return
        try:
            record = json.loads(raw.decode("utf-8", "replace"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self.invalid_lines += 1
            if self.invalid_lines <= 5 or self.invalid_lines % 1000 == 0:
                LOG.warning(
                    "skipping non-JSON files.log line (invalid count=%d)",
                    self.invalid_lines,
                )
            return
        if isinstance(record, dict):
            self.process_record(record)

    def _consume_handle(self, handle) -> None:
        for raw in handle:
            self._handle_line(raw.rstrip(b"\r\n"))

    def poll_current(self) -> None:
        path = os.path.join(self.cfg.log_dir, "files.log")
        try:
            stat = os.stat(path)
        except FileNotFoundError:
            return
        except OSError as exc:
            LOG.warning("cannot stat %s: %s", path, exc)
            return

        if self.current_inode != stat.st_ino or stat.st_size < self.current_offset:
            LOG.info("files.log rotated or truncated; reading from start")
            self.current_inode = stat.st_ino
            self.current_offset = 0
            self.current_buf = b""

        try:
            with open(path, "rb") as handle:
                handle.seek(self.current_offset)
                chunk = handle.read()
        except OSError as exc:
            LOG.warning("cannot read %s: %s", path, exc)
            return

        if not chunk:
            return

        self.current_offset += len(chunk)
        self.current_buf += chunk
        while b"\n" in self.current_buf:
            line, self.current_buf = self.current_buf.split(b"\n", 1)
            self._handle_line(line)

    def scan_rotated(self) -> None:
        if not self.cfg.scan_rotated:
            return
        pattern = os.path.join(self.cfg.log_dir, "files.log.*")
        for path in sorted(glob.glob(pattern)):
            if not os.path.isfile(path):
                continue
            try:
                before = os.stat(path)
            except OSError as exc:
                LOG.warning("cannot stat rotated log %s: %s", path, exc)
                continue
            signature = (before.st_ino, before.st_mtime_ns, before.st_size)
            if self.rotated_done.get(path) == signature:
                continue

            LOG.info("scanning rotated log %s", path)
            try:
                if path.endswith(".gz"):
                    with gzip.open(path, "rb") as handle:
                        self._consume_handle(handle)
                else:
                    with open(path, "rb") as handle:
                        self._consume_handle(handle)
            except (OSError, EOFError) as exc:
                # A truncated gzip or a file that disappeared must not be
                # marked done; the next scan retries it.
                LOG.warning("cannot read rotated log %s: %s", path, exc)
                continue

            try:
                after = os.stat(path)
            except OSError as exc:
                LOG.warning("cannot re-stat rotated log %s: %s", path, exc)
                continue
            after_signature = (after.st_ino, after.st_mtime_ns, after.st_size)
            if after_signature != signature:
                # The file changed while we read it (e.g. same-name rotation).
                # Do not mark it done; rescan from the start next poll.
                LOG.info("rotated log %s changed during scan; will rescan", path)
                continue
            self.rotated_done[path] = signature

    def startup_scan(self) -> None:
        self.scan_rotated()
        self.current_inode = None
        self.current_offset = 0
        self.current_buf = b""
        self.poll_current()

    # ------------------------------------------------------------------- run
    def install_signal_handlers(self) -> None:
        def _stop(signum, _frame):
            LOG.info("received signal %s; stopping", signum)
            self.stop = True

        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)

    def run(self) -> None:
        self.startup_scan()
        LOG.info(
            "uploader running: endpoint=%s bucket=%s prefix=%s log_dir=%s "
            "extract_dir=%s state_dir=%s",
            redact_endpoint(self.cfg.endpoint),
            self.cfg.bucket,
            self.cfg.prefix,
            self.cfg.log_dir,
            self.cfg.extract_dir,
            self.cfg.state_dir,
        )
        while not self.stop:
            try:
                self.scan_rotated()
                self.poll_current()
                self.run_pending()
            except TransientError as exc:
                LOG.warning("transient loop error: %s", exc)
            except OSError as exc:
                LOG.warning("I/O loop error: %s", exc)
            time.sleep(self.cfg.poll_interval)


def main() -> int:
    setup_logging(os.environ.get("LOG_LEVEL", "INFO").upper())
    try:
        config = Config()
    except ConfigError as exc:
        LOG.error("configuration error: %s", exc)
        return 2
    setup_logging(config.log_level)
    uploader = Uploader(config)
    uploader.install_signal_handlers()
    uploader.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
