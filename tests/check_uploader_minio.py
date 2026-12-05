#!/usr/bin/env python3
"""Validate the uploader against MinIO and its local state.

Run inside the uploader image (boto3 is available there):
  python check_uploader_minio.py --fixture DIR --bucket B --prefix P \
      --phase first|second --snapshot FILE
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import ClientError

MISSING_CODES = {"404", "NoSuchKey", "NotFound"}


def fail(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return 1


def make_client():
    return boto3.client(
        "s3",
        endpoint_url=os.environ["S3_ENDPOINT"],
        aws_access_key_id=os.environ["S3_ACCESS_KEY"],
        aws_secret_access_key=os.environ["S3_SECRET_KEY"],
        region_name="us-east-1",
        config=BotoConfig(s3={"addressing_style": "path"}),
    )


def head_or_none(client, bucket: str, key: str):
    try:
        return client.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code", ""))
        if code in MISSING_CODES:
            return None
        raise


def read_failures(path: str):
    entries = []
    if not os.path.exists(path):
        return entries
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return entries


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixture", required=True)
    parser.add_argument("--bucket", required=True)
    parser.add_argument("--prefix", required=True)
    parser.add_argument("--phase", choices=("first", "second"), required=True)
    parser.add_argument("--snapshot", required=True)
    args = parser.parse_args(argv[1:])

    manifest_path = os.path.join(args.fixture, "manifest.json")
    with open(manifest_path, "r", encoding="utf-8") as handle:
        manifest = json.load(handle)

    state_dir = os.path.join(args.fixture, "state")
    uploaded_path = os.path.join(state_dir, "uploaded.txt")
    failures_path = os.path.join(state_dir, "failures.log")
    uploaded = set()
    if os.path.exists(uploaded_path):
        with open(uploaded_path, "r", encoding="utf-8") as handle:
            uploaded = {line.strip() for line in handle if line.strip()}
    failures = read_failures(failures_path)
    failure_reasons = {}
    for entry in failures:
        fuid = entry.get("fuid")
        reason = entry.get("reason")
        if isinstance(fuid, str) and isinstance(reason, str):
            failure_reasons.setdefault(fuid, set()).add(reason)

    client = make_client()
    snapshot = {}
    complete_fuids = set()

    for item in manifest["complete"]:
        fuid = item["fuid"]
        complete_fuids.add(fuid)
        key = args.prefix + fuid
        head = head_or_none(client, args.bucket, key)
        if head is None:
            return fail(f"complete body {fuid} is missing from {key}")
        if int(head["ContentLength"]) != item["size"]:
            return fail(
                f"complete body {fuid} size expected {item['size']}, "
                f"got {head['ContentLength']}"
            )
        metadata = head.get("Metadata", {})
        if metadata.get("sha256") != item["sha256"]:
            return fail(f"complete body {fuid} metadata sha256 mismatch: {metadata!r}")
        if metadata.get("fuid") != fuid:
            return fail(f"complete body {fuid} metadata fuid mismatch: {metadata!r}")
        body = client.get_object(Bucket=args.bucket, Key=key)["Body"].read()
        local_path = os.path.join(args.fixture, "extract", item["extracted"])
        with open(local_path, "rb") as handle:
            local = handle.read()
        if body != local:
            return fail(f"complete body {fuid} object bytes differ from the extract file")
        if hashlib.sha256(body).hexdigest() != item["sha256"]:
            return fail(f"complete body {fuid} object sha256 mismatch")
        snapshot[fuid] = {
            "etag": head["ETag"],
            "last_modified": head["LastModified"].isoformat(),
        }
        print(f"object OK: {key} size={item['size']} sha256={item['sha256']}")

    for item in manifest["incomplete"]:
        fuid = item["fuid"]
        if head_or_none(client, args.bucket, args.prefix + fuid) is not None:
            return fail(f"incomplete body {fuid} must not be uploaded")
        if fuid in uploaded:
            return fail(f"incomplete body {fuid} must not appear in uploaded.txt")
        if item["reason"] not in failure_reasons.get(fuid, set()):
            return fail(
                f"incomplete body {fuid} missing failure reason {item['reason']!r}: "
                f"{sorted(failure_reasons.get(fuid, set()))!r}"
            )
        print(f"incomplete OK: {fuid} not uploaded, reason={item['reason']}")

    transient = manifest["transient"]
    if head_or_none(client, args.bucket, args.prefix + transient["fuid"]) is not None:
        return fail(f"transient body {transient['fuid']} must not be uploaded")
    if transient["fuid"] in uploaded:
        return fail(f"transient body {transient['fuid']} must not appear in uploaded.txt")
    if "upload_error" not in failure_reasons.get(transient["fuid"], set()):
        return fail(
            f"transient body {transient['fuid']} missing upload_error failure: "
            f"{sorted(failure_reasons.get(transient['fuid'], set()))!r}"
        )
    print(f"transient OK: {transient['fuid']} retried/failed, no object")

    # Retry-success: object must exist after the extract file appeared, and the
    # failure log must show at least one earlier upload_error/retry.
    retry = manifest["retry"]
    retry_key = args.prefix + retry["fuid"]
    retry_head = head_or_none(client, args.bucket, retry_key)
    if retry_head is None:
        return fail(f"retry body {retry['fuid']} was not uploaded after retry")
    if int(retry_head["ContentLength"]) != retry["size"]:
        return fail(
            f"retry body {retry['fuid']} size expected {retry['size']}, "
            f"got {retry_head['ContentLength']}"
        )
    retry_meta = retry_head.get("Metadata", {})
    if retry_meta.get("sha256") != retry["sha256"] or retry_meta.get("fuid") != retry["fuid"]:
        return fail(f"retry body {retry['fuid']} metadata mismatch: {retry_meta!r}")
    retry_object = client.get_object(Bucket=args.bucket, Key=retry_key)["Body"].read()
    with open(os.path.join(args.fixture, "extract", retry["extracted"]), "rb") as handle:
        retry_local = handle.read()
    if retry_object != retry_local or hashlib.sha256(retry_object).hexdigest() != retry["sha256"]:
        return fail(f"retry body {retry['fuid']} object bytes/sha256 mismatch")
    if "upload_error" not in failure_reasons.get(retry["fuid"], set()):
        return fail(
            f"retry body {retry['fuid']} has no earlier upload_error evidence: "
            f"{sorted(failure_reasons.get(retry['fuid'], set()))!r}"
        )
    if retry["fuid"] not in uploaded:
        return fail(f"retry body {retry['fuid']} missing from uploaded.txt")
    snapshot[retry["fuid"]] = {
        "etag": retry_head["ETag"],
        "last_modified": retry_head["LastModified"].isoformat(),
    }
    print(f"retry OK: {retry_key} uploaded after retry with failure evidence")

    for fuid in manifest["ignored"]:
        if head_or_none(client, args.bucket, args.prefix + fuid) is not None:
            return fail(f"ignored source {fuid} must not be uploaded")
        if fuid in uploaded:
            return fail(f"ignored source {fuid} must not appear in uploaded.txt")
        if fuid in failure_reasons:
            return fail(f"ignored source {fuid} must not appear in failures.log")
    print(f"ignored OK: {manifest['ignored']} skipped")

    expected_uploaded = complete_fuids | {retry["fuid"]}
    if uploaded != expected_uploaded:
        return fail(
            f"uploaded.txt mismatch: expected {sorted(expected_uploaded)!r}, "
            f"got {sorted(uploaded)!r}"
        )
    print(f"uploaded.txt OK: {sorted(uploaded)}")

    if args.phase == "first":
        with open(args.snapshot, "w", encoding="utf-8") as handle:
            json.dump(snapshot, handle, indent=2, sort_keys=True)
        print(f"snapshot written: {args.snapshot}")
        return 0

    with open(args.snapshot, "r", encoding="utf-8") as handle:
        before = json.load(handle)
    for fuid, current in snapshot.items():
        prior = before.get(fuid)
        if prior is None:
            return fail(f"idempotency: {fuid} missing from the first-phase snapshot")
        if prior["etag"] != current["etag"] or prior["last_modified"] != current["last_modified"]:
            return fail(
                f"idempotency: {fuid} was re-uploaded "
                f"(etag {prior['etag']} -> {current['etag']}, "
                f"last_modified {prior['last_modified']} -> {current['last_modified']})"
            )
    print("idempotency OK: CHECK_REMOTE skipped existing objects, metadata unchanged")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
