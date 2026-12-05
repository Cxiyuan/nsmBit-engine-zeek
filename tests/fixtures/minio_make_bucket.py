#!/usr/bin/env python3
"""Create the MinIO test bucket for the uploader integration test."""

from __future__ import annotations

import os
import sys

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import ClientError


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} <bucket>", file=sys.stderr)
        return 2
    bucket = argv[1]
    client = boto3.client(
        "s3",
        endpoint_url=os.environ["S3_ENDPOINT"],
        aws_access_key_id=os.environ["S3_ACCESS_KEY"],
        aws_secret_access_key=os.environ["S3_SECRET_KEY"],
        region_name="us-east-1",
        config=BotoConfig(s3={"addressing_style": "path"}),
    )
    try:
        client.create_bucket(Bucket=bucket)
        print(f"created bucket {bucket}")
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code", ""))
        if code in {"BucketAlreadyOwnedByYou", "BucketAlreadyExists"}:
            print(f"bucket {bucket} already exists")
            return 0
        raise
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
