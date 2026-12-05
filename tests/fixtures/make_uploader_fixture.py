#!/usr/bin/env python3
"""Create deterministic uploader fixtures: files.log + extract files.

Records cover complete bodies, incomplete bodies (cutoff/missing/overflow/
timeout/missing sha/unsafe path), one transient local-file failure, and one
non-HTTP source that must be ignored. Complete records intentionally have no
extracted_size, matching stock FileExtract semantics.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os


def write_file(root: str, name: str, data: bytes) -> None:
    path = os.path.join(root, name)
    with open(path, "wb") as handle:
        handle.write(data)


def base_record(fuid: str, extracted: str, data: bytes, **overrides):
    record = {
        "ts": 1704067200.0,
        "fuid": fuid,
        "source": "HTTP",
        "extracted": extracted,
        "total_bytes": len(data),
        "seen_bytes": len(data),
        "missing_bytes": 0,
        "overflow_bytes": 0,
        "timedout": False,
        "extracted_cutoff": False,
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    record.update(overrides)
    return record


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("root")
    args = parser.parse_args()
    root = args.root
    logs = os.path.join(root, "logs")
    extract = os.path.join(root, "extract")
    state = os.path.join(root, "state")
    for path in (logs, extract, state):
        os.makedirs(path, exist_ok=True)

    complete = [
        ("FcompleteA1", b"nsmbit-complete-body-alpha\n" * 10),
        ("FcompleteB2", b"nsmbit-complete-body-beta\n" * 50),
        ("FcompleteC3", b"nsmbit-complete-body-gamma\n" * 200),
    ]
    manifest = {
        "complete": [],
        "incomplete": [],
        "transient": {},
        "ignored": [],
    }
    records = []

    for fuid, data in complete:
        extracted = f"extract-{fuid}"
        write_file(extract, extracted, data)
        records.append(base_record(fuid, extracted, data))
        manifest["complete"].append({
            "fuid": fuid,
            "extracted": extracted,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        })

    incomplete = [
        ("Fcutoff01", "extracted_cutoff", {
            "extracted_cutoff": True,
            "extracted_size": 100,
            "total_bytes": 200,
            "seen_bytes": 200,
        }),
        ("Fmissing01", "missing_bytes", {"missing_bytes": 1}),
        ("Foverflow1", "overflow_bytes", {"overflow_bytes": 1}),
        ("Ftimedout1", "timedout", {"timedout": True}),
        ("Fnosha001", "missing_sha256", {"sha256": None}),
        ("Funsafe01", "unsafe_path", {"extracted": "../outside"}),
    ]
    for fuid, reason, overrides in incomplete:
        data = b"nsmbit-incomplete-body\n" * 10
        extracted = f"extract-{fuid}"
        if reason != "unsafe_path":
            write_file(extract, extracted, data)
        record_overrides = dict(overrides)
        record_extracted = record_overrides.pop("extracted", extracted)
        record = base_record(fuid, record_extracted, data, **record_overrides)
        if overrides.get("sha256", "keep") is None:
            record.pop("sha256", None)
        records.append(record)
        manifest["incomplete"].append({"fuid": fuid, "reason": reason})

    # Valid record, but the local extract file is absent: uploader must retry
    # and record upload_error rather than silently publishing a partial object.
    transient_data = b"nsmbit-transient-body\n" * 10
    records.append(base_record("Ftransient1", "extract-Ftransient1", transient_data))
    manifest["transient"] = {
        "fuid": "Ftransient1",
        "reason": "upload_error",
        "size": len(transient_data),
        "sha256": hashlib.sha256(transient_data).hexdigest(),
    }

    # Non-HTTP source must be ignored even though the extract file exists.
    mime_data = b"nsmbit-mime-body\n" * 10
    write_file(extract, "extract-Fmime0001", mime_data)
    record = base_record("Fmime0001", "extract-Fmime0001", mime_data)
    record["source"] = "MIME"
    records.append(record)
    manifest["ignored"].append("Fmime0001")

    # Retry-success record: the local file is absent at startup and appears
    # later; the uploader must retry and eventually upload it. The payload is
    # kept outside extract/ so the CI can copy it in after a delay.
    retry_data = b"nsmbit-retry-body\n" * 20
    write_file(root, "retry-payload", retry_data)
    records.append(base_record("Fretry1", "extract-Fretry1", retry_data))
    manifest["retry"] = {
        "fuid": "Fretry1",
        "extracted": "extract-Fretry1",
        "size": len(retry_data),
        "sha256": hashlib.sha256(retry_data).hexdigest(),
    }

    with open(os.path.join(logs, "files.log"), "w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, sort_keys=True) + "\n")
    with open(os.path.join(root, "manifest.json"), "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2, sort_keys=True)

    print(
        f"wrote uploader fixture: complete={len(manifest['complete'])}, "
        f"incomplete={len(manifest['incomplete'])}, transient=1, ignored=1"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
