# nsmBit MinIO/S3 body uploader sidecar.
#
# Deploy alongside the engine-zeek container, sharing:
#   /usr/local/zeek/logs           (read-only; files.log JSON)
#   /usr/local/zeek/extract_files  (read-only unless DELETE_AFTER_UPLOAD=true)
#   /var/lib/nsmbit-uploader       (read-write; dedup + failure state)
#
# The uploader runs as non-root UID 10001. The log/extract volumes only need
# read permission for that UID; DELETE_AFTER_UPLOAD=true additionally requires
# write permission (run with a matching --user or adjust volume ownership).
# Credentials are supplied only via env/Secrets at runtime.

# python:3.12-slim manifest-list digest pinned from Docker Hub for
# reproducible builds (fetched 2026-12-05).
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

RUN useradd --system --uid 10001 --create-home --shell /usr/sbin/nologin uploader \
    && mkdir -p /var/lib/nsmbit-uploader \
    && chown -R uploader:uploader /var/lib/nsmbit-uploader

COPY uploader.py /usr/local/bin/nsmbit-uploader.py
RUN chmod 0755 /usr/local/bin/nsmbit-uploader.py

USER uploader

ENTRYPOINT ["python", "/usr/local/bin/nsmbit-uploader.py"]
