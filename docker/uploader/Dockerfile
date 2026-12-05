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

FROM python:3.12-slim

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
