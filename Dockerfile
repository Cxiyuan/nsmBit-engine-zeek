ARG ZEEK_VERSION=9.0.1
ARG ZEEK_DIGEST=sha256:524cb0ce29f26a6a954fb9c357a8f92b95812476d8240f0ece26617ace249dd0

FROM zeek/zeek:${ZEEK_VERSION}@${ZEEK_DIGEST}

# Re-declare the build arguments after FROM so they can be used by the labels.
ARG ZEEK_VERSION
ARG ZEEK_DIGEST

LABEL org.opencontainers.image.title="engine-zeek" \
      org.opencontainers.image.description="nsmBit Zeek analysis engine image based on the official Zeek ${ZEEK_VERSION}" \
      org.opencontainers.image.source="https://github.com/Cxiyuan/nsmBit-engine-zeek" \
      org.opencontainers.image.base.name="docker.io/zeek/zeek:${ZEEK_VERSION}" \
      org.opencontainers.image.base.digest="${ZEEK_DIGEST}" \
      org.nsmbit.notice-suppression="enabled" \
      org.nsmbit.notice-suppression.scope="notice-framework-only"

# Temporary runtime marker: set while the notice-suppression block in
# docker/site/nsmbit.zeek is active, so operators can tell "notices suppressed"
# apart from "no events occurred" via docker inspect / the container env. When
# the suppression block is removed, this ENV and the two org.nsmbit labels
# above must be removed in the same change.
ENV NSMBIT_NOTICE_SUPPRESSION=enabled

# Zeek writes its logs to the process working directory. Prepare a dedicated
# logs directory so deployments can mount a volume there for persistence.
#
# Extracted HTTP bodies are written to FileExtract::prefix
# (/usr/local/zeek/extract_files/). Deployments MUST mount a persistent volume
# there; disk quota, retention, and cleanup are deployment-owned. The image
# only creates the default directory so Zeek can start without a mount.
RUN mkdir -p /usr/local/zeek/logs /usr/local/zeek/extract_files /usr/local/zeek/share/zeek/site

# The base image already installs the stock Zeek site policy (local.zeek); add
# the nsmBit policy alongside it rather than replacing it, so upstream updates
# to the official policy keep applying.
COPY docker/site/nsmbit.zeek /usr/local/zeek/share/zeek/site/nsmbit.zeek

COPY docker/entrypoint.sh /usr/local/bin/engine-zeek-entrypoint.sh
RUN chmod 0755 /usr/local/bin/engine-zeek-entrypoint.sh

WORKDIR /usr/local/zeek/logs

# Zeek's default communication port; only needed in cluster mode.
EXPOSE 47760/tcp

# The official zeek/zeek image has no custom ENTRYPOINT and defaults to
# CMD ["bash"], so both are set explicitly here. An empty CMD clears the
# inherited bash default; the entrypoint decides how to run Zeek.
#
# Capturing from a SPAN interface requires host networking plus NET_RAW
# (and typically NET_ADMIN), for example:
#   docker run --rm --network host --cap-add NET_RAW --cap-add NET_ADMIN \
#     -e ZEEK_INTERFACE=eth0 engine-zeek
# The image intentionally keeps the base image's default root user; no user is
# created and no file capabilities are added.
ENTRYPOINT ["/usr/local/bin/engine-zeek-entrypoint.sh"]
CMD []
